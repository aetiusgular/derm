//! The folders a call's paths start in: the one it runs in, and those its
//! line goes into. A `cd` may fail, so a folder that matters is kept beside
//! the one after it. Text only, folded as the lists are; no file is looked at.

use std::collections::HashSet;
use std::sync::OnceLock;

use super::OpenCtx;
use crate::bound;
use crate::policy::{fold_text, CONTROL_PATHS, RUNS_LATER_PATHS, SECRET_PATHS};

/// A longer path no system opens, once `.` and `..` are read.
const MAX_PATH: usize = 4096;
/// Folders kept beside the last one, at most; past it the open mode asks.
const MAX_KEPT: usize = 16;

/// `path` without empty and `.` parts, `..` dropping the part before it.
pub fn plain(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if out.last().is_some_and(|l| *l != "..") => {
                out.pop();
            }
            ".." if path.starts_with('/') => {}
            p => out.push(p),
        }
    }
    let lead = if path.starts_with('/') { "/" } else { "" };
    format!("{lead}{}", out.join("/"))
}

/// Whether a path in `dir` may be on a list though its own text is not: a
/// part of `dir` starts an entry that goes on below it.
fn matters(dir: &str) -> bool {
    static STARTS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let starts = STARTS.get_or_init(|| {
        CONTROL_PATHS
            .iter()
            .chain(SECRET_PATHS)
            .chain(RUNS_LATER_PATHS)
            .chain(super::secrets::OPEN_SECRET_PATHS)
            .chain(super::later::OPEN_RUNS_LATER)
            .filter(|e| e.contains('/'))
            .filter_map(|e| e.split('/').find(|p| !p.is_empty()))
            .collect()
    });
    dir.split('/').any(|p| starts.contains(p))
}

pub struct Places {
    homes: Vec<String>,
    /// The folder the next command runs in; `None`: unknown.
    at: Option<String>,
    kept: Vec<String>,
    moves: usize,
    /// How many groups deep the line is, and what `at` and `kept` were at the
    /// start of each.
    level: usize,
    outer: Vec<(usize, Option<String>, Vec<String>)>,
}

impl Places {
    pub fn new(ctx: &OpenCtx) -> Places {
        let homes = ctx.home.iter().chain(&ctx.homes);
        let mut p = Places {
            homes: homes.map(|h| plain(&fold_text(h))).collect(),
            at: None,
            kept: Vec::new(),
            moves: 0,
            level: 0,
            outer: Vec::new(),
        };
        p.homes.dedup();
        if let Some(c) = &ctx.cwd {
            p.go(plain(&fold_text(c)));
        }
        p
    }

    /// `word` with a home at its start written out.
    fn expanded(&self, word: &str) -> String {
        let rest = ["~", "$home", "${home}"]
            .iter()
            .find_map(|h| word.strip_prefix(h))
            .filter(|r| r.is_empty() || r.starts_with('/'));
        match (rest, self.homes.first()) {
            (Some(r), Some(h)) => format!("{h}{r}"),
            _ => word.to_string(),
        }
    }

    /// The path `word` names from `dir`.
    fn from(&self, dir: &str, word: &str) -> String {
        let w = self.expanded(word);
        let p = if w.starts_with('/') {
            plain(&w)
        } else {
            plain(&format!("{dir}/{w}"))
        };
        if p.len() > MAX_PATH {
            bound::hit();
        }
        p
    }

    fn go(&mut self, dir: String) {
        if matters(&dir) || self.above_derm(&dir) {
            if self.kept.len() < MAX_KEPT {
                if !self.kept.contains(&dir) {
                    self.kept.push(dir.clone());
                }
            } else {
                bound::hit();
            }
        }
        self.at = Some(dir);
    }

    /// The next command stands `level` groups deep: a folder a group went
    /// into ends with it.
    pub fn enter(&mut self, level: usize) {
        if level > self.level {
            let now = (self.level, self.at.clone(), self.kept.clone());
            self.outer.push(now);
        }
        while let Some((_, at, kept)) = self.outer.pop_if(|(l, ..)| *l >= level) {
            if self.at != at || self.kept != kept {
                (self.at, self.kept) = (at, kept);
                self.moves += 1;
            }
        }
        self.level = level;
    }

    /// How often the line changed folders.
    pub fn count(&self) -> usize {
        self.moves
    }

    /// The line goes into `to`, or tries to.
    pub fn cd(&mut self, to: &str) {
        if bound::is_hit() {
            return;
        }
        self.moves += 1;
        for k in self.kept.clone() {
            let next = self.from(&k, to);
            if matters(&next) && !self.kept.contains(&next) {
                self.go(next);
            }
        }
        let next = self.from(self.at.as_deref().unwrap_or(""), to);
        self.go(next);
    }

    /// Each folder `word` may start in, where that adds something to its own
    /// text, with the path it then is.
    pub fn paths(&self, word: &str) -> Vec<(String, String)> {
        let w = self.expanded(word);
        if w.is_empty() || w.starts_with(['/', '$', '-']) {
            return Vec::new();
        }
        let at = self.at.iter().filter(|d| matters(d));
        let mut out: Vec<(String, String)> = Vec::new();
        for d in at.chain(self.kept.iter()) {
            if !out.iter().any(|(k, _)| k == d) {
                out.push((d.clone(), self.from(d, &w)));
            }
        }
        out
    }

    /// Whether `dir` is a home, or a folder above one: derm's own folder is
    /// in it.
    fn above_derm(&self, dir: &str) -> bool {
        self.homes.iter().filter(|h| h.len() > 1).any(|h| {
            h.strip_prefix(dir)
                .is_some_and(|r| r.is_empty() || r.starts_with('/') || dir == "/")
        })
    }

    /// Whether `word` names a folder above a home.
    pub fn is_above_home(&self, word: &str) -> bool {
        self.covers_derm(Some(word))
            && !self.homes.iter().any(|h| {
                let dirs = self.at.iter().chain(&self.kept);
                let w = word.trim_end_matches('*');
                self.expanded(w).trim_end_matches('/') == h
                    || dirs.into_iter().any(|d| self.from(d, w) == *h)
            })
    }

    /// Whether `word` (`None`: the folder itself) names one from any folder
    /// the line may be in.
    pub fn covers_derm(&self, word: Option<&str>) -> bool {
        let dirs = self.at.iter().chain(&self.kept);
        match word {
            None => dirs.into_iter().any(|d| self.above_derm(d)),
            Some(w) => {
                let e = self.expanded(w);
                // A glob at the end names what the folder holds.
                let e = e.trim_end_matches('*');
                if e.is_empty() || e.contains(['$', '`']) {
                    return e.is_empty() && w.contains('*') && self.covers_derm(None);
                }
                if e.starts_with('/') {
                    return self.above_derm(&plain(e));
                }
                dirs.into_iter().any(|d| self.above_derm(&self.from(d, e)))
            }
        }
    }
}

/// The strings of one word that may be a path: the word, the value of an
/// option (`--file=x`, `of=x`), and one written against a short option
/// (`-ox`).
pub fn parts(word: &str) -> impl Iterator<Item = &str> {
    let value = word.split_once('=').map(|(_, v)| v);
    let glued = word
        .strip_prefix('-')
        .filter(|r| !r.starts_with('-'))
        .and_then(|r| r.char_indices().nth(1).map(|(i, _)| &r[i..]));
    std::iter::once(word).chain(value).chain(glued)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(cwd: &str) -> Places {
        Places::new(&OpenCtx {
            cwd: Some(cwd.into()),
            home: Some("/home/u".into()),
            ..OpenCtx::default()
        })
    }

    #[test]
    fn a_folder_that_matters_is_not_left() {
        let mut p = at("/w/.github");
        p.cd("/tmp");
        let named = |p: &Places, w: &str| p.paths(w).into_iter().map(|x| x.1).collect::<Vec<_>>();
        assert_eq!(named(&p, "workflows/a"), ["/w/.github/workflows/a"]);
        let mut p = at("/w");
        assert!(named(&p, "a").is_empty());
        p.cd(".github/./x/..");
        assert_eq!(named(&p, "a"), ["/w/.github/a"]);
    }

    #[test]
    fn a_groups_folder_ends_with_it() {
        let mut p = at("/w");
        let n = |p: &Places| p.paths("a").len();
        p.enter(1);
        p.cd(".github/workflows");
        assert_eq!(n(&p), 1);
        let moves = p.count();
        p.enter(0);
        assert!(n(&p) == 0 && p.count() > moves);
        p.cd(".github");
        p.enter(2);
        assert_eq!(n(&p), 1);
        p.enter(0);
        assert_eq!(n(&p), 1);
    }

    #[test]
    fn a_home_and_what_is_above_it_cover_derm() {
        let p = at("/home/u/w/p");
        for w in [
            "~",
            "~/",
            "$home",
            "/home",
            "/",
            "../..",
            "~/*",
            "/home/u/.",
        ] {
            assert!(p.covers_derm(Some(w)), "{w}");
        }
        for w in ["~/w", "..", ".", "/tmp", "$x", "*", "/home/v", "/home/u2"] {
            assert!(!p.covers_derm(Some(w)), "{w}");
        }
        assert!(!p.covers_derm(None) && at("/home/u").covers_derm(None));
    }
}
