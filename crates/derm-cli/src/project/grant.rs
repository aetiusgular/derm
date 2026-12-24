//! The grant `derm project add` makes for each agent account, and its undo
//! in `derm project remove` (plan step A4; Tony's calls C-1 (a) and C-2 (N),
//! `plans/parallel_build_accounts.md` 8.11; note CG section 5;
//! `contracts/projects.md` section 1.6).
//!
//! For each account: `--x` on each folder above the project that the
//! account cannot search yet (the person's folders only); `rwx` and a
//! default `rwx` on the project, with the person's own default entry so the
//! person keeps write on what agents make; and `rwX` on what the project
//! already holds that the person owns (a physical walk, no link followed,
//! links and other owners' files listed). Every entry derm adds is recorded
//! in the registry by number, per list, and the undo takes back exactly
//! those: an entry the person had before is left (on the project and on
//! each folder above by not being recorded, inside by `kept`), an entry
//! another registered project's record still holds is kept (or cut back to
//! what that project needs), and a list derm made is dropped, each list on
//! its own (fix round 1, reviews RA4-1 to RA4-3).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::acl::{self, Entry, Error, Held, ACCESS, DEFAULT, USER};

/// A walk of the project stops after this many entries; what was not
/// reached is named.
const WALK_CAP: usize = 200_000;

/// The undo names this many entries it could not walk, then counts the rest.
const MISSED_SHOWN: usize = 20;

#[cfg(test)]
thread_local! {
    /// A smaller cap for a test, so padding past it is cheap.
    pub(super) static TEST_WALK_CAP: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// The grant's cap ([`WALK_CAP`]; a test may set a smaller one).
fn walk_cap() -> usize {
    #[cfg(test)]
    if let Some(c) = TEST_WALK_CAP.with(|c| c.get()) {
        return c;
    }
    WALK_CAP
}

/// One account to grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grantee {
    /// `derm-<slug>`.
    pub name: String,
    pub uid: u32,
}

/// What derm added on one path (`contracts/projects.md` 1.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// The real path the entries are on.
    pub path: String,
    /// Whether the path had an access list of the person's before derm's
    /// grant. Before fix round 1 this meant "an access or a default list";
    /// a record with no `hadDefault` is read that way for the default list
    /// (the list is then kept, never dropped on a guess).
    #[serde(rename = "hadAcl")]
    pub had_acl: bool,
    /// Whether the path had a default list of the person's before the grant
    /// (review RA4-1: a default list derm leaves behind turns the umask off
    /// for every file made there, `fs/posix_acl.c:633-650`).
    #[serde(
        default,
        rename = "hadDefault",
        skip_serializing_if = "Option::is_none"
    )]
    pub had_default: Option<bool>,
    /// The entries derm added, by number: `user:<uid>:rwx`,
    /// `default:user:<uid>:rwx`.
    pub entries: Vec<String>,
    /// The entries are on what the project held below `path` at the grant
    /// (and on what inherited them since), not on `path` itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tree: bool,
    /// For a tree record: the paths below that had an access list of the
    /// person's before the grant (before fix round 1: an access or a
    /// default list).
    #[serde(
        default,
        rename = "listedBefore",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub listed_before: Vec<String>,
    /// For a tree record: the folders below that had a default list of the
    /// person's before the grant. Absent in records made before fix round
    /// 1, which `listedBefore` stands in for.
    #[serde(
        default,
        rename = "defaultBefore",
        skip_serializing_if = "Option::is_none"
    )]
    pub default_before: Option<Vec<String>>,
    /// For a tree record: entries for the recorded ids that a path below
    /// already had of the person's before the grant, which the undo leaves
    /// (review RA4-3; decision D-4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<Kept>,
    /// What the grant changed, besides its own entries, on a list that was
    /// there before: the old mask and the entries it cut to what that mask
    /// gave them (Tony's call C6 (b), review RA4b-2), per path and list, so
    /// the undo puts the list back as it was. Recorded for a list that was
    /// there before the grant whenever the undo's fallback would not give
    /// it back: an entry was cut, or the old mask was not the union of the
    /// group class (a mask wider than the grant needs is otherwise cut to
    /// the union at the undo, review M1). Only there: a record of every
    /// list, about 130 bytes a file, put the registry past what its reader
    /// takes (review N1, A2 round 3; [`acl::Was::needed`]). Absent: the
    /// undo cuts the mask to the union left, never widening (review
    /// RA4-4), and drops nothing on a guess.
    #[serde(default, rename = "maskBefore", skip_serializing_if = "Vec::is_empty")]
    pub mask_before: Vec<MaskWas>,
    /// Written before the grant writes anything, and replaced by the real
    /// records once it has (review F3): a grant that stopped part way (a
    /// crash, a kill) leaves this, so a later `derm project remove` or the
    /// uninstaller finds the project and takes the accounts' ids back. It
    /// knows nothing of what was there before, so its undo keeps every
    /// list (as if each path had it) and takes only the named entries of
    /// its ids, the person's own earlier ones for those ids included:
    /// that only narrows.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub provisional: bool,
}

/// One list's mask before a grant, and the entries the grant cut.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaskWas {
    pub path: String,
    /// The default list's (else the access list's).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default: bool,
    /// The old mask, `rwx`; absent: the list had none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mask: Option<String>,
    /// The entries cut, with their perms before: `user:<uid>:rwx`,
    /// `group:<gid>:rwx`, `group::rwx` (the owning group).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cut: Vec<String>,
    /// The file's identity, as [`Kept::file`]: the undo finds the list's
    /// old mask by it after a rename. Absent: the path is the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

impl MaskWas {
    fn of(at: At, default: bool, w: &acl::Was) -> MaskWas {
        MaskWas {
            path: at.path.to_string(),
            file: at.file.map(str::to_string),
            default,
            mask: w.mask.map(acl::perm_text),
            cut: w.cut.iter().map(acl::cut_text).collect(),
        }
    }

    /// Read back; `None` when a part is not one derm writes (the record's
    /// check refuses such a file before this is reached).
    pub(crate) fn was(&self) -> Option<acl::Was> {
        let mask = match &self.mask {
            Some(m) => Some(acl::parse_perm(m)?),
            None => None,
        };
        let cut = self
            .cut
            .iter()
            .map(|c| acl::parse_cut(c))
            .collect::<Option<Vec<_>>>()?;
        Some(acl::Was { mask, cut })
    }
}

/// Entries one path below a tree record had before the grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    /// Where the file was at the grant (for display, and the key for a
    /// record with no `file`).
    pub path: String,
    pub entries: Vec<String>,
    /// What tells the file from any other across a rename
    /// ([`acl::Held::identity`]; review RA4b-5): the undo finds the
    /// person's entries by it, wherever the file is now, and a new file at
    /// the old path is not taken for the old one. Absent where the
    /// filesystem keeps no birth time, and in records made before it: the
    /// path is the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

/// A path as the walk reached it, with its file's identity when there is
/// one ([`acl::Held::identity`]).
#[derive(Clone, Copy)]
struct At<'a> {
    path: &'a str,
    file: Option<&'a str>,
}

impl Record {
    pub(crate) fn drops(&self) -> Vec<(bool, Entry)> {
        self.entries
            .iter()
            .filter_map(|e| acl::parse_entry(e))
            .collect()
    }

    /// Whether `path` (this record's own) had the list before the grant.
    fn had(&self, default: bool) -> bool {
        if self.provisional {
            return true;
        }
        if default {
            self.had_default.unwrap_or(self.had_acl)
        } else {
            self.had_acl
        }
    }
}

/// A record read once for lookups by path (a walk asks for every path).
struct Ix<'a> {
    r: &'a Record,
    drops: Vec<(bool, Entry)>,
    /// For a tree record, the ids it holds below its path, per list (access,
    /// default). A default entry is inherited as an access entry too
    /// (`posix_acl_create`), so every recorded id counts for the access
    /// list.
    ids: [BTreeSet<u32>; 2],
    /// For a tree record, the paths below that had each list before.
    listed: [HashSet<&'a str>; 2],
    /// For a tree record, what each file below had of the person's: by
    /// identity, and by path for an entry with none.
    kept_file: HashMap<&'a str, Vec<(bool, u32)>>,
    kept: HashMap<&'a str, Vec<(bool, u32)>>,
    /// Each list's mask before the grant, by identity or else by path, and
    /// list (`maskBefore`).
    was_file: HashMap<(&'a str, bool), &'a MaskWas>,
    was: HashMap<(&'a str, bool), &'a MaskWas>,
}

impl<'a> Ix<'a> {
    fn new(r: &'a Record) -> Ix<'a> {
        let drops = r.drops();
        let users = |default: bool| {
            drops
                .iter()
                .filter(|(d, e)| e.tag == USER && (!default || *d))
                .map(|(_, e)| e.id)
                .collect()
        };
        let ids = [users(false), users(true)];
        let listed = [
            r.listed_before.iter().map(String::as_str).collect(),
            r.default_before
                .as_ref()
                .unwrap_or(&r.listed_before)
                .iter()
                .map(String::as_str)
                .collect(),
        ];
        let mut kept: HashMap<&str, Vec<(bool, u32)>> = HashMap::new();
        let mut kept_file: HashMap<&str, Vec<(bool, u32)>> = HashMap::new();
        for k in &r.kept {
            let map = match &k.file {
                Some(f) => kept_file.entry(f.as_str()),
                None => kept.entry(k.path.as_str()),
            };
            map.or_default().extend(
                k.entries
                    .iter()
                    .filter_map(|e| acl::parse_entry(e))
                    .filter(|(_, e)| e.tag == USER)
                    .map(|(d, e)| (d, e.id)),
            );
        }
        let mut was = HashMap::new();
        let mut was_file = HashMap::new();
        for w in &r.mask_before {
            match &w.file {
                Some(f) => was_file.entry((f.as_str(), w.default)).or_insert(w),
                None => was.entry((w.path.as_str(), w.default)).or_insert(w),
            };
        }
        Ix {
            r,
            drops,
            ids,
            listed,
            kept_file,
            kept,
            was_file,
            was,
        }
    }

    /// The list's mask before this record's grant, when it recorded one:
    /// found by the file's identity, or by path for a record with none.
    fn was(&self, at: At, default: bool) -> Option<acl::Was> {
        let by_file = at.file.and_then(|f| self.was_file.get(&(f, default)));
        by_file
            .or_else(|| self.was.get(&(at.path, default)))
            .and_then(|w| w.was())
    }

    /// For a tree record: whether `path` below had the list before.
    fn listed(&self, path: &str, default: bool) -> bool {
        self.r.provisional || self.listed[usize::from(default)].contains(path)
    }

    /// For a tree record: whether the file at `at` had `(list, id)` of the
    /// person's before the grant. By its identity when the record holds
    /// one for it (wherever it was renamed to); else by path, only among
    /// entries recorded with no identity, so a new file at the path of one
    /// recorded by identity is not taken for it.
    fn kept_has(&self, at: At, default: bool, id: u32) -> bool {
        let by_file = at.file.and_then(|f| self.kept_file.get(f));
        by_file
            .or_else(|| self.kept.get(at.path))
            .is_some_and(|v| v.contains(&(default, id)))
    }
}

fn index(records: &[Record]) -> Vec<Ix<'_>> {
    records.iter().map(Ix::new).collect()
}

/// The result of a grant: the records to keep, and lines for the person.
#[derive(Debug, Default)]
pub struct Granted {
    pub records: Vec<Record>,
    pub notes: Vec<String>,
    /// Whether something the grant meant to give was not given: a list it
    /// could not read or write, what it did not walk, what would not fit the
    /// record, what lay past the cap (review D3, A2 round 4: the last line
    /// said it was given all the same).
    pub partial: bool,
}

/// The accounts' group's number (`derm-agents`), when it exists.
pub fn group_id() -> Option<u32> {
    let name = std::ffi::CString::new(crate::agents::registry::GROUP).ok()?;
    // Not getgrnam: its answer is in a place of the whole process's, which musl
    // frees at the next call, on any thread.
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        // SAFETY: an all-zero group is a valid out-parameter; the buffer
        // outlives the pointers getgrnam_r stores in it.
        let mut g: libc::group = unsafe { std::mem::zeroed() };
        let mut out: *mut libc::group = std::ptr::null_mut();
        let rc = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                &mut g,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut out,
            )
        };
        // A group with many members needs more room.
        if rc == libc::ERANGE && buf.len() < 16 * 1024 * 1024 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        return (rc == 0 && !out.is_null()).then_some(g.gr_gid);
    }
}

fn no_lists(path: &Path, why: &str) -> String {
    format!(
        "{why}. derm gives agent accounts a project by access list, and {} is on a filesystem with no access lists: put the project on one that keeps them (ext4, tmpfs, btrfs, XFS), or use a folder shared with the accounts' group (packaging/linux/agent-user/README.md, \"a folder shared with the account\")",
        path.display()
    )
}

/// The whole chain from `/` to `path`, each part held, no link followed.
fn chain(path: &Path) -> Result<Vec<Held>, Error> {
    let mut paths: Vec<PathBuf> = path.ancestors().map(Path::to_path_buf).collect();
    paths.reverse();
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        out.push(acl::open_from_root(&p, |_| Ok(()))?);
    }
    Ok(out)
}

/// Whether `path` lies strictly below `root`.
fn below(path: &str, root: &str) -> bool {
    path != root && Path::new(path).starts_with(root)
}

/// What the other registered projects' records hold for `(list, id)` on
/// `path`, as the union of their perms; `None` when no record holds it (the
/// entry, if there, is the person's). A record on the path holds what it
/// lists; a tree record holds every id it lists on every path strictly below
/// its own (`rwx`), but for what it kept as the person's there. Nested
/// projects (`--nested`) hold their part through this (review RA4-2).
fn claim(others: &[Ix], at: At, default: bool, id: u32) -> Option<u16> {
    let path = at.path;
    let mut perm: Option<u16> = None;
    for x in others {
        if !x.r.tree && x.r.path == path {
            for (d, e) in &x.drops {
                if *d == default && e.tag == USER && e.id == id {
                    perm = Some(perm.unwrap_or(0) | e.perm);
                }
            }
        } else if x.r.tree
            && below(path, &x.r.path)
            && x.ids[usize::from(default)].contains(&id)
            && !x.kept_has(at, default, id)
        {
            perm = Some(perm.unwrap_or(0) | 7);
        }
    }
    perm
}

/// Whether `path`'s list (there now: `now`) was the person's before any of
/// derm's grants, as the other records saw it; a list another grant made is
/// not the person's. With no record that knows, what is there now. Any
/// record that says "had" wins: a list is kept rather than dropped on a
/// guess.
fn before(others: &[Ix], path: &str, default: bool, now: bool) -> bool {
    if !now {
        return false;
    }
    let mut known: Option<bool> = None;
    for x in others {
        let had = if !x.r.tree && x.r.path == path {
            x.r.had(default)
        } else if x.r.tree && below(path, &x.r.path) {
            x.listed(path, default)
        } else {
            continue;
        };
        known = Some(known.unwrap_or(false) || had);
    }
    known.unwrap_or(true)
}

/// What a grant does with one list on one path, for each `(id, perm)`
/// wanted: `write` the entries to set (new, or a derm entry another record
/// holds widened to `perm`); `rec` the entries this grant records (new
/// ones, and derm's own already there, so the path keeps them while this
/// project is registered); `person` the ids with an entry of the person's,
/// left as it is and not recorded (decision D-4).
struct Plan {
    write: Vec<Entry>,
    rec: Vec<Entry>,
    person: Vec<u32>,
}

fn plan(list: Option<&[Entry]>, want: &[(u32, u16)], others: &[Ix], at: At, default: bool) -> Plan {
    let mut p = Plan {
        write: vec![],
        rec: vec![],
        person: vec![],
    };
    for &(id, perm) in want {
        let e = Entry {
            tag: USER,
            perm,
            id,
        };
        match list.and_then(|l| l.iter().find(|x| x.tag == USER && x.id == id)) {
            None => {
                p.write.push(e);
                p.rec.push(e);
            }
            Some(cur) if claim(others, at, default, id).is_some() => {
                if cur.perm | perm != cur.perm {
                    p.write.push(Entry {
                        perm: cur.perm | perm,
                        ..e
                    });
                }
                p.rec.push(e);
            }
            Some(_) => p.person.push(id),
        }
    }
    p
}

/// A line when the accounts' entries needed a wider mask than the list
/// had: derm widened it and cut every other entry of the group class to
/// what the old mask gave it (Tony's call C6 (b)), and says whom.
fn cut_note(path: &Path, list: &str, was: &acl::Was) -> Option<String> {
    if was.cut.is_empty() {
        return None;
    }
    let who: Vec<String> = was
        .cut
        .iter()
        .map(|e| match e.tag {
            acl::GROUP_OBJ => "the owning group".to_string(),
            acl::GROUP => format!("group {}", e.id),
            _ => format!("user {}", e.id),
        })
        .collect();
    Some(format!(
        "{}: the {list} list's mask was narrower than the accounts need; derm widened it for them alone and cut {} to what the old mask gave, so no one else gets more; `derm project remove` puts the list back as it was",
        path.display(),
        who.join(", ")
    ))
}

fn texts(default: bool, es: &[Entry]) -> Vec<String> {
    es.iter().map(|e| acl::entry_text(default, e)).collect()
}

/// The records [`grant`] would leave for `accounts` on `project`, written
/// before it writes anything (review F3; [`Record::provisional`]): search
/// on each folder above, `rwx` and its default on the project and on what
/// it holds, the person's own default entry. Replaced by the grant's own
/// records once it is done.
pub fn provisional(project: &Path, me: u32, accounts: &[Grantee]) -> Vec<Record> {
    let rec = |path: &Path, entries: Vec<String>, tree: bool| Record {
        path: path.to_string_lossy().into_owned(),
        had_acl: true,
        had_default: Some(true),
        entries,
        tree,
        listed_before: vec![],
        default_before: None,
        kept: vec![],
        mask_before: vec![],
        provisional: true,
    };
    let user = |default: bool, perm: u16, id: u32| {
        acl::entry_text(
            default,
            &Entry {
                tag: USER,
                perm,
                id,
            },
        )
    };
    let mut own: Vec<String> = accounts
        .iter()
        .flat_map(|a| [user(false, 7, a.uid), user(true, 7, a.uid)])
        .collect();
    own.push(user(true, 7, me));
    let search: Vec<String> = accounts.iter().map(|a| user(false, 1, a.uid)).collect();
    let mut out: Vec<Record> = project
        .ancestors()
        .skip(1)
        .map(|p| rec(p, search.clone(), false))
        .collect();
    out.reverse();
    out.push(rec(project, own.clone(), false));
    out.push(rec(project, own, true));
    out
}

/// Grants `accounts` the project at `project` (a real path) for the person
/// `me`. `others` are the records the other registered projects hold, so an
/// entry two projects need is recorded by both. Refuses, writing nothing,
/// when a folder above is not the person's and closed to an account, or the
/// filesystem keeps no lists.
#[cfg(test)]
pub fn grant(
    project: &Path,
    me: u32,
    accounts: &[Grantee],
    agents_gid: Option<u32>,
    others: &[Record],
) -> Result<Granted, String> {
    grant_in(project, me, accounts, agents_gid, others, usize::MAX)
}

/// [`grant`], its tree record held to `room` bytes of the registry as
/// `to_string_pretty` writes it (review N1, A2 round 3: the registry is
/// read up to 1 MiB, and a grant whose record passed that could not be
/// taken back). The walk stops before it writes the file whose part of the
/// record would pass `room`, and says so; what it gave is all recorded.
pub fn grant_in(
    project: &Path,
    me: u32,
    accounts: &[Grantee],
    agents_gid: Option<u32>,
    others: &[Record],
    room: usize,
) -> Result<Granted, String> {
    let mut out = Granted::default();
    if accounts.is_empty() {
        return Ok(out);
    }
    let others = &index(others);
    if !acl::plain(project) {
        return Err(format!(
            "{} is not a plain absolute path",
            project.display()
        ));
    }
    let held = chain(project).map_err(|e| e.to_string())?;
    let (top, above) = held.split_last().ok_or("no folder")?;
    let gids: Vec<u32> = agents_gid.into_iter().collect();

    // 1. What each folder above needs, checked whole before anything is
    //    written.
    struct Above<'a> {
        h: &'a Held,
        write: Vec<Entry>,
        rec: Vec<Entry>,
        had: bool,
        had_default: bool,
    }
    let mut plan_above: Vec<Above> = Vec::new();
    for h in above {
        let path = h.path.to_string_lossy().into_owned();
        let file = h.identity();
        let h_at = At {
            path: &path,
            file: file.as_deref(),
        };
        // A folder above on a filesystem with no lists is read by mode; any
        // other error refuses the add before anything is written (review
        // RA4-10: never read as "no list" and written over).
        let list: Option<Vec<Entry>> = match h.get(ACCESS) {
            Ok(l) => l,
            Err(Error::NoLists(_)) => None,
            Err(e) => return Err(e.to_string()),
        };
        let default = match h.get(DEFAULT) {
            Ok(l) => l,
            Err(Error::NoLists(_)) => None,
            Err(e) => return Err(e.to_string()),
        };
        let mut write = Vec::new();
        let mut rec = Vec::new();
        for a in accounts {
            let named = list
                .as_ref()
                .and_then(|l| l.iter().find(|e| e.tag == USER && e.id == a.uid));
            let derm = claim(others, h_at, false, a.uid).is_some();
            let e = Entry {
                tag: USER,
                perm: 1,
                id: a.uid,
            };
            if acl::may_search(&h.st, list.as_deref(), a.uid, &gids) {
                // Open already; when through derm's own entry, this project
                // needs it too (a share, kept until the last).
                if named.is_some() && derm {
                    rec.push(e);
                }
                continue;
            }
            if h.st.st_uid != me {
                return Err(format!(
                    "{} is above the project, is not yours (uid {}) and {} cannot pass through it; derm changes no folder that is not yours. Put the project under folders {} can pass through",
                    h.path.display(),
                    h.st.st_uid,
                    a.name,
                    a.name
                ));
            }
            if named.is_some() {
                // An entry that does not give search (its own bits or the
                // mask): left as it is, never recorded as derm's.
                out.notes.push(format!(
                    "{}: its access list names {} without search; derm leaves that entry as it is, so {} may not reach the project through it",
                    h.path.display(),
                    a.name,
                    a.name
                ));
                continue;
            }
            write.push(e);
            rec.push(e);
        }
        if !rec.is_empty() {
            plan_above.push(Above {
                h,
                write,
                rec,
                had: before(others, &path, false, list.is_some()),
                had_default: before(others, &path, true, default.is_some()),
            });
        }
    }

    // 2. The project itself first: a filesystem with no lists refuses here,
    //    before any folder above is changed.
    let top_path = top.path.to_string_lossy().into_owned();
    let top_file = top.identity();
    let top_at = At {
        path: &top_path,
        file: top_file.as_deref(),
    };
    let access = top.get(ACCESS).map_err(|e| match e {
        Error::NoLists(w) => no_lists(project, &w),
        e => e.to_string(),
    })?;
    let default = top.get(DEFAULT).map_err(|e| e.to_string())?;
    let had = before(others, &top_path, false, access.is_some());
    let had_default = before(others, &top_path, true, default.is_some());
    let ids: Vec<u32> = accounts.iter().map(|a| a.uid).collect();
    let want: Vec<(u32, u16)> = ids.iter().map(|&i| (i, 7)).collect();
    let mut want_d = want.clone();
    want_d.push((me, 7));
    let pa = plan(access.as_deref(), &want, others, top_at, false);
    let pd = plan(default.as_deref(), &want_d, others, top_at, true);
    let mut top_was: Vec<MaskWas> = Vec::new();
    if !pa.write.is_empty() {
        let old = access
            .clone()
            .unwrap_or_else(|| acl::from_mode(top.st.st_mode));
        let (l, was) = acl::with_was(old, &pa.write);
        top.set(ACCESS, Some(&l)).map_err(|e| match e {
            Error::NoLists(w) => no_lists(project, &w),
            e => e.to_string(),
        })?;
        if access.as_deref().is_some_and(|b| was.needed(b)) {
            top_was.push(MaskWas::of(top_at, false, &was));
        }
        out.notes.extend(cut_note(project, "access", &was));
    }
    if !pd.write.is_empty() {
        let old = default
            .clone()
            .unwrap_or_else(|| acl::base_of(access.as_deref(), top.st.st_mode));
        let (l, was) = acl::with_was(old, &pd.write);
        if let Err(e) = top.set(DEFAULT, Some(&l)) {
            // Review RA4-10: the access list written above has no record
            // yet; put it back as it was before refusing.
            if !pa.write.is_empty() {
                let back = access
                    .clone()
                    .unwrap_or_else(|| acl::from_mode(top.st.st_mode));
                if let Err(e2) = top.set(ACCESS, Some(&back)) {
                    return Err(format!(
                        "{e}; and the access list derm had just written could not be put back ({e2}): take the accounts' entries off {} by hand",
                        project.display()
                    ));
                }
            }
            return Err(e.to_string());
        }
        if default.as_deref().is_some_and(|b| was.needed(b)) {
            top_was.push(MaskWas::of(top_at, true, &was));
        }
        out.notes.extend(cut_note(project, "default", &was));
    }
    let mut entries = texts(false, &pa.rec);
    entries.extend(texts(true, &pd.rec));
    if !entries.is_empty() {
        out.records.push(Record {
            path: top_path.clone(),
            had_acl: had,
            had_default: Some(had_default),
            entries,
            tree: false,
            listed_before: vec![],
            default_before: None,
            kept: vec![],
            mask_before: top_was,
            provisional: false,
        });
    }

    // 3. The folders above.
    for a in plan_above {
        let h = a.h;
        let path = h.path.to_string_lossy().into_owned();
        let current = match h.get(ACCESS) {
            Ok(l) => l,
            Err(Error::NoLists(_)) => None,
            Err(e) => {
                out.partial = true;
                out.notes.push(format!(
                    "{}: not changed (its list could not be read: {e}); an account may not reach the project through it",
                    h.path.display()
                ));
                continue;
            }
        };
        let fresh: Vec<Entry> = a
            .write
            .iter()
            .copied()
            .filter(|e| {
                !current
                    .as_ref()
                    .is_some_and(|l| l.iter().any(|x| x.tag == USER && x.id == e.id))
            })
            .collect();
        let mut above_was = Vec::new();
        if !fresh.is_empty() {
            let old = current
                .clone()
                .unwrap_or_else(|| acl::from_mode(h.st.st_mode));
            let (l, was) = acl::with_was(old, &fresh);
            if let Err(e) = h.set(ACCESS, Some(&l)) {
                out.partial = true;
                out.notes.push(format!(
                    "{}: not changed ({e}); an account may not reach the project through it",
                    h.path.display()
                ));
                continue;
            }
            if current.as_deref().is_some_and(|b| was.needed(b)) {
                let file = h.identity();
                let at = At {
                    path: &path,
                    file: file.as_deref(),
                };
                above_was.push(MaskWas::of(at, false, &was));
            }
            out.notes.extend(cut_note(&h.path, "access", &was));
        }
        out.records.push(Record {
            path,
            had_acl: a.had,
            had_default: Some(a.had_default),
            entries: texts(false, &a.rec),
            tree: false,
            listed_before: vec![],
            default_before: None,
            kept: vec![],
            mask_before: above_was,
            provisional: false,
        });
    }

    // 4. What the project holds now, the person's files only.
    let mut tree_entries: Vec<String> = ids
        .iter()
        .flat_map(|&id| {
            let e = Entry {
                tag: USER,
                perm: 7,
                id,
            };
            [acl::entry_text(false, &e), acl::entry_text(true, &e)]
        })
        .collect();
    tree_entries.push(acl::entry_text(
        true,
        &Entry {
            tag: USER,
            perm: 7,
            id: me,
        },
    ));
    let mut listed_before = Vec::new();
    let mut default_before = Vec::new();
    let mut kept = Vec::new();
    let mut tree_was = Vec::new();
    let mut seen = 0usize;
    // Review N1 (A2 round 3): what the tree record has grown by, and the
    // path where it would have passed `room` (nothing is written there or
    // after it).
    let mut used = 0usize;
    let mut full: Option<String> = None;
    let mut missed: Vec<String> = Vec::new();
    walk(
        top,
        &mut seen,
        Some(walk_cap()),
        &mut |h: &Held| {
            if full.is_some() {
                return;
            }
            if h.is_link() {
                out.notes.push(format!(
                    "skipped a link (not followed): {}",
                    h.path.display()
                ));
                return;
            }
            // A file with a second name may be a file of the person's
            // elsewhere (another project's, say), linked in by an agent: the
            // kernel lets an account link any file it can read and write,
            // even with fs.protected_hardlinks on (`fs/namei.c:1312-1334` at
            // v7.0, `safe_hardlink_source`). Never widened through the
            // project.
            if !acl::is_dir(&h.st) && h.st.st_nlink > 1 {
                out.notes.push(format!(
                    "skipped a file with {} names (a hard link may reach a file outside the project): {}",
                    h.st.st_nlink,
                    h.path.display()
                ));
                return;
            }
            if h.st.st_uid != me {
                out.notes.push(format!(
                    "not yours (uid {}), left as it is: {}",
                    h.st.st_uid,
                    h.path.display()
                ));
                return;
            }
            let p = h.path.to_string_lossy().into_owned();
            let file = h.identity();
            let at = At {
                path: &p,
                file: file.as_deref(),
            };
            let dir = acl::is_dir(&h.st);
            // Review RA4-10: a list that cannot be read is never written over.
            let access = match h.get(ACCESS) {
                Ok(l) => l,
                Err(e) => {
                    out.partial = true;
                    out.notes
                        .push(format!("not given (its list could not be read): {e}"));
                    return;
                }
            };
            let default = if dir {
                match h.get(DEFAULT) {
                    Ok(l) => l,
                    Err(e) => {
                        out.partial = true;
                        out.notes
                            .push(format!("not given (its list could not be read): {e}"));
                        return;
                    }
                }
            } else {
                None
            };
            let listed = before(others, &p, false, access.is_some());
            let listed_d = before(others, &p, true, default.is_some());
            let perm = acl::rw_cap_x(&h.st);
            let want: Vec<(u32, u16)> = ids.iter().map(|&i| (i, perm)).collect();
            // The person's own named entry, inherited from the default list,
            // is derm's on what is made later; one already here is the
            // person's.
            let mine = access
                .as_ref()
                .is_some_and(|l| l.iter().any(|e| e.tag == USER && e.id == me))
                && claim(others, at, false, me).is_none();
            let pa = plan(access.as_deref(), &want, others, at, false);
            let zero = |default: bool, id: u32| {
                acl::entry_text(
                    default,
                    &Entry {
                        tag: USER,
                        perm: 0,
                        id,
                    },
                )
            };
            let mut keep: Vec<String> = pa.person.iter().map(|&id| zero(false, id)).collect();
            if mine {
                keep.push(zero(false, me));
            }
            let new_access = (!pa.write.is_empty()).then(|| {
                let old = access
                    .clone()
                    .unwrap_or_else(|| acl::from_mode(h.st.st_mode));
                acl::with_was(old, &pa.write)
            });
            let mut new_default = None;
            if dir {
                let mut want_d: Vec<(u32, u16)> = ids.iter().map(|&i| (i, 7)).collect();
                want_d.push((me, 7));
                let pd = plan(default.as_deref(), &want_d, others, at, true);
                keep.extend(pd.person.iter().map(|&id| zero(true, id)));
                if !pd.write.is_empty() {
                    let old = default
                        .clone()
                        .unwrap_or_else(|| acl::base_of(access.as_deref(), h.st.st_mode));
                    new_default = Some(acl::with_was(old, &pd.write));
                }
            }
            // What this path adds to the record, counted before anything is
            // written on it.
            let was_of =
                |before: &Option<Vec<Entry>>, new: &Option<(Vec<Entry>, acl::Was)>, d| match (
                    before.as_deref(),
                    new,
                ) {
                    (Some(b), Some((_, w))) if w.needed(b) => Some(MaskWas::of(at, d, w)),
                    _ => None,
                };
            let was_a = was_of(&access, &new_access, false);
            let was_d = was_of(&default, &new_default, true);
            let kept_here = (!keep.is_empty()).then(|| Kept {
                path: p.clone(),
                entries: keep,
                file: file.clone(),
            });
            let mut cost = 0;
            if listed {
                cost += in_record(&p);
            }
            if listed_d {
                cost += in_record(&p);
            }
            if let Some(k) = &kept_here {
                cost += in_record(k);
            }
            for w in was_a.iter().chain(was_d.iter()) {
                cost += in_record(w);
            }
            if used.saturating_add(cost) > room {
                full = Some(p);
                return;
            }
            used += cost;
            if listed {
                listed_before.push(p.clone());
            }
            if listed_d {
                default_before.push(p.clone());
            }
            if let Some((l, was)) = &new_access {
                if let Err(e) = h.set(ACCESS, Some(l)) {
                    out.partial = true;
                    out.notes.push(format!("not changed: {e}"));
                    return;
                }
                tree_was.extend(was_a);
                out.notes.extend(cut_note(&h.path, "access", was));
            }
            if let Some((l, was)) = &new_default {
                if let Err(e) = h.set(DEFAULT, Some(l)) {
                    out.partial = true;
                    out.notes.push(format!("not changed: {e}"));
                } else {
                    tree_was.extend(was_d);
                    out.notes.extend(cut_note(&h.path, "default", was));
                }
            }
            if let Some(k) = kept_here {
                kept.push(k);
            }
        },
        &mut |e: &Error| missed.push(format!("not walked, so not given to the accounts: {e}")),
    );
    out.partial |= !missed.is_empty();
    out.notes.extend(missed);
    if let Some(at) = full {
        out.partial = true;
        out.notes.push(format!(
            "{}: derm's record of this grant would not fit in ~/.derm/projects.json (read up to {} bytes) past {at}, so that and what the walk reaches after it were not given to the accounts. Each file that already had an access list of yours is named in the record; `derm project remove` takes back what was given",
            project.display(),
            crate::project::MAX_BYTES
        ));
    }
    if seen > walk_cap() {
        out.partial = true;
        out.notes.push(format!(
            "{}: more than {} entries; what lies past them was not given to the accounts",
            project.display(),
            walk_cap()
        ));
    }
    tree_entries.sort();
    tree_entries.dedup();
    out.records.push(Record {
        path: top_path,
        had_acl: false,
        had_default: Some(false),
        entries: tree_entries,
        tree: true,
        listed_before,
        default_before: Some(default_before),
        kept,
        mask_before: tree_was,
        provisional: false,
    });
    Ok(out)
}

/// Every entry below `top`, depth first in name order, no link followed (a
/// link is passed to `each` and not entered), up to `cap` entries (the
/// grant's, so its record stays small); with none, all of them (the undo,
/// review F2: an agent can make the project's first 200,001 names, and an
/// undo that stopped there would leave the account every entry after them).
///
/// A folder whose names cannot be read, an entry in it that cannot be read
/// (review D4, A2 round 4), or an entry that cannot be opened (a folder the
/// person cannot read; `EMFILE` when no descriptor is left), is passed to
/// `missed` (review S1, A2 round 3: it was skipped in silence).
///
/// Review D1 (A2 round 4): the walk was recursive and held a descriptor for
/// every level, so an account that made a chain of folders 1,500 deep in
/// the project and moved a file of the person's to its bottom ran it out
/// of descriptors (and 15,000 deep, out of stack). It is now a loop that
/// holds the folder it is in and the entry it opens, whatever the depth:
/// each level keeps only its name, its names still to walk and its key,
/// and the way back up is `..` from the folder just finished, checked
/// against that key as gnulib's `fts_safe_changedir` checks it
/// (`lib/fts.c`).
///
/// Review R1 (A2 round 5): `..` needs search permission on the folder just
/// finished, and a failure there ended the whole walk, so an account that
/// made a folder of its own with mode 444 early in name order kept its
/// entries on everything after it. Now nothing an account can do inside
/// the project stops the walk; each case is only skipped and passed to
/// `missed`:
/// - a folder the walk cannot come back out of (`..` from it cannot be
///   opened, or is not the folder it is in) is not walked into, as gnulib's
///   `fts_build` does not descend into a folder it cannot change into;
/// - a folder closed or moved while the walk is inside it: the way back up
///   opens the folder above again from `top`, one walked name at a time,
///   each checked against its level's key (what `fts` does with
///   `FTS_NOCHDIR`, from the path); a level that cannot be reached again or
///   is not the folder it was is left with the names it had still to walk
///   (each named), and the walk goes on from the deepest level it reached.
///
/// `top` is held throughout, so the walk always has a place to go on from.
fn walk(
    top: &Held,
    seen: &mut usize,
    cap: Option<usize>,
    each: &mut dyn FnMut(&Held),
    missed: &mut dyn FnMut(&Error),
) {
    /// A folder on the way down: its name in the folder above (empty for
    /// `top`) and its key, for the way back up to it, and its names still
    /// to walk (sorted, the next one last).
    struct Level {
        name: std::ffi::OsString,
        key: acl::Key,
        left: Vec<std::ffi::OsString>,
    }
    fn list(h: &Held, missed: &mut dyn FnMut(&Error)) -> Option<Vec<std::ffi::OsString>> {
        match h.names() {
            Ok((mut names, errors)) => {
                for e in &errors {
                    missed(e);
                }
                names.sort();
                names.reverse();
                Some(names)
            }
            Err(e) => {
                missed(&e);
                None
            }
        }
    }
    /// The folder of the last level, opened again from `top` by the levels'
    /// names (review R1), each checked against its key. A level that cannot
    /// be reached is dropped with every level below it, each named with the
    /// count of names it had left, and the deepest level reached is
    /// returned (`None` for `top`).
    fn reach(top: &Held, levels: &mut Vec<Level>, missed: &mut dyn FnMut(&Error)) -> Option<Held> {
        let mut at: Option<Held> = None;
        for i in 1..levels.len() {
            let here = at.as_ref().unwrap_or(top);
            let next = here.child(&levels[i].name).and_then(|c| {
                if acl::is_dir(&c.st) && !c.is_link() && c.key() == levels[i].key {
                    Ok(c)
                } else {
                    Err(Error::Other(format!(
                        "{}: moved while derm walked it (it is not the folder it was)",
                        c.path.display()
                    )))
                }
            });
            match next {
                Ok(c) => at = Some(c),
                Err(e) => {
                    missed(&e);
                    let mut shown = here.path.clone();
                    for lv in &levels[i..] {
                        shown.push(&lv.name);
                        missed(&Error::Other(format!(
                            "{}: could not be reached again, so the {} names left in it were not walked",
                            shown.display(),
                            lv.left.len()
                        )));
                    }
                    levels.truncate(i);
                    return at;
                }
            }
        }
        at
    }
    let Some(left) = list(top, missed) else {
        return;
    };
    let mut levels = vec![Level {
        name: std::ffi::OsString::new(),
        key: top.key(),
        left,
    }];
    // The folder the walk is in, when it is below `top`.
    let mut cur: Option<Held> = None;
    while let Some(level) = levels.last_mut() {
        let Some(name) = level.left.pop() else {
            levels.pop();
            if let (Some(done), true) = (cur.take(), levels.len() > 1) {
                let key = &levels[levels.len() - 1].key;
                let path = done
                    .path
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_default();
                cur = match done.parent(path, key) {
                    Ok(up) => Some(up),
                    Err(e) => {
                        missed(&Error::Other(format!(
                            "{}: derm could not go back up from it ({e}); it opened the folders above again from {}",
                            done.path.display(),
                            top.path.display()
                        )));
                        reach(top, &mut levels, missed)
                    }
                };
            }
            continue;
        };
        *seen += 1;
        if cap.is_some_and(|c| *seen > c) {
            return;
        }
        let here = cur.as_ref().unwrap_or(top);
        let child = match here.child(&name) {
            Ok(c) => c,
            Err(e) => {
                missed(&e);
                continue;
            }
        };
        each(&child);
        if acl::is_dir(&child.st) && !child.is_link() {
            // Review R1: only into a folder the walk can come back out of.
            let key = &levels[levels.len() - 1].key;
            if let Err(e) = child.parent(here.path.clone(), key) {
                missed(&Error::Other(format!(
                    "{}: derm could not come back out of this folder ({e}), so did not go into it",
                    child.path.display()
                )));
                continue;
            }
            if let Some(left) = list(&child, missed) {
                levels.push(Level {
                    name,
                    key: child.key(),
                    left,
                });
                cur = Some(child);
            }
        }
    }
}

/// What `v` adds to a tree record's array in the registry, as
/// `to_string_pretty` writes it there: each line indented by 12, and a
/// comma and a line break after it (review N1).
fn in_record<T: Serialize + ?Sized>(v: &T) -> usize {
    let s = serde_json::to_string_pretty(v).unwrap_or_default();
    s.len() + (s.matches('\n').count() + 1) * 12 + 2
}

/// A project's tree records granted at two times (a second account,
/// `derm agents add`) taken back as one: the entries of both, the paths
/// listed before both grants (the intersection), what either kept.
fn merged(records: &[Record]) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    for r in records {
        match out
            .iter_mut()
            .find(|m| m.tree && r.tree && m.path == r.path)
        {
            Some(m) => {
                // The first grant's mask is the one from before derm: a
                // later grant's saw the first one's widening. Since review
                // N1 (A2 round 3) a grant stores a mask only where the undo
                // needs it, so a later grant's is not taken either where
                // the first saw the person's list there (in `listedBefore`
                // or `defaultBefore`) and stored none: the undo then cuts
                // to the union, which never widens.
                let saw: [HashSet<String>; 2] = [
                    m.listed_before.iter().cloned().collect(),
                    m.default_before
                        .as_ref()
                        .unwrap_or(&m.listed_before)
                        .iter()
                        .cloned()
                        .collect(),
                ];
                for w in &r.mask_before {
                    let saw = &saw[usize::from(w.default)];
                    if !m
                        .mask_before
                        .iter()
                        .any(|x| x.default == w.default && same_file(x, w))
                        && !saw.contains(&w.path)
                    {
                        m.mask_before.push(w.clone());
                    }
                }
                m.entries.extend(r.entries.iter().cloned());
                m.entries.sort();
                m.entries.dedup();
                let theirs_d: HashSet<&String> = r
                    .default_before
                    .as_ref()
                    .unwrap_or(&r.listed_before)
                    .iter()
                    .collect();
                let mine_d = m
                    .default_before
                    .clone()
                    .unwrap_or_else(|| m.listed_before.clone());
                m.default_before = Some(
                    mine_d
                        .into_iter()
                        .filter(|p| theirs_d.contains(p))
                        .collect(),
                );
                let theirs: HashSet<&String> = r.listed_before.iter().collect();
                m.listed_before.retain(|p| theirs.contains(p));
                m.kept.extend(r.kept.iter().cloned());
            }
            None => out.push(r.clone()),
        }
    }
    out
}

/// Whether two stored masks are for one file: by identity when both have
/// one, else by path.
fn same_file(a: &MaskWas, b: &MaskWas) -> bool {
    match (&a.file, &b.file) {
        (Some(x), Some(y)) => x == y,
        _ => a.path == b.path,
    }
}

/// Takes back what `records` added, keeping every entry another registered
/// project's record still holds (`others`). Returns lines for the person:
/// what could not be taken back, and the line that does it. `names` maps an
/// account's uid to `derm-<slug>`, for the line run as the account.
#[cfg(test)]
pub fn undo(
    records: &[Record],
    others: &[Record],
    me: u32,
    names: &dyn Fn(u32) -> Option<String>,
) -> Vec<String> {
    undo_all(records, others, me, names).notes
}

/// What [`undo_all`] did: lines for the person, and how many paths it did
/// not walk or could not take back that a later run may (review D1, A2
/// round 4: the registry dropped the record anyway, so nothing could finish
/// them). Not counted, as no run of derm's can change them: a file another
/// user made (the account; its line names who can), a filesystem that
/// keeps no lists (no entry can be on it), and a recorded path that is no
/// longer there.
#[derive(Debug, Default)]
pub struct Undone {
    pub notes: Vec<String>,
    pub left: usize,
}

/// [`undo`], with what it left counted.
pub fn undo_all(
    records: &[Record],
    others: &[Record],
    me: u32,
    names: &dyn Fn(u32) -> Option<String>,
) -> Undone {
    let mut notes = Vec::new();
    let mut left = 0usize;
    let blocks = |h: &Held, e: &Error| match e {
        Error::NotYours(_) => h.st.st_uid == me,
        Error::NoLists(_) => false,
        _ => true,
    };
    let others = &index(others);
    let all = merged(records);
    for x in &index(&all) {
        let r = x.r;
        let held = match acl::open_from_root(Path::new(&r.path), |_| Ok(())) {
            Ok(h) => h,
            Err(e) => {
                let gone = std::fs::symlink_metadata(&r.path)
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
                if gone {
                    notes.push(format!("not taken back: {e} (it is no longer there)"));
                } else {
                    left += 1;
                    notes.push(format!("not taken back: {e}"));
                }
                continue;
            }
        };
        if r.tree {
            let ids = &x.ids;
            let mut seen = 0usize;
            let mut missed: Vec<String> = Vec::new();
            let mut note_missed = |e: &Error| missed.push(e.to_string());
            walk(
                &held,
                &mut seen,
                None,
                &mut |h: &Held| {
                    if h.is_link() {
                        return;
                    }
                    let dir = acl::is_dir(&h.st);
                    let p = h.path.to_string_lossy().into_owned();
                    let file = h.identity();
                    let at = At {
                        path: &p,
                        file: file.as_deref(),
                    };
                    // Review F1 (A2 round 2): a file with a second name has its
                    // entries for this project's ids taken back too, whatever
                    // another record claims: the account may have linked it
                    // where it keeps it (its sign-in folder, say, which it can
                    // write), and leaving the entries would keep its access
                    // after the remove. Taking an entry away only narrows. The
                    // claims are by path and cannot see the other name, so the
                    // file is named: another registered project may hold it
                    // there (review RA4-8, `fs/namei.c:1312-1334`).
                    //
                    // Review N2 (A2 round 3): an entry another record holds at
                    // this same path (a nested project, `--nested`) stays, as
                    // on any file: that project gives the file to the account
                    // under this name, whatever other names it has.
                    if !dir && h.st.st_nlink > 1 {
                        let drop: Vec<(u32, Option<u16>)> = ids[0]
                            .iter()
                            .filter(|&&id| !x.kept_has(at, false, id))
                            .filter(|&&id| claim(others, at, false, id).is_none())
                            .map(|&id| (id, None))
                            .collect();
                        let held = |id: u32| claim(others, at, false, id);
                        let before = h.get(ACCESS).ok().flatten();
                        match take_back(
                        h,
                        ACCESS,
                        &drop,
                        x.listed(&p, false),
                        x.was(at, false),
                        &held,
                    ) {
                        Err((e, specs)) => {
                            left += usize::from(blocks(h, &e));
                            notes.push(refused_line(h, &e, &specs, me, names));
                        }
                        Ok(()) if h.get(ACCESS).ok().flatten() != before => notes.push(format!(
                            "{p}: a file with {} names; derm's entries for this project's accounts are taken off it, wherever its other names are. If another registered project holds it under another name, that project's chats lose the account's entry on it too",
                            h.st.st_nlink
                        )),
                        Ok(()) => {}
                    }
                        return;
                    }
                    for (i, name) in [ACCESS, DEFAULT].into_iter().enumerate() {
                        let default = i == 1;
                        if default && !dir {
                            continue;
                        }
                        let drop: Vec<(u32, Option<u16>)> = ids[i]
                            .iter()
                            .filter(|&&id| !x.kept_has(at, default, id))
                            .filter(|&&id| claim(others, at, default, id).is_none())
                            .map(|&id| (id, None))
                            .collect();
                        let held = |id: u32| claim(others, at, default, id);
                        if let Err((e, specs)) = take_back(
                            h,
                            name,
                            &drop,
                            x.listed(&p, default),
                            x.was(at, default),
                            &held,
                        ) {
                            left += usize::from(blocks(h, &e));
                            notes.push(refused_line(h, &e, &specs, me, names));
                        }
                    }
                },
                &mut note_missed,
            );
            // Review S1 (A2 round 3): what the walk could not open is named,
            // with the line that shows what derm's entries are left there.
            // Review D1 (A2 round 4): and counted, so the record stays.
            left += missed.len();
            let quoted = crate::agents::quote(&r.path);
            for m in missed.iter().take(MISSED_SHOWN) {
                notes.push(format!(
                    "not walked: {m}; any entries derm gave this project's accounts in it are left there. See them with: getfacl -R -P -n {quoted}"
                ));
            }
            if missed.len() > MISSED_SHOWN {
                notes.push(format!(
                    "{}: {} more folders or files not walked (the same: getfacl -R -P -n {quoted})",
                    r.path,
                    missed.len() - MISSED_SHOWN
                ));
            }
            if seen > walk_cap() {
                notes.push(format!(
                    "{}: {seen} entries, more than the {} a grant walks; every one was checked, so what was added after the grant is taken back too",
                    r.path,
                    walk_cap()
                ));
            }
        } else {
            let file = held.identity();
            let at = At {
                path: &r.path,
                file: file.as_deref(),
            };
            for (i, name) in [ACCESS, DEFAULT].into_iter().enumerate() {
                let default = i == 1;
                let drop: Vec<(u32, Option<u16>)> = x
                    .drops
                    .iter()
                    .filter(|(d, e)| *d == default && e.tag == USER)
                    .map(|(_, e)| (e.id, claim(others, at, default, e.id)))
                    .collect();
                let still = |id: u32| claim(others, at, default, id);
                if let Err((e, specs)) = take_back(
                    &held,
                    name,
                    &drop,
                    r.had(default),
                    x.was(at, default),
                    &still,
                ) {
                    left += usize::from(blocks(&held, &e));
                    notes.push(refused_line(&held, &e, &specs, me, names));
                }
            }
        }
    }
    Undone { notes, left }
}

fn refused_line(
    h: &Held,
    e: &Error,
    specs: &[String],
    me: u32,
    names: &dyn Fn(u32) -> Option<String>,
) -> String {
    let path = h.path.display();
    let quoted = crate::agents::quote(&h.path.to_string_lossy());
    match e {
        Error::NotYours(_) if h.st.st_uid != me => {
            let as_who = names(h.st.st_uid)
                .map(|n| format!("sudo -n -u {n} "))
                .unwrap_or_else(|| "sudo ".into());
            format!(
                "{path}: made by uid {}, so only it or root can change its list; take derm's entries back with: {as_who}setfacl -x {} {quoted}",
                h.st.st_uid,
                specs.join(",")
            )
        }
        e => format!(
            "{path}: not taken back ({e}); with root: sudo setfacl -x {} {quoted}",
            specs.join(",")
        ),
    }
}

/// Takes back, from the list `name` of `h`, each `(id, keep)` of `drop`:
/// with `keep` `None` the named user entry goes; with `Some(perm)` another
/// project still holds it, and it is cut to what that project needs (a
/// share of a folder above holds `--x` where this project's own entry was
/// `rwx`). Then the mask: with `was` (the list's mask before the grant and
/// the entries the grant cut, Tony's call C6 (b)) the list is put back as
/// it was, the mask widened only by what `held` says other registered
/// projects' entries left on it need ([`acl::Was::restore`]); with none (a
/// list derm made, or a record from before `maskBefore`), the old mask cut
/// to the union left, so it never widens ([`acl::narrow`]). A list left
/// with only the base entries that was not there before (`had` false) is
/// dropped: the access list as the mode, the owning group cut to the mask
/// ([`acl::strip`]); the default list removed. Errors carry the `setfacl`
/// specs for the line that would do it.
fn take_back(
    h: &Held,
    name: &str,
    drop: &[(u32, Option<u16>)],
    had: bool,
    was: Option<acl::Was>,
    held: &dyn Fn(u32) -> Option<u16>,
) -> Result<(), (Error, Vec<String>)> {
    let default = name == DEFAULT;
    let spec = |id: u32| {
        if default {
            format!("d:u:{id}")
        } else {
            format!("u:{id}")
        }
    };
    let all: Vec<String> = drop.iter().map(|(id, _)| spec(*id)).collect();
    if drop.is_empty() && was.is_none() {
        return Ok(());
    }
    let list = match h.get(name) {
        Ok(Some(l)) => l,
        Ok(None) => return Ok(()),
        Err(e) => return Err((e, all)),
    };
    let mut left = list.clone();
    let mut specs = Vec::new();
    for &(id, keep) in drop {
        let Some(pos) = left.iter().position(|e| e.tag == USER && e.id == id) else {
            continue;
        };
        match keep {
            None => {
                left.remove(pos);
                specs.push(spec(id));
            }
            Some(need) => left[pos].perm &= need,
        }
    }
    match &was {
        Some(w) => {
            let need = left
                .iter()
                .filter(|e| e.tag == USER)
                .filter_map(|e| held(e.id).map(|p| p & e.perm))
                .fold(0, |a, p| a | p);
            w.restore(&mut left, need);
        }
        None if left != list => acl::narrow(&mut left),
        None => {}
    }
    left.sort_by_key(|e| (e.tag, e.id));
    if left == list {
        return Ok(());
    }
    let res = if acl::only_base(&left) && !had {
        if default {
            h.set(DEFAULT, None)
        } else {
            h.set(ACCESS, Some(&acl::strip(&left)))
        }
    } else {
        h.set(name, Some(&left))
    };
    res.map_err(|e| (e, if specs.is_empty() { all } else { specs }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const ACCT: u32 = 54322;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("derm-grant-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("home/proj/src")).unwrap();
        std::fs::set_permissions(d.join("home"), std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::write(d.join("home/proj/src/a.rs"), "x").unwrap();
        std::fs::write(d.join("home/.gitconfig"), "x").unwrap();
        std::os::unix::fs::symlink(d.join("home/.gitconfig"), d.join("home/proj/link")).unwrap();
        std::fs::canonicalize(&d).unwrap()
    }

    fn me() -> u32 {
        // SAFETY: no preconditions.
        unsafe { libc::geteuid() }
    }

    /// Red first, on musl: a group or a user was looked up in a place of the
    /// whole process's, so two threads that did it at once broke its memory,
    /// and the test program ended with a signal. Runs in a child, whose end it is.
    #[test]
    fn many_threads_look_up_a_group_and_a_user_at_once() {
        use crate::agents::macos::install::root_cmd::{RealEnv, RootEnv};
        const AGAIN: &str = "DERM_GROUP_AGAIN";
        if std::env::var_os(AGAIN).is_some() {
            std::thread::scope(|s| {
                for _ in 0..8 {
                    s.spawn(|| {
                        for _ in 0..5000 {
                            let _ = group_id();
                            assert_eq!(RealEnv.uid_of("root"), Some(0));
                        }
                    });
                }
            });
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "project::grant::tests::many_threads_look_up_a_group_and_a_user_at_once",
            ])
            .env(AGAIN, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        let ended = out.status.success() && said.contains("1 passed");
        assert!(ended, "{}: {said}", out.status);
    }

    fn list(p: &Path, name: &str) -> Option<Vec<Entry>> {
        acl::open_from_root(p, |_| Ok(()))
            .unwrap()
            .get(name)
            .unwrap()
    }

    fn names(l: &Option<Vec<Entry>>, id: u32) -> bool {
        l.as_ref()
            .is_some_and(|l| l.iter().any(|e| e.tag == USER && e.id == id))
    }

    /// The grant, then its undo: the account's entries on the home, the
    /// project and what it held; a planted link named and its target
    /// untouched; afterwards no list where none was (A4-C2, A4-C8).
    #[test]
    fn a_grant_and_its_undo_leave_the_folders_as_they_were() {
        let d = tmp("round");
        let home = d.join("home");
        let proj = home.join("proj");
        let who = vec![Grantee {
            name: "derm-t".into(),
            uid: ACCT,
        }];
        let g = grant(&proj, me(), &who, None, &[]).unwrap();
        assert!(names(&list(&home, ACCESS), ACCT), "the home's traverse");
        assert!(names(&list(&proj, ACCESS), ACCT));
        assert!(names(&list(&proj, DEFAULT), ACCT));
        assert!(names(&list(&proj, DEFAULT), me()));
        assert!(names(&list(&proj.join("src/a.rs"), ACCESS), ACCT));
        assert!(
            list(&home.join(".gitconfig"), ACCESS).is_none(),
            "the link's target"
        );
        assert!(
            g.notes
                .iter()
                .any(|n| n.contains("link") && n.contains("proj/link")),
            "{:?}",
            g.notes
        );
        // The home's 0750 keeps others out; the account's entry is search only.
        let h = list(&home, ACCESS).unwrap();
        assert!(h
            .iter()
            .any(|e| e.tag == USER && e.id == ACCT && e.perm == 1));
        // A file made after the grant inherits.
        std::fs::write(proj.join("new.txt"), "y").unwrap();
        // A second name for a file outside the project is never widened.
        std::fs::hard_link(home.join(".gitconfig"), proj.join("hl")).unwrap();
        let g2 = grant(&proj, me(), &who, None, &g.records).unwrap();
        assert!(list(&home.join(".gitconfig"), ACCESS).is_none());
        assert!(
            g2.notes.iter().any(|n| n.contains("hard link")),
            "{:?}",
            g2.notes
        );
        std::fs::remove_file(proj.join("hl")).unwrap();
        assert!(names(&list(&proj.join("new.txt"), ACCESS), ACCT));

        let notes = undo(&g.records, &[], me(), &|_| None);
        assert!(notes.is_empty(), "{notes:?}");
        for p in [
            home.clone(),
            proj.clone(),
            proj.join("src"),
            proj.join("src/a.rs"),
            proj.join("new.txt"),
        ] {
            assert!(
                list(&p, ACCESS).is_none(),
                "{}: {:?}",
                p.display(),
                list(&p, ACCESS)
            );
        }
        assert!(list(&proj, DEFAULT).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Two projects in one home share the home's traverse entry: removing
    /// one keeps it for the other (A4-C9's class).
    #[test]
    fn a_traverse_shared_by_two_projects_stays_until_the_last() {
        let d = tmp("two");
        let home = d.join("home");
        std::fs::create_dir_all(home.join("proj2")).unwrap();
        let who = vec![Grantee {
            name: "derm-t".into(),
            uid: ACCT,
        }];
        let g1 = grant(&home.join("proj"), me(), &who, None, &[]).unwrap();
        let g2 = grant(&home.join("proj2"), me(), &who, None, &g1.records).unwrap();
        assert!(g2
            .records
            .iter()
            .any(|r| !r.tree && r.path == home.to_string_lossy()));
        undo(&g1.records, &g2.records, me(), &|_| None);
        assert!(names(&list(&home, ACCESS), ACCT), "proj2 still needs it");
        undo(&g2.records, &[], me(), &|_| None);
        assert!(list(&home, ACCESS).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A second account given the same project later (`derm agents add`):
    /// both grants' records taken back together leave no list (A4-C8).
    #[test]
    fn a_second_account_granted_later_is_taken_back_with_the_first() {
        let d = tmp("second");
        let home = d.join("home");
        let proj = home.join("proj");
        let a = vec![Grantee {
            name: "derm-a".into(),
            uid: ACCT,
        }];
        let b = vec![Grantee {
            name: "derm-b".into(),
            uid: ACCT + 1,
        }];
        let g1 = grant(&proj, me(), &a, None, &[]).unwrap();
        let g2 = grant(&proj, me(), &b, None, &g1.records).unwrap();
        assert!(names(&list(&proj.join("src/a.rs"), ACCESS), ACCT + 1));
        let mut all = g1.records.clone();
        all.extend(g2.records);
        let notes = undo(&all, &[], me(), &|_| None);
        assert!(notes.is_empty(), "{notes:?}");
        for p in [
            home.clone(),
            proj.clone(),
            proj.join("src"),
            proj.join("src/a.rs"),
        ] {
            assert!(
                list(&p, ACCESS).is_none(),
                "{}: {:?}",
                p.display(),
                list(&p, ACCESS)
            );
        }
        assert!(list(&proj, DEFAULT).is_none());
        assert!(list(&proj.join("src"), DEFAULT).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// No accounts: nothing is written, nothing recorded.
    #[test]
    fn no_accounts_no_grant() {
        let d = tmp("none");
        let g = grant(&d.join("home/proj"), me(), &[], None, &[]).unwrap();
        assert!(g.records.is_empty());
        assert!(list(&d.join("home"), ACCESS).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A project reached through a link is refused, nothing written.
    #[test]
    fn a_project_through_a_link_is_refused() {
        let d = tmp("plink");
        std::os::unix::fs::symlink(d.join("home"), d.join("homelink")).unwrap();
        let who = vec![Grantee {
            name: "derm-t".into(),
            uid: ACCT,
        }];
        let e = grant(&d.join("homelink/proj"), me(), &who, None, &[]).unwrap_err();
        assert!(e.contains("link"), "{e}");
        assert!(list(&d.join("home/proj"), ACCESS).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A folder above that is not the person's and closed to the account is
    /// refused, never changed (A4-C7). Needs a folder of another owner, so
    /// root makes one; skipped with a line otherwise.
    #[test]
    fn a_closed_folder_above_of_another_owner_is_refused() {
        if me() != 0 {
            eprintln!("not run: needs root to chown a folder to another user");
            return;
        }
        let d = tmp("other");
        let mid = d.join("home");
        let c = std::ffi::CString::new(mid.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: valid C string.
        assert_eq!(unsafe { libc::chown(c.as_ptr(), 54399, 54399) }, 0);
        let who = vec![Grantee {
            name: "derm-t".into(),
            uid: ACCT,
        }];
        // As root, `me` is 0; the folder is 54399's and 0750.
        let e = grant(&mid.join("proj"), 0, &who, None, &[]).unwrap_err();
        assert!(e.contains("is not yours"), "{e}");
        assert!(list(&mid, ACCESS).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn one() -> Vec<Grantee> {
        vec![Grantee {
            name: "derm-t".into(),
            uid: ACCT,
        }]
    }

    /// Nothing at all is left of either grant: no list anywhere.
    fn bare(paths: &[PathBuf]) {
        for p in paths {
            assert!(
                list(p, ACCESS).is_none(),
                "{}: {:?}",
                p.display(),
                list(p, ACCESS)
            );
            if p.is_dir() {
                assert!(
                    list(p, DEFAULT).is_none(),
                    "{}: {:?}",
                    p.display(),
                    list(p, DEFAULT)
                );
            }
        }
    }

    /// Review RA4-2, both orders: a project nested in another keeps its
    /// grant while the other is removed, and is cut back to search where it
    /// only needs to pass through; removing both, in either order, leaves
    /// no list. The review's own test covers the outer added first and
    /// removed first.
    #[test]
    fn nested_projects_keep_each_others_grant_in_either_order() {
        for order in 0..4 {
            let d = tmp(&format!("nest{order}"));
            let home = d.join("home");
            let a = home.join("proj");
            let b = a.join("src");
            let f = b.join("a.rs");
            // Closed to others, so the inner project needs its own search
            // entry on the outer folder in both orders.
            std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o750)).unwrap();
            let outer_first = order < 2;
            let (ga, gb) = if outer_first {
                let ga = grant(&a, me(), &one(), None, &[]).unwrap();
                let gb = grant(&b, me(), &one(), None, &ga.records).unwrap();
                (ga, gb)
            } else {
                let gb = grant(&b, me(), &one(), None, &[]).unwrap();
                let ga = grant(&a, me(), &one(), None, &gb.records).unwrap();
                (ga, gb)
            };
            assert!(names(&list(&a, ACCESS), ACCT) && names(&list(&f, ACCESS), ACCT));
            let a_entry = |p: &Path| {
                list(p, ACCESS)
                    .unwrap_or_else(|| panic!("order {order}: no list on {}", p.display()))
                    .into_iter()
                    .find(|e| e.tag == USER && e.id == ACCT)
                    .unwrap()
                    .perm
            };
            assert_eq!(a_entry(&a), 7, "order {order}: the outer project's own rwx");
            if order % 2 == 0 {
                // The outer project goes first: the inner keeps all of its
                // own, and the outer folder is cut to search.
                undo(&ga.records, &gb.records, me(), &|_| None);
                assert!(names(&list(&b, ACCESS), ACCT), "order {order}");
                assert!(names(&list(&b, DEFAULT), ACCT), "order {order}");
                assert!(names(&list(&f, ACCESS), ACCT), "order {order}");
                assert_eq!(a_entry(&a), 1, "order {order}: only search is left");
                assert!(!names(&list(&a, DEFAULT), ACCT), "order {order}");
                undo(&gb.records, &[], me(), &|_| None);
            } else {
                // The inner project goes first: the outer still holds it all.
                undo(&gb.records, &ga.records, me(), &|_| None);
                assert!(names(&list(&b, ACCESS), ACCT), "order {order}");
                assert!(names(&list(&b, DEFAULT), ACCT), "order {order}");
                assert!(names(&list(&f, ACCESS), ACCT), "order {order}");
                assert_eq!(a_entry(&a), 7, "order {order}");
                undo(&ga.records, &[], me(), &|_| None);
            }
            bare(&[home.clone(), a.clone(), b.clone(), f.clone()]);
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// Review RA4-3: the project's access list names the account already
    /// (the person's own entry): only the default entries are recorded, and
    /// the undo leaves the access entry as it was.
    #[test]
    fn the_persons_own_entry_on_the_project_stays_after_the_undo() {
        let d = tmp("own");
        let proj = d.join("home/proj");
        let held = acl::open_from_root(&proj, |_| Ok(())).unwrap();
        let mine = acl::with(
            acl::from_mode(held.st.st_mode),
            &[Entry {
                tag: USER,
                perm: 5,
                id: ACCT,
            }],
        );
        held.set(ACCESS, Some(&mine)).unwrap();
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        let top = g
            .records
            .iter()
            .find(|r| !r.tree && r.path == proj.to_string_lossy())
            .unwrap();
        assert!(
            top.entries.iter().all(|e| e.starts_with("default:")),
            "{:?}",
            top.entries
        );
        let notes = undo(&g.records, &[], me(), &|_| None);
        assert!(notes.is_empty(), "{notes:?}");
        let after = list(&proj, ACCESS).unwrap();
        assert!(
            after
                .iter()
                .any(|e| e.tag == USER && e.id == ACCT && e.perm == 5),
            "{after:?}"
        );
        assert!(list(&proj, DEFAULT).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review RA4-8, as review F1 (A2 round 2) decided it: the undo's walk
    /// takes this project's accounts' entries off a file with a second name
    /// too, and names it, since another registered project may hold it
    /// under its other name (here P2's file, linked into P1 by an agent;
    /// fs/namei.c safe_hardlink_source). Taking an entry only narrows; the
    /// review chose that over leaving access with the account.
    #[test]
    fn the_undo_takes_a_hard_linked_file_back_and_names_it() {
        let d = tmp("hlundo");
        let home = d.join("home");
        let p1 = home.join("proj");
        let p2 = home.join("p2");
        std::fs::create_dir_all(&p2).unwrap();
        std::fs::write(p2.join("keep.rs"), "x").unwrap();
        let g2 = grant(&p2, me(), &one(), None, &[]).unwrap();
        let g1 = grant(&p1, me(), &one(), None, &g2.records).unwrap();
        std::fs::hard_link(p2.join("keep.rs"), p1.join("planted")).unwrap();
        let notes = undo(&g1.records, &g2.records, me(), &|_| None);
        assert!(
            !names(&list(&p2.join("keep.rs"), ACCESS), ACCT),
            "the account's entry is taken off the inode"
        );
        assert!(
            notes
                .iter()
                .any(|n| n.contains("planted") && n.contains("2 names")),
            "{notes:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review F1 (A2 round 2): the account, given rw on a project file by
    /// the grant, hard-links it into a folder of its own (its sign-in
    /// folder, which it can write); after `derm project remove` the file,
    /// by any name, no longer names the account.
    #[test]
    fn a_file_the_account_linked_elsewhere_loses_its_entry_at_the_remove() {
        let d = tmp("hlout");
        let proj = d.join("home/proj");
        let a = proj.join("src/a.rs");
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        assert!(names(&list(&a, ACCESS), ACCT));
        let signin = d.join("signin");
        std::fs::create_dir_all(&signin).unwrap();
        std::fs::hard_link(&a, signin.join("kept")).unwrap();
        let notes = undo(&g.records, &[], me(), &|_| None);
        assert!(
            !names(&list(&signin.join("kept"), ACCESS), ACCT),
            "{:?}",
            list(&signin.join("kept"), ACCESS)
        );
        assert!(
            notes
                .iter()
                .any(|n| n.contains("a.rs") && n.contains("2 names")),
            "{notes:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review F2 (A2 round 2): an agent pads the project with names that
    /// sort first, past the walk's cap; the undo walks on, takes the
    /// account's entry off the file after them, and says how far it went.
    #[test]
    fn the_undo_walks_past_the_cap_and_says_so() {
        let d = tmp("padded");
        let proj = d.join("home/proj");
        let a = proj.join("src/a.rs");
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        assert!(names(&list(&a, ACCESS), ACCT));
        for i in 0..12 {
            std::fs::write(proj.join(format!("0pad{i:02}")), "").unwrap();
        }
        TEST_WALK_CAP.with(|c| c.set(Some(5)));
        let notes = undo(&g.records, &[], me(), &|_| None);
        TEST_WALK_CAP.with(|c| c.set(None));
        assert!(!names(&list(&a, ACCESS), ACCT), "{:?}", list(&a, ACCESS));
        assert!(
            notes.iter().any(|n| n.contains("more than the 5")),
            "{notes:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review RA4-4, the grant's half: a mask the person had narrowed widens
    /// only by what the accounts need, not to the whole union as setfacl
    /// would; since Tony's call C6 (b) the other entries are cut to what the
    /// old mask gave them, which is named, and the undo puts the list back
    /// exactly (it had kept the widened mask, `rw-`, before C6 (b)).
    #[test]
    fn the_grant_widens_a_narrowed_mask_only_by_what_it_adds_and_says_so() {
        let d = tmp("mask");
        let proj = d.join("home/proj");
        let f = proj.join("src/a.rs");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
        let h = acl::open_from_root(&f, |_| Ok(())).unwrap();
        // user:BOB:rwx through a mask cut to r-- (a `chmod 640` after it).
        let l = vec![
            Entry {
                tag: acl::USER_OBJ,
                perm: 6,
                id: u32::MAX,
            },
            Entry {
                tag: USER,
                perm: 7,
                id: 54400,
            },
            Entry {
                tag: acl::GROUP_OBJ,
                perm: 4,
                id: u32::MAX,
            },
            Entry {
                tag: acl::MASK,
                perm: 4,
                id: u32::MAX,
            },
            Entry {
                tag: acl::OTHER,
                perm: 0,
                id: u32::MAX,
            },
        ];
        h.set(ACCESS, Some(&l)).unwrap();
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        let after = list(&f, ACCESS).unwrap();
        let mask = after.iter().find(|e| e.tag == acl::MASK).unwrap().perm;
        assert_eq!(mask, 6, "r-- | rw-, not the union rwx: {after:?}");
        assert!(
            g.notes
                .iter()
                .any(|n| n.contains("a.rs") && n.contains("user 54400")),
            "{:?}",
            g.notes
        );
        // Bob, rwx through r--, is cut to r--: he reads as before, no more.
        let bob = after
            .iter()
            .find(|e| e.tag == USER && e.id == 54400)
            .unwrap();
        assert_eq!(bob.perm, 4, "{after:?}");
        // The undo puts the mask back to r-- and bob's own entry to rwx (the
        // old mask stored, C6 (b); setfacl -x would leave the union, rwx).
        undo(&g.records, &[], me(), &|_| None);
        let back = list(&f, ACCESS).unwrap();
        assert_eq!(back, l, "the list as it was");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Every list and mode under `paths`, for an exact comparison.
    type Lists = (u32, Option<Vec<Entry>>, Option<Vec<Entry>>);

    fn snapshot(paths: &[PathBuf]) -> Vec<Lists> {
        paths
            .iter()
            .map(|p| {
                let h = acl::open_from_root(p, |_| Ok(())).unwrap();
                let d = if acl::is_dir(&h.st) {
                    h.get(DEFAULT).unwrap()
                } else {
                    None
                };
                (h.st.st_mode & 0o7777, h.get(ACCESS).unwrap(), d)
            })
            .collect()
    }

    fn named(perm: u16, id: u32) -> Entry {
        Entry {
            tag: USER,
            perm,
            id,
        }
    }

    /// A list of the person's naming BOB, then a `chmod` to `mode`, which
    /// sets the mask from its group bits (`__posix_acl_chmod_masq`).
    fn bob_then_chmod(p: &Path, bob: u16, mode: u32) {
        let h = acl::open_from_root(p, |_| Ok(())).unwrap();
        let l = acl::with(acl::from_mode(h.st.st_mode), &[named(bob, 54400)]);
        h.set(ACCESS, Some(&l)).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Tony's call C6 (b): grant then remove gives back every list exactly
    /// as it was, mask included: a folder above with a narrowed mask, the
    /// project's access list and a default list with a narrowed mask, a
    /// default list of the base entries alone (no mask), a file with a
    /// narrowed mask, and a folder and files with no list at all. While
    /// granted, nothing but the accounts' entries gives more than before.
    #[test]
    fn a_grant_and_its_remove_give_back_each_list_exactly_mask_included() {
        let d = tmp("exact");
        let home = d.join("home");
        let proj = home.join("proj");
        let src = proj.join("src");
        let (a, b, plain) = (src.join("a.rs"), src.join("b.rs"), proj.join("plain.txt"));
        std::fs::write(&b, "b").unwrap();
        std::fs::write(&plain, "p").unwrap();
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o644)).unwrap();
        // The home: bob r-x, cut to r-- by `chmod 740`.
        bob_then_chmod(&home, 5, 0o740);
        // The project: bob rwx through r-x; a default list with mask r--.
        bob_then_chmod(&proj, 7, 0o750);
        let ph = acl::open_from_root(&proj, |_| Ok(())).unwrap();
        let mut def = acl::with(acl::from_mode(0o750), &[named(7, 54400)]);
        def.iter_mut()
            .filter(|e| e.tag == acl::MASK)
            .for_each(|e| e.perm = 4);
        ph.set(DEFAULT, Some(&def)).unwrap();
        // A folder inside with a default list of the base entries alone.
        let sh = acl::open_from_root(&src, |_| Ok(())).unwrap();
        sh.set(DEFAULT, Some(&acl::from_mode(0o750))).unwrap();
        // A file with bob rw- cut to r-- by `chmod 640`.
        bob_then_chmod(&b, 6, 0o640);
        let paths = [
            home.clone(),
            proj.clone(),
            src.clone(),
            a.clone(),
            b.clone(),
            plain.clone(),
        ];
        let before = snapshot(&paths);
        assert!(before[2]
            .2
            .as_ref()
            .is_some_and(|l| acl::mask_of(l).is_none()));

        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        assert!(names(&list(&proj, ACCESS), ACCT) && names(&list(&b, ACCESS), ACCT));
        // Bob and the owning group get nothing more through the wider masks.
        let through = |l: &[Entry], tag: u16, id: u32| {
            let m = acl::mask_of(l).unwrap_or(7);
            l.iter()
                .find(|e| e.tag == tag && (tag != USER || e.id == id))
                .map_or(0, |e| e.perm & m)
        };
        for (i, p) in paths.iter().enumerate() {
            for (was, now) in [
                (&before[i].1, list(p, ACCESS)),
                (
                    &before[i].2,
                    if p.is_dir() { list(p, DEFAULT) } else { None },
                ),
            ] {
                let (Some(was), Some(now)) = (was, now) else {
                    continue;
                };
                for (tag, id) in [(USER, 54400), (acl::GROUP_OBJ, 0)] {
                    assert!(
                        through(&now, tag, id) & !through(was, tag, id) == 0,
                        "{}: {tag:#x} gained: {was:?} -> {now:?}",
                        p.display()
                    );
                }
            }
        }
        assert!(
            g.notes
                .iter()
                .any(|n| n.contains("b.rs") && n.contains("user 54400")),
            "{:?}",
            g.notes
        );
        let rec: serde_json::Value = serde_json::to_value(&g.records).unwrap();
        assert!(rec.to_string().contains("maskBefore"), "{rec}");

        let notes = undo(&g.records, &[], me(), &|_| None);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(snapshot(&paths), before);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A record from before `maskBefore` (no stored mask) is read the old
    /// way: the undo never widens and drops no list it cannot tell was
    /// derm's (review RA4-4), though it cannot put a cut entry back.
    #[test]
    fn a_record_with_no_stored_mask_is_undone_without_widening() {
        let d = tmp("nomask");
        let proj = d.join("home/proj");
        let b = proj.join("src/b.rs");
        std::fs::write(&b, "b").unwrap();
        bob_then_chmod(&b, 6, 0o640);
        let before = snapshot(std::slice::from_ref(&b));
        let mut g = grant(&proj, me(), &one(), None, &[]).unwrap();
        for r in &mut g.records {
            r.mask_before.clear();
        }
        let notes = undo(&g.records, &[], me(), &|_| None);
        assert!(notes.is_empty(), "{notes:?}");
        let after = list(&b, ACCESS).unwrap();
        assert!(!names(&Some(after.clone()), ACCT));
        let m = acl::mask_of(&after).unwrap();
        assert_eq!(m & !acl::mask_of(before[0].1.as_ref().unwrap()).unwrap(), 0);
        let bob = after
            .iter()
            .find(|e| e.tag == USER && e.id == 54400)
            .unwrap();
        assert_eq!(bob.perm & m, 4, "bob reads as before, no more: {after:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The person's own `user:<acct>:r--` on a file inside, before the grant.
    fn persons_entry(f: &Path) {
        let h = acl::open_from_root(f, |_| Ok(())).unwrap();
        let l = acl::with(acl::from_mode(h.st.st_mode), &[named(4, ACCT)]);
        h.set(ACCESS, Some(&l)).unwrap();
    }

    fn acct_perm(p: &Path) -> Option<u16> {
        list(p, ACCESS)?
            .into_iter()
            .find(|e| e.tag == USER && e.id == ACCT)
            .map(|e| e.perm)
    }

    /// Review RA4b-5: the person's earlier entry is kept by the file, not by
    /// its path: a file renamed (`git mv`, an editor's save by rename) or
    /// moved inside the project between the grant and the undo keeps it.
    #[test]
    fn the_persons_entry_on_a_file_renamed_since_the_grant_stays_after_the_undo() {
        let d = tmp("renamed");
        let proj = d.join("home/proj");
        let a = proj.join("src/a.rs");
        persons_entry(&a);
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        assert_eq!(acct_perm(&a), Some(4), "the person's entry is left");
        let moved = proj.join("moved.rs");
        std::fs::rename(&a, &moved).unwrap();
        let notes = undo(&g.records, &[], me(), &|_| None);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(acct_perm(&moved), Some(4), "{:?}", list(&moved, ACCESS));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review RA4b-5's other side: a new file made at the path of a file
    /// whose entry was kept (the old one removed; its inode number may be
    /// given again) is not taken for it: the account's entry it inherited
    /// from the default list is taken back.
    #[test]
    fn a_new_file_at_the_path_of_a_kept_one_is_not_taken_for_it() {
        let d = tmp("replaced");
        let proj = d.join("home/proj");
        let a = proj.join("src/a.rs");
        persons_entry(&a);
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        std::fs::remove_file(&a).unwrap();
        std::fs::write(&a, "new").unwrap();
        assert!(acct_perm(&a).is_some(), "inherited from the default list");
        let notes = undo(&g.records, &[], me(), &|_| None);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(acct_perm(&a), None, "{:?}", list(&a, ACCESS));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review M1 (A2 round 2): a mask wider than the grant needs is not
    /// changed by the grant, and the undo must not narrow it to the union
    /// left: bob `r--`, then `chmod 674` (mask `rwx`), grant, remove, and
    /// the file is 0674 with mask `rwx` again.
    #[test]
    fn a_mask_wider_than_the_grant_needs_comes_back_as_it_was() {
        let d = tmp("widemask");
        let proj = d.join("home/proj");
        let b = proj.join("src/b.rs");
        std::fs::write(&b, "b").unwrap();
        bob_then_chmod(&b, 4, 0o674);
        let before = snapshot(std::slice::from_ref(&b));
        assert_eq!(acl::mask_of(before[0].1.as_ref().unwrap()), Some(7));
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        let notes = undo(&g.records, &[], me(), &|_| None);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(snapshot(std::slice::from_ref(&b)), before);
        let m = std::fs::metadata(&b).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o674);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review L2 (A2 round 2): a `chmod` that widened the mask after the
    /// grant is not kept. derm cannot tell that widening from the grant's
    /// own, so the undo puts the old mask back, and the list is as it was
    /// before the grant. Only a narrowing made since stays (the test below).
    #[test]
    fn a_chmod_that_widened_the_mask_after_the_grant_goes_back_to_the_old_mask() {
        let d = tmp("chmodwider");
        let proj = d.join("home/proj");
        let b = proj.join("src/b.rs");
        std::fs::write(&b, "b").unwrap();
        bob_then_chmod(&b, 6, 0o640);
        let before = snapshot(std::slice::from_ref(&b));
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o670)).unwrap();
        undo(&g.records, &[], me(), &|_| None);
        assert_eq!(snapshot(std::slice::from_ref(&b)), before);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review L1 (A2 round 2): two grants on one list (the home's search
    /// entry for two projects of two accounts) removed in the other order
    /// than they were made. The second grant stored the mask the first had
    /// widened, so the list may not come back exactly (the mask can stay
    /// wider than the group class needs, as `contracts/projects.md` 1.6
    /// says), but no entry gets more than it had before either grant.
    #[test]
    fn two_grants_on_one_list_removed_out_of_order_never_widen() {
        let d = tmp("outoforder");
        let home = d.join("home");
        let (p1, p2) = (home.join("proj"), home.join("p2"));
        std::fs::create_dir_all(&p2).unwrap();
        bob_then_chmod(&home, 5, 0o740);
        let before = list(&home, ACCESS).unwrap();
        let through = |l: &[Entry], tag: u16, id: u32| {
            let m = acl::mask_of(l).unwrap_or(7);
            l.iter()
                .find(|e| e.tag == tag && (tag != USER || e.id == id))
                .map_or(0, |e| e.perm & m)
        };
        let b2 = vec![Grantee {
            name: "derm-b".into(),
            uid: ACCT + 1,
        }];
        let g1 = grant(&p1, me(), &one(), None, &[]).unwrap();
        let g2 = grant(&p2, me(), &b2, None, &g1.records).unwrap();
        // The first project goes first: the second's search entry stays.
        undo(&g1.records, &g2.records, me(), &|_| None);
        let mid = list(&home, ACCESS).unwrap();
        assert_eq!(through(&mid, USER, ACCT + 1), 1, "{mid:?}");
        assert_eq!(through(&mid, USER, ACCT), 0, "{mid:?}");
        undo(&g2.records, &[], me(), &|_| None);
        let after = list(&home, ACCESS).unwrap();
        for (tag, id) in [
            (USER, 54400),
            (acl::GROUP_OBJ, 0),
            (USER, ACCT),
            (USER, ACCT + 1),
        ] {
            assert_eq!(
                through(&after, tag, id) & !through(&before, tag, id),
                0,
                "{tag:#x} {id} widened: {before:?} -> {after:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Tony's call C6 (b): the undo puts the old mask back but never past a
    /// `chmod` the person made after the grant.
    #[test]
    fn the_undo_keeps_a_chmod_made_after_the_grant() {
        let d = tmp("chmodafter");
        let proj = d.join("home/proj");
        let b = proj.join("src/b.rs");
        std::fs::write(&b, "b").unwrap();
        bob_then_chmod(&b, 6, 0o640);
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o600)).unwrap();
        undo(&g.records, &[], me(), &|_| None);
        let after = list(&b, ACCESS).unwrap();
        assert_eq!(acl::mask_of(&after), Some(0), "{after:?}");
        assert_eq!(acct_perm(&b), None);
        let m = std::fs::metadata(&b).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o600);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review RA4-1 on the tree: a folder inside with an access list of the
    /// person's and no default list gets none back after the undo, so files
    /// made there follow the umask again.
    #[test]
    fn a_folder_inside_with_only_an_access_list_has_no_default_after_the_undo() {
        let d = tmp("treedef");
        let proj = d.join("home/proj");
        let src = proj.join("src");
        let h = acl::open_from_root(&src, |_| Ok(())).unwrap();
        let l = acl::with(
            acl::from_mode(h.st.st_mode),
            &[Entry {
                tag: USER,
                perm: 5,
                id: 54400,
            }],
        );
        h.set(ACCESS, Some(&l)).unwrap();
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        assert!(names(&list(&src, DEFAULT), ACCT));
        undo(&g.records, &[], me(), &|_| None);
        assert!(list(&src, DEFAULT).is_none(), "{:?}", list(&src, DEFAULT));
        assert!(
            names(&list(&src, ACCESS), 54400),
            "the person's own list stays"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review N2 (A2 round 3): a file with a second name inside a nested
    /// project (`--nested`), which the outer project's record still holds
    /// at the same path: removing the inner project keeps the account's
    /// entry the outer one gave; removing the outer takes it.
    #[test]
    fn a_hard_linked_file_another_project_holds_at_its_path_keeps_its_entry() {
        let d = tmp("n2");
        let a = d.join("home/proj");
        let b = a.join("src");
        let f = b.join("a.rs");
        let ga = grant(&a, me(), &one(), None, &[]).unwrap();
        let gb = grant(&b, me(), &one(), None, &ga.records).unwrap();
        assert!(names(&list(&f, ACCESS), ACCT));
        std::fs::hard_link(&f, b.join("a2.rs")).unwrap();
        undo(&gb.records, &ga.records, me(), &|_| None);
        assert!(
            names(&list(&f, ACCESS), ACCT),
            "the outer project still holds src/a.rs: {:?}",
            list(&f, ACCESS)
        );
        undo(&ga.records, &[], me(), &|_| None);
        assert!(!names(&list(&f, ACCESS), ACCT), "{:?}", list(&f, ACCESS));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review S1 (A2 round 3): a folder the undo cannot open (here: no
    /// descriptor left, `EMFILE`, in a child process with a low
    /// `RLIMIT_NOFILE`) is named with the line that shows what is left,
    /// not skipped in silence.
    #[test]
    fn the_undo_names_the_folders_it_could_not_walk() {
        const KEY: &str = "DERM_TEST_S1_CHILD";
        if std::env::var_os(KEY).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "project::grant::tests::the_undo_names_the_folders_it_could_not_walk",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(KEY, "1")
                .output()
                .unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.status.success(), "{text}");
            assert!(text.contains("1 passed"), "{text}");
            return;
        }
        let d = tmp("s1");
        let proj = d.join("home/proj");
        let mut deep = proj.clone();
        for i in 0..12 {
            deep = deep.join(format!("n{i}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("f"), "x").unwrap();
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        assert!(names(&list(&deep.join("f"), ACCESS), ACCT));
        // Three descriptor numbers left, whatever the parent passed down
        // (A2 round 6).
        let was = crate::project::nofile_leaving(3);
        let notes = undo(&g.records, &[], me(), &|_| None);
        // SAFETY: a valid pointer; the limit as it was.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &was) }, 0);
        assert!(
            names(&list(&deep.join("f"), ACCESS), ACCT),
            "the test reached the file after all"
        );
        assert!(
            notes
                .iter()
                .any(|n| n.contains("not walked") && n.contains("getfacl -R -P -n")),
            "{notes:?}"
        );
        let _ = undo(&g.records, &[], me(), &|_| None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Runs the test `name` again in a child process with `key` set, for a
    /// test that lowers a process limit or may overflow its stack (which
    /// aborts the process); true in the child.
    fn in_child(name: &str, key: &str) -> bool {
        if std::env::var_os(key).is_some() {
            return true;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("project::grant::tests::{name}"),
                "--nocapture",
                "--test-threads=1",
            ])
            .env(key, "1")
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{}: {text}", out.status);
        assert!(text.contains("1 passed"), "{text}");
        false
    }

    /// A chain of `depth` folders named `a` below `proj`, made through
    /// descriptors (its path passes PATH_MAX), as an account can make it;
    /// `proj/f` is then moved to its bottom. The bottom's path.
    fn chain_below(proj: &Path, depth: usize) -> PathBuf {
        use std::os::unix::ffi::OsStrExt;
        let c = |p: &[u8]| std::ffi::CString::new(p).unwrap();
        // SAFETY: valid C strings; each descriptor is closed once.
        unsafe {
            let top = libc::open(
                c(proj.as_os_str().as_bytes()).as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            );
            assert!(top >= 0);
            // CLOEXEC: a child another test starts meanwhile must not get
            // it (A2 round 6).
            let mut fd = libc::fcntl(top, libc::F_DUPFD_CLOEXEC, 0);
            assert!(fd >= 0);
            for _ in 0..depth {
                assert_eq!(libc::mkdirat(fd, c"a".as_ptr(), 0o755), 0);
                let next = libc::openat(
                    fd,
                    c"a".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                );
                assert!(next >= 0, "{}", std::io::Error::last_os_error());
                libc::close(fd);
                fd = next;
            }
            assert_eq!(libc::renameat(top, c"f".as_ptr(), fd, c"f".as_ptr()), 0);
            libc::close(fd);
            libc::close(top);
        }
        let mut bottom = proj.to_path_buf();
        for _ in 0..depth {
            bottom.push("a");
        }
        bottom.join("f")
    }

    fn rm_deep(d: &Path) {
        let _ = std::process::Command::new("rm").arg("-rf").arg(d).status();
    }

    /// Review D1 (A2 round 4): an account makes a chain of folders 1,500
    /// deep in the project and moves a file of the person's to its bottom.
    /// The undo held a descriptor for every level, so under a soft
    /// RLIMIT_NOFILE (1,024 on most systems; here 16 free descriptor
    /// numbers) it stopped part way and left the account's entry on the
    /// file. It now walks the chain whatever its depth and takes it back.
    #[test]
    fn d1_the_undo_reaches_the_bottom_of_a_deep_chain_with_few_descriptors() {
        if !in_child(
            "d1_the_undo_reaches_the_bottom_of_a_deep_chain_with_few_descriptors",
            "DERM_TEST_D1_FD_CHILD",
        ) {
            return;
        }
        let d = tmp("d1fd");
        let proj = d.join("home/proj");
        std::fs::write(proj.join("f"), "the person's").unwrap();
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        assert!(names(&list(&proj.join("f"), ACCESS), ACCT));
        let f = chain_below(&proj, 1_500);
        assert!(names(&list(&f, ACCESS), ACCT));
        // 16 descriptor numbers left, not more when the parent passed one
        // down (A2 round 6).
        let was = crate::project::nofile_leaving(16);
        let u = undo_all(&g.records, &[], me(), &|_| None);
        // SAFETY: a valid pointer; the limit as it was.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &was) }, 0);
        assert!(
            !names(&list(&f, ACCESS), ACCT),
            "the account keeps its entry on the file at the bottom: {:?}",
            u.notes
        );
        assert_eq!(u.left, 0, "{:?}", u.notes);
        assert!(
            !u.notes.iter().any(|n| n.contains("not walked")),
            "{:?}",
            u.notes
        );
        rm_deep(&d);
    }

    /// Review D1: 15,000 levels overflowed the recursive walk's stack (the
    /// process aborted). Here 5,000 levels on a thread with a 256 KiB
    /// stack: the walk's stack does not grow with the depth.
    #[test]
    fn d1_the_undo_walks_a_deep_chain_on_a_small_stack() {
        if !in_child(
            "d1_the_undo_walks_a_deep_chain_on_a_small_stack",
            "DERM_TEST_D1_STACK_CHILD",
        ) {
            return;
        }
        let d = tmp("d1stack");
        let proj = d.join("home/proj");
        std::fs::write(proj.join("f"), "the person's").unwrap();
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        let f = chain_below(&proj, 5_000);
        assert!(names(&list(&f, ACCESS), ACCT));
        let records = g.records.clone();
        let u = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || undo_all(&records, &[], me(), &|_| None))
            .unwrap()
            .join()
            .unwrap();
        assert!(!names(&list(&f, ACCESS), ACCT), "{:?}", u.notes);
        assert_eq!(u.left, 0, "{:?}", u.notes);
        rm_deep(&d);
    }

    /// Review D1: a folder moved while the undo walks below it is found on
    /// the way back up (`..` is no longer the folder it came from), named,
    /// and counted, so `derm project remove` keeps the record.
    #[test]
    fn d1_a_folder_moved_during_the_walk_is_named_and_counted() {
        let d = tmp("d1moved");
        let proj = d.join("home/proj");
        let deep = proj.join("x/y");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("f"), "x").unwrap();
        let top = acl::open_from_root(&proj, |_| Ok(())).unwrap();
        let mut seen = 0;
        let mut missed = Vec::new();
        let mut moved = false;
        walk(
            &top,
            &mut seen,
            None,
            &mut |h: &Held| {
                if !moved && h.path.ends_with("x/y/f") {
                    std::fs::rename(proj.join("x/y"), d.join("y")).unwrap();
                    moved = true;
                }
            },
            &mut |e: &Error| missed.push(e.to_string()),
        );
        assert!(moved);
        assert!(
            missed
                .iter()
                .any(|m| m.contains("moved while derm walked it")),
            "{missed:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Runs the test `name` again in a child process with `key` set, as a
    /// user the kernel holds to each folder's permissions: when this
    /// process is root (which searches any folder, CAP_DAC_READ_SEARCH), the
    /// child takes uid and gid 65534 first, with TMPDIR a folder of its
    /// own. True in the child.
    fn in_child_unprivileged(name: &str, key: &str) -> bool {
        use std::os::unix::ffi::OsStrExt;
        if let Some(v) = std::env::var_os(key) {
            if me() == 0 {
                std::env::set_var("TMPDIR", &v);
                // SAFETY: plain calls; this child runs this one test alone.
                unsafe {
                    assert_eq!(libc::setgroups(0, std::ptr::null()), 0);
                    assert_eq!(libc::setgid(65534), 0);
                    assert_eq!(libc::setuid(65534), 0);
                }
            }
            return true;
        }
        let dir = std::env::temp_dir().join(format!("derm-unpriv-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        if me() == 0 {
            let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
            // SAFETY: a valid C string.
            assert_eq!(unsafe { libc::chown(c.as_ptr(), 65534, 65534) }, 0);
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("project::grant::tests::{name}"),
                "--nocapture",
                "--test-threads=1",
            ])
            .env(key, &dir)
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        rm_deep(&dir);
        assert!(out.status.success(), "{}: {text}", out.status);
        assert!(text.contains("1 passed"), "{text}");
        false
    }

    /// A project with `a/x/f` and `a/z/g`, walked in that order.
    fn r1_tree(tag: &str) -> (PathBuf, PathBuf) {
        let d = tmp(tag);
        let proj = d.join("home/proj");
        std::fs::create_dir_all(proj.join("a/x")).unwrap();
        std::fs::create_dir_all(proj.join("a/z")).unwrap();
        std::fs::write(proj.join("a/x/f"), "x").unwrap();
        std::fs::write(proj.join("a/z/g"), "x").unwrap();
        (d, proj)
    }

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Review R1 (A2 round 5): the walk went back up by `..`, which needs
    /// search permission on the folder just finished, and a failure there
    /// ended the whole walk. An account makes a folder early in name order
    /// with mode 444 (here `a/x`, as a user the kernel holds to it): the
    /// undo named it, and the account kept its entry on everything after it
    /// (`a/z/g`). The undo now names that folder and walks on.
    #[test]
    fn r1_the_undo_walks_on_past_a_folder_it_cannot_search() {
        if !in_child_unprivileged(
            "r1_the_undo_walks_on_past_a_folder_it_cannot_search",
            "DERM_TEST_R1_UNDO_CHILD",
        ) {
            return;
        }
        let (d, proj) = r1_tree("r1undo");
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        assert!(!g.partial, "{:?}", g.notes);
        assert!(names(&list(&proj.join("a/z/g"), ACCESS), ACCT));
        chmod(&proj.join("a/x"), 0o444);
        let u = undo_all(&g.records, &[], me(), &|_| None);
        assert!(
            !names(&list(&proj.join("a/z/g"), ACCESS), ACCT),
            "the account keeps its entry on a/z/g, after the folder: {:?}",
            u.notes
        );
        assert!(u.left > 0, "{:?}", u.notes);
        assert!(
            u.notes
                .iter()
                .any(|n| n.contains("a/x") && n.contains("not walked")),
            "{:?}",
            u.notes
        );
        chmod(&proj.join("a/x"), 0o755);
        let _ = undo(&g.records, &[], me(), &|_| None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review R1: the grant's walk ended at the same folder, so what lay
    /// after it was not given. It now names the folder (a partial grant)
    /// and gives the rest.
    #[test]
    fn r1_the_grant_walks_on_past_a_folder_it_cannot_search() {
        if !in_child_unprivileged(
            "r1_the_grant_walks_on_past_a_folder_it_cannot_search",
            "DERM_TEST_R1_GRANT_CHILD",
        ) {
            return;
        }
        let (d, proj) = r1_tree("r1grant");
        chmod(&proj.join("a/x"), 0o444);
        let g = grant(&proj, me(), &one(), None, &[]).unwrap();
        assert!(
            names(&list(&proj.join("a/z/g"), ACCESS), ACCT),
            "not given past the folder: {:?}",
            g.notes
        );
        assert!(g.partial, "{:?}", g.notes);
        assert!(
            g.notes
                .iter()
                .any(|n| n.contains("a/x") && n.contains("not walked")),
            "{:?}",
            g.notes
        );
        chmod(&proj.join("a/x"), 0o755);
        let _ = undo(&g.records, &[], me(), &|_| None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review R1: a folder searchable when the walk went into it and made
    /// unsearchable while the walk is inside (the account owns it and can
    /// chmod it at any time) no longer ends the walk: the way back up opens
    /// the folder above again from the top by the names walked, each
    /// checked against its key, and the walk goes on.
    #[test]
    fn r1_a_folder_closed_while_walked_does_not_end_the_walk() {
        if !in_child_unprivileged(
            "r1_a_folder_closed_while_walked_does_not_end_the_walk",
            "DERM_TEST_R1_RACE_CHILD",
        ) {
            return;
        }
        let (d, proj) = r1_tree("r1race");
        let top = acl::open_from_root(&proj, |_| Ok(())).unwrap();
        let mut seen = 0;
        let mut missed = Vec::new();
        let mut walked = Vec::new();
        walk(
            &top,
            &mut seen,
            None,
            &mut |h: &Held| {
                if h.path.ends_with("a/x/f") {
                    chmod(&proj.join("a/x"), 0o444);
                }
                walked.push(h.path.clone());
            },
            &mut |e: &Error| missed.push(e.to_string()),
        );
        assert!(
            walked.contains(&proj.join("a/z/g")),
            "{walked:?} {missed:?}"
        );
        assert!(missed.iter().any(|m| m.contains("a/x")), "{missed:?}");
        chmod(&proj.join("a/x"), 0o755);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review R1: when a folder above is closed too, the way back up cannot
    /// open it again from the top; that level's names still to walk are
    /// named as not walked, and the walk goes on from the deepest level it
    /// reached (here `top`), so `b/g` is still walked.
    #[test]
    fn r1_a_level_not_reached_again_is_named_and_the_walk_goes_on() {
        if !in_child_unprivileged(
            "r1_a_level_not_reached_again_is_named_and_the_walk_goes_on",
            "DERM_TEST_R1_REACH_CHILD",
        ) {
            return;
        }
        let d = tmp("r1reach");
        let proj = d.join("home/proj");
        std::fs::create_dir_all(proj.join("a/x/y")).unwrap();
        std::fs::create_dir_all(proj.join("b")).unwrap();
        std::fs::write(proj.join("a/x/y/f"), "x").unwrap();
        std::fs::write(proj.join("a/x/z"), "x").unwrap();
        std::fs::write(proj.join("b/g"), "x").unwrap();
        let top = acl::open_from_root(&proj, |_| Ok(())).unwrap();
        let mut seen = 0;
        let mut missed = Vec::new();
        let mut walked = Vec::new();
        walk(
            &top,
            &mut seen,
            None,
            &mut |h: &Held| {
                if h.path.ends_with("a/x/y/f") {
                    chmod(&proj.join("a/x/y"), 0o444);
                    chmod(&proj.join("a"), 0o444);
                }
                walked.push(h.path.clone());
            },
            &mut |e: &Error| missed.push(e.to_string()),
        );
        assert!(walked.contains(&proj.join("b/g")), "{walked:?} {missed:?}");
        assert!(!walked.contains(&proj.join("a/x/z")), "{walked:?}");
        let x = proj.join("a/x");
        assert!(
            missed.iter().any(|m| m.starts_with(&format!(
                "{}: could not be reached again, so the 1 names left",
                x.display()
            ))),
            "{missed:?}"
        );
        chmod(&proj.join("a"), 0o755);
        chmod(&proj.join("a/x/y"), 0o755);
        let _ = std::fs::remove_dir_all(&d);
    }
}
