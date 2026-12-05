//! The grant `derm project add` makes for each agent account, and its undo
//! in `derm project remove` (plan step A4; Tony's calls C-1 (a) and C-2 (N),
//! `plans/parallel_build_accounts.md` 8.11; note CG section 5;
//! `contracts/projects.md` section 1.6).
//!
//! For each account: `--x` on each folder above the project that the
//! account cannot search yet (the person's folders only); `rwx` and a
//! default `rwx` on the project, with the person's own default entry so the
//! person keeps write on what agents make; and, at the first grant, `rwX` on
//! what the project already holds that the person owns (a physical walk, no
//! link followed, links and other owners' files listed). Every entry derm
//! adds is recorded in the registry by number, and the undo takes back
//! exactly those, keeping the person's own entries, and drops a list that
//! was not there before.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::acl::{self, Entry, Error, Held, ACCESS, DEFAULT, USER};

/// A walk of the project stops after this many entries; what was not
/// reached is named.
const WALK_CAP: usize = 200_000;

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
    /// Whether the path had an access or default list before derm's grant.
    #[serde(rename = "hadAcl")]
    pub had_acl: bool,
    /// The entries derm added, by number: `user:<uid>:rwx`,
    /// `default:user:<uid>:rwx`.
    pub entries: Vec<String>,
    /// The entries are on what the project held below `path` at the grant
    /// (and on what inherited them since), not on `path` itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tree: bool,
    /// For a tree record: the paths below that had a list of their own
    /// before the grant (their lists are kept, only derm's entries go).
    #[serde(
        default,
        rename = "listedBefore",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub listed_before: Vec<String>,
}

impl Record {
    fn drops(&self) -> Vec<(bool, Entry)> {
        self.entries
            .iter()
            .filter_map(|e| acl::parse_entry(e))
            .collect()
    }
}

/// The result of a grant: the records to keep, and lines for the person.
#[derive(Debug, Default)]
pub struct Granted {
    pub records: Vec<Record>,
    pub notes: Vec<String>,
}

/// The accounts' group's number (`derm-agents`), when it exists.
pub fn group_id() -> Option<u32> {
    let name = std::ffi::CString::new(crate::agents::registry::GROUP).ok()?;
    // SAFETY: getgrnam returns a pointer into static storage or null; it is
    // read at once on this thread.
    let g = unsafe { libc::getgrnam(name.as_ptr()) };
    if g.is_null() {
        return None;
    }
    // SAFETY: non-null, as checked.
    Some(unsafe { (*g).gr_gid })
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

/// Whether another project's record already names `entry` on `path`.
fn claimed(others: &[Record], path: &str, default: bool, e: &Entry) -> bool {
    others
        .iter()
        .filter(|r| !r.tree && r.path == path)
        .any(|r| {
            r.drops()
                .iter()
                .any(|(d, x)| *d == default && x.tag == e.tag && x.id == e.id)
        })
}

/// Grants `accounts` the project at `project` (a real path) for the person
/// `me`. `others` are the records the other registered projects hold, so a
/// traverse entry two projects share is recorded by both. Refuses, writing
/// nothing, when a folder above is not the person's and closed to an
/// account, or the filesystem keeps no lists.
pub fn grant(
    project: &Path,
    me: u32,
    accounts: &[Grantee],
    agents_gid: Option<u32>,
    others: &[Record],
) -> Result<Granted, String> {
    let mut out = Granted::default();
    if accounts.is_empty() {
        return Ok(out);
    }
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
    let mut plan_above: Vec<(&Held, Vec<Entry>, bool)> = Vec::new();
    for h in above {
        // A folder above on a filesystem with no lists is read by mode.
        let list: Option<Vec<Entry>> = h.get(ACCESS).unwrap_or_default();
        let mut add = Vec::new();
        for a in accounts {
            if acl::may_search(&h.st, list.as_deref(), a.uid, &gids) {
                // Already open to it; record a share of derm's own entry.
                let e = Entry {
                    tag: USER,
                    perm: 1,
                    id: a.uid,
                };
                let path = h.path.to_string_lossy();
                if claimed(others, &path, false, &e) {
                    add.push(e);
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
            add.push(Entry {
                tag: USER,
                perm: 1,
                id: a.uid,
            });
        }
        if !add.is_empty() {
            // A list another project's grant made is not the person's own:
            // its first record's "had a list before" carries over.
            let path = h.path.to_string_lossy();
            let first = others
                .iter()
                .find(|r| !r.tree && r.path == path)
                .map(|r| r.had_acl);
            plan_above.push((h, add, first.unwrap_or(list.is_some())));
        }
    }

    // 2. The project itself first: a filesystem with no lists refuses here,
    //    before any folder above is changed.
    let top_path = top.path.to_string_lossy().into_owned();
    let access = top.get(ACCESS).map_err(|e| match e {
        Error::NoLists(w) => no_lists(project, &w),
        e => e.to_string(),
    })?;
    let default = top.get(DEFAULT).map_err(|e| e.to_string())?;
    // A list an earlier grant of derm's made is not the person's own.
    let had = others
        .iter()
        .find(|r| !r.tree && r.path == top_path)
        .map_or(access.is_some() || default.is_some(), |r| r.had_acl);
    let mut acc_add = Vec::new();
    let mut def_add = Vec::new();
    let has = |l: &Option<Vec<Entry>>, id: u32| {
        l.as_ref()
            .is_some_and(|l| l.iter().any(|e| e.tag == USER && e.id == id))
    };
    for a in accounts {
        if !has(&access, a.uid) {
            acc_add.push(Entry {
                tag: USER,
                perm: 7,
                id: a.uid,
            });
        }
        if !has(&default, a.uid) {
            def_add.push(Entry {
                tag: USER,
                perm: 7,
                id: a.uid,
            });
        }
    }
    if !has(&default, me) {
        def_add.push(Entry {
            tag: USER,
            perm: 7,
            id: me,
        });
    }
    let base = acl::from_mode(top.st.st_mode);
    if !acc_add.is_empty() {
        let l = acl::with(access.clone().unwrap_or_else(|| base.clone()), &acc_add);
        top.set(ACCESS, Some(&l)).map_err(|e| match e {
            Error::NoLists(w) => no_lists(project, &w),
            e => e.to_string(),
        })?;
    }
    if !def_add.is_empty() {
        let l = acl::with(default.clone().unwrap_or_else(|| base.clone()), &def_add);
        top.set(DEFAULT, Some(&l)).map_err(|e| e.to_string())?;
    }
    let mut entries: Vec<String> = acc_add.iter().map(|e| acl::entry_text(false, e)).collect();
    entries.extend(def_add.iter().map(|e| acl::entry_text(true, e)));
    if !entries.is_empty() {
        out.records.push(Record {
            path: top_path.clone(),
            had_acl: had,
            entries,
            tree: false,
            listed_before: vec![],
        });
    }

    // 3. The folders above.
    for (h, add, had) in plan_above {
        let path = h.path.to_string_lossy().into_owned();
        let current = h.get(ACCESS).ok().flatten();
        let fresh: Vec<Entry> = add
            .iter()
            .copied()
            .filter(|e| {
                !current
                    .as_ref()
                    .is_some_and(|l| l.iter().any(|x| x.tag == USER && x.id == e.id))
            })
            .collect();
        if !fresh.is_empty() {
            let l = acl::with(
                current
                    .clone()
                    .unwrap_or_else(|| acl::from_mode(h.st.st_mode)),
                &fresh,
            );
            if let Err(e) = h.set(ACCESS, Some(&l)) {
                out.notes.push(format!(
                    "{}: not changed ({e}); an account may not reach the project through it",
                    h.path.display()
                ));
                continue;
            }
        }
        out.records.push(Record {
            path,
            had_acl: had,
            entries: add.iter().map(|e| acl::entry_text(false, e)).collect(),
            tree: false,
            listed_before: vec![],
        });
    }

    // 4. What the project holds now, the person's files only.
    let mut tree_entries: Vec<String> = accounts
        .iter()
        .flat_map(|a| {
            [
                acl::entry_text(
                    false,
                    &Entry {
                        tag: USER,
                        perm: 7,
                        id: a.uid,
                    },
                ),
                acl::entry_text(
                    true,
                    &Entry {
                        tag: USER,
                        perm: 7,
                        id: a.uid,
                    },
                ),
            ]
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
    let mut seen = 0usize;
    walk(top, &mut seen, &mut |h: &Held| {
        if h.is_link() {
            out.notes.push(format!(
                "skipped a link (not followed): {}",
                h.path.display()
            ));
            return;
        }
        // A file with a second name may be one of the person's files
        // elsewhere, linked in by an agent where the kernel allows it
        // (fs.protected_hardlinks off): never widened through the project.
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
        let dir = acl::is_dir(&h.st);
        let access = h.get(ACCESS).ok().flatten();
        let default = if dir {
            h.get(DEFAULT).ok().flatten()
        } else {
            None
        };
        if access.is_some() || default.is_some() {
            listed_before.push(h.path.to_string_lossy().into_owned());
        }
        let perm = acl::rw_cap_x(&h.st);
        let acc: Vec<Entry> = accounts
            .iter()
            .filter(|a| !has(&access, a.uid))
            .map(|a| Entry {
                tag: USER,
                perm,
                id: a.uid,
            })
            .collect();
        let base = acl::from_mode(h.st.st_mode);
        if !acc.is_empty() {
            let l = acl::with(access.clone().unwrap_or_else(|| base.clone()), &acc);
            if let Err(e) = h.set(ACCESS, Some(&l)) {
                out.notes.push(format!("not changed: {e}"));
                return;
            }
        }
        if dir {
            let mut d: Vec<Entry> = accounts
                .iter()
                .filter(|a| !has(&default, a.uid))
                .map(|a| Entry {
                    tag: USER,
                    perm: 7,
                    id: a.uid,
                })
                .collect();
            if !has(&default, me) {
                d.push(Entry {
                    tag: USER,
                    perm: 7,
                    id: me,
                });
            }
            if !d.is_empty() {
                let l = acl::with(default.unwrap_or(base), &d);
                if let Err(e) = h.set(DEFAULT, Some(&l)) {
                    out.notes.push(format!("not changed: {e}"));
                }
            }
        }
    });
    if seen > WALK_CAP {
        out.notes.push(format!(
            "{}: more than {WALK_CAP} entries; what lies past them was not given to the accounts",
            project.display()
        ));
    }
    tree_entries.sort();
    tree_entries.dedup();
    out.records.push(Record {
        path: top_path,
        had_acl: false,
        entries: tree_entries,
        tree: true,
        listed_before,
    });
    Ok(out)
}

/// Every entry below `dir`, depth first, no link followed (a link is passed
/// to `each` and not entered), up to [`WALK_CAP`].
fn walk(dir: &Held, seen: &mut usize, each: &mut dyn FnMut(&Held)) {
    let Ok(mut names) = dir.names() else {
        return;
    };
    names.sort();
    for n in names {
        *seen += 1;
        if *seen > WALK_CAP {
            return;
        }
        let Ok(child) = dir.child(&n) else {
            continue;
        };
        each(&child);
        if acl::is_dir(&child.st) && !child.is_link() {
            walk(&child, seen, each);
        }
    }
}

/// Takes back what `records` added, keeping every entry another project's
/// record still names (`others`). Returns lines for the person: what could
/// not be taken back, and the line that does it. `names` maps an account's
/// uid to `derm-<slug>`, for the line run as the account.
pub fn undo(
    records: &[Record],
    others: &[Record],
    me: u32,
    names: &dyn Fn(u32) -> Option<String>,
) -> Vec<String> {
    let mut notes = Vec::new();
    // A project granted at two times (a second account, `derm agents add`)
    // holds two tree records for one path: taken back as one, with the
    // paths listed before every grant (the intersection) kept.
    let mut merged: Vec<Record> = Vec::new();
    for r in records {
        match merged
            .iter_mut()
            .find(|m| m.tree && r.tree && m.path == r.path)
        {
            Some(m) => {
                m.entries.extend(r.entries.iter().cloned());
                m.listed_before.retain(|p| r.listed_before.contains(p));
            }
            None => merged.push(r.clone()),
        }
    }
    for r in &merged {
        let drops: Vec<(bool, Entry)> = r
            .drops()
            .into_iter()
            .filter(|(d, e)| r.tree || !claimed(others, &r.path, *d, e))
            .collect();
        if drops.is_empty() {
            continue;
        }
        let held = match acl::open_from_root(Path::new(&r.path), |_| Ok(())) {
            Ok(h) => h,
            Err(e) => {
                notes.push(format!("not taken back: {e}"));
                continue;
            }
        };
        if r.tree {
            let ids: BTreeSet<u32> = drops.iter().map(|(_, e)| e.id).collect();
            let keep: BTreeSet<&str> = r.listed_before.iter().map(String::as_str).collect();
            let mut seen = 0usize;
            walk(&held, &mut seen, &mut |h: &Held| {
                if h.is_link() {
                    return;
                }
                let had = keep.contains(h.path.to_string_lossy().as_ref());
                if let Err(e) = take_back(h, &ids, had) {
                    notes.push(refused_line(h, &e, &ids, me, names));
                }
            });
        } else {
            let ids: BTreeSet<u32> = drops.iter().map(|(_, e)| e.id).collect();
            let only_access = drops.iter().all(|(d, _)| !d);
            let res = if only_access {
                take_back_access(&held, &ids, r.had_acl)
            } else {
                take_back(&held, &ids, r.had_acl)
            };
            if let Err(e) = res {
                notes.push(refused_line(&held, &e, &ids, me, names));
            }
        }
    }
    notes
}

fn refused_line(
    h: &Held,
    e: &Error,
    ids: &BTreeSet<u32>,
    me: u32,
    names: &dyn Fn(u32) -> Option<String>,
) -> String {
    // A default entry only on a folder: setfacl refuses `d:` on a file.
    let dir = acl::is_dir(&h.st);
    let list: Vec<String> = ids
        .iter()
        .flat_map(|i| {
            let mut v = vec![format!("u:{i}")];
            if dir {
                v.push(format!("d:u:{i}"));
            }
            v
        })
        .collect();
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
                list.join(",")
            )
        }
        e => format!(
            "{path}: not taken back ({e}); with root: sudo setfacl -x {} {quoted}",
            list.join(",")
        ),
    }
}

/// Removes the named user entries `ids` from the access list (and the
/// default list of a folder); a list that was not there before and has only
/// the base and a mask left is dropped.
fn take_back(h: &Held, ids: &BTreeSet<u32>, had: bool) -> Result<(), Error> {
    take_back_access(h, ids, had)?;
    if acl::is_dir(&h.st) {
        if let Some(d) = h.get(DEFAULT)? {
            if d.iter().any(|e| e.tag == USER && ids.contains(&e.id)) {
                let drop: Vec<Entry> = ids
                    .iter()
                    .map(|i| Entry {
                        tag: USER,
                        perm: 0,
                        id: *i,
                    })
                    .collect();
                let left = acl::without(d, &drop);
                if !had && acl::only_base(&left) {
                    h.set(DEFAULT, None)?;
                } else {
                    h.set(DEFAULT, Some(&left))?;
                }
            }
        }
    }
    Ok(())
}

fn take_back_access(h: &Held, ids: &BTreeSet<u32>, had: bool) -> Result<(), Error> {
    let Some(a) = h.get(ACCESS)? else {
        return Ok(());
    };
    if !a.iter().any(|e| e.tag == USER && ids.contains(&e.id)) {
        return Ok(());
    }
    let drop: Vec<Entry> = ids
        .iter()
        .map(|i| Entry {
            tag: USER,
            perm: 0,
            id: *i,
        })
        .collect();
    let left = acl::without(a, &drop);
    if !had && acl::only_base(&left) {
        // The base entries alone: the kernel keeps them as the mode and
        // drops the attribute (`posix_acl_update_mode`).
        let base: Vec<Entry> = left.into_iter().filter(|e| e.tag != acl::MASK).collect();
        h.set(ACCESS, Some(&base))
    } else {
        h.set(ACCESS, Some(&left))
    }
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
}
