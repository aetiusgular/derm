//! The real macOS `derm agents` host (integration B3-R2), on temp folders.

use super::*;
use crate::agents::macos::cli::Host;
use std::os::unix::fs::PermissionsExt;

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn dir() -> Dir {
    let d = std::env::temp_dir().join(format!("derm-machost-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    Dir(d)
}
fn me() -> u32 {
    derm_core::platform::effective_user()
}
fn host(d: &Dir) -> MacHost {
    MacHost {
        registry: d.0.join("agents.json"),
        registry_root: d.0.clone(),
        registry_owner: me(),
        settings: d.0.join("settings.json"),
        lib: d.0.join("lib"),
        lib_root: d.0.clone(),
        lib_owner: me(),
        plans: d.0.join("plans"),
        pins: vec![claude_pin(CLAUDE_BYTES)],
        standins: &[],
    }
}

/// G2a line 4: the stand-in `claude` these tests install, and a pin of it.
const CLAUDE_BYTES: &[u8] = b"#!/bin/sh\n";
fn claude_pin(bin: &[u8]) -> &'static crate::agents::macos::harness_pins::Pin {
    use sha2::{Digest, Sha256};
    let h: String = Sha256::digest(bin)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    Box::leak(Box::new(crate::agents::macos::harness_pins::Pin {
        program: "claude",
        arch: std::env::consts::ARCH,
        url: "https://registry.npmjs.org/x/-/x-1.tgz",
        tgz_bytes: 1,
        tgz_sha256: "00",
        member: "package/claude",
        bin_bytes: bin.len() as u64,
        bin_sha256: Box::leak(h.into_boxed_str()),
        version: "1",
    }))
}

#[test]
fn b3r2_accounts_are_the_macos_registrys_and_none_when_it_is_not_there() {
    let d = dir();
    let mut h = host(&d);
    assert_eq!(h.accounts(), Ok(vec![]));
    std::fs::write(
        &h.registry,
        r#"{"version":1,"group":"derm-agents","gid":601,"accounts":[
        {"name":"derm-max","uid":601,"subscription":"Claude Max","home":"/private/var/lib/derm/agents/max"}]}"#,
    )
    .unwrap();
    std::fs::set_permissions(&h.registry, std::fs::Permissions::from_mode(0o644)).unwrap();
    let a = h.accounts().unwrap();
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].slug, "max");
    assert_eq!(a[0].home, "/private/var/lib/derm/agents/max");
    // A Linux file (no gid) is refused on macOS.
    std::fs::write(
        &h.registry,
        r#"{"version":1,"group":"derm-agents","accounts":[]}"#,
    )
    .unwrap();
    assert!(h.accounts().is_err());
    // Writable by others: refused.
    std::fs::set_permissions(&h.registry, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(h.accounts().is_err());
}

#[test]
fn b3r2_a_harness_is_a_root_copy_under_the_lib_folder_or_the_install_line() {
    let d = dir();
    let h = host(&d);
    std::fs::create_dir_all(d.0.join("lib/bin")).unwrap();
    for f in ["lib", "lib/bin"] {
        std::fs::set_permissions(d.0.join(f), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let p = d.0.join("lib/bin/claude");
    std::fs::write(&p, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(h.harness_path("claude"), Ok(p.display().to_string()));
    let why = h.harness_path("codex").unwrap_err();
    assert!(why.contains("codex") && why.contains("install"), "{why}");
    for bad in ["../claude", "", "a/b", ".claude"] {
        assert!(h.harness_path(bad).is_err(), "{bad}");
    }
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(h.harness_path("claude").is_err());
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o757)).unwrap();
    assert!(h.harness_path("claude").is_err());
}

#[test]
fn b3r2_the_plan_is_a_new_0600_file_of_the_persons_and_is_removed() {
    let d = dir();
    let mut h = host(&d);
    let env = vec![("HTTPS_PROXY".to_string(), "http://127.0.0.1:9".to_string())];
    let p = h.write_plan(&env).unwrap();
    let meta = std::fs::symlink_metadata(&p).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let dmeta = std::fs::symlink_metadata(&h.plans).unwrap();
    assert_eq!(dmeta.permissions().mode() & 0o777, 0o700);
    let text = std::fs::read_to_string(&p).unwrap();
    assert_eq!(
        crate::run::user::macos::launch::decode_plan(&text),
        Ok(env.clone())
    );
    let q = h.write_plan(&env).unwrap();
    assert_ne!(p, q);
    // Only its own files are removed.
    let other = d.0.join("keep");
    std::fs::write(&other, "x").unwrap();
    h.remove_plan(&other.display().to_string());
    assert!(other.exists());
    h.remove_plan(&p);
    assert!(!Path::new(&p).exists());
    // A plans folder others can enter is refused.
    std::fs::set_permissions(&h.plans, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(h.write_plan(&env).is_err());
}

#[test]
fn b3r2_run_passes_no_environment_and_gives_the_exit() {
    let d = dir();
    let mut h = host(&d);
    let argv: Vec<String> = [
        "/bin/sh",
        "-c",
        "[ -z \"$HOME$USER$LOGNAME$CARGO\" ] && exit 7; exit 1",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(h.run(&argv, false), Ok(Some(7)));
    assert!(h.run(&[], false).is_err());
}

#[test]
fn b3r2_install_does_not_run_and_names_the_installer_line() {
    let d = dir();
    let mut h = host(&d);
    let why = h.install("max", "Claude Max").unwrap_err();
    assert!(why.contains("install.sh --account max"), "{why}");
    // B3-R4: with the label.
    assert!(
        why.contains("install.sh --account max --subscription 'Claude Max'"),
        "{why}"
    );
}

/// Fix 1a (review 1 M1): the line `install` names is never relative to the
/// current folder.
#[test]
fn fix1a_the_install_line_names_no_script_relative_to_the_current_folder() {
    let d = dir();
    let mut h = host(&d);
    let why = h.install("work", "Max").unwrap_err();
    assert_eq!(
        crate::agents::macos::install::relative_root_commands(&why),
        Vec::<String>::new(),
        "{why}"
    );
    assert!(
        why.contains("sudo <derm's macOS installer folder>/install.sh --account work"),
        "{why}"
    );
}

// ---- P3A-R2: the installer through root's checked copy ----

/// A program file in `d` (0755).
fn script(d: &Path, name: &str, body: &str) -> PathBuf {
    let p = d.join(name);
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

/// sudo's stand-in: records its words (one line), drops `--`, runs the
/// rest. `before` runs first (a racer, with the words as `$@`).
fn fake_sudo(d: &Path, before: &str) -> PathBuf {
    script(
        d,
        "sudo",
        &format!(
            "printf '%s\\n' \"$*\" >> '{log}'\nprintf '%s' \"$6\" > '{src}'\n{before}\n[ \"$1\" = -- ] && shift\nexec \"$@\"",
            log = d.join("sudo.log").display(),
            src = d.join("src.log").display()
        ),
    )
}

/// An installer stand-in: writes its words, one a line, and the content of
/// the `--derm` it was handed and of `uninstall.sh` beside it, to `got`.
fn stand_in_install(got: &Path) -> String {
    format!(
        r#"#!/bin/sh
here=$(cd "$(dirname "$0")" && pwd -P)
printf '%s\n' "$@" > '{g}'
while [ $# -gt 0 ]; do [ "$1" = --derm ] && derm=$2; shift; done
printf 'derm=%s|undo=%s|here=%s\n' "$(cat "$derm")" "$(cat "$here/uninstall.sh")" "$here" >> '{g}'
exit 5
"#,
        g = got.display()
    )
}

struct Rig {
    d: Dir,
    got: PathBuf,
    root: PathBuf,
    derm: PathBuf,
}

fn rig() -> Rig {
    let d = dir();
    let root = d.0.join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Its real path: on macOS the temp folder is under /var, a link to
    // /private/var, and the installer's `pwd -P` and the copy's folder are
    // compared against it.
    let root = std::fs::canonicalize(&root).unwrap();
    let derm = d.0.join("my-derm");
    std::fs::write(&derm, "the person's derm\n").unwrap();
    Rig {
        got: d.0.join("got"),
        root,
        derm,
        d,
    }
}

fn installer<'a>(r: &Rig, sudo: PathBuf, pkg: &'a [(&'a str, &'a str)]) -> Installer<'a> {
    Installer {
        sudo,
        sh: PathBuf::from("/bin/sh"),
        root_tmp: r.root.clone(),
        path_env: "/usr/bin:/bin".into(),
        check_tools: false,
        package: pkg,
        derm: Ok(r.derm.clone()),
    }
}

fn left_in(p: &Path) -> Vec<String> {
    std::fs::read_dir(p)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

/// P3A-R2: on the person's yes, `install` runs lane B2's installer as root
/// from a root-owned copy of the package and of this derm, each file's
/// sha256 checked there, with `--derm` that checked copy; the copy and the
/// person's folder are gone after; the installer's exit is the answer.
#[test]
fn p4c_install_runs_the_installer_and_this_derm_from_roots_checked_copy() {
    let r = rig();
    let install = stand_in_install(&r.got);
    let pkg = [
        ("install.sh", install.as_str()),
        ("uninstall.sh", "the undo\n"),
    ];
    let i = installer(&r, fake_sudo(&r.d.0, ""), &pkg);
    assert_eq!(run_installer(&i, "work", "Claude Max"), Ok(5));
    let got = std::fs::read_to_string(&r.got).unwrap();
    let mut lines = got.lines();
    assert_eq!(
        lines.by_ref().take(5).collect::<Vec<_>>(),
        [
            "--account",
            "work",
            "--subscription",
            "Claude Max",
            "--derm"
        ]
    );
    let copy = lines.next().unwrap();
    let copy_dir = Path::new(copy).parent().unwrap();
    assert_eq!(copy_dir.parent(), Some(r.root.as_path()), "{copy}");
    assert!(copy_dir
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("derm-agents-install."));
    assert_eq!(
        lines.next().unwrap(),
        format!(
            "derm=the person's derm|undo=the undo|here={}",
            copy_dir.display()
        )
    );
    let log = std::fs::read_to_string(r.d.0.join("sudo.log")).unwrap();
    assert!(log.starts_with("-- /bin/sh -c set -u"), "{log}");
    let sum = |b: &[u8]| crate::agents::sha256_hex(b);
    for (bytes, name) in [
        (b"the person's derm\n".as_slice(), "derm"),
        (b"the undo\n".as_slice(), "uninstall.sh"),
        (install.as_bytes(), "install.sh"),
    ] {
        assert!(log.contains(&format!("{}  {name}", sum(bytes))), "{log}");
    }
    // Root's copy and the person's folder are gone.
    assert_eq!(left_in(&r.root), Vec::<String>::new());
    let person = std::fs::read_to_string(r.d.0.join("src.log")).unwrap();
    assert!(person.contains("derm-agents-"), "{log}");
    assert!(!Path::new(&person).exists(), "{person}");
}

/// A file changed in the person's folder after derm read it, and before
/// root's copy, is not run: neither the installer nor the derm it carries.
#[test]
fn p4c_a_package_or_derm_changed_before_roots_copy_is_not_run() {
    for file in ["install.sh", "derm", "uninstall.sh"] {
        let r = rig();
        let install = stand_in_install(&r.got);
        let pkg = [
            ("install.sh", install.as_str()),
            ("uninstall.sh", "the undo\n"),
        ];
        // `$6` is the person's folder: `-- /bin/sh -c <step> <name> <dir>`.
        let racer = format!("printf 'echo planted\\n' >> \"$6/{file}\"");
        let i = installer(&r, fake_sudo(&r.d.0, &racer), &pkg);
        assert_eq!(run_installer(&i, "work", "Max"), Ok(97), "{file}");
        assert!(!r.got.exists(), "{file}: the installer ran");
        assert_eq!(left_in(&r.root), Vec::<String>::new(), "{file}");
    }
}

/// A list root would not take is refused before any copy runs: a name with
/// a slash or a dot first, a hash that is not 64 of `0-9a-f`.
#[test]
fn p4c_the_root_step_refuses_a_list_it_does_not_take() {
    let r = rig();
    let src = r.d.0.join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("install.sh"), "#!/bin/sh\ntouch planted\n").unwrap();
    let h = crate::agents::sha256_hex(b"#!/bin/sh\ntouch planted\n");
    for sums in [
        format!("{h}  ../install.sh\n"),
        format!("{h}  .install.sh\n"),
        format!("{}  install.sh\n", &h[..63]),
        format!("{}  install.sh\n", h.to_uppercase()),
        format!("{h}  SHA256SUMS\n"),
        // Checked, but no derm in it.
        format!("{h}  install.sh\n"),
    ] {
        let st = std::process::Command::new("/bin/sh")
            .args(["-c", ROOT_STEP, "derm-agents-install"])
            .arg(&src)
            .arg(&r.root)
            .arg(&sums)
            .arg("/bin/sh")
            .status()
            .unwrap();
        assert_eq!(st.code(), Some(96), "{sums}");
        assert_eq!(left_in(&r.root), Vec::<String>::new(), "{sums}");
    }
}

/// What does not hold refuses before sudo, and the refusal names the
/// installer line by derm's placeholder, never a path relative to the
/// current folder (fix 1a): sudo, sh or root's folder not root's alone,
/// no program file for derm, a package derm would not run.
#[test]
fn p4c_install_refuses_before_sudo_and_names_the_absolute_installer_line() {
    let r = rig();
    let pkg = [("install.sh", "#!/bin/sh\nexit 0\n"), ("uninstall.sh", "")];
    let sudo = fake_sudo(&r.d.0, "");
    let cases: Vec<(&str, Installer<'_>)> = vec![
        ("sudo", {
            let mut i = installer(&r, sudo.clone(), &pkg);
            i.check_tools = true;
            i
        }),
        ("program", {
            let mut i = installer(&r, sudo.clone(), &pkg);
            i.derm = Err("this derm's program: gone".into());
            i
        }),
        (
            "package",
            installer(&r, sudo.clone(), &[("x.sh", "#!/bin/sh\n")]),
        ),
        (
            "interpreter",
            installer(&r, sudo.clone(), &[("install.sh", "#!/usr/bin/env perl\n")]),
        ),
        ("root folder", {
            let mut i = installer(&r, sudo.clone(), &pkg);
            i.root_tmp = PathBuf::from("relative");
            i
        }),
    ];
    for (what, i) in cases {
        let mut h = Installing {
            host: host(&r.d),
            installer: i,
            derm: None,
        };
        let why = h.install("work", "Max").unwrap_err();
        assert!(
            why.contains(
                "sudo <derm's macOS installer folder>/install.sh --account work --subscription Max"
            ),
            "{what}: {why}"
        );
        assert_eq!(
            crate::agents::macos::install::relative_root_commands(&why),
            Vec::<String>::new(),
            "{what}: {why}"
        );
        assert!(!r.d.0.join("sudo.log").exists(), "{what}: sudo ran");
    }
}

/// The real installer: sudo and sh by their absolute paths, root's folder
/// `/private/var/lib` (the real path, `/var` being a link), every one
/// checked, derm's fixed `PATH`, lane B2's package with its undo.
#[test]
fn p4c_the_real_installer_is_b2s_package_by_absolute_paths_all_checked() {
    let i = Installer::real();
    assert_eq!(i.sudo, PathBuf::from("/usr/bin/sudo"));
    assert_eq!(i.sh, PathBuf::from("/bin/sh"));
    assert_eq!(i.root_tmp, PathBuf::from("/private/var/lib"));
    assert_eq!(i.path_env, "/usr/bin:/bin");
    assert!(i.check_tools);
    let names: Vec<&str> = i.package.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, ["install.sh", "uninstall.sh"]);
    let (interp, _) = crate::agents::package_check(i.package).unwrap();
    assert_eq!(interp, "/bin/sh");
    // install.sh reads nothing else from its folder.
    let install = i.package[0].1;
    for (at, _) in install.match_indices("$HERE/") {
        assert!(
            install[at..].starts_with("$HERE/uninstall.sh"),
            "{}",
            &install[at..at + 30]
        );
    }
    // Every program the root step runs is named by its absolute path, and
    // the hash tool is macOS's (no sha256sum there).
    assert!(ROOT_STEP.contains("/usr/bin/shasum -a 256"));
    assert!(!ROOT_STEP.contains("sha256sum"));
    for w in ["mktemp", "rm", "cp"] {
        assert!(!ROOT_STEP.contains(&format!(" {w} ")), "{w}");
        assert!(!ROOT_STEP.contains(&format!("({w} ")), "{w}");
    }
}

// ---- fix 3b: review 1 P4C-1 to P4C-4 ----

/// Runs [`ROOT_STEP`] as `/bin/sh` would under sudo: the person's folder
/// `src`, root's folder, the list, `/bin/sh` for the installer.
fn root_step(src: &Path, root: &Path, list: &str) -> std::process::ExitStatus {
    signals_at_default(&mut std::process::Command::new("/bin/sh"))
        .args(["-c", ROOT_STEP, "derm-agents-install"])
        .arg(src)
        .arg(root)
        .arg(list)
        .arg("/bin/sh")
        .args(["--account", "work", "--subscription", "Max"])
        .status()
        .unwrap()
}

/// Fix 4 (review 3 L2): the child starts with INT, TERM and HUP at their
/// defaults, whatever this test process inherited: a shell that starts
/// with a signal ignored cannot trap it (POSIX `trap`: "Signals that were
/// ignored on entry to a non-interactive shell cannot be trapped or
/// reset"), so under `nohup` the HUP case would test nothing.
fn signals_at_default(c: &mut std::process::Command) -> &mut std::process::Command {
    use std::os::unix::process::CommandExt;
    // SAFETY: only signal(2), async-signal-safe (POSIX), between fork and exec.
    unsafe {
        c.pre_exec(|| {
            for s in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                if libc::signal(s, libc::SIG_DFL) == libc::SIG_ERR {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        })
    }
}

/// The person's folder with `install.sh` (the stand-in) and `derm`; the
/// list derm would send for them.
fn person(r: &Rig, install: &str, derm: &[u8]) -> (PathBuf, String) {
    let src = r.d.0.join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("install.sh"), install).unwrap();
    std::fs::write(src.join("derm"), derm).unwrap();
    let list = crate::agents::root_list(&[("install.sh", install.as_bytes()), ("derm", derm)]);
    (src, list)
}

/// P4C-1: root copies only a regular file of the person's folder, never
/// one through a link (which could name a device, a FIFO or a file of
/// root's), even when what the link names holds the listed bytes; and a
/// file that grew past its listed size is not run.
#[test]
fn f3b_root_copies_no_link_or_non_regular_file_and_no_file_past_its_size() {
    for case in ["link", "folder", "grown"] {
        let r = rig();
        let install = stand_in_install(&r.got);
        let (src, list) = person(&r, &install, b"the person's derm\n");
        let derm = src.join("derm");
        match case {
            "link" => {
                let real = r.d.0.join("elsewhere");
                std::fs::write(&real, b"the person's derm\n").unwrap();
                std::fs::remove_file(&derm).unwrap();
                std::os::unix::fs::symlink(&real, &derm).unwrap();
            }
            "folder" => {
                std::fs::remove_file(&derm).unwrap();
                std::fs::create_dir(&derm).unwrap();
            }
            _ => {
                let mut big = b"the person's derm\n".to_vec();
                big.resize(1 << 20, b'x');
                std::fs::write(&derm, big).unwrap();
            }
        }
        let st = root_step(&src, &r.root, &list);
        assert_eq!(st.code(), Some(97), "{case}");
        assert!(!r.got.exists(), "{case}: the installer ran");
        assert_eq!(left_in(&r.root), Vec::<String>::new(), "{case}");
    }
}

/// P4C-1 and P4C-2: root reads at most each file's listed size plus one
/// byte into a file the shell makes (no `cp`, so no link followed without
/// bound and no extended attribute or ACL carried; no `-p`, no `ditto`);
/// the list carries each size; the installer clears any ACL on the root
/// copies it makes before it reads their sha256s (`/usr/bin/install`
/// copies a source's ACL and extended attributes: file_cmds-479
/// `install/xinstall.c:1124`, `:1203`).
#[test]
fn f3b_roots_copy_reads_at_most_each_size_and_carries_no_attributes() {
    assert!(ROOT_STEP.contains(r#"/usr/bin/head -c "$((s + 1))" < "$src/$n" > "$d/$n""#));
    assert!(ROOT_STEP.contains(r#"[ -f "$src/$n" ] && [ ! -L "$src/$n" ]"#));
    for w in ["/bin/cp", "cp ", " -p", "ditto", "-R"] {
        assert!(!ROOT_STEP.contains(w), "{w}");
    }
    let list = crate::agents::root_list(&[("install.sh", b"abc"), ("derm", b"")]);
    assert_eq!(
        list,
        format!(
            "{}  install.sh  3\n{}  derm  0\n",
            crate::agents::sha256_hex(b"abc"),
            crate::agents::sha256_hex(b"")
        )
    );
    let install = PACKAGE[0].1;
    let clear = install
        .find(r#"run /bin/chmod -N "$ROOT_DERM" "$ROOT_HELPER" "$ROOT_UNDO""#)
        .expect("install.sh clears the root copies' ACLs");
    assert!(clear > install.find(r#""$SRC/uninstall.sh" "$ROOT_UNDO""#).unwrap());
    assert!(clear < install.find("/usr/bin/shasum -a 256").unwrap());
}

/// P4C-3: a signal (Ctrl-C at the installer's own question, a hang-up, a
/// kill) still removes root's copy: the installer stand-in signals the
/// root step and then itself, as a terminal's Ctrl-C reaches both.
#[test]
fn f3b_a_signal_to_the_root_step_leaves_no_root_copy() {
    for (sig, n) in [("INT", 2), ("TERM", 15), ("HUP", 1)] {
        let r = rig();
        let install = format!("#!/bin/sh\nkill -s {sig} $PPID\nkill -s {sig} $$\nexit 0\n");
        let (src, list) = person(&r, &install, b"derm\n");
        let st = root_step(&src, &r.root, &list);
        assert_eq!(st.code(), Some(128 + n), "{sig}: {st:?}");
        assert_eq!(left_in(&r.root), Vec::<String>::new(), "{sig}");
    }
}

/// Fix 4 (review 3 I2): the traps are set before `mktemp` makes root's
/// folder, so no signal between the two leaves it; `out` removes nothing
/// while `d` is still empty.
#[test]
fn f4_the_root_steps_traps_come_before_its_folder() {
    let mk = ROOT_STEP.find("/usr/bin/mktemp").unwrap();
    assert!(ROOT_STEP.find("d=''\n").unwrap() < ROOT_STEP.find("out()").unwrap());
    for t in [
        "trap 'out 130' INT",
        "trap 'out 143' TERM",
        "trap 'out 129' HUP",
    ] {
        assert!(ROOT_STEP.find(t).unwrap() < mk, "{t}");
    }
    assert!(ROOT_STEP.contains(r#"out() { [ -z "$d" ] || /bin/rm -rf -- "$d"; exit "$1"; }"#));
}

/// P4C-4: this derm's file is read and hashed before the person's yes
/// (`prepare_install`, which `add` calls before it asks), and root gets
/// those bytes: a file swapped at that path while the question waits is
/// not what root installs.
#[test]
fn f3b_root_gets_the_derm_read_before_the_yes_not_the_file_after() {
    let r = rig();
    let install = stand_in_install(&r.got);
    let pkg = [
        ("install.sh", install.as_str()),
        ("uninstall.sh", "the undo\n"),
    ];
    let mut h = Installing {
        host: host(&r.d),
        installer: installer(&r, fake_sudo(&r.d.0, ""), &pkg),
        derm: None,
    };
    let shown = h.prepare_install().unwrap().expect("a line to show");
    assert!(
        shown.contains(&crate::agents::sha256_hex(b"the person's derm\n")),
        "{shown}"
    );
    assert!(shown.contains(&r.derm.display().to_string()), "{shown}");
    std::fs::write(&r.derm, "a swapped derm\n").unwrap();
    assert_eq!(h.install("work", "Max"), Ok(5));
    let got = std::fs::read_to_string(&r.got).unwrap();
    assert!(got.contains("derm=the person's derm|"), "{got}");
    // What does not hold is said before the yes too.
    let mut bad = Installing {
        host: host(&r.d),
        installer: {
            let mut i = installer(&r, fake_sudo(&r.d.0, ""), &pkg);
            i.derm = Err("this derm's program: gone".into());
            i
        },
        derm: None,
    };
    let why = bad.prepare_install().unwrap_err();
    assert!(why.contains("gone"), "{why}");
}

/// G2a line 4 (note section 5): `derm agents login`'s side refuses before
/// sudo a copy whose bytes are not the pin, and a harness with no pin.
#[test]
fn g2a4_a_harness_that_is_not_its_pin_is_refused_before_sudo() {
    let d = dir();
    let h = host(&d);
    std::fs::create_dir_all(d.0.join("lib/bin")).unwrap();
    for f in ["lib", "lib/bin"] {
        std::fs::set_permissions(d.0.join(f), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let p = d.0.join("lib/bin/claude");
    std::fs::write(&p, "#!/bin/sh\necho other\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    let why = h.harness_path("claude").unwrap_err();
    assert!(why.contains("pinned") && why.contains("install"), "{why}");
    let c = d.0.join("lib/bin/codex");
    std::fs::write(&c, CLAUDE_BYTES).unwrap();
    std::fs::set_permissions(&c, std::fs::Permissions::from_mode(0o755)).unwrap();
    let why = h.harness_path("codex").unwrap_err();
    assert!(why.contains("no pinned copy of codex"), "{why}");
}
