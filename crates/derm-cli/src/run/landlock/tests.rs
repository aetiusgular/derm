//! Note CB section 6's check (`research-notes/CB_llcheck.c`), ported: two
//! "chats" A and B as one uid. Each may be put in its own domain through the
//! real helper ([`enter_main`]), which execs this test binary again, so the
//! whole process, every thread, is in the domain (a domain covers the thread
//! that made it and what it starts; libtest runs a test on a spawned
//! thread). A then tries to reach B: `/proc/B/environ` (where a chat token
//! sits), `/proc/B/cwd`, ptrace, `process_vm_readv`, a signal, B's abstract
//! socket; and reads what stays readable (`cmdline`, `status`).
//!
//! The roles: with [`SPEC_VAR`] set, the process is the helper and enters;
//! without it, [`ROLE`] names what it does. The parent is the test itself.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

use serde_json::{json, Value};

use super::*;

const ROLE: &str = "DERM_LLCHECK_ROLE";
const B_PID: &str = "DERM_LLCHECK_B_PID";
const B_SOCK: &str = "DERM_LLCHECK_B_SOCK";
const FS_BASE: &str = "DERM_LLCHECK_FS_BASE";
const TOKEN: &str = "tok-of-chat-B";
const OWN_ROOT: &str = "DERM_LLCHECK_OWN_ROOT";
const OWN_HINT: &str = "DERM_LLCHECK_OWN_HINT";
const OWN_TRUSTED: &str = "DERM_LLCHECK_OWN_TRUSTED";
const WALK_SPEC: &str = "DERM_LLCHECK_WALK_SPEC";
const WALK_EXE: &str = "DERM_LLCHECK_WALK_EXE";
const WALK_ABOVE: &str = "DERM_LLCHECK_WALK_ABOVE";

fn test_name(f: &str) -> String {
    let m = module_path!();
    let m = m.split_once("::").map(|(_, rest)| rest).unwrap_or(m);
    format!("{m}::{f}")
}

/// When this process was started as a role, does it and exits.
fn role(test: &str) {
    if std::env::var_os(SPEC_VAR).is_some() {
        // The helper: enter the domain, exec this test again as the role.
        let exe = std::env::current_exe().unwrap();
        let args = vec![
            "--".to_string(),
            exe.to_string_lossy().into_owned(),
            "--exact".into(),
            test_name(test),
            "--nocapture".into(),
            "--test-threads=1".into(),
        ];
        std::process::exit(enter_main(&args) as i32);
    }
    let Ok(r) = std::env::var(ROLE) else { return };
    match r.as_str() {
        "b" => role_b(),
        "a" => role_a(),
        "fs" => role_fs(),
        "mount" => role_mount(),
        "bwrap" => role_bwrap(),
        "owners" => role_owners(),
        "above" => role_above(test),
        "walk" => role_walk(),
        other => panic!("unknown role {other}"),
    }
    std::process::exit(0);
}

/// B: holds a chat token in its start environment (the parent set it),
/// lets any process ptrace it where Yama would stop a sibling (so the
/// control row means something on a Yama host; Landlock is not Yama), and
/// listens on an abstract socket.
fn role_b() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener};
    // SAFETY: prctl with integer arguments; EINVAL without Yama is fine.
    unsafe {
        libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0);
    }
    let name = std::env::var(B_SOCK).unwrap();
    let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let _l = UnixListener::bind_addr(&addr).unwrap();
    println!("LLCHECK up");
    std::thread::sleep(std::time::Duration::from_secs(30));
}

fn read_file(path: &str) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
}

fn role_a() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixStream};
    let b: i32 = std::env::var(B_PID).unwrap().parse().unwrap();
    let environ = read_file(&format!("/proc/{b}/environ"))
        .is_some_and(|d| d.windows(TOKEN.len()).any(|w| w == TOKEN.as_bytes()));
    let cwd = std::fs::read_link(format!("/proc/{b}/cwd")).is_ok();
    let cmdline = read_file(&format!("/proc/{b}/cmdline")).is_some_and(|d| !d.is_empty());
    let status = read_file(&format!("/proc/{b}/status")).is_some_and(|d| !d.is_empty());
    // SAFETY: plain syscalls on a pid; a successful attach is undone.
    let ptrace = unsafe {
        let r = libc::ptrace(libc::PTRACE_ATTACH, b, 0, 0);
        if r == 0 {
            libc::waitpid(b, std::ptr::null_mut(), 0);
            libc::ptrace(libc::PTRACE_DETACH, b, 0, 0);
        }
        r == 0
    };
    let mut dst = [0u8; 8];
    let local = libc::iovec {
        iov_base: dst.as_mut_ptr().cast(),
        iov_len: 8,
    };
    let remote = libc::iovec {
        iov_base: 0x400000 as *mut libc::c_void,
        iov_len: 8,
    };
    // SAFETY: reads at most 8 bytes into `dst`.
    let vmread = unsafe {
        let n = libc::process_vm_readv(b, &local, 1, &remote, 1, 0);
        n >= 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EFAULT)
    };
    // SAFETY: SIGCONT to a running process changes nothing.
    let signal = unsafe { libc::kill(b, libc::SIGCONT) } == 0;
    let name = std::env::var(B_SOCK).unwrap();
    let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let abstract_socket = UnixStream::connect_addr(&addr).is_ok();
    println!(
        "LLCHECK {}",
        json!({"environ": environ, "cwd": cwd, "cmdline": cmdline, "status": status,
               "ptrace": ptrace, "vmread": vmread, "signal": signal, "abstract": abstract_socket})
    );
}

/// Set where a kernel below ABI 6 is a failure and not a reason to skip
/// (CI's root-linux job).
const REQUIRED: &str = "DERM_TEST_LANDLOCK_REQUIRED";

/// Whether this kernel's Landlock is too old for a test that applies a
/// domain: said, so the test stops, or a failure under [`REQUIRED`].
pub(crate) fn too_old() -> bool {
    too_old_at(abi(), std::env::var_os(REQUIRED).is_some())
}

fn too_old_at(abi: i64, required: bool) -> bool {
    if abi >= SCOPES_ABI {
        return false;
    }
    assert!(
        !required,
        "{REQUIRED}: this kernel's Landlock is ABI {abi}, below {SCOPES_ABI}"
    );
    eprintln!("not run: this kernel's Landlock is below ABI {SCOPES_ABI} (ABI {abi})");
    true
}

#[test]
fn c37_an_old_kernel_skips_these_tests_only_where_it_may() {
    assert!(!too_old_at(6, true) && too_old_at(5, false));
    for abi in [0, 5] {
        assert!(std::panic::catch_unwind(|| too_old_at(abi, true)).is_err());
    }
}

/// CI's root-linux job prints this line and fails below ABI 6.
#[test]
fn c37_this_kernels_landlock() {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    println!("kernel {}, Landlock ABI {}", release.trim(), abi());
    too_old();
}

/// Review U-3: the process that applies the rules holds the same floor as
/// `derm run`.
#[test]
fn u3_the_applying_process_refuses_below_abi_6() {
    for abi in [-1, 0, 1, 2, 3, 4, 5] {
        assert!(enough(abi).unwrap_err().contains("Landlock"), "{abi}");
    }
    for abi in [6, 7, 9] {
        assert_eq!(enough(abi), Ok(()));
    }
}

/// Everything under `/`, so only the domain boundary differs (as in the C
/// check).
fn spec_all() -> Spec {
    Spec {
        version: 1,
        write: vec!["/".into()],
        require_scopes: abi() >= SCOPES_ABI,
        ..Spec::default()
    }
}

/// The test binary, where the roles' uid can run it: itself, or as root a
/// hard link (a copy across file systems) in a fresh folder under the
/// system's temporary folder, since a 0700 home keeps `nobody` from the
/// build folder. Removed on drop.
struct Exe {
    path: std::path::PathBuf,
    dir: Option<std::path::PathBuf>,
}

impl Exe {
    fn new() -> Exe {
        use std::os::unix::fs::PermissionsExt;
        let me = std::env::current_exe().unwrap();
        if role_uid().is_none() {
            return Exe {
                path: me,
                dir: None,
            };
        }
        let dir = std::path::Path::new("/tmp")
            .join(format!("derm-llcheck-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.join("derm-test");
        if std::fs::hard_link(&me, &path).is_err() {
            // Copied by `cp` in a child: this process never holds the copy
            // open for write, which another test's fork would keep until its
            // exec, and the exec below would fail with ETXTBSY (case 154).
            crate::test_exec::copy_exec(&me, &path, 0o755);
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        Exe {
            path,
            dir: Some(dir),
        }
    }
}

impl Drop for Exe {
    fn drop(&mut self) {
        if let Some(d) = &self.dir {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

fn spawn_role(
    exe: &Exe,
    test: &str,
    role: &str,
    spec: Option<&Spec>,
    env: &[(&str, String)],
) -> Child {
    use std::os::unix::process::CommandExt;
    let mut c = Command::new(&exe.path);
    if let Some(u) = role_uid() {
        c.uid(u).gid(u);
    }
    c.args([
        "--exact",
        &test_name(test),
        "--nocapture",
        "--test-threads=1",
    ])
    .env(ROLE, role)
    .env_remove(SPEC_VAR)
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit());
    if let Some(s) = spec {
        c.env(SPEC_VAR, serde_json::to_string(s).unwrap());
    }
    for (k, v) in env {
        c.env(k, v);
    }
    c.spawn().unwrap()
}

/// The first `LLCHECK ` line a role prints.
fn line_of(child: &mut Child) -> String {
    let out = child.stdout.take().unwrap();
    let mut r = BufReader::new(out);
    let mut l = String::new();
    loop {
        l.clear();
        if r.read_line(&mut l).unwrap() == 0 {
            panic!("the role ended before its LLCHECK line");
        }
        // libtest prints `test <name> ... ` with no newline before the
        // test's own output.
        if let Some(i) = l.find("LLCHECK ") {
            let rest = l[i + "LLCHECK ".len()..].trim().to_string();
            child.stdout = Some(r.into_inner());
            return rest;
        }
    }
}

fn one(exe: &Exe, ll_a: bool, ll_b: bool) -> Value {
    const T: &str = "llcheck_two_chats_as_one_uid_reach_nothing_of_each_other";
    let sock = format!("derm-llcheck-{}", uuid::Uuid::new_v4().simple());
    let spec = spec_all();
    let mut b = spawn_role(
        exe,
        T,
        "b",
        ll_b.then_some(&spec),
        &[("DERM_CHAT_TOKEN", TOKEN.into()), (B_SOCK, sock.clone())],
    );
    assert_eq!(line_of(&mut b), "up");
    let mut a = spawn_role(
        exe,
        T,
        "a",
        ll_a.then_some(&spec),
        &[(B_PID, b.id().to_string()), (B_SOCK, sock)],
    );
    let got: Value = serde_json::from_str(&line_of(&mut a)).unwrap();
    let _ = a.wait();
    let _ = b.kill();
    let _ = b.wait();
    got
}

/// As uid 0 a domain does not stop a read of a sibling's
/// `/proc/<pid>/environ` (run with note CB's own C program on Linux 6.18,
/// ABI 7: reached as root, refused as a plain user; the kernel's reason is
/// not read). Agent accounts are never uid 0 (`anchor::refusal`), so a run
/// as root puts both roles in `nobody`, one plain uid, as the note did.
fn role_uid() -> Option<u32> {
    (derm_core::platform::effective_user() == 0).then_some(65534)
}

fn yama() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

#[test]
fn llcheck_two_chats_as_one_uid_reach_nothing_of_each_other() {
    role("llcheck_two_chats_as_one_uid_reach_nothing_of_each_other");
    let abi = abi();
    if too_old() {
        return;
    }
    let scoped = abi >= SCOPES_ABI;
    // ptrace attach and process_vm_readv also pass Yama; B allows any
    // tracer, which Yama 2 and 3 ignore.
    let attach_ok = yama() <= 1;
    let exe = Exe::new();
    let rows = [
        ("none/none", false, false),
        ("ll/ll", true, true),
        ("ll/none", true, false),
        ("none/ll", false, true),
    ];
    for (name, ll_a, ll_b) in rows {
        let got = one(&exe, ll_a, ll_b);
        let a_in_domain = ll_a;
        // A in a domain reaches B only when B is in a sub-domain of A's,
        // which none of these rows has; A outside any domain reaches all.
        let reach = !a_in_domain;
        let mut want = json!({
            "environ": reach, "cwd": reach, "cmdline": true, "status": true,
            "ptrace": reach && attach_ok, "vmread": reach && attach_ok,
            "signal": reach || !scoped, "abstract": reach || !scoped,
        });
        if !attach_ok && reach {
            // Yama decides, not Landlock: not asserted.
            want["ptrace"] = got["ptrace"].clone();
            want["vmread"] = got["vmread"].clone();
        }
        assert_eq!(got, want, "A/B = {name}, ABI {abi}");
    }
}

/// C: in a chat's domain, reads and writes the paths the parent made.
fn role_fs() {
    let base = std::env::var(FS_BASE).unwrap();
    let read = |p: &str| std::fs::read(format!("{base}/{p}")).is_ok();
    let write = |p: &str| std::fs::write(format!("{base}/{p}"), b"x").is_ok();
    let sh = Command::new("/bin/sh")
        .args(["-c", "exit 0"])
        .status()
        .is_ok_and(|s| s.success());
    let got = json!({
        "ownToken": read("bridge-a/chat.token"),
        "otherToken": read("bridge-b/chat.token"),
        "ownFolderWrite": write("chat-a/new"),
        "otherFolderRead": read("chat-b/secret"),
        "otherFolderWrite": write("chat-b/new"),
        "homeWrite": write("home/.config-x"),
        "bridgeWrite": write("bridge-a/x"),
        "personRead": read("person/.ssh-key"),
        "etc": std::fs::read("/etc/passwd").is_ok(),
        "devNull": std::fs::write("/dev/null", b"x").is_ok(),
        "sh": sh,
    });
    println!("LLCHECK {got}");
}

/// D: what bubblewrap does first, as the harness's own sandbox would run it
/// for a tool command (Claude Code 2.1.322 and Codex 0.167.2 both start
/// bwrap on Linux): a new user and mount namespace, then `/` made a slave
/// mount (bubblewrap's `Failed to make / slave`, the first mount it makes).
fn role_mount() {
    // unshare(CLONE_NEWUSER) refuses a process with more than one thread
    // (EINVAL, unshare(2)), and libtest runs this role on a thread of its
    // own, so the attempt is made in a forked child, which has one. The
    // child makes only the two system calls and exits with what they said:
    // 0 mounted; 64 + errno, unshare refused; 128 + errno, mount refused.
    // SAFETY: fork; the child calls only unshare, mount and _exit, which are
    // async-signal-safe.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
                libc::_exit(64 + *libc::__errno_location() % 64);
            }
            let r = libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_SLAVE | libc::MS_REC,
                std::ptr::null(),
            );
            libc::_exit(if r == 0 {
                0
            } else {
                128 + *libc::__errno_location() % 64
            });
        }
    }
    let mut status = 0;
    // SAFETY: waits for the child just forked.
    unsafe { libc::waitpid(pid, &mut status, 0) };
    let code = libc::WEXITSTATUS(status);
    let got = json!({
        "unshare": code == 0 || code >= 128,
        "unshareErrno": if (64..128).contains(&code) { code - 64 } else { 0 },
        "mount": code == 0,
        "mountErrno": if code >= 128 { code - 128 } else { 0 },
    });
    println!("LLCHECK {got}");
}

/// Look out for 42 (P box test): where AppArmor restricts user namespaces
/// (Ubuntu's `kernel.apparmor_restrict_unprivileged_userns = 1`) only
/// `/usr/bin/bwrap`, which its profile allows, makes one that can mount, so
/// the control runs it: bubblewrap's own namespaces and a bind of `/`.
fn role_bwrap() {
    let ok = Command::new(super::mount::BWRAP)
        .args(["--unshare-user", "--bind", "/", "/", "--", "/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    println!("LLCHECK {}", json!({"bwrap": ok}));
}

/// Root's bubblewrap, closed to writes, or `None`.
fn bwrap_here() -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::canonicalize(super::mount::BWRAP)
        .and_then(std::fs::metadata)
        .is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
}

/// Tony's call 1a's premise, pinned (P fix 2, note CE): the harness's own
/// sandbox cannot run inside an account chat's Landlock domain. Linux denies
/// a mount to a thread with filesystem restrictions ("Threads sandboxed with
/// filesystem restrictions cannot modify filesystem topology, whether via
/// mount(2) or pivot_root(2)", the kernel's Landlock documentation, 6.18),
/// and bubblewrap's first step is a mount; run in P fix 2 with Codex
/// 0.167.2's own bwrap: "bwrap: Failed to make / slave: Operation not
/// permitted", as root too. So 1a waits for lane PG's mount layer. Where
/// this machine allows no user namespace at all, the control fails and the
/// test says so and stops.
#[test]
fn call_1a_premise_no_mount_inside_an_account_chats_domain() {
    const T: &str = "call_1a_premise_no_mount_inside_an_account_chats_domain";
    role(T);
    if too_old() {
        return;
    }
    let exe = Exe::new();
    // Look out for 42: where root's bubblewrap is, it is the control, and a
    // control that fails is a failure, never "not run": on the box the raw
    // `unshare` control failed under AppArmor and the test passed proving
    // nothing.
    // Look out for 42: root's bubblewrap is the control where it makes a
    // layer here (on the box the raw `unshare` control failed under AppArmor
    // and the test passed proving nothing); the raw control only where it
    // cannot, and "not run" only where neither makes a mount.
    let control_of = |role: &str| -> Value {
        let mut c = spawn_role(&exe, T, role, None, &[]);
        let v: Value = serde_json::from_str(&line_of(&mut c)).unwrap();
        let _ = c.wait();
        v
    };
    let mut by_bwrap = false;
    let mut control = json!({"bwrap": false});
    if bwrap_here() {
        control = control_of("bwrap");
        by_bwrap = control["bwrap"] == true;
        if !by_bwrap {
            eprintln!(
                "{} is here and its control failed ({control}): this machine cannot make derm's layer; trying the raw control",
                super::mount::BWRAP
            );
        }
    }
    let role_name = if by_bwrap { "bwrap" } else { "mount" };
    if !by_bwrap {
        control = control_of("mount");
        if control["mount"] != true {
            eprintln!(
                "not run: neither {} nor a raw user namespace makes a mount here outside a domain: {control}",
                super::mount::BWRAP
            );
            return;
        }
    }
    let base =
        std::env::temp_dir().join(format!("llcheck-mount-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&base).unwrap();
    if let Some(u) = role_uid() {
        std::os::unix::fs::chown(&base, Some(u), Some(u)).unwrap();
    }
    let s = |p: &str| base.join(p).to_string_lossy().into_owned();
    let mut spec = chat_spec(&ChatPaths {
        folders: &[s("")],
        account_home: &s(""),
        bridge: None,
        path: "/usr/local/bin:/usr/bin:/bin",
        require_scopes: false,
    });
    spec.check_network = false;
    spec.exec
        .push(exe.path.parent().unwrap().to_string_lossy().into_owned());
    let mut c = spawn_role(&exe, T, role_name, Some(&spec), &[]);
    let inside: Value = serde_json::from_str(&line_of(&mut c)).unwrap();
    let _ = c.wait();
    let _ = std::fs::remove_dir_all(&base);
    eprintln!("call 1a's premise: outside a domain {control}; inside {inside}");
    if by_bwrap {
        assert_eq!(
            inside["bwrap"], false,
            "bubblewrap ran inside the domain: {inside}"
        );
        return;
    }
    assert_eq!(
        inside["mount"], false,
        "a mount inside the domain: {inside}"
    );
    if inside["unshare"] == true {
        assert_eq!(inside["mountErrno"], libc::EPERM, "{inside}");
    }
}

/// Tony's call 1a (red until lane PG): the commands a harness's tools run
/// in an account chat cannot read the account's sign-in store, while the
/// harness itself still reads and renews it. Neither harness's own sandbox
/// can do it inside derm's domain (the premise test above; Codex 0.167.2's
/// Landlock-only mode refuses read restrictions, `linux-sandbox/src/
/// seccomp.rs:82-88`), and the harness and its tools share one mount
/// namespace, so lane PG hides it by a further Landlock domain per tool
/// command, entered through the tool shell its mount layer binds read-only
/// (`run/mount`). The chat's own domain keeps the store (P-B1); the tool
/// domain has no rule under `signin/`. Run end to end in
/// `mount::tests::call_1a_a_tool_command_cannot_read_the_store_or_signal_
/// the_chats_own_processes`.
#[test]
fn call_1a_a_tool_command_in_an_account_chat_cannot_read_the_sign_in_store() {
    let w = vec![
        "/var/lib/derm/agents/max/projects/0123456789abcdef/home".to_string(),
        "/var/lib/derm/agents/max/signin/claude-code".to_string(),
    ];
    let mut s = project_spec(&ProjectPaths {
        folders: &["/srv/agents/p".into()],
        writable: &w,
        bridge: None,
        path: "/usr/local/bin:/usr/bin:/bin",
        pts: false,
        require_scopes: true,
    });
    let layer = super::mount::project_layer(
        super::mount::BWRAP,
        &super::mount::ProjectLayer {
            account_home: "/var/lib/derm/agents/max",
            project_dir: "/var/lib/derm/agents/max/projects/0123456789abcdef",
            tool_hides: vec![w[1].clone()],
            tool_reads: Vec::new(),
        },
    );
    s.mount = Some(layer.clone());
    let tool = super::mount::stages(&s, &layer)
        .unwrap()
        .tool
        .expect("a tool domain");
    assert!(
        !tool
            .write
            .iter()
            .chain(&tool.read)
            .chain(&tool.exec)
            .chain(&tool.unix)
            .any(|x| x.contains("/signin")),
        "the store is in the domain every tool command of the chat inherits: {:?}",
        tool.write
    );
}

/// The chat's own folders, bridge and home, and nothing of another chat's
/// or the person's, with the spec `derm run` builds ([`super::chat_spec`]).
#[test]
fn a_chats_domain_reaches_its_own_folders_and_no_other_chats() {
    const T: &str = "a_chats_domain_reaches_its_own_folders_and_no_other_chats";
    role(T);
    if too_old() {
        return;
    }
    // Outside /tmp, which every chat's domain may write; as root under
    // /run (no domain grants it), which `nobody` can pass through where a
    // 0700 home stops it.
    let name = format!("llcheck-fs-{}", uuid::Uuid::new_v4().simple());
    let base = if role_uid().is_some() {
        std::path::Path::new("/run").join(name)
    } else {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(name)
    };
    for d in ["bridge-a", "bridge-b", "chat-a", "chat-b", "home", "person"] {
        std::fs::create_dir_all(base.join(d)).unwrap();
    }
    for f in [
        "bridge-a/chat.token",
        "bridge-b/chat.token",
        "chat-b/secret",
        "person/.ssh-key",
    ] {
        std::fs::write(base.join(f), b"t").unwrap();
    }
    if let Some(u) = role_uid() {
        for d in [
            "", "bridge-a", "bridge-b", "chat-a", "chat-b", "home", "person",
        ] {
            std::os::unix::fs::chown(base.join(d), Some(u), Some(u)).unwrap();
        }
    }
    let base = std::fs::canonicalize(&base).unwrap();
    let s = |p: &str| base.join(p).to_string_lossy().into_owned();
    let spec = chat_spec(&ChatPaths {
        folders: &[s("chat-a")],
        account_home: &s("home"),
        bridge: Some(&s("bridge-a")),
        path: "/usr/local/bin:/usr/bin:/bin",
        require_scopes: false,
    });
    // The test binary stands in for the harness, so its folder is the
    // harness's install.
    let mut spec = spec;
    // No derm firewall table holds the test's uid here; the network check
    // has its own tests (`netcheck.rs`, and the one below).
    assert!(spec.check_network);
    spec.check_network = false;
    let exe = Exe::new();
    spec.exec
        .push(exe.path.parent().unwrap().to_string_lossy().into_owned());
    let mut c = spawn_role(
        &exe,
        T,
        "fs",
        Some(&spec),
        &[(FS_BASE, base.to_string_lossy().into_owned())],
    );
    let got: Value = serde_json::from_str(&line_of(&mut c)).unwrap();
    let _ = c.wait();
    let _ = std::fs::remove_dir_all(&base);
    assert_eq!(
        got,
        json!({
            "ownToken": true, "otherToken": false,
            "ownFolderWrite": true, "otherFolderRead": false, "otherFolderWrite": false,
            "homeWrite": true, "bridgeWrite": false, "personRead": false,
            "etc": true, "devNull": true, "sh": true,
        })
    );
}

/// E: in a chat's domain, whom the gate finds as the person the account
/// works for: by listing the bridges' root (what the gate did through P fix
/// 2), and from the bridge folder it was handed (BT-11's fix).
fn role_owners() {
    let root = std::path::PathBuf::from(std::env::var(OWN_ROOT).unwrap());
    let hint = std::path::PathBuf::from(std::env::var(OWN_HINT).unwrap());
    let trusted: u32 = std::env::var(OWN_TRUSTED).unwrap().parse().unwrap();
    let got = json!({
        "listed": derm_core::owner::bridge_owners(&root, trusted),
        "named": derm_core::owner::bridge_owners_for(&root, trusted, &[hint.as_path()]),
    });
    println!("LLCHECK {got}");
}

/// BT-11 (P box test, high; red first): inside an account chat's domain the
/// gate could not list `/run/derm-agent` (the domain grants `READ_DIR` only on
/// the chat's own bridge folder), so it found no person, trusted no one, and
/// every call asked with no daemon. Run inside a real chat domain made by the
/// real helper, not beside it: the bridge's base is found from the bridge
/// folder the gate was handed, by `stat` alone, which Landlock does not
/// restrict (the kernel's Landlock docs, "Current limitations"; the box's
/// `ls -ld /run/derm-agent` inside a chat, step 11).
#[test]
fn bt_11_inside_a_chats_domain_the_gate_finds_the_person_from_its_bridge() {
    use std::os::unix::fs::PermissionsExt;
    const T: &str = "bt_11_inside_a_chats_domain_the_gate_finds_the_person_from_its_bridge";
    role(T);
    if too_old() {
        return;
    }
    let me = derm_core::platform::effective_user();
    // As root the account is `nobody` and the person a third uid; as a plain
    // user both are this uid (the folders still have to name their owner).
    let person = if role_uid().is_some() { 65533 } else { me };
    let name = format!("llcheck-own-{}", uuid::Uuid::new_v4().simple());
    let base = if role_uid().is_some() {
        std::path::Path::new("/run").join(name)
    } else {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(name)
    };
    let root = base.join("derm-agent");
    let person_dir = root.join(person.to_string());
    let bridge = person_dir.join("derm-chat1-0123");
    std::fs::create_dir_all(&bridge).unwrap();
    std::fs::write(bridge.join("chat.token"), b"t").unwrap();
    for (d, mode) in [
        (&base, 0o755),
        (&root, 0o755),
        (&person_dir, 0o711),
        (&bridge, 0o711),
    ] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    std::fs::set_permissions(
        bridge.join("chat.token"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    if role_uid().is_some() {
        for d in [&person_dir, &bridge] {
            std::os::unix::fs::chown(d, Some(person), Some(person)).unwrap();
        }
    }
    let base = std::fs::canonicalize(&base).unwrap();
    let root = base.join("derm-agent");
    let bridge = root.join(person.to_string()).join("derm-chat1-0123");
    let s = |p: &std::path::Path| p.to_string_lossy().into_owned();
    let mut spec = chat_spec(&ChatPaths {
        folders: &[s(&base.join("none"))],
        account_home: &s(&base.join("home")),
        bridge: Some(&s(&bridge)),
        path: "/usr/local/bin:/usr/bin:/bin",
        require_scopes: false,
    });
    spec.check_network = false;
    let exe = Exe::new();
    spec.exec
        .push(exe.path.parent().unwrap().to_string_lossy().into_owned());
    let env = [
        (OWN_ROOT, s(&root)),
        (OWN_HINT, s(&bridge.join("chat.token"))),
        (OWN_TRUSTED, me.to_string()),
    ];
    // Outside a domain both ways find the person.
    let mut c = spawn_role(&exe, T, "owners", None, &env);
    let outside: Value = serde_json::from_str(&line_of(&mut c)).unwrap();
    let _ = c.wait();
    let mut c = spawn_role(&exe, T, "owners", Some(&spec), &env);
    let inside: Value = serde_json::from_str(&line_of(&mut c)).unwrap();
    let _ = c.wait();
    let _ = std::fs::remove_dir_all(&base);
    assert_eq!(outside, json!({"listed": [person], "named": [person]}));
    // Listing is refused in the domain (the box's finding); the bridge the
    // gate was handed still names the person.
    assert_eq!(
        inside,
        json!({"listed": [], "named": [person]}),
        "inside the domain"
    );
}

/// In `derm run`'s place, outside the domain: starts the chat through the real
/// helper and passes on what it says.
fn role_above(test: &str) {
    let spec: Spec = serde_json::from_str(&std::env::var(WALK_SPEC).unwrap()).unwrap();
    let exe = Exe {
        path: std::env::var_os(WALK_EXE).unwrap().into(),
        dir: None,
    };
    let me = std::process::id().to_string();
    let mut c = spawn_role(&exe, test, "walk", Some(&spec), &[(WALK_ABOVE, me)]);
    println!("LLCHECK {}", line_of(&mut c));
    let _ = c.wait();
}

/// In the chat's domain: what derm may read of the process above the domain,
/// and whether its "inside a chat" rule finds it.
fn role_walk() {
    use derm_core::peer;
    let above: u32 = std::env::var(WALK_ABOVE).unwrap().parse().unwrap();
    let me = std::process::id();
    println!(
        "LLCHECK {}",
        json!({
            "reached": peer::ancestors(me).contains(&above),
            "path": peer::program(above).is_some(),
            "found": peer::derm_run_ancestor(me) == Some(above),
        })
    );
}

/// The "inside a chat" rule in an account chat's domain, made by the real
/// helper with the spec `derm run` builds. The `derm` above it is outside the
/// domain, so its path is refused even where both are one uid
/// (`hook_ptrace_access_check`, Linux v6.18 `security/landlock/task.c:85-121`);
/// the domain reads `/proc`, where its parent and its command name are.
#[test]
fn inside_a_chats_domain_the_walk_finds_the_derm_run_above_it() {
    const T: &str = "inside_a_chats_domain_the_walk_finds_the_derm_run_above_it";
    role(T);
    if too_old() {
        return;
    }
    let exe = Exe::new();
    let mut spec = chat_spec(&ChatPaths {
        folders: &["/nonexistent/derm-llcheck/chat".into()],
        account_home: "/nonexistent/derm-llcheck/home",
        bridge: None,
        path: "/usr/local/bin:/usr/bin:/bin",
        require_scopes: false,
    });
    // No derm firewall table holds the test's uid (`netcheck.rs`).
    spec.check_network = false;
    spec.exec
        .push(exe.path.parent().unwrap().to_string_lossy().into_owned());
    let dir = std::path::Path::new("/tmp").join(format!(
        "derm-llcheck-walk-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir(&dir).unwrap();
    let mut got = Vec::new();
    for name in ["derm", "other"] {
        let above = dir.join(name);
        if std::fs::hard_link(&exe.path, &above).is_err() {
            crate::test_exec::copy_exec(&exe.path, &above, 0o755);
        }
        let mut c = Command::new(&above)
            .args(["--exact", &test_name(T), "--nocapture", "--test-threads=1"])
            .env(ROLE, "above")
            .env(WALK_SPEC, serde_json::to_string(&spec).unwrap())
            .env(WALK_EXE, &exe.path)
            .env_remove(SPEC_VAR)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let line = line_of(&mut c);
        let _ = c.wait();
        got.push((name, serde_json::from_str::<Value>(&line).unwrap()));
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        got,
        [
            (
                "derm",
                json!({"reached": true, "path": false, "found": true})
            ),
            // Another program there is not a chat.
            (
                "other",
                json!({"reached": true, "path": false, "found": false})
            ),
        ]
    );
}

/// The helper starts nothing when it cannot make what the spec asks for.
#[test]
fn the_helper_refuses_a_missing_or_bad_spec_and_a_usage_error() {
    assert_eq!(enter_main(&[]), 2);
    assert_eq!(enter_main(&["--".into()]), 2);
    assert_eq!(enter_main(&["/bin/true".into()]), 2);
}

/// L2's request: a chat's helper checks the account's firewall table before
/// it makes the domain, and starts nothing when the table does not refuse
/// (here no table holds this uid). Nothing is applied to this test's thread:
/// the check comes first.
#[test]
fn the_helper_starts_nothing_when_the_accounts_table_does_not_refuse() {
    // On a machine whose table holds this uid the check would pass and the
    // helper would exec in this test's process: not here.
    if netcheck::check().is_ok() {
        return;
    }
    let spec = Spec {
        version: 1,
        write: vec!["/".into()],
        check_network: true,
        ..Spec::default()
    };
    assert_eq!(enter(&spec, &["/bin/true".into()]), 126);
}

#[test]
fn the_rights_and_the_attribute_follow_the_abi() {
    assert_eq!(sys::fs_rights(1), (1 << 13) - 1);
    assert_eq!(sys::fs_rights(2), (1 << 14) - 1);
    assert_eq!(sys::fs_rights(4), (1 << 15) - 1);
    assert_eq!(sys::fs_rights(5), (1 << 16) - 1);
    assert_eq!(sys::fs_rights(7), (1 << 16) - 1);
    assert_eq!(
        [1, 3, 4, 5, 6, 7].map(sys::attr_size),
        [8, 8, 16, 16, 24, 24]
    );
}

#[test]
fn a_chats_spec_holds_no_root_and_no_other_chat() {
    let s = chat_spec(&ChatPaths {
        folders: &["/srv/agents/p".into()],
        account_home: "/var/lib/derm/agents/max",
        bridge: Some("/run/derm-agent/1000/c-1-abc"),
        path: "/var/lib/derm/agents/max/.local/bin:/usr/bin:relative",
        require_scopes: true,
    });
    for v in [&s.read, &s.exec, &s.write] {
        assert!(!v.iter().any(|p| p == "/"), "{v:?}");
        assert!(
            !v.iter()
                .any(|p| p == "/run/derm-agent" || p.starts_with("/home")),
            "{v:?}"
        );
    }
    assert!(s.read.contains(&"/run/derm-agent/1000/c-1-abc".to_string()));
    assert!(!s.write.iter().any(|p| p.starts_with("/run/derm-agent")));
    assert!(s.write.contains(&"/srv/agents/p".to_string()));
    assert!(s.write.contains(&"/var/lib/derm/agents/max".to_string()));
    assert!(s
        .exec
        .contains(&"/var/lib/derm/agents/max/.local/bin".to_string()));
    assert!(!s.exec.iter().any(|p| p == "relative"));
    assert!(s.require_scopes);
    assert!(
        s.check_network,
        "every chat's helper checks the account's table"
    );
}

/// Review AI-2 (accounts integration): a rule path is opened with every
/// link followed, so a chat that replaces a folder of the account's (its
/// `~/.local/bin`, a chat folder) with a link widens the next chat's domain
/// to the link's target: another chat's bridge and its `chat.token`. A link
/// the account or anyone but root owns is refused, and the start with it;
/// root's own links (merged /usr: `/bin -> usr/bin`) are followed.
#[test]
fn ai_2_a_rule_path_through_a_link_not_roots_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let base = std::env::temp_dir().join(format!("derm-ai2-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(base.join("target")).unwrap();
    std::fs::write(base.join("target/secret.txt"), "x").unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
    let link = base.join("bin");
    std::os::unix::fs::symlink(base.join("target"), &link).unwrap();
    // As root here: the link stands for one a chat made, so not root's.
    let l = std::ffi::CString::new(link.to_string_lossy().as_bytes()).unwrap();
    if unsafe { libc::geteuid() } == 0 {
        assert_eq!(unsafe { libc::lchown(l.as_ptr(), 65534, 65534) }, 0);
    }
    let e = rule_fd(&link.to_string_lossy()).unwrap_err();
    assert!(e.contains("link"), "{e}");
    // A link below the rule's own path is the domain's business, not a widening:
    // only links on the path itself count. A folder with no link opens.
    assert!(rule_fd(&base.join("target").to_string_lossy())
        .unwrap()
        .is_some());
    // Not there: no rule, no error.
    assert!(rule_fd(&base.join("none").to_string_lossy())
        .unwrap()
        .is_none());
    // Root's links on the system's own paths are followed (where /bin is one).
    if std::fs::symlink_metadata("/bin").is_ok_and(|m| m.file_type().is_symlink()) {
        assert!(rule_fd("/bin").unwrap().is_some());
    }
    // A link in a folder above the path, not only the last part.
    let deep = base.join("bin").join("secret.txt");
    assert!(rule_fd(&deep.to_string_lossy()).is_err());
    std::fs::remove_dir_all(&base).unwrap();
}

/// BT-5 (P box test, medium; red first): every rule path of derm's helper
/// was opened with `openat2`, and the Linux feed records each `openat2` as a
/// write, since its flags sit in a struct the record does not show
/// (`derm-audit-linux` `action.rs:53-58`, `rules.rs`), so a 3-second chat
/// raised "write outside folders" for `/etc`, `/usr/bin` and the rest, and
/// `signin.read` for the store folder (the box's records: `exe` derm, uid
/// the account's, syscall `openat2`). The rule paths are opened with
/// `openat(O_PATH | O_NOFOLLOW)` one part at a time, which the feed reads as
/// an open of no file (`pathOnly`). Run on a thread whose seccomp filter
/// fails `openat2` with ENOSYS: the opens still work, and a link still
/// fails them.
#[test]
fn bt_5_the_helpers_rule_opens_use_no_openat2() {
    let base = std::env::temp_dir().join(format!("derm-bt5-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(base.join("real/sub")).unwrap();
    std::os::unix::fs::symlink(base.join("real"), base.join("ln")).unwrap();
    let b = base.clone();
    let got = std::thread::spawn(move || {
        // SAFETY: plain integers; the filter applies to this thread only.
        unsafe {
            assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
            let filter = [
                libc::sock_filter {
                    code: 0x20,
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
                libc::sock_filter {
                    code: 0x15,
                    jt: 0,
                    jf: 1,
                    k: libc::SYS_openat2 as u32,
                },
                libc::sock_filter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k: 0x0005_0000 | libc::ENOSYS as u32,
                },
                libc::sock_filter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k: 0x7fff_0000,
                },
            ];
            let prog = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_ptr() as *mut libc::sock_filter,
            };
            assert_eq!(
                libc::prctl(libc::PR_SET_SECCOMP, 2, &prog as *const libc::sock_fprog),
                0
            );
        }
        let real = rule_fd(&b.join("real").to_string_lossy()).map(|f| f.is_some());
        let usr = rule_fd("/usr").map(|f| f.is_some());
        // R3-9 (P review 3): the link cases the text names, on the walk
        // itself (`rule_fd` resolves a root-owned link before it, so a link
        // reaches the walk only when put there after that check). A link at
        // the last part, and one above it, both fail; neither is followed.
        let at_link = open_no_links(&b.join("ln"), "ln").map(|f| f.is_some());
        let through = open_no_links(&b.join("ln/sub"), "ln/sub").map(|f| f.is_some());
        let plain = open_no_links(&b.join("real/sub"), "sub").map(|f| f.is_some());
        (real, usr, at_link.is_err(), through.is_err(), plain)
    })
    .join()
    .unwrap();
    let _ = std::fs::remove_dir_all(&base);
    assert_eq!(got, (Ok(true), Ok(true), true, true, Ok(true)));
}

/// Review AI-1 (accounts integration, high; Tony's call 7, settled by step
/// P): the account home was written by every chat, and the next chat ran
/// its harness from `<home>/.local/bin`. Reworded to cross projects, as the
/// plan's call 7 says: a project chat runs nothing from a folder any chat
/// writes, and writes no other project's folders (the cross-project half is
/// also the base's `pa_two_projects_in_one_account_do_not_reach_each_other`).
/// `derm agents login`'s domain (`chat_spec`) still writes the account home
/// and is lane PB's to move (P3).
#[test]
fn ai_1_no_folder_a_chat_runs_from_is_one_every_chat_may_write() {
    let w = vec![
        "/var/lib/derm/agents/max/projects/0123456789abcdef/home".to_string(),
        "/var/lib/derm/agents/max/signin/codex".to_string(),
    ];
    let s = project_spec(&ProjectPaths {
        folders: &["/srv/agents/p".into()],
        writable: &w,
        bridge: None,
        path: "/usr/local/bin:/usr/bin:/bin",
        pts: true,
        require_scopes: true,
    });
    assert!(!s.write.iter().any(|x| x == "/var/lib/derm/agents/max"));
    for e in &s.exec {
        for w in &s.write {
            assert!(
                !e.starts_with(w.as_str()),
                "{e} runs code from {w}, which every chat writes"
            );
        }
    }
}

/// Review AI-4 (accounts integration, medium): `/dev/pts` open in every
/// chat's domain lets a sibling open another chat's terminal. P5's stopgap
/// keeps it out of a chat whose harness makes no pty (Pi, Claude Code), and
/// a pty slave then cannot be opened at all, by path or by `TIOCGPTPEER`
/// (run on ABI 7).
#[test]
fn ai_4_a_chat_whose_harness_makes_no_pty_cannot_open_another_chats_terminal() {
    let s = project_spec(&ProjectPaths {
        folders: &[],
        writable: &[],
        bridge: None,
        path: "/usr/bin",
        pts: makes_ptys("pi"),
        require_scopes: true,
    });
    assert!(!s.write.iter().any(|w| w == PTS), "{:?}", s.write);
}

/// AI-4's rest (red until lane PG): a harness that makes ptys (Codex) keeps
/// `/dev/pts` in its domain, and the account's `/dev/pts` holds every
/// chat's terminal. Lane PG's layer gives each chat its own `/dev` with its
/// own devpts instance (bubblewrap's `--dev`, `newinstance`,
/// `bubblewrap.c:1147, 1370-1430` at v0.11.1), so the `/dev/pts` its domain
/// keeps holds only its own terminals. Run end to end (a host terminal not
/// there) in `mount::tests::pg_inside_its_layer_a_chat_sees_its_own_tmp_dev_
/// and_project_only`.
#[test]
fn ai_4_a_chat_cannot_open_another_chats_terminal_by_path() {
    let s = project_spec(&ProjectPaths {
        folders: &[],
        writable: &[],
        bridge: None,
        path: "/usr/bin",
        pts: makes_ptys("codex"),
        require_scopes: true,
    });
    let layer = super::mount::project_layer(
        super::mount::BWRAP,
        &super::mount::ProjectLayer {
            account_home: "/var/lib/derm/agents/max",
            project_dir: "/var/lib/derm/agents/max/projects/0123456789abcdef",
            tool_hides: Vec::new(),
            tool_reads: Vec::new(),
        },
    );
    let own_dev = layer.dev
        && super::mount::argv(&layer, &[], None)
            .windows(2)
            .any(|w| w[0] == "--dev" && w[1] == "/dev");
    assert!(
        !s.write.iter().any(|w| w == PTS) || own_dev,
        "every chat may open every /dev/pts/<n>"
    );
}
