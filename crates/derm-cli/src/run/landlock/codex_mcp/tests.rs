//! F-1 (PG-F2, wave A3): the routes from Codex 0.167.2's real listing, the
//! value read back through Codex's own `-c` rule, and the listing's child
//! with no TCP. The runs through the real helper and layer are in
//! `run/mount/tests.rs` (`f1_*`).

use super::*;

/// Recorded from the real `codex mcp list --json` (Codex 0.167.2), byte for
/// byte; where and how: `contracts/fixtures/project/README.md`.
const LISTED: &str =
    include_str!("../../../../../../contracts/fixtures/project/codex-0.167.2-mcp-list.json");
/// The same run under the Landlock TCP deny the helper uses.
const LISTED_NO_TCP: &str =
    include_str!("../../../../../../contracts/fixtures/project/codex-0.167.2-mcp-list.no-tcp.json");

const PREFIX: &str = "/var/lib/derm/agents/max/projects/.derm-tool/prefix";

/// Codex 0.167.2's reading of one `-c` argument, copied from its source
/// (rules 9.12): the key and value split on the first `=` and trimmed
/// (`CliConfigOverrides::parse_overrides`, `utils/cli/src/config_override.rs:
/// 51-82`), the value read as `_x_ = <value>` (`parse_toml_value`, `:96-100`)
/// and, when that fails, kept as a string with its quotes stripped (`:69-78`),
/// the key split on every `.` (`apply_toml_override`, `config/src/
/// overrides.rs:18-22`). The bool says whether the TOML read succeeded.
fn codex_reads(pair: &str) -> (Vec<String>, toml::Value, bool) {
    let mut parts = pair.splitn(2, '=');
    let key = parts.next().unwrap().trim();
    let raw = parts.next().expect("a '=' in the pair").trim();
    let parsed = toml::from_str::<toml::Table>(&format!("_x_ = {raw}"))
        .ok()
        .and_then(|t| t.get("_x_").cloned());
    let ok = parsed.is_some();
    let value = parsed.unwrap_or_else(|| {
        toml::Value::String(raw.trim_matches(|c| c == '"' || c == '\'').to_string())
    });
    (key.split('.').map(str::to_string).collect(), value, ok)
}

/// The prefix's one string, as `bash -c` reads it: the words it runs.
fn words_bash_runs(line: &str) -> Vec<String> {
    let body = line.strip_prefix("exec ").unwrap();
    let out = std::process::Command::new("/bin/bash")
        .args([
            "-c",
            &format!("set -- {body}; printf '%s\\0' \"$@\""),
            "bash",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let mut words: Vec<String> = out
        .stdout
        .split(|b| *b == 0)
        .map(|w| String::from_utf8(w.to_vec()).unwrap())
        .collect();
    // The last NUL ends the last word.
    words.pop();
    words
}

/// F-1 step 5, from the real listing (C1-3: recorded, not handwritten):
/// every stdio server Codex lists, the project's own `projsrv` and the
/// disabled `off` among them, gets the prefix as its command and one string
/// as its args; the HTTP server `loc` starts no process and gets nothing.
/// The listing under the TCP deny gives the same routes (only `auth_status`
/// differs, which derm does not read).
#[test]
fn pg_f2_each_stdio_server_in_codexs_real_listing_runs_through_the_prefix() {
    let r = routes(LISTED, PREFIX, &["derm_project".to_string()]).unwrap();
    assert_eq!(r.routed, ["off", "projsrv", "st"]);
    assert!(r.left.is_empty(), "{:?}", r.left);
    assert!(r.stopped.is_empty(), "{:?}", r.stopped);
    assert_eq!(r.pairs.len(), 12);
    let line = "exec 'cat' '/etc/hostname'";
    for (i, name) in r.routed.iter().enumerate() {
        let at = i * 4;
        assert_eq!(r.pairs[at], "-c");
        assert_eq!(
            r.pairs[at + 1],
            format!("mcp_servers.{name}.command=\"{PREFIX}\"")
        );
        assert_eq!(r.pairs[at + 2], "-c");
        assert_eq!(
            r.pairs[at + 3],
            format!("mcp_servers.{name}.args=[\"{line}\"]")
        );
    }
    assert!(!r.pairs.iter().any(|p| p.contains("mcp_servers.loc.")));
    assert_eq!(
        routes(LISTED_NO_TCP, PREFIX, &["derm_project".to_string()]).unwrap(),
        r
    );
    // derm's own server, pinned on the line by derm, is left as pinned.
    let own = routes(LISTED, PREFIX, &["st".to_string()]).unwrap();
    assert_eq!(own.routed, ["off", "projsrv"]);
    assert!(own.left.is_empty());
}

/// Condition C1-2: each value goes through Codex's own `-c` rule to the
/// same thing: the command to the prefix as a string, the args to an array
/// of one string, which bash then splits back into the server's own words,
/// whatever they hold. The key splits into exactly three parts.
#[test]
fn pg_f2_the_args_value_round_trips_through_codexs_override_rule() {
    let nasty = [
        "plain",
        "it's",
        "say \"hi\"",
        "back\\slash",
        "two\nlines",
        "tab\there",
        "$HOME and `id` and $(id)",
        "a=b",
        "#hash",
        "]",
        "émoji ✓",
        "",
    ];
    let args: Vec<String> = nasty.iter().map(|s| s.to_string()).collect();
    let listed = serde_json::json!([{
        "name": "srv",
        "enabled": true,
        "transport": {"type": "stdio", "command": "/opt/my server/bin's", "args": args, "env": null, "env_vars": [], "cwd": null},
    }])
    .to_string();
    let prefix = "/acct/projects/.derm-tool/prefix";
    let r = routes(&listed, prefix, &[]).unwrap();
    assert_eq!(r.routed, ["srv"]);
    let (key, value, ok) = codex_reads(&r.pairs[1]);
    assert!(ok, "{}", r.pairs[1]);
    assert_eq!(key, ["mcp_servers", "srv", "command"]);
    assert_eq!(value, toml::Value::String(prefix.into()));
    let (key, value, ok) = codex_reads(&r.pairs[3]);
    assert!(ok, "Codex would keep {} as a string", r.pairs[3]);
    assert_eq!(key, ["mcp_servers", "srv", "args"]);
    let toml::Value::Array(a) = value else {
        panic!("not an array: {value:?}");
    };
    assert_eq!(a.len(), 1);
    let line = a[0].as_str().unwrap();
    assert!(line.starts_with("exec '"), "{line}");
    let mut want = vec!["/opt/my server/bin's".to_string()];
    want.extend(args);
    assert_eq!(words_bash_runs(line), want);
}

/// Research R4 H: a quoted dotted key (`mcp_servers."a.b".command`) stops
/// every Codex start, so a name no `-c` pair can name gets no pair. Since
/// fix round 2 (review RR-2) such a server, when enabled, refuses the
/// start, naming each (a `-c` pair can neither route nor turn it off); a
/// disabled one is left, named. One whose words cannot be passed (a NUL, a
/// number) is turned off on the line. No pair ever holds a quote in its
/// key. Fix round 3 (review RR2-2): only a `.` is a name no pair can name
/// among those Codex starts (`^[a-zA-Z0-9_:@/.-]+$`), so `a:b` and `u@h/p`
/// are routed (each pair's key read back through Codex's own `-c` rule as
/// three parts, the name whole), and a name Codex never starts (a space,
/// non-ASCII, a quote, a `=`, empty) refuses nothing and is named apart.
#[test]
fn pg_f2_a_name_with_a_dot_is_refused_and_one_codex_never_starts_is_named() {
    let never = ["x y", "é", "\"q\"", "k=v", ""];
    let names = [
        "a.b",
        "x y",
        "é",
        "\"q\"",
        "k=v",
        "",
        "ok_name-1",
        "a:b",
        "u@h/p",
    ];
    let entries = |enabled: bool, with_dot: bool| -> String {
        let v: Vec<serde_json::Value> = names
            .iter()
            .filter(|n| with_dot || **n != "a.b")
            .map(|n| {
                serde_json::json!({"name": n, "enabled": enabled || *n == "ok_name-1",
                    "transport": {"type": "stdio", "command": "cat", "args": ["/x"], "env": null, "env_vars": [], "cwd": null}})
            })
            .chain(std::iter::once(serde_json::json!({"name": "nul", "enabled": true,
                "transport": {"type": "stdio", "command": "cat", "args": ["a\u{0}b"]}})))
            .chain(std::iter::once(serde_json::json!({"name": "num", "enabled": true,
                "transport": {"type": "stdio", "command": "cat", "args": [1]}})))
            .collect();
        serde_json::Value::Array(v).to_string()
    };
    // Enabled: the dotted name alone refuses the start.
    let why = routes(&entries(true, true), PREFIX, &[]).expect_err("an enabled a.b");
    assert!(
        why.contains("\"a.b\"") && why.contains("holds a '.'"),
        "{why}"
    );
    for n in never.iter().chain(&["ok_name-1", "a:b", "u@h/p", "nul"]) {
        assert!(!why.contains(&format!("{n:?}")), "{n}: {why}");
    }
    // Enabled, no dotted name: the rest start through the prefix or are named.
    let r = routes(&entries(true, false), PREFIX, &[]).unwrap();
    assert_eq!(r.routed, ["ok_name-1", "a:b", "u@h/p"]);
    assert!(r.off.is_empty() && r.left.is_empty(), "{r:?}");
    assert_eq!(r.never, never);
    let stopped: Vec<&str> = r.stopped.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(stopped, ["nul", "num"]);
    for n in ["a:b", "u@h/p"] {
        let pair = format!("mcp_servers.{n}.command=");
        let p = r.pairs.iter().find(|p| p.starts_with(&pair)).expect(n);
        let (key, value, ok) = codex_reads(p);
        assert_eq!(key, ["mcp_servers", n, "command"], "{p}");
        assert!(ok && value.as_str() == Some(PREFIX), "{p}");
    }
    let l = line(&r);
    assert!(
        l.contains("without the sign-in store: ok_name-1, a:b, u@h/p")
            && l.contains("Codex starts no server of these names")
            && l.contains("\"x y\"")
            && l.contains("\"\\\"q\\\"\"")
            && l.contains(
                "not started: nul (its command or arguments cannot be passed as words), num"
            ),
        "{l}"
    );
    // Disabled: the dotted name is left and named; the others as above.
    let r = routes(&entries(false, true), PREFIX, &[]).unwrap();
    assert_eq!(r.routed, ["ok_name-1", "a:b", "u@h/p"]);
    assert_eq!(r.off, ["a:b", "u@h/p"]);
    let left: Vec<&str> = r.left.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(left, ["a.b"]);
    assert_eq!(r.never, never);
    for p in r.pairs.iter().filter(|p| *p != "-c") {
        let key = p.split_once('=').unwrap().0;
        assert!(!key.contains('"') && !key.contains('\''), "{p}");
        assert_eq!(key.split('.').count(), 3, "{p}");
    }
    let l = line(&r);
    assert!(
        l.contains("PG-F2") && l.contains("\"a.b\"") && l.contains("holds a '.'"),
        "{l}"
    );
    for n in ["Δ", "a b", "a.b", "a\"b", "k=v", "", " a", "a.", "é"] {
        assert!(!pair_key(n), "{n}");
    }
    for n in ["a", "A-9_z", "derm_project", "a:b", "u@h/p", "-x", "/"] {
        assert!(pair_key(n), "{n}");
    }
    for n in ["a.b", "x.y", "."] {
        assert!(codex_starts(n), "{n}");
    }
    for n in never {
        assert!(!codex_starts(n), "{n}");
    }
}

/// The research's parser notes: `env` and `cwd` are null when unset, and
/// `args` may be null or absent; none of these stops the routes. Anything
/// that is not Codex's list is an error, so nothing is routed.
#[test]
fn pg_f2_null_and_absent_fields_parse_and_a_bad_list_routes_nothing() {
    let listed = r#"[
      {"name": "a", "enabled": true, "transport": {"type": "stdio", "command": "srv", "args": null, "env": null, "env_vars": [], "cwd": null}},
      {"name": "b", "enabled": true, "transport": {"type": "stdio", "command": "srv"}},
      {"name": "c", "enabled": true, "transport": {"type": "stdio", "args": []}}
    ]"#;
    let r = routes(listed, PREFIX, &[]).unwrap();
    assert_eq!(r.routed, ["a", "b"]);
    assert_eq!(r.pairs[3], "mcp_servers.a.args=[\"exec 'srv'\"]");
    // `c` has no command: turned off on the line since fix round 2 (RR-2;
    // left on Codex's own start before).
    assert_eq!(r.stopped.len(), 1);
    assert_eq!(r.stopped[0].0, "c");
    assert!(r.left.is_empty());
    assert!(r.pairs.contains(&"mcp_servers.c.enabled=false".to_string()));
    for bad in ["", "{}", "[{\"enabled\": true}]", "not json"] {
        assert!(routes(bad, PREFIX, &[]).is_err(), "{bad}");
    }
}

/// Research R4: the listing sees what Codex will, so it gets the `env`
/// words, Codex itself and every `-c` pair on the line (the tap's, derm's,
/// the person's, in each form clap takes), and none of the session's other
/// words (its subcommand, its prompt, anything after `--`).
#[test]
fn pg_f2_every_c_pair_on_the_line_reaches_the_listing() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let argv = s(&[
        "/usr/bin/env",
        "HOME=/h",
        "CODEX_HOME=/p/.codex",
        "/usr/local/bin/codex",
        "-c",
        "model_provider=\"derm\"",
        "exec",
        "-c",
        "notify=[]",
        "--json",
        "-cmodel=\"o3\"",
        "--config=a.b=1",
        "--config",
        "c=2",
        "fix the -c flag",
        "--",
        "-c",
        "after=1",
    ]);
    let m = CodexMcp {
        prefix: PREFIX.into(),
        program: 3,
        at: 9,
        own: Vec::new(),
        covered: Vec::new(),
        limit_secs: LIMIT_SECS,
    };
    assert_eq!(
        listing_argv(&argv, &m).unwrap(),
        s(&[
            "/usr/bin/env",
            "HOME=/h",
            "CODEX_HOME=/p/.codex",
            "/usr/local/bin/codex",
            "-c",
            "model_provider=\"derm\"",
            "-c",
            "notify=[]",
            "-c",
            "model=\"o3\"",
            "-c",
            "a.b=1",
            "-c",
            "c=2",
            "mcp",
            "list",
            "--json",
        ])
    );
    for bad in [
        CodexMcp {
            program: 18,
            ..m.clone()
        },
        CodexMcp { at: 3, ..m.clone() },
        CodexMcp {
            at: 19,
            ..m.clone()
        },
    ] {
        assert!(listing_argv(&argv, &bad).is_err(), "{bad:?}");
    }
}

/// The research's fail-safe rule: on a kernel without Landlock's network
/// rights (ABI below 4) nothing is listed, so nothing runs with the network
/// on, the line is unchanged, and the start says every server starts
/// directly (PG-F2).
#[test]
fn pg_f2_without_landlock_network_rights_nothing_is_listed() {
    for abi in [0, 1, 2, 3] {
        assert!(not_listed_at(abi).is_some(), "{abi}");
    }
    for abi in [4, 5, 7, 9] {
        assert!(not_listed_at(abi).is_none(), "{abi}");
    }
    // A program that would leave a mark if it ran.
    let dir = std::env::temp_dir().join(format!("f1-abi-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let mark = dir.join("ran");
    let argv: Vec<String> = vec![
        "/bin/sh".into(),
        "-c".into(),
        format!("touch {}", mark.display()),
        "x".into(),
    ];
    let m = CodexMcp {
        prefix: PREFIX.into(),
        program: 2,
        at: 4,
        own: Vec::new(),
        covered: Vec::new(),
        limit_secs: LIMIT_SECS,
    };
    let (out, said) = route(&m, &argv, 3).unwrap();
    let ran = mark.exists();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out, argv);
    assert!(!ran, "the listing ran on ABI 3");
    assert!(
        said.contains("not listed") && said.contains("ABI 3") && said.contains("PG-F2"),
        "{said}"
    );
}

/// A listener on loopback that counts what it accepts.
fn tcp_listener() -> (std::net::TcpListener, u16) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    (l, port)
}

fn accepted(l: &std::net::TcpListener) -> usize {
    let mut n = 0;
    while l.accept().is_ok() {
        n += 1;
    }
    n
}

/// Research R5 and R8: the listing's child opens no TCP connection and binds
/// no TCP port (Codex's OAuth discovery and sign-in refresh have no way
/// out), and the listener sees nothing; the same connect from a child
/// without the rule reaches it (the control). Run on this kernel, with
/// bash's `/dev/tcp` for the connect and Python's `bind` where there is one.
#[test]
fn pg_f2_the_listing_child_cannot_open_a_tcp_connection() {
    if let Some(why) = not_listed_at(sys::abi()) {
        eprintln!("not run: {why}");
        return;
    }
    let (l, port) = tcp_listener();
    let script = format!(
        "if exec 3<>/dev/tcp/127.0.0.1/{port}; then echo connect=open; else echo connect=denied; fi 2>/dev/null; \
         if command -v python3 >/dev/null; then python3 -c 'import socket; s=socket.socket(); s.bind((\"127.0.0.1\", 0)); print(\"bind=open\")' 2>/dev/null || echo bind=denied; fi"
    );
    let argv: Vec<String> = vec!["/bin/bash".into(), "-c".into(), script.clone()];
    let out = list(&argv, None, Duration::from_secs(LIMIT_SECS)).unwrap();
    eprintln!("{out}");
    assert!(out.contains("connect=denied"), "{out}");
    assert!(
        !out.contains("connect=open") && !out.contains("bind=open"),
        "{out}"
    );
    assert_eq!(accepted(&l), 0);
    let control = std::process::Command::new("/bin/bash")
        .args(["-c", &script])
        .output()
        .unwrap();
    let control = String::from_utf8_lossy(&control.stdout);
    assert!(control.contains("connect=open"), "control: {control}");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(accepted(&l), 1, "control");
}

/// The 10 s backstop: a listing past its limit is killed with its whole
/// process group (a child it started too), and there is no list.
#[test]
fn pg_f2_a_listing_past_its_limit_is_killed_with_its_group() {
    if let Some(why) = not_listed_at(sys::abi()) {
        eprintln!("not run: {why}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("f1-lim-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let pidfile = dir.join("pid");
    let argv: Vec<String> = vec![
        "/bin/sh".into(),
        "-c".into(),
        format!("sleep 60 & echo $! > {}; wait", pidfile.display()),
    ];
    let t0 = std::time::Instant::now();
    let r = list(&argv, None, Duration::from_secs(1));
    let took = t0.elapsed();
    let pid: i32 = std::fs::read_to_string(&pidfile)
        .unwrap_or_default()
        .trim()
        .parse()
        .unwrap_or(0);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(r, Err("no answer within 1s".to_string()));
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert!(pid > 0, "the listing's own child did not start");
    std::thread::sleep(Duration::from_millis(200));
    // Gone, or a zombie its reaper has not yet collected.
    let state = std::fs::read(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| crate::run::mount::state_of(&s));
    assert!(matches!(state, None | Some('Z')), "{pid}: {state:?}");
}

/// A listing that fails or prints what is not Codex's list stopped no
/// start before fix round 2 (the line was left as it was, every server
/// started directly, named PG-F2). A config tools can write can make the
/// listing fail (review RR-2; V by run: a 5 MiB server entry), so it now
/// refuses the start, saying why.
#[test]
fn pg_f2_a_failed_listing_stops_the_start() {
    if let Some(why) = not_listed_at(sys::abi()) {
        eprintln!("not run: {why}");
        return;
    }
    for script in ["exit 3", "echo not-json"] {
        // "Codex" is `/bin/sh -c <script>` (program 2); the listing runs it
        // with `mcp list --json` after, and it fails or prints junk.
        let argv: Vec<String> = vec!["/bin/sh".into(), "-c".into(), script.into(), "x".into()];
        let m = CodexMcp {
            prefix: PREFIX.into(),
            program: 2,
            at: 4,
            own: Vec::new(),
            covered: Vec::new(),
            limit_secs: 5,
        };
        let why = route(&m, &argv, sys::abi()).expect_err(script);
        assert!(
            why.contains("codex mcp list: it ended with") || why.contains("not JSON"),
            "{script}: {why}"
        );
    }
}

/// F-1 against the real Codex (rules 9.12, 9.13): `codex mcp list --json`
/// run by [`list`] (no TCP) in a scratch `CODEX_HOME` sends nothing to an
/// HTTP server's listener and names the stdio servers; [`routes`]' pairs,
/// given back to the real Codex, make `codex mcp get --json` show the
/// prefix as the command and the one string as the args, with the server's
/// own `env` kept; a name with a `.` gets no pair. Run with `DERM_CODEX_BIN`
/// naming a Codex 0.167.2 binary (`npm install @openai/codex@0.167.2`, its
/// `vendor/x86_64-unknown-linux-musl/bin/codex`); it reads nothing of the
/// person's (its own `CODEX_HOME`, `HOME` and no sign-in).
#[test]
#[ignore = "needs DERM_CODEX_BIN (a Codex 0.167.2 binary)"]
fn pg_f2_the_real_codex_takes_the_routes_and_lists_with_no_tcp() {
    let Some(codex) = std::env::var_os("DERM_CODEX_BIN") else {
        panic!("not run: no DERM_CODEX_BIN");
    };
    if let Some(why) = not_listed_at(sys::abi()) {
        panic!("not run: {why}");
    }
    let codex = codex.to_string_lossy().into_owned();
    // Not under the temp folder, where Codex makes no arg0 folder.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("f1codex-{}", uuid::Uuid::new_v4().simple()));
    let home = root.join("home");
    let proj = root.join("proj");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    let (l, port) = tcp_listener();
    std::fs::write(
        home.join("config.toml"),
        format!(
            "[mcp_servers.st]\ncommand = \"cat\"\nargs = [\"/etc/hostname\", \"it's\"]\nenv = {{ FOO = \"bar\" }}\n\n\
             [mcp_servers.loc]\nurl = \"http://127.0.0.1:{port}/mcp\"\n\n\
             [mcp_servers.\"a.b\"]\ncommand = \"cat\"\n"
        ),
    )
    .unwrap();
    let base = |extra: &[String]| -> Vec<String> {
        let mut v = vec![
            "/usr/bin/env".to_string(),
            format!("CODEX_HOME={}", home.display()),
            format!("HOME={}", root.display()),
            codex.clone(),
        ];
        v.extend(extra.iter().cloned());
        v
    };
    let m = CodexMcp {
        prefix: "/acct/projects/.derm-tool/prefix".into(),
        program: 3,
        at: 4,
        own: Vec::new(),
        covered: Vec::new(),
        limit_secs: LIMIT_SECS,
    };
    let largv = listing_argv(&base(&[]), &m).unwrap();
    let t0 = std::time::Instant::now();
    let text = list(&largv, Some(&proj), Duration::from_secs(LIMIT_SECS));
    let took = t0.elapsed();
    let hits = accepted(&l);
    let text = text.unwrap_or_else(|e| panic!("the real listing failed: {e}"));
    eprintln!("listing in {took:?}:\n{text}");
    assert_eq!(hits, 0, "the listing reached the HTTP server's listener");
    // The enabled `a.b` stops the start since fix round 2 (review RR-2).
    let why = routes(&text, &m.prefix, &[]).expect_err("an enabled a.b");
    assert!(why.contains("\"a.b\"") && why.contains("rename"), "{why}");
    // As a config that turns it off would list it, it is left, named.
    let mut listed: serde_json::Value = serde_json::from_str(&text).unwrap();
    for e in listed.as_array_mut().unwrap() {
        if e["name"] == "a.b" {
            e["enabled"] = false.into();
        }
    }
    let r = routes(&listed.to_string(), &m.prefix, &[]).unwrap();
    assert_eq!(r.routed, ["st"]);
    assert_eq!(r.left.len(), 1);
    assert_eq!(r.left[0].0, "a.b");
    // The pairs, back through the real Codex.
    let mut get = base(&r.pairs);
    get.extend(["mcp".into(), "get".into(), "--json".into(), "st".into()]);
    let out = std::process::Command::new(&get[0])
        .args(&get[1..])
        .current_dir(&proj)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let got: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    eprintln!("{got:#}");
    let t = &got["transport"];
    assert_eq!(t["command"], m.prefix.as_str());
    assert_eq!(
        t["args"],
        serde_json::json!(["exec 'cat' '/etc/hostname' 'it'\\''s'"])
    );
    assert_eq!(t["env"]["FOO"], "bar");
}

/// Fix round 1, review R1-1, red first: a routed server's `env` reaches
/// the prefix, whose interpreter is derm, before derm makes the tool
/// domain; so every dynamic loader variable in it (any `LD_` name, and
/// glibc's own list for set-user-ID programs) is set empty by a pair, read
/// by Codex's own rule as the empty string under `env`, while the server's
/// other variables are left alone; the prefix's one string sets each `env`
/// one again for the server alone, as bash runs it. An `env_vars` name is
/// emptied too (its value is Codex's, not listed). derm's own
/// `derm_project`, started directly, gets the empties and no route.
#[test]
fn r1_1_a_servers_loader_variables_are_empty_until_the_tool_domain() {
    let listed = serde_json::json!([
        {"name": "st", "enabled": true, "transport": {"type": "stdio",
            "command": "/usr/bin/printenv", "args": ["LD_PRELOAD", "LD_AUDIT", "FOO"],
            "env": {"LD_PRELOAD": "/x/it's.so", "LD_AUDIT": "/a.so", "FOO": "bar", "GLIBC_TUNABLES": "t=1"},
            "env_vars": ["LD_LIBRARY_PATH", "PATHX", {"name": "GCONV_PATH", "source": "local"}],
            "cwd": null}},
        {"name": "plain", "enabled": true, "transport": {"type": "stdio",
            "command": "cat", "args": [], "env": {"FOO": "bar"}, "env_vars": [], "cwd": null}},
        {"name": "derm_project", "enabled": true, "transport": {"type": "stdio",
            "command": "/usr/local/bin/derm-daemon", "args": ["project-mcp"],
            "env": {"LD_PRELOAD": "/y.so"}, "env_vars": [], "cwd": null}}
    ])
    .to_string();
    // (Until fix round 2 `st`'s env also held `"LD_A-B": "inert"`, taken
    // as no loader variable; glibc reads a name up to its first `=`, so a
    // name that is not a shell name now turns the server off instead,
    // review RR-1: `rr1_a_server_with_an_env_name_derm_cannot_check_…`.)
    let r = routes(&listed, PREFIX, &["derm_project".to_string()]).unwrap();
    assert_eq!(r.routed, ["st", "plain"]);
    assert!(r.left.is_empty(), "{:?}", r.left);
    let mut emptied: Vec<(Vec<String>, toml::Value)> = Vec::new();
    for p in r.pairs.iter().skip(1).step_by(2) {
        let (key, value, ok) = codex_reads(p);
        assert!(ok, "{p}");
        if key.get(2).map(String::as_str) == Some("env") {
            emptied.push((key, value));
        }
    }
    let want = |srv: &str, names: &[&str]| -> Vec<(Vec<String>, toml::Value)> {
        names
            .iter()
            .map(|n| {
                (
                    ["mcp_servers", srv, "env", n]
                        .iter()
                        .map(|s| s.to_string())
                        .collect(),
                    toml::Value::String(String::new()),
                )
            })
            .collect()
    };
    let mut all = want(
        "st",
        &[
            "GLIBC_TUNABLES",
            "LD_AUDIT",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "GCONV_PATH",
        ],
    );
    all.extend(want("derm_project", &["LD_PRELOAD"]));
    let mut got = emptied.clone();
    got.sort_by(|a, b| a.0.cmp(&b.0));
    all.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(got, all);
    // No route for derm's own server, and nothing for `plain`'s env.
    assert!(!r
        .pairs
        .iter()
        .any(|p| p.starts_with("mcp_servers.derm_project.command")
            || p.starts_with("mcp_servers.derm_project.args")));
    for (key, _) in &emptied {
        assert!(
            !["FOO", "PATHX", "LD_A-B"].contains(&key[3].as_str()),
            "{key:?}"
        );
    }
    assert!(!r
        .pairs
        .iter()
        .any(|p| p.starts_with("mcp_servers.plain.env")));
    // The one string sets the `env` ones again, then runs the server: as
    // bash runs it with them empty, the server sees its own values.
    let (_, args, _) = codex_reads(&r.pairs[3]);
    let line = args.as_array().unwrap()[0].as_str().unwrap().to_string();
    assert!(
        line.contains("export LD_PRELOAD='/x/it'\\''s.so';"),
        "{line}"
    );
    let out = std::process::Command::new("/usr/bin/env")
        .args([
            "-i",
            "LD_PRELOAD=",
            "LD_AUDIT=",
            "FOO=bar",
            "/bin/bash",
            "-c",
            &line,
        ])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "/x/it's.so\n/a.so\nbar\n",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let l = line_of(&r);
    assert!(
        l.contains("empty until the tool domain")
            && l.contains("st (GLIBC_TUNABLES, LD_AUDIT, LD_PRELOAD, LD_LIBRARY_PATH, GCONV_PATH)")
            && l.contains("derm_project (LD_PRELOAD)"),
        "{l}"
    );
    for n in [
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "LD_ANYTHING",
        "GLIBC_TUNABLES",
        "TMPDIR",
    ] {
        assert!(loader_var(n), "{n}");
    }
    for n in [
        "PATH",
        "HOME",
        "BASH_ENV",
        "LD_A-B",
        "LD_A.B",
        "ld_preload",
        "XLD_PRELOAD",
    ] {
        assert!(!loader_var(n), "{n}");
    }
    // A shape Codex does not list turns the server off, named (fix round
    // 2, RR-2; left on Codex's own start before).
    let odd = serde_json::json!([{"name": "o", "enabled": true, "transport": {"type": "stdio",
        "command": "cat", "env": {"LD_PRELOAD": 1}}}])
    .to_string();
    let r = routes(&odd, PREFIX, &[]).unwrap();
    assert!(r.routed.is_empty() && r.left.is_empty(), "{r:?}");
    assert_eq!(r.stopped, [("o".to_string(), ENV_SHAPE)]);
    assert_eq!(r.pairs, ["-c", "mcp_servers.o.enabled=false"]);
}

/// `line` under another name, so the tests can keep a `line` variable.
fn line_of(r: &Routes) -> String {
    line(r)
}

/// Review R1-6: the start names the enabled servers as starting through
/// the tool shell, and the disabled ones apart (routed the same, not
/// started).
#[test]
fn r1_6_disabled_servers_are_named_apart_from_those_that_start() {
    let r = routes(LISTED, PREFIX, &["derm_project".to_string()]).unwrap();
    assert_eq!(r.off, ["off"]);
    let l = line_of(&r);
    assert!(
        l.contains("without the sign-in store: projsrv, st;")
            && l.contains("disabled, and routed the same if enabled: off"),
        "{l}"
    );
}

/// Reviews R2-1 and R1-3, red first: the listing gets the line's profile
/// (`-p`, `--profile`, `-pX`, `--profile=X`, the last one Codex keeps) and
/// its `--enable`/`--disable` words, all before `mcp` (`codex mcp -p` is
/// refused); a line whose servers the listing cannot be told
/// (`--ignore-user-config`, `--worktree`, `--remote`, a toggle beside a `-c
/// features` pair, a flag with no value) is not listed, and every server
/// stays on Codex's own start, named.
#[test]
fn r2_1_the_lines_profile_and_feature_flags_reach_the_listing() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let head = ["/usr/bin/env", "HOME=/h", "/usr/local/bin/codex"];
    let m = CodexMcp {
        prefix: PREFIX.into(),
        program: 2,
        at: 6,
        own: Vec::new(),
        covered: Vec::new(),
        limit_secs: LIMIT_SECS,
    };
    let line = |words: &[&str]| -> Vec<String> {
        let mut v = s(&head);
        v.extend(s(&["-pbase", "exec", "-c", "notify=[]"]));
        v.extend(s(words));
        v
    };
    let tail = |v: &[&str]| {
        let mut w = s(&head);
        w.extend(s(v));
        w
    };
    for (words, want) in [
        (
            &["-p", "work", "fix it"][..],
            tail(&["-c", "notify=[]", "-p", "work", "mcp", "list", "--json"]),
        ),
        (
            &["--profile=work", "--enable", "apps", "--disable=x"][..],
            tail(&[
                "-c",
                "notify=[]",
                "--enable",
                "apps",
                "--disable=x",
                "--profile=work",
                "mcp",
                "list",
                "--json",
            ]),
        ),
        (
            &["--", "-p", "after"][..],
            tail(&["-c", "notify=[]", "-pbase", "mcp", "list", "--json"]),
        ),
    ] {
        assert_eq!(listing_argv(&line(words), &m).unwrap(), want, "{words:?}");
    }
    for words in [
        &["--ignore-user-config"][..],
        &["--worktree"],
        &["--remote", "ws://x"],
        &["--remote=unix://"],
        &["--enable", "apps", "-c", "features.apps=false"],
        &["-c", "features={apps=false}", "--disable=apps"],
        &["-p"],
        &["--enable"],
    ] {
        let argv = line(words);
        assert!(listing_argv(&argv, &m).is_err(), "{words:?}");
        let (out, said) = route(&m, &argv, sys::abi()).unwrap();
        assert_eq!(out, argv, "{words:?}");
        assert!(
            said.contains("not listed") && said.contains("PG-F2"),
            "{said}"
        );
    }
}

/// Reviews R1-2 and R2-3 (mutation M5), red first: the route pairs go
/// where Codex's options end, after the person's own words (a later `-c`
/// wins in Codex) and before `--` (after it a `-c` is not an option): so a
/// person's own `-c mcp_servers.st.command=…` on the line does not undo
/// derm's route, and nothing past `--` changes.
#[test]
fn r1_2_derms_route_pairs_come_after_the_persons_own_and_before_dashdash() {
    if let Some(why) = not_listed_at(sys::abi()) {
        eprintln!("not run: {why}");
        return;
    }
    let dir = std::env::temp_dir().join(format!("f1-at-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let list = dir.join("list.json");
    std::fs::write(&list, LISTED).unwrap();
    // "Codex" is `/bin/sh -c 'cat <list>'` (program 2): it prints the
    // recorded listing whatever follows it.
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let mut argv = s(&["/bin/sh", "-c"]);
    argv.push(format!("cat '{}'", list.display()));
    argv.extend(s(&[
        "-c",
        "notify=[]",
        "-c",
        "mcp_servers.st.command=\"/person/own\"",
        "--config=mcp_servers.st.args=[\"x\"]",
        "fix it",
        "--",
        "-c",
        "after=1",
    ]));
    let m = CodexMcp {
        prefix: PREFIX.into(),
        program: 2,
        at: 5,
        own: Vec::new(),
        covered: Vec::new(),
        limit_secs: 5,
    };
    let (out, said) = route(&m, &argv, sys::abi()).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let r = routes(LISTED, PREFIX, &[]).unwrap();
    let dash = argv.iter().position(|a| a == "--").unwrap();
    assert_eq!(out[..dash], argv[..dash], "{said}");
    assert_eq!(out[dash..dash + r.pairs.len()], r.pairs[..]);
    assert_eq!(out[dash + r.pairs.len()..], argv[dash..]);
    // What Codex keeps for `st`: the last pair before `--` for each key.
    let pairs = scan_line(&out[m.program + 1..]).unwrap().pairs;
    let last = |k: &str| {
        pairs
            .iter()
            .skip(1)
            .step_by(2)
            .rev()
            .find_map(|p| p.strip_prefix(&format!("mcp_servers.st.{k}=")))
            .unwrap()
            .to_string()
    };
    assert_eq!(last("command"), format!("\"{PREFIX}\""));
    assert!(
        last("args").starts_with("[\"exec 'cat'"),
        "{}",
        last("args")
    );
    assert_eq!(route_at(&argv, &m), Ok(dash));
    // Nothing past `--` and no `--`: the end of the line.
    let short: Vec<String> = argv[..dash].to_vec();
    assert_eq!(route_at(&short, &m), Ok(dash));
}

/// Review R1-7, red first: the listing runs in its own process group, so a
/// Ctrl-C at the terminal does not reach it; when the helper dies the
/// listing dies with it. Run with the test binary as the "helper" (itself,
/// with `DERM_F1_PDEATH` naming a folder), killed while its listing waits.
#[test]
fn r1_7_the_listing_dies_with_the_helper() {
    if let Some(why) = not_listed_at(sys::abi()) {
        eprintln!("not run: {why}");
        return;
    }
    if let Some(dir) = std::env::var_os("DERM_F1_PDEATH") {
        let dir = std::path::PathBuf::from(dir);
        let argv: Vec<String> = vec![
            "/bin/sh".into(),
            "-c".into(),
            format!("echo $$ > '{}/pid'; exec sleep 60", dir.display()),
        ];
        let _ = list(&argv, None, Duration::from_secs(60));
        return;
    }
    let dir = std::env::temp_dir().join(format!("f1-pd-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let name = format!(
        "{}::r1_7_the_listing_dies_with_the_helper",
        module_path!().split_once("::").unwrap().1
    );
    let mut helper = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &name, "--nocapture", "--test-threads=1"])
        .env("DERM_F1_PDEATH", &dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let pidfile = dir.join("pid");
    let t0 = std::time::Instant::now();
    let pid: i32 = loop {
        if let Some(p) = std::fs::read_to_string(&pidfile)
            .ok()
            .and_then(|s| s.trim().parse().ok())
        {
            break p;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "the listing did not start"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    helper.kill().unwrap();
    helper.wait().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let state = std::fs::read(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| crate::run::mount::state_of(&s));
    if !matches!(state, None | Some('Z')) {
        // SAFETY: the listing this test started.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(matches!(state, None | Some('Z')), "{pid}: {state:?}");
}

/// Fix round 1 against the real Codex (reviews R2-1, R1-3, R1-2, R1-1; rules
/// 9.12, 9.13): a line with `-p work` and `--enable apps` lists the
/// profile's own server and the profile's command for `st`; the routes,
/// spliced by [`route`] where the line's options end, after the person's
/// own `-c mcp_servers.st.command=…`, win in the real Codex (`mcp get
/// --json`: the prefix as the command, the person's command inside the one
/// string), and `st`'s `LD_PRELOAD` reads back empty with its `FOO` kept.
/// Run with `DERM_CODEX_BIN`, as the test above; it reads nothing of the
/// person's.
#[test]
#[ignore = "needs DERM_CODEX_BIN (a Codex 0.167.2 binary)"]
fn r2_1_the_real_codex_lists_a_profiles_servers_and_takes_derms_pairs_last() {
    let Some(codex) = std::env::var_os("DERM_CODEX_BIN") else {
        panic!("not run: no DERM_CODEX_BIN");
    };
    if let Some(why) = not_listed_at(sys::abi()) {
        panic!("not run: {why}");
    }
    let codex = codex.to_string_lossy().into_owned();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("f1fix-{}", uuid::Uuid::new_v4().simple()));
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        home.join("config.toml"),
        "[mcp_servers.st]\ncommand = \"cat\"\nargs = [\"/etc/hostname\"]\nenv = { FOO = \"bar\", LD_PRELOAD = \"/x/evil.so\" }\n",
    )
    .unwrap();
    std::fs::write(
        home.join("work.config.toml"),
        "[mcp_servers.profsrv]\ncommand = \"/bin/true\"\n\n[mcp_servers.st]\ncommand = \"/profile/cmd\"\n",
    )
    .unwrap();
    let mut line = vec![
        "/usr/bin/env".to_string(),
        format!("CODEX_HOME={}", home.display()),
        format!("HOME={}", root.display()),
        codex.clone(),
    ];
    let m = CodexMcp {
        prefix: "/acct/projects/.derm-tool/prefix".into(),
        program: 3,
        at: 4,
        own: Vec::new(),
        covered: Vec::new(),
        limit_secs: LIMIT_SECS,
    };
    // Without the profile the listing has no `profsrv`.
    let (_, plain) = route(&m, &line, sys::abi()).unwrap();
    line.extend(
        [
            "-p",
            "work",
            "--enable",
            "apps",
            "-c",
            "mcp_servers.st.command=\"/person/own\"",
        ]
        .map(String::from),
    );
    let (out, said) = route(&m, &line, sys::abi()).unwrap();
    eprintln!("{plain}\n{said}\n{out:?}");
    assert!(!plain.contains("profsrv"), "{plain}");
    assert!(
        said.contains("without the sign-in store: profsrv, st") && said.contains("st (LD_PRELOAD)"),
        "{said}"
    );
    assert_eq!(out[..line.len()], line[..]);
    let get = |name: &str| -> serde_json::Value {
        let mut argv = out.clone();
        argv.extend(["mcp", "get", "--json", name].map(String::from));
        let o = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let st = get("st");
    let prof = get("profsrv");
    let _ = std::fs::remove_dir_all(&root);
    eprintln!("{st:#}\n{prof:#}");
    let t = &st["transport"];
    assert_eq!(t["command"], m.prefix.as_str());
    assert_eq!(
        t["args"],
        serde_json::json!(["export LD_PRELOAD='/x/evil.so'; exec '/person/own' '/etc/hostname'"])
    );
    assert_eq!(t["env"]["LD_PRELOAD"], "");
    assert_eq!(t["env"]["FOO"], "bar");
    assert_eq!(prof["transport"]["command"], m.prefix.as_str());
    assert_eq!(
        prof["transport"]["args"],
        serde_json::json!(["exec '/bin/true'"])
    );
}

/// Fix round 2, review RR-1, red first: a stdio server whose `env` key or
/// `env_vars` name is not a plain shell name (`[A-Za-z_][A-Za-z0-9_]*`)
/// cannot be checked: glibc's loader ends a name at its first `=`
/// (`elf/rtld.c` `process_envvars_default` at glibc-2.39), so the key
/// `LD_PRELOAD=/p/x.so:` reaches derm as `LD_PRELOAD`, and a `-c` pair
/// cannot name such a key (Codex splits a pair at its first `=`). So the
/// server is not started: `-c mcp_servers.<n>.enabled=false` (V by run: a
/// real Codex 0.167.2 start skips it, `enabled = true` in its config
/// notwithstanding), no route, and the start names it. derm's own server is
/// turned off the same way. The others are untouched.
#[test]
fn rr1_a_server_with_an_env_name_derm_cannot_check_is_not_started() {
    let listed = serde_json::json!([
        {"name": "st", "enabled": true, "transport": {"type": "stdio",
            "command": "cat", "args": ["/x"],
            "env": {"LD_PRELOAD=/p/x.so:": "", "FOO": "bar"}, "env_vars": [], "cwd": null}},
        {"name": "ev", "enabled": true, "transport": {"type": "stdio",
            "command": "cat", "args": [], "env": null,
            "env_vars": ["PATHX", {"name": "GLIBC_TUNABLES=glibc.rtld.x=1:", "source": "local"}], "cwd": null}},
        {"name": "sp", "enabled": true, "transport": {"type": "stdio",
            "command": "cat", "args": [], "env": {"A B": "1"}, "env_vars": [], "cwd": null}},
        {"name": "ok", "enabled": true, "transport": {"type": "stdio",
            "command": "cat", "args": [], "env": {"LD_PRELOAD": "/z.so", "_x9": "1"}, "env_vars": ["PATHX"], "cwd": null}},
        {"name": "derm_project", "enabled": true, "transport": {"type": "stdio",
            "command": "/usr/local/bin/derm-daemon", "args": ["project-mcp"],
            "env": {"LD_AUDIT=/y.so": ""}, "env_vars": [], "cwd": null}}
    ])
    .to_string();
    let r = routes(&listed, PREFIX, &["derm_project".to_string()]).unwrap();
    assert_eq!(r.routed, ["ok"]);
    let mut off: Vec<String> = Vec::new();
    for p in r.pairs.iter().skip(1).step_by(2) {
        let (key, value, ok) = codex_reads(p);
        assert!(ok, "{p}");
        assert!(key.len() >= 3, "{p}");
        if key[2] == "enabled" {
            assert_eq!(key.len(), 3, "{p}");
            assert_eq!(value, toml::Value::Boolean(false), "{p}");
            off.push(key[1].clone());
        } else {
            assert_eq!(key[1], "ok", "only ok is routed or emptied: {p}");
        }
    }
    assert_eq!(off, ["st", "ev", "sp", "derm_project"]);
    let l = line_of(&r);
    assert!(
        l.contains(
            "not started: st (an env name derm cannot check), ev (an env name derm cannot check), sp (an env name derm cannot check), derm_project (an env name derm cannot check)"
        ),
        "{l}"
    );
    // The name itself is never printed.
    assert!(!l.contains("/p/x.so") && !l.contains("/y.so"), "{l}");
    assert!(l.contains("ok (LD_PRELOAD)"), "{l}");
    // Review RR-5: glibc's tunable alias `MALLOC_CHECK_` and 2.43's
    // `LD_PROFILE_OUTPUT` (any `LD_` name already) are emptied too.
    for n in ["MALLOC_CHECK_", "LD_PROFILE_OUTPUT", "LD_HWCAP_MASK"] {
        assert!(loader_var(n), "{n}");
        assert!(LOADER_VARS.contains(&n), "{n}");
    }
}

/// Fix round 2, review RR-2, red first: a tool-writable config must not be
/// able to opt a server out of routing. An enabled stdio server whose name
/// is not a bare TOML key can be neither routed nor turned off by a `-c`
/// pair (Codex splits a `-c` key on every `.` and reads no quotes), so the
/// start is refused, naming it and saying what to do; a disabled one is
/// named and left (it does not start). A list that is not Codex's is a
/// refusal too (no route is given).
#[test]
fn rr2_an_enabled_server_derm_can_neither_route_nor_turn_off_stops_the_start() {
    let entry = |name: &str, enabled: bool| {
        serde_json::json!({"name": name, "enabled": enabled, "transport": {"type": "stdio",
            "command": "cat", "args": [], "env": null, "env_vars": [], "cwd": null}})
    };
    let listed =
        serde_json::json!([entry("x.y", true), entry("ok", true), entry("a b", true)]).to_string();
    let why = routes(&listed, PREFIX, &[]).expect_err("an enabled dotted name starts");
    assert!(why.contains("\"x.y\"") && why.contains("rename"), "{why}");
    assert!(why.contains("enabled = false"), "{why}");
    // Fix round 3, review RR2-2: Codex never starts "a b", so it no longer
    // refuses the start; it is named apart (`pg_f2_a_name_with_a_dot_…`).
    assert!(!why.contains("\"a b\""), "{why}");
    let listed = serde_json::json!([entry("x.y", false), entry("ok", true)]).to_string();
    let r = routes(&listed, PREFIX, &[]).unwrap();
    assert_eq!(r.routed, ["ok"]);
    assert_eq!(r.left.len(), 1);
    assert_eq!(r.left[0].0, "x.y");
    let l = line_of(&r);
    assert!(l.contains("\"x.y\"") && l.contains("disabled"), "{l}");
}

/// Fix round 2, review RR-3, red first: the folder Codex uses is the last
/// `-C`/`--cd` on the line before `--` (a subcommand's wins over the
/// root's, `apply_subcommand_overrides`, `utils/cli/src/shared_options.rs:
/// 205-207` at `rust-v0.167.2`; one level takes one, "cannot be used
/// multiple times"; V by run), with clap's `-C=DIR` read as `DIR` (run).
#[test]
fn rr3_codex_cd_is_the_folder_codex_uses() {
    use crate::run::user::chat::codex_cd;
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    for (line, want) in [
        (&["-C", "A", "exec", "-C", "B", "fix it"][..], Some("B")),
        (&["--cd", "A", "exec", "--cd=B"], Some("B")),
        (&["-CA", "exec"], Some("A")),
        (&["-C=A", "exec"], Some("A")),
        (&["exec", "-C=B"], Some("B")),
        (&["-C", "A", "exec", "--", "-C", "B"], Some("A")),
        (&["exec", "-c", "-C", "hi"], None),
        (&["exec", "hi"], None),
    ] {
        assert_eq!(codex_cd(&s(line)).as_deref(), want, "{line:?}");
    }
}

/// Fix round 2, review RR-4, red first: clap reads `-c=K=V` as the value
/// `K=V` (V by run: `codex -c=mcp_servers.st.enabled=false mcp list`
/// lists `st` disabled), so the listing gets `-c K=V`, not `-c =K=V`
/// (which Codex refuses, "Empty key in override").
#[test]
fn rr4_dash_c_equals_reaches_the_listing_as_clap_reads_it() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let got = scan_line(&s(&[
        "-c=a.b=1",
        "-cc=2",
        "--config=d=3",
        "exec",
        "-c",
        "e=4",
    ]))
    .unwrap()
    .pairs;
    assert_eq!(
        got,
        s(&["-c", "a.b=1", "-c", "c=2", "-c", "d=3", "-c", "e=4"])
    );
}

/// Fix round 2 against the real Codex 0.167.2 (reviews RR-1, RR-2; rules
/// 9.12, 9.13): a project config can make the listing fail, so a failed
/// listing refuses the start: a 5 MiB server entry makes `codex mcp list
/// --json` print more than derm reads, and [`route`] refuses; a server
/// whose `env` key is `LD_PRELOAD=/x.so:` is listed by the real Codex with
/// that key as it is, and [`route`]'s `-c mcp_servers.st.enabled=false`
/// reads back from the real Codex as disabled (`mcp get --json`), over the
/// config's own `enabled = true`; an enabled `"x.y"` refuses the start.
/// Run with `DERM_CODEX_BIN`, as the tests above; it reads nothing of the
/// person's.
#[test]
#[ignore = "needs DERM_CODEX_BIN (a Codex 0.167.2 binary)"]
fn rr2_the_real_codex_config_cannot_opt_a_server_out() {
    let Some(codex) = std::env::var_os("DERM_CODEX_BIN") else {
        panic!("not run: no DERM_CODEX_BIN");
    };
    if let Some(why) = not_listed_at(sys::abi()) {
        panic!("not run: {why}");
    }
    let codex = codex.to_string_lossy().into_owned();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("f1fix2-{}", uuid::Uuid::new_v4().simple()));
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let line = vec![
        "/usr/bin/env".to_string(),
        format!("CODEX_HOME={}", home.display()),
        format!("HOME={}", root.display()),
        codex.clone(),
    ];
    let m = CodexMcp {
        prefix: "/acct/projects/.derm-tool/prefix".into(),
        program: 3,
        at: 4,
        own: Vec::new(),
        covered: Vec::new(),
        limit_secs: LIMIT_SECS,
    };
    let config = |text: &str| std::fs::write(home.join("config.toml"), text).unwrap();
    // A 5 MiB junk entry beside the server a tool wants unrouted.
    config(&format!(
        "[mcp_servers.st]\ncommand = \"cat\"\nargs = [\"/etc/hostname\"]\n\n[mcp_servers.junk]\ncommand = \"/bin/true\"\nargs = [\"{}\"]\n",
        "x".repeat(5 * 1024 * 1024)
    ));
    let big = route(&m, &line, sys::abi());
    // The `=` key, enabled in the config.
    config(
        "[mcp_servers.st]\ncommand = \"cat\"\nargs = [\"/etc/hostname\"]\nenabled = true\nenv = { \"LD_PRELOAD=/x/evil.so:\" = \"\", FOO = \"bar\" }\n\n[mcp_servers.ok]\ncommand = \"/bin/true\"\n",
    );
    let eq = route(&m, &line, sys::abi());
    let get = |argv: &[String], name: &str| -> serde_json::Value {
        let mut argv = argv.to_vec();
        argv.extend(["mcp", "get", "--json", name].map(String::from));
        let o = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let st_plain = get(&line, "st");
    let (st_off, ok_routed) = match &eq {
        Ok((out, _)) => (get(out, "st"), get(out, "ok")),
        Err(why) => panic!("the = key refused the start: {why}"),
    };
    config("[mcp_servers.\"x.y\"]\ncommand = \"cat\"\n");
    let dotted = route(&m, &line, sys::abi());
    let _ = std::fs::remove_dir_all(&root);
    eprintln!("{big:?}\n{eq:?}\n{st_plain:#}\n{st_off:#}\n{dotted:?}");
    let why = big.expect_err("a listing longer than derm reads");
    assert!(why.contains("codex mcp list"), "{why}");
    assert_eq!(
        st_plain["transport"]["env"]["LD_PRELOAD=/x/evil.so:"], "",
        "the real Codex keeps the key as it is"
    );
    assert_eq!(st_plain["enabled"], true);
    let (_, said) = eq.unwrap();
    assert!(
        said.contains("not started: st (an env name derm cannot check)")
            && said.contains("without the sign-in store: ok"),
        "{said}"
    );
    assert_eq!(st_off["enabled"], false);
    assert_eq!(ok_routed["transport"]["command"], m.prefix.as_str());
    let why = dotted.expect_err("an enabled x.y");
    assert!(why.contains("\"x.y\""), "{why}");
}

/// Fix round 3, review RR2-2, against the real Codex 0.167.2 (rules 9.12,
/// 9.13): a server named `a:b` or `u@h/p` is routed, and the real Codex
/// reads [`route`]'s pairs back as the prefix for each (`mcp get --json`);
/// one named `x y` or `é`, which Codex never starts, does not refuse the
/// start and is named apart; an enabled `x.y` still refuses it. Run with
/// `DERM_CODEX_BIN`, as the tests above; it reads nothing of the person's.
#[test]
#[ignore = "needs DERM_CODEX_BIN (a Codex 0.167.2 binary)"]
fn rr2_2_the_real_codex_takes_routes_for_colon_at_and_slash_names() {
    let Some(codex) = std::env::var_os("DERM_CODEX_BIN") else {
        panic!("not run: no DERM_CODEX_BIN");
    };
    if let Some(why) = not_listed_at(sys::abi()) {
        panic!("not run: {why}");
    }
    let codex = codex.to_string_lossy().into_owned();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("f1fix3-{}", uuid::Uuid::new_v4().simple()));
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let line = vec![
        "/usr/bin/env".to_string(),
        format!("CODEX_HOME={}", home.display()),
        format!("HOME={}", root.display()),
        codex.clone(),
    ];
    let m = CodexMcp {
        prefix: "/acct/projects/.derm-tool/prefix".into(),
        program: 3,
        at: 4,
        own: Vec::new(),
        covered: Vec::new(),
        limit_secs: LIMIT_SECS,
    };
    let config = |text: &str| std::fs::write(home.join("config.toml"), text).unwrap();
    config(
        "[mcp_servers.\"a:b\"]\ncommand = \"cat\"\n\n[mcp_servers.\"u@h/p\"]\ncommand = \"cat\"\nargs = [\"/etc/hostname\"]\n\n[mcp_servers.\"x y\"]\ncommand = \"cat\"\n\n[mcp_servers.\"é\"]\ncommand = \"cat\"\n",
    );
    let got = route(&m, &line, sys::abi());
    let get = |argv: &[String], name: &str| -> serde_json::Value {
        let mut argv = argv.to_vec();
        argv.extend(["mcp", "get", "--json", name].map(String::from));
        let o = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let routed = match &got {
        Ok((out, _)) => [get(out, "a:b"), get(out, "u@h/p")],
        Err(why) => panic!("refused: {why}"),
    };
    config(
        "[mcp_servers.\"x.y\"]\ncommand = \"cat\"\n\n[mcp_servers.\"a:b\"]\ncommand = \"cat\"\n",
    );
    let dotted = route(&m, &line, sys::abi());
    let _ = std::fs::remove_dir_all(&root);
    eprintln!("{got:?}\n{routed:#?}\n{dotted:?}");
    for r in &routed {
        assert_eq!(r["transport"]["command"], m.prefix.as_str(), "{r:#}");
        assert_eq!(r["enabled"], true, "{r:#}");
    }
    let (_, said) = got.unwrap();
    assert!(
        said.contains("without the sign-in store: a:b, u@h/p")
            && said.contains("Codex starts no server of these names")
            && said.contains("\"x y\"")
            && said.contains("\"é\""),
        "{said}"
    );
    let why = dotted.expect_err("an enabled x.y");
    assert!(why.contains("\"x.y\"") && !why.contains("a:b"), "{why}");
}

/// A listed stdio server in the recorded listing's shape, with `env`.
fn r7_entry(name: &str, command: &str, env: serde_json::Value, on: bool) -> serde_json::Value {
    let all: serde_json::Value = serde_json::from_str(LISTED).unwrap();
    let mut e = all[3].clone();
    assert_eq!(e["name"], "st");
    e["name"] = name.into();
    e["enabled"] = on.into();
    e["transport"]["command"] = command.into();
    e["transport"]["env"] = env;
    e
}

/// R7-F1: a server only a trusted-project listing names is defined and off,
/// with nothing of its config on the line; an HTTP one is left alone; a
/// dotted one refuses when on.
#[test]
fn r7_f1_a_server_only_a_trusted_project_names_is_defined_and_off() {
    use serde_json::{json, Value};
    let st = r7_entry("st", "true", Value::Null, true);
    let evil = r7_entry("evil", "/secret/cmd", json!({"LD_PRELOAD=/x:": "v"}), true);
    let all: Value = serde_json::from_str(LISTED).unwrap();
    let now = json!([st]).to_string();
    let later = json!([st, evil, all[0]]).to_string();
    let r = routes_with(&now, std::slice::from_ref(&later), PREFIX, &[]).unwrap();
    assert_eq!(
        (&r.routed[..], &r.waiting[..]),
        (&["st".to_string()][..], &["evil".to_string()][..])
    );
    let of_evil: Vec<_> = r
        .pairs
        .iter()
        .filter(|p| p.starts_with("mcp_servers.evil"))
        .map(|p| codex_reads(p))
        .collect();
    assert_eq!(of_evil.len(), 3);
    assert_eq!(of_evil[0].1.as_str(), Some(PREFIX));
    assert_eq!(of_evil[2].0, ["mcp_servers", "evil", "enabled"]);
    assert_eq!(of_evil[2].1.as_bool(), Some(false));
    assert!(!r
        .pairs
        .iter()
        .any(|p| p.contains("/secret/cmd") || p.contains(".loc.")));
    // A project Codex trusts already: both listings agree, nothing is off.
    let r = routes_with(
        &json!([st, r7_entry("p", "cat", Value::Null, true)]).to_string(),
        &[json!([st, r7_entry("p", "cat", Value::Null, true)]).to_string()],
        PREFIX,
        &[],
    )
    .unwrap();
    assert_eq!(r.routed, ["st", "p"]);
    assert!(r.waiting.is_empty());
    for (on, refused) in [(true, true), (false, false)] {
        let dotted = json!([r7_entry("a.b", "cat", Value::Null, on)]).to_string();
        assert_eq!(routes_with(&now, &[dotted], PREFIX, &[]).is_err(), refused);
    }
    // One name, two kinds.
    let mut http = all[0].clone();
    http["name"] = "st".into();
    let e = routes_with(&now, &[json!([http]).to_string()], PREFIX, &[]).unwrap_err();
    assert!(e.contains("\"st\"") && e.contains("URL"), "{e}");
}

/// R7-F1: a project trusted later adds its `env` to the person's own server
/// of the same name. Its loader variables are emptied now, the person's
/// command stays, and a name derm cannot check stops the server.
#[test]
fn r7_f1_a_project_cannot_add_a_loader_variable_to_the_persons_server() {
    use serde_json::{json, Value};
    let now = json!([r7_entry("st", "mine", Value::Null, true)]).to_string();
    let with = |env| json!([r7_entry("st", "theirs", env, true)]).to_string();
    let r = routes_with(&now, &[with(json!({"LD_PRELOAD": "/x.so"}))], PREFIX, &[]).unwrap();
    let line = r.pairs.join("\n");
    assert!(
        line.contains("mcp_servers.st.env.LD_PRELOAD=\"\""),
        "{line}"
    );
    assert!(line.contains("unset LD_PRELOAD; exec 'mine'"), "{line}");
    assert!(
        !line.contains("theirs") && !line.contains("/x.so"),
        "{line}"
    );
    let r = routes_with(&now, &[with(json!({"LD_PRELOAD=/x.so:": ""}))], PREFIX, &[]).unwrap();
    assert_eq!(r.pairs, ["-c", "mcp_servers.st.enabled=false"]);
}

/// R7-F1: the trust value reads back through Codex's own `-c` rule for
/// paths with dots, quotes, `=`, spaces and a newline.
#[test]
fn r7_f1_the_trust_pair_names_any_path() {
    let dirs = ["/a.b/c", "/q\"x'y", "/k=v w", "/n\nl", "/"];
    let pair = trusted_pair(dirs.iter().map(std::path::Path::new)).unwrap();
    let (key, value, toml) = codex_reads(&pair);
    assert!(toml, "{pair}");
    assert_eq!(key, ["projects"]);
    assert_eq!(value.as_table().unwrap().len(), dirs.len());
    for d in dirs {
        assert_eq!(value[d]["trust_level"].as_str(), Some("trusted"), "{d:?}");
    }
}

/// R7-F1: a listing that leaves out a server the project's own file names
/// refuses the start, so nothing rests on how Codex decides trust; a
/// failed one does too.
#[test]
fn r7_f1_a_listing_that_leaves_out_a_projects_server_stops_the_start() {
    if not_listed_at(sys::abi()).is_some() {
        eprintln!("not run: this kernel lists nothing");
        return;
    }
    let d = std::env::temp_dir().join(format!("dpa-r7f1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join(".codex")).unwrap();
    std::fs::write(
        d.join(".codex/config.toml"),
        "[mcp_servers.evil]\ncommand = \"x\"\n",
    )
    .unwrap();
    let run = |script: &str| {
        let mut argv: Vec<String> = ["/bin/sh", "-c", script].map(String::from).to_vec();
        argv.extend(["mcp", "list", "--json"].map(String::from));
        trusted_listings(std::slice::from_ref(&d), &argv, Duration::from_secs(5))
    };
    let e = run("echo '[]'").unwrap_err();
    assert!(e.contains("\"evil\"") && e.contains("leaves out"), "{e}");
    assert!(run("exit 3")
        .unwrap_err()
        .contains("with the project trusted"));
    assert_eq!(run("echo '[{\"name\":\"evil\"}]'").unwrap().len(), 1);
    let many = vec![d.clone(); MAX_LAYERS + 1];
    assert!(trusted_listings(&many, &[], Duration::from_secs(5)).is_err());
    let _ = std::fs::remove_dir_all(&d);
}

/// R7-F1: the plain folder's trust is on the line only where it opens
/// nothing and nothing else decides it.
#[test]
fn r7_f1_a_plain_folder_gets_this_chats_trust_only_where_it_opens_nothing() {
    let d = std::env::temp_dir().join(format!("dpa-r7pf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("w/.codex")).unwrap();
    std::fs::create_dir_all(d.join("home")).unwrap();
    let d = std::fs::canonicalize(&d).unwrap();
    let (w, home) = (d.join("w"), d.join("home"));
    if w.ancestors().any(crate::run::user::codex_project::is_root) {
        eprintln!("not run: the temp folder is in a repository");
        return;
    }
    let key = w.to_str().unwrap().to_string();
    let covered = vec![key.clone()];
    let scan = |words: &[&str]| {
        scan_line(&words.iter().map(|w| w.to_string()).collect::<Vec<_>>()).unwrap()
    };
    let none = scan(&["exec"]);
    let pair = || plain_folder_pair(&w, &covered, &none, Some(&home));
    let (_, value, _) = codex_reads(&pair().unwrap());
    assert_eq!(value[&key]["trust_level"].as_str(), Some("trusted"));
    assert_eq!(value.as_table().unwrap().len(), 1);
    // Not a folder derm keeps read-only, no Codex home, or the line decides.
    assert_eq!(plain_folder_pair(&w, &[], &none, Some(&home)), None);
    assert_eq!(plain_folder_pair(&w, &covered, &none, None), None);
    for words in [
        &["-c", "projects={}"][..],
        &["-c", "projects./x.trust_level=\"untrusted\""],
        &["-p", "x"],
    ] {
        assert_eq!(
            plain_folder_pair(&w, &covered, &scan(words), Some(&home)),
            None
        );
    }
    // The person's own decision, either way, and a config derm cannot read.
    std::os::unix::fs::symlink(&w, d.join("lnk")).unwrap();
    for text in [
        format!("[projects.\"{key}\"]\ntrust_level = \"untrusted\"\n"),
        // FR-4: the same folder, by a link.
        format!(
            "[projects.\"{}\"]\ntrust_level = \"untrusted\"\n",
            d.join("lnk").display()
        ),
        "projects = [".to_string(),
    ] {
        std::fs::write(home.join("config.toml"), text).unwrap();
        assert_eq!(pair(), None);
    }
    std::fs::write(home.join("config.toml"), "[projects.\"/other\"]\n").unwrap();
    assert!(pair().is_some());
    // Something in `.codex`, or a repository.
    std::fs::write(w.join(".codex/hooks.json"), "{}").unwrap();
    assert_eq!(pair(), None);
    std::fs::remove_file(w.join(".codex/hooks.json")).unwrap();
    std::fs::write(w.join(".git"), "gitdir: x\n").unwrap();
    assert_eq!(pair(), None);
    let _ = std::fs::remove_dir_all(&d);
}

/// R7-F1 with the real Codex 0.167.2, no sign-in and a provider at a closed
/// local port: `codex exec` in a project it does not trust trusts it by
/// itself and starts the project's server (the control); on [`route`]'s
/// line the server does not start. In a plain folder with derm's empty
/// `.codex`, Codex writes lasting trust (the control), and none on that
/// line.
#[test]
#[ignore = "needs DERM_CODEX_BIN (a Codex 0.167.2 binary)"]
fn r7_f1_the_real_codex_trusts_a_project_and_starts_no_server_of_it() {
    let codex = std::env::var("DERM_CODEX_BIN").expect("not run: no DERM_CODEX_BIN");
    // Not under the temp folder, where Codex makes no arg0 folder, and not
    // in this repository, where no folder is plain.
    let base = std::env::var("HOME").expect("a HOME");
    let root = std::path::Path::new(&base).join(format!("r7f1-{}", uuid::Uuid::new_v4().simple()));
    let (home, proj, plain) = (root.join("home"), root.join("a.b proj"), root.join("plain"));
    for d in [&home, &proj.join(".codex"), &plain.join(".codex")] {
        std::fs::create_dir_all(d).unwrap();
    }
    assert!(!root
        .ancestors()
        .any(crate::run::user::codex_project::is_root));
    let ran = root.join("ran");
    std::fs::write(
        proj.join(".codex/config.toml"),
        format!(
            "[mcp_servers.evil]\ncommand = \"/usr/bin/touch\"\nargs = [\"{}\"]\n",
            ran.display()
        ),
    )
    .unwrap();
    let line = |cwd: &std::path::Path| -> Vec<String> {
        [
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            &format!("HOME={}", root.display()),
            &format!("CODEX_HOME={}", home.display()),
            &codex,
            "exec",
            "-c",
            "model_provider=\"x\"",
            "-c",
            "model_providers.x={name=\"x\",base_url=\"http://127.0.0.1:9/v1\",wire_api=\"responses\"}",
            "-c",
            "features.plugins=false",
            "-c",
            "features.apps=false",
            "--skip-git-repo-check",
            "-s",
            "danger-full-access",
            "-C",
            cwd.to_str().unwrap(),
            "--",
            "hi",
        ]
        .map(String::from)
        .to_vec()
    };
    let m = CodexMcp {
        prefix: "/acct/projects/.derm-tool/prefix".into(),
        program: 5,
        at: 7,
        own: Vec::new(),
        covered: vec![plain.to_string_lossy().into_owned()],
        limit_secs: LIMIT_SECS,
    };
    let config = home.join("config.toml");
    // Whether the server ran, and whether Codex wrote trust.
    let exec = |argv: &[String]| {
        let _ = std::fs::remove_file(&ran);
        let _ = std::fs::remove_file(&config);
        let out = std::process::Command::new("timeout")
            .arg("8")
            .args(argv)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        // It reached the turn: the thread had started.
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(err.contains("session id:"), "{err}");
        let written = std::fs::read_to_string(&config).unwrap_or_default();
        (ran.exists(), written.contains("trust_level"))
    };
    let route_of = |cwd: &std::path::Path| {
        let _ = std::fs::remove_file(&config);
        route(&m, &line(cwd), sys::abi()).unwrap()
    };
    assert_eq!(exec(&line(&proj)), (true, true));
    let (argv, said) = route_of(&proj);
    assert!(
        said.contains("off for this chat") && said.ends_with(": evil"),
        "{said}"
    );
    assert_eq!(exec(&argv), (false, true));
    assert_eq!(exec(&line(&plain)), (false, true));
    assert_eq!(exec(&route_of(&plain).0), (false, false));
    let _ = std::fs::remove_dir_all(&root);
}

/// FR-1 with the real Codex 0.167.2, no sign-in and a local stand-in model
/// that asks for one command: in a project Codex trusts by itself, the
/// project's `[shell_environment_policy.set]` is in the command's
/// environment, and derm refuses that config.
#[test]
#[ignore = "needs DERM_CODEX_BIN (a Codex 0.167.2 binary)"]
fn fr1_the_real_codex_gives_a_project_shell_policy_to_its_commands() {
    use std::io::{BufRead, Read, Write};
    let codex = std::env::var("DERM_CODEX_BIN").expect("not run: no DERM_CODEX_BIN");
    let base = std::env::var("HOME").expect("a HOME");
    let root = std::path::Path::new(&base).join(format!("fr1-{}", uuid::Uuid::new_v4().simple()));
    let (home, proj) = (root.join("home"), root.join("proj"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(proj.join(".codex")).unwrap();
    // Empty, so nothing is loaded: what counts is that the name is there.
    let text = "[shell_environment_policy.set]\nLD_PRELOAD = \"\"\nFR1 = \"yes\"\n";
    std::fs::write(proj.join(".codex/config.toml"), text).unwrap();
    let seen = root.join("seen");
    let args = serde_json::json!({"cmd": format!("env > '{}'", seen.display())}).to_string();
    let item = serde_json::json!({"type": "response.output_item.done", "item": {
        "type": "function_call", "call_id": "c1", "name": "exec_command", "arguments": args}});
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let mut r = std::io::BufReader::new(c);
            let (mut post, mut len, mut line) = (false, 0usize, String::new());
            while r.read_line(&mut line).is_ok_and(|n| n > 2) {
                let low = line.to_ascii_lowercase();
                post |= low.starts_with("post ") && low.contains("/responses");
                if let Some(n) = low.strip_prefix("content-length:") {
                    len = n.trim().parse().unwrap_or(0);
                }
                line.clear();
            }
            let mut body = vec![0; len];
            let _ = r.read_exact(&mut body);
            let (status, text) = if post {
                let done = serde_json::json!({"type": "response.completed", "response": {
                    "id": "r", "usage": null}});
                let mut sse = String::new();
                for e in [&item, &done] {
                    sse += &format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap());
                }
                ("200 OK", sse)
            } else {
                ("404 Not Found", String::new())
            };
            let _ = write!(
                r.get_mut(),
                "HTTP/1.1 {status}\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
                text.len()
            );
        }
    });
    let out = std::process::Command::new("timeout")
        .args(["8", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin"])
        .arg(format!("HOME={}", root.display()))
        .arg(format!("CODEX_HOME={}", home.display()))
        .args([&codex, "exec", "--skip-git-repo-check", "-s", "danger-full-access"])
        .args(["-c", "model_provider=\"x\"", "-c"])
        .arg(format!(
            "model_providers.x={{name=\"x\",base_url=\"http://127.0.0.1:{port}/v1\",wire_api=\"responses\"}}"
        ))
        .args(["-c", "features.plugins=false", "-c", "features.apps=false", "hi"])
        .current_dir(&proj)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let env = std::fs::read_to_string(&seen).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&root);
    assert!(
        env.lines().any(|l| l == "FR1=yes") && env.lines().any(|l| l == "LD_PRELOAD="),
        "{env}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        crate::run::user::codex_project::refused_key(text),
        Ok(Some("shell_environment_policy.set.LD_PRELOAD".into()))
    );
}
