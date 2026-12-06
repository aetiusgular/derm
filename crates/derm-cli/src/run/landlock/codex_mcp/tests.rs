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
/// every Codex start, so a name that is not a bare TOML key gets no pair
/// and stays on Codex's own start, named; so does one whose words cannot be
/// passed (a NUL, a number). No pair ever holds a quote in its key.
#[test]
fn pg_f2_a_name_that_is_not_a_bare_key_stays_on_codexs_own_start() {
    let names = ["a.b", "x y", "é", "\"q\"", "k=v", "", "ok_name-1"];
    let entries: Vec<serde_json::Value> = names
        .iter()
        .map(|n| {
            serde_json::json!({"name": n, "enabled": true,
                "transport": {"type": "stdio", "command": "cat", "args": ["/x"], "env": null, "env_vars": [], "cwd": null}})
        })
        .chain(std::iter::once(serde_json::json!({"name": "nul", "enabled": true,
            "transport": {"type": "stdio", "command": "cat", "args": ["a\u{0}b"]}})))
        .chain(std::iter::once(serde_json::json!({"name": "num", "enabled": true,
            "transport": {"type": "stdio", "command": "cat", "args": [1]}})))
        .collect();
    let r = routes(&serde_json::Value::Array(entries).to_string(), PREFIX, &[]).unwrap();
    assert_eq!(r.routed, ["ok_name-1"]);
    let left: Vec<&str> = r.left.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(left, ["a.b", "x y", "é", "\"q\"", "k=v", "", "nul", "num"]);
    for p in r.pairs.iter().filter(|p| *p != "-c") {
        let key = p.split_once('=').unwrap().0;
        assert!(!key.contains('"') && !key.contains('\''), "{p}");
        assert_eq!(key.split('.').count(), 3, "{p}");
    }
    let l = line(&r);
    assert!(
        l.contains("PG-F2") && l.contains("\"a.b\"") && l.contains("ok_name-1"),
        "{l}"
    );
    for n in ["Δ", "a b", "a.b", "a\"b"] {
        assert!(!bare_key(n), "{n}");
    }
    for n in ["a", "A-9_z", "derm_project"] {
        assert!(bare_key(n), "{n}");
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
    assert_eq!(r.left.len(), 1);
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
        limit_secs: LIMIT_SECS,
    };
    let (out, said) = route(&m, &argv, 3);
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

/// A listing that fails or prints what is not Codex's list leaves the line
/// as it was, and says so.
#[test]
fn pg_f2_a_failed_listing_leaves_the_line_as_it_was() {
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
            limit_secs: 5,
        };
        let (out, said) = route(&m, &argv, sys::abi());
        assert_eq!(out, argv, "{script}");
        assert!(
            said.contains("not listed") && said.contains("PG-F2"),
            "{said}"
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
    let r = routes(&text, &m.prefix, &[]).unwrap();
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
