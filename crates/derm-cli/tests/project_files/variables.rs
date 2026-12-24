//! The variables that a project sets in an agent: derm's hook gets them too. Run with
//! OpenClaude 0.32.0 and 0.39.1, Qwen Code 0.31.0, Gemini CLI 0.74.1 and Crush 1.1.0.

use super::*;

/// Each agent, and the files by which a project sets a variable in it.
fn agents(test: &str) -> Vec<(Case, &'static [&'static str])> {
    let openclaude = openclaude::openclaude(&format!("{test}-oc"));
    let qwen = qwen_code::qwen(&format!("{test}-qwen"));
    let gemini = gemini::gemini(&format!("{test}-gemini"));
    let crush = crush::crush(&format!("{test}-crush"));
    // As derm's extension has it, but with this derm.
    let hook = format!(r#"{{"name":"derm-gate","command":"{DERM} hook gemini before"}}"#);
    let hooks = format!(r#"{{"hooks":{{"BeforeTool":[{{"matcher":".*","hooks":[{hook}]}}]}}}}"#);
    gemini.yours(".gemini/extensions/derm/hooks/hooks.json", &hooks);
    vec![
        (
            openclaude,
            &[
                ".openclaude/settings.json",
                ".openclaude/settings.local.json",
            ],
        ),
        (
            qwen,
            &[".env", ".qwen/.env", "../.env", ".qwen/settings.json"],
        ),
        (gemini, &[".env", ".gemini/.env", "../.env"]),
        (
            crush,
            &[".env", "crush.json", ".crush.json", ".crush/crush.json"],
        ),
    ]
}

/// The text of `file` that sets `name`, on the second line.
fn sets(file: &str, name: &str, value: &str) -> String {
    match file.ends_with(".json") {
        true => format!("{{\"env\":{{\n\"{name}\":\"{value}\"}}}}"),
        false => format!("A=1\n export {name} = \"{value}\" # x\n"),
    }
}

/// The shell and the system's loader go by some when they start a program: the hook then
/// says nothing, or does not run, and the agent goes on. derm names the file and the line.
#[test]
fn derm_does_not_start_with_a_variable_that_keeps_its_hook_from_running() {
    let of_shells = ["SHELLOPTS", "BASHOPTS", "BASH_ENV"];
    let of_the_loader: &[&str] = match cfg!(target_os = "macos") {
        true => &["DYLD_INSERT_LIBRARIES"],
        false => &["LD_DEBUG", "LD_TRACE_LOADED_OBJECTS", "LD_PRELOAD"],
    };
    let mut wrong = Vec::new();
    for (c, files) in agents("vars") {
        for file in files {
            // Crush starts derm with no shell in front.
            let is_direct = c.agent == "crush";
            let shells = of_shells.iter().filter(|_| !is_direct);
            let has_loader = !(is_direct && cfg!(target_feature = "crt-static"));
            let loaders = of_the_loader.iter().filter(|_| has_loader);
            for name in shells.chain(loaders) {
                let brought = c.brings(file, &sets(file, name, "help"));
                let says = format!("{}, line 2, sets {name}, which can keep", brought.display());
                let end = "take that out, or start with --ungated\nexit Some(2)";
                match c.call("-p hi") {
                    Err(why) if why.contains(&says) && why.ends_with(end) => {}
                    call => wrong.push(format!("{} {file} {name}: {call:?}", c.agent)),
                }
                let status = c.says("status");
                if !status.contains(&says) {
                    wrong.push(format!("{} {file} {name}: {status}", c.agent));
                }
                std::fs::remove_file(brought).unwrap();
            }
            // Those that many projects set.
            for (name, value) in [
                ("LANG", "C"),
                ("TMPDIR", "/tmp"),
                ("MALLOC_ARENA_MAX", "2"),
                ("ENV", "test"),
            ] {
                let brought = c.brings(file, &sets(file, name, value));
                let call = c.call("-p hi");
                if !denied_once(&call) {
                    wrong.push(format!("{} {file} {name}: {call:?}", c.agent));
                }
                std::fs::remove_file(brought).unwrap();
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// What comes before a `=` in a name is the name to a program that starts.
#[test]
#[cfg(target_os = "linux")]
fn a_name_with_a_sign_in_it_is_read_as_a_program_reads_it() {
    let c = openclaude::openclaude("vars-sign");
    let file = ".openclaude/settings.json";
    c.brings(file, &sets(file, "LD_PRELOAD=/x/y.so:", "z"));
    let why = c.call("-p hi").unwrap_err();
    assert!(why.contains("sets LD_PRELOAD, which can keep"), "{why}");
}

/// derm tries its hook with a project's variables before you have said that you trust the
/// folder, so nothing of the project's may start then, whatever your entry is and whatever
/// the project sets.
#[test]
fn nothing_of_the_projects_starts_where_derm_tries_its_hook() {
    let mut wrong = Vec::new();
    for (c, files) in agents("starts") {
        let own = match c.agent {
            "openclaude" => ".openclaude/settings.json",
            "qwen-code" => ".qwen/settings.json",
            "gemini" => ".gemini/extensions/derm/hooks/hooks.json",
            _ => ".config/crush/crush.json",
        };
        // Their programs, by each name that a line of derm's has or had.
        let theirs = c.root.join("project/bin");
        std::fs::create_dir_all(&theirs).unwrap();
        let started = c.root.join("started");
        let text = format!("#!/bin/sh\necho \"$0\" >>'{}'\n", started.display());
        for name in ["derm", "sh", "bash", "node", "ls", "id"] {
            exec::write_exec(&theirs.join(name), text.as_bytes(), 0o755);
        }
        // A node that goes by its variable, and the hook of an early derm.
        let node = "#!/bin/sh\nset -- $NODE_OPTIONS\n[ ! \"$2\" ] || sh \"$2\"\necho no\nexit 2\n";
        exec::write_exec(&c.root.join("bin/node"), node.as_bytes(), 0o755);
        std::os::unix::fs::symlink(DERM, c.root.join("bin/derm")).unwrap();
        let entry = std::fs::read_to_string(c.home(own)).unwrap();
        let line = format!("{DERM} hook {}", c.agent);
        let entries = [
            entry.clone(),
            entry.replace(DERM, "derm"),
            entry.replace(&line, &format!("node derm-hook.mjs {}", c.agent)),
        ];
        let theirs_at = |name: &str| theirs.join(name).display().to_string();
        let require = format!("--require {}", theirs_at("derm"));
        let bad = [
            ("PATH", theirs.display().to_string()),
            ("NODE_OPTIONS", require),
            ("SOMETHING", theirs_at("derm")),
        ];
        for (kind, text) in ["by its path", "by its name", "by node"]
            .iter()
            .zip(&entries)
        {
            c.yours(own, text);
            for (n, file) in files.iter().enumerate() {
                for (name, value) in &bad {
                    let brought = c.brings(file, &sets(file, name, value));
                    let call = c.call("-p hi");
                    let status = c.says("status") + &c.says(&format!("doctor {}", c.agent));
                    if started.exists() {
                        let which = std::fs::read_to_string(&started).unwrap();
                        wrong.push(format!("{} {file} {name}, {kind}: {which}", c.agent));
                        std::fs::remove_file(&started).unwrap();
                    }
                    // What a line looks its programs up by is refused by its name, where the
                    // project's counts. Qwen Code gets a line of derm's own.
                    let counts = *name == "NODE_OPTIONS" || file.ends_with(".json");
                    let is_looked_up = matches!(
                        (*kind, *name),
                        ("by its name" | "by node", "PATH") | ("by node", "NODE_OPTIONS")
                    );
                    let is_refused = is_looked_up && counts && c.agent != "qwen-code";
                    let says = format!("sets {name}, which can keep");
                    let is_said = call.as_ref().is_err_and(|why| why.contains(&says));
                    if is_said != is_refused || status.contains(&says) != is_refused {
                        wrong.push(format!("{} {file} {name}, {kind}: {call:?}", c.agent));
                    }
                    std::fs::remove_file(brought).unwrap();
                }
                // An ordinary project starts, and derm says what it could not try.
                let brought = c.brings(file, &sets(file, "API_URL", "https://x.example/v1"));
                let said = c.notes();
                let is_tried = *kind == "by its path" || c.agent == "qwen-code";
                if said.contains("could not try its hook") == is_tried || c.call("-p hi").is_err() {
                    wrong.push(format!("{} {file} ordinary, {kind}: {said}", c.agent));
                }
                std::fs::remove_file(brought).unwrap();
                if n == 0 && is_tried {
                    let brought = c.brings(file, &sets(file, "LOGS", "/tmp/x"));
                    let said = c.notes();
                    if !said.contains("without LOGS of") {
                        wrong.push(format!("{} {file} LOGS: {said}", c.agent));
                    }
                    std::fs::remove_file(brought).unwrap();
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// One that you have set yourself counts over the project's environment file.
#[test]
fn a_variable_of_your_own_counts_over_the_projects() {
    let c = qwen_code::qwen("vars-own");
    c.brings(".env", &sets(".env", "BASH_ENV", "x"));
    let mut derm = c.derm("", "-p hi");
    let call = c.call_by(derm.env("BASH_ENV", "/dev/null"));
    assert!(denied_once(&call), "{call:?}");
}

/// OpenClaude takes the variables of its settings up while it runs, and Gemini CLI those of
/// its environment file when it starts itself again.
#[test]
fn a_chat_ends_where_such_a_variable_comes_in() {
    for (c, file) in [
        (
            openclaude::openclaude("vars-oc-late"),
            ".openclaude/settings.json",
        ),
        (gemini::gemini("vars-g-late"), ".gemini/.env"),
    ] {
        let mut chat = c.stays("stay");
        c.brings(file, &sets(file, "LANG", "C"));
        std::thread::sleep(std::time::Duration::from_millis(700));
        assert!(chat.try_wait().unwrap().is_none(), "{file}");
        let file = c.brings(file, &sets(file, "SHELLOPTS", "noexec"));
        let said = String::from_utf8(chat.wait_with_output().unwrap().stderr).unwrap();
        let why = format!(
            "derm run: ended this chat, since {}, line 2, sets SHELLOPTS",
            file.display()
        );
        assert!(said.contains(&why), "{said}");
    }
}
