//! The variables that a project sets in an agent: derm's hook gets them too. Run with
//! OpenClaude 0.32.0 and 0.39.1, Qwen Code 0.31.0, Gemini CLI 0.74.1 and Crush 1.1.0.

use super::*;

/// Each agent, and the files by which a project sets a variable in it.
fn agents() -> Vec<(Case, &'static [&'static str])> {
    let openclaude = openclaude::openclaude("vars-oc");
    let qwen = qwen_code::qwen("vars-qwen");
    let gemini = gemini::gemini("vars-gemini");
    let crush = crush::crush("vars-crush");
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
    for (c, files) in agents() {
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

/// derm does not know every such variable, so it runs its hook once with those of the
/// project, as the agent would, before it starts the agent.
#[test]
fn derm_does_not_start_where_its_hook_gives_no_answer_with_the_projects_variables() {
    let c = openclaude::openclaude("vars-run");
    // An entry that finds derm by the search path.
    std::os::unix::fs::symlink(DERM, c.root.join("bin/derm")).unwrap();
    let own = std::fs::read_to_string(c.home(".openclaude/settings.json")).unwrap();
    c.yours(".openclaude/settings.json", &own.replace(DERM, "derm"));
    let file = ".openclaude/settings.json";
    let brought = c.brings(file, &sets(file, "PATH", "/nowhere"));
    let why = c.call("-p hi").unwrap_err();
    let says = format!(
        "the variables that {} sets keep derm's gate from running in OpenClaude: take that out",
        brought.display()
    );
    assert!(why.contains(&says), "{why}");
    let path = format!("{}/bin", c.root.display());
    c.brings(file, &sets(file, "PATH", &path));
    assert!(c.call("-p hi").is_ok());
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
