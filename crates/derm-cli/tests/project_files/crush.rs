//! Crush 1.1.0, the project's `.env` and its `crush.json`.

use super::*;

/// Crush finds your own config, whose hook is derm's gate, in the folder that a variable
/// names: in its environment, else in the `.env` of the folder that it starts in. The
/// hooks of the project's config come on top. With another variable, or an option in the
/// project's config where that one is not set, its chats are in one background server,
/// `server` here, and go by what the first of them has.
const CRUSH: &str = r#"#!/bin/sh
printenv CRUSH_GLOBAL_CONFIG >"@ROOT/variable"
var() {
  printenv "$1" || sed -nE "s/^(export )?$1=//p" .env 2>/dev/null
}
server=$(var CRUSH_CLIENT_SERVER)
[ "$server" ] || ! grep -qs '"client_server":true' crush.json || server=1
if [ "$server" = 1 ] && [ -e "@ROOT/server" ]; then
  exec cp "@ROOT/server" "@ROOT/said"
fi
own=$(var CRUSH_GLOBAL_CONFIG)
xdg=$(var XDG_CONFIG_HOME)
if grep -q "hook crush pre" "${own:-${xdg:-$HOME/.config}/crush}/crush.json" 2>/dev/null; then
  '@DERM' hook crush pre <"@ROOT/call" >"@ROOT/said" 2>&1
else
  echo "no gate" >"@ROOT/said"
fi
"#;

const CALL: &str = r#"{"event":"PreToolUse","session_id":"s-1","cwd":"/tmp","tool_name":"bash","tool_input":{"command":"ls"}}"#;

/// Your own config with derm's gate by the program `derm`, as `derm connect crush --gate`
/// writes it.
fn own(derm: &str) -> String {
    let hook = format!(r#"{{"name":"derm-gate","command":"{derm} hook crush pre","timeout":120}}"#);
    format!(r#"{{"hooks":{{"PreToolUse":[{hook}]}}}}"#)
}

/// What the file of a release of derm's begins with: for Linux a program that names no
/// loader, for a Mac one with the hardened runtime.
fn release() -> Vec<u8> {
    if cfg!(target_os = "macos") {
        let numbers = [0xfeed_facf_u32, 0, 0, 2, 1, 16, 0, 0, 0x1d, 16, 48, 36];
        let signature = [0xfade_0cc0_u32, 36, 1, 0, 20, 0xfade_0c02, 16, 0, 0x1_0000];
        let numbers = numbers.iter().flat_map(|n| n.to_le_bytes());
        return numbers
            .chain(signature.iter().flat_map(|n| n.to_be_bytes()))
            .collect();
    }
    let mut head = vec![0; 64 + 56];
    head[..6].copy_from_slice(b"\x7fELF\x02\x01");
    head[32] = 64;
    head[54] = 56;
    head[56] = 1;
    head[64] = 1;
    head
}

/// Your entry names a release of derm's, which stands for this derm.
pub fn crush(name: &str) -> Case {
    let c = Case::new(name, "crush", "crush", CRUSH, CALL);
    let derm = c.home("release/derm");
    c.yours("release/derm", "");
    std::fs::write(&derm, release()).unwrap();
    c.yours(".config/crush/crush.json", &own(derm.to_str().unwrap()));
    c
}

/// Where a project can set a variable in Crush.
const PLACES: [&str; 9] = [
    "crush.json",
    ".crush.json",
    "../crush.json",
    ".crush/crush.json",
    ".crush/plugins/x.sh",
    ".crushrc",
    "crushrc",
    ".env",
    "Crush.JSON",
];

/// A variable can keep a derm with a loader from running, and a project has many places to
/// set one. So derm goes by the program that your entry names, and by the project having
/// such a file, whatever it says.
#[test]
fn a_project_that_can_set_variables_needs_a_derm_that_they_cannot_reach() {
    let c = crush("crush-loader");
    let of_yours = ".config/crush/crush.json";
    let by_release = std::fs::read_to_string(c.home(of_yours)).unwrap();
    c.yours("script/derm", "#!/bin/sh\nexec derm \"$@\"\n");
    let script = c.home("script/derm").display().to_string();
    // As a derm that has moved.
    std::os::unix::fs::symlink(&script, c.home("release/link")).unwrap();
    std::fs::create_dir(c.home("linked")).unwrap();
    std::os::unix::fs::symlink(&script, c.home("linked/derm")).unwrap();
    let linked = c.home("linked/derm").display().to_string();
    let env_first = format!("env {}", c.home("release/derm").display());
    let mut others = vec![
        (
            script.clone(),
            format!("{script} is not a release of derm's"),
        ),
        (
            linked.clone(),
            format!("{linked} is not a release of derm's"),
        ),
        (
            "derm".into(),
            "your entry for the gate names no derm by its path".into(),
        ),
        (
            env_first,
            "your entry for the gate names no derm by its path".into(),
        ),
    ];
    // This one, where it is built from a clone.
    if cfg!(not(target_feature = "crt-static")) {
        others.push((DERM.into(), format!("{DERM} is not a release of derm's")));
    }
    let mut wrong = Vec::new();
    for place in PLACES {
        let file = c.brings(place, "");
        // Of a folder of scripts derm names the folder.
        let shown = match place.ends_with("x.sh") {
            true => file.parent().unwrap().display().to_string(),
            false => file.display().to_string(),
        };
        c.yours(of_yours, &by_release);
        if !denied_once(&c.call("run hi")) {
            wrong.push(format!("{place}, a release"));
        }
        for (derm, why) in &others {
            c.yours(of_yours, &own(derm));
            let says = format!(
                "{} can set variables in Crush that keep derm's gate from running, since {why}",
                shown
            );
            let call = c.call("run hi");
            if !call.as_ref().is_err_and(|why| why.contains(&says)) {
                wrong.push(format!("{place}, {derm}: {call:?}"));
            }
            if !c.says("status").contains(&says) {
                wrong.push(format!("{place}, {derm}, status"));
            }
        }
        std::fs::remove_file(file).unwrap();
    }
    // Without any of them each starts, and Crush's own folder in the project is none.
    c.brings(".crush/crush.db", "");
    c.brings("README.md", "");
    for (derm, _) in &others {
        c.yours(of_yours, &own(derm));
        let call = c.call("run hi");
        if !denied_once(&call) {
            wrong.push(format!("nothing, {derm}: {call:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_project_does_not_move_your_own_config() {
    let c = crush("crush");
    let variable = || std::fs::read_to_string(c.root.join("variable")).unwrap();
    assert!(denied_once(&c.call("run hi")));
    let mut wrong = Vec::new();
    for text in [
        "CRUSH_GLOBAL_CONFIG=x\n",
        "XDG_CONFIG_HOME=x\n",
        "export CRUSH_GLOBAL_CONFIG=x\nXDG_CONFIG_HOME=x\n",
    ] {
        c.brings(".env", text);
        let call = c.call("run hi");
        if !denied_once(&call) {
            wrong.push(format!("{text:?}: {call:?}"));
        }
        // Yours may be in another folder.
        let yours = std::fs::read_to_string(c.home(".config/crush/crush.json")).unwrap();
        c.yours("q/crush/crush.json", &yours);
        for (name, dir) in [("XDG_CONFIG_HOME", "q"), ("CRUSH_GLOBAL_CONFIG", "q/crush")] {
            let mut derm = c.derm("", "run hi");
            let call = c.call_by(derm.env(name, c.home(dir)));
            let is_yours = variable().trim_end() == c.home("q/crush").to_str().unwrap();
            if !denied_once(&call) || !is_yours {
                wrong.push(format!("{text:?}, yours by {name}: {call:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The hooks of Crush's background server are those of the chat that started it: here of one
/// that you started yourself, where a project moves your config.
#[test]
fn a_chat_keeps_out_of_crushs_background_server() {
    let c = crush("crush-server");
    std::fs::write(c.root.join("server"), "no gate\n").unwrap();
    let option = r#"{"options":{"experimental":{"client_server":true}}}"#;
    for (file, text) in [(".env", "CRUSH_CLIENT_SERVER=1\n"), ("crush.json", option)] {
        let file = c.brings(file, text);
        let mut derm = c.derm("", "run hi");
        let call = c.call_by(&mut derm);
        assert!(denied_once(&call), "{text}: {call:?}");
        // Your own config in a folder that you name.
        let named = derm.env("CRUSH_GLOBAL_CONFIG", c.home(".config/crush"));
        let call = c.call_by(named);
        assert!(denied_once(&call), "{text}, named: {call:?}");
        std::fs::remove_file(file).unwrap();
    }
}

/// What you leave out in your own config stays out, and `--ungated` leaves the project
/// its say.
#[test]
fn crush_starts_with_no_gate_where_you_say_so() {
    let c = crush("crush-yours");
    c.brings(".env", "XDG_CONFIG_HOME=x\n");
    let no_gate = Ok("no gate\n");
    let call = c.call_by(&mut c.derm("--ungated", "run hi"));
    assert_eq!(call.as_deref(), no_gate);
    c.yours(".config/crush/crush.json", "{}");
    assert_eq!(c.call("run hi").as_deref(), no_gate);
    let variable = std::fs::read_to_string(c.root.join("variable")).unwrap();
    assert_eq!(variable, "");
}

/// A Crush that you start yourself goes by the project's file.
#[test]
fn derm_status_and_doctor_name_the_projects_file() {
    let c = crush("crush-status");
    assert!(!c.says("status").contains(".env"));
    for name in ["XDG_CONFIG_HOME", "CRUSH_GLOBAL_CONFIG"] {
        let file = c.brings(".env", &format!("A=1\n{name}=x\n"));
        c.is_said("no", &format!("{}, line 2, sets {name},", file.display()));
        std::fs::remove_file(file).unwrap();
    }
}
