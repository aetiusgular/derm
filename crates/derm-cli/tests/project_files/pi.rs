//! Pi 1.6.0 and `.pi/settings.json`.

use super::*;

/// Pi goes by the project's entry for a package and not by yours. None of the
/// entries here loads derm's gate.
const PI: &str = r#"#!/bin/sh
if grep -q derm-pi .pi/settings.json 2>/dev/null; then
  echo "no gate" >"@ROOT/said"
else
  '@DERM' gate serve --agent pi <"@ROOT/call" >"@ROOT/said" 2>&1
fi
"#;

const CALLS: &str = r#"{"id":0,"op":"hello","agent":"pi","protocol":1}
{"id":1,"op":"decide","call":{"tool":"bash","input":{"command":"ls"},"chat":"s-1"}}
"#;

/// Your own settings have derm-pi.
fn pi(name: &str) -> Case {
    let c = Case::new(name, "pi", "pi", PI, CALLS);
    let own = r#"{"packages":["npm:@aetiusgular/derm-pi"]}"#;
    c.yours(".pi/agent/settings.json", own);
    c
}

/// derm names the file and the line, and what to do.
#[test]
fn derm_does_not_start_where_a_project_names_derm_pi() {
    let c = pi("pi");
    let copy = c.root.join("project/copy");
    std::fs::create_dir_all(&copy).unwrap();
    let package = r#"{"name":"@aetiusgular/derm-pi"}"#;
    std::fs::write(copy.join("package.json"), package).unwrap();
    let by_url = format!("file://{}/%63opy", c.root.join("project").display());
    for source in [
        "npm:@aetiusgular/derm-pi",
        "npm: @aetiusgular/derm-pi@0.0.1",
        "../copy",
        copy.to_str().unwrap(),
        &by_url,
    ] {
        let entry = serde_json::json!({"source": source, "extensions": []});
        for entry in [entry, serde_json::json!(source)] {
            let text = format!("{{\n  \"packages\": [\n    \"npm:x\",\n    {entry}\n  ]\n}}\n");
            let file = c.brings(".pi/settings.json", &text);
            let why = c.call("-p hi").unwrap_err();
            let names = format!("{}, line 4, names derm-pi", file.display());
            let end = ": take the entry out, or start with --ungated\nexit Some(2)";
            assert!(why.contains(&names) && why.ends_with(end), "{entry}: {why}");
        }
    }
    // What derm cannot read may name it.
    for text in [r#"{"packages":["\ud800"]}"#, "{"] {
        c.brings(".pi/settings.json", text);
        let why = c.call("-p hi").unwrap_err();
        let fix = "derm cannot tell if it takes derm's gate away: fix it or move it";
        assert!(why.contains(fix), "{text}: {why}");
    }
}

#[test]
fn pi_starts_where_a_project_does_not_name_derm_pi() {
    let c = pi("pi-ok");
    assert!(denied(&c.call("-p hi")));
    std::fs::create_dir_all(c.root.join("project/.pi")).unwrap();
    assert!(denied(&c.call("-p hi")));
    let other = r#"{"packages":["npm:@aetiusgular/other","npm:x","./here","git:github.com/a/b"]}"#;
    for text in [other, "{}", "\n"] {
        c.brings(".pi/settings.json", text);
        assert!(denied(&c.call("-p hi")), "{text}");
    }
}

/// An editor's line takes no `--ungated`.
#[test]
fn derm_acp_does_not_start_there_either() {
    let c = pi("pi-acp");
    c.brings(
        ".pi/settings.json",
        r#"{"packages":["npm:@aetiusgular/derm-pi"]}"#,
    );
    let mut derm = Command::new(DERM);
    derm.args(["acp", "pi", "--boundary", "none", "--no-daemon", "--"]);
    let run = c.derm("", "");
    let envs = run.get_envs().filter_map(|(k, v)| Some((k, v?)));
    derm.env_clear().envs(envs).stdin(Stdio::null());
    derm.current_dir(run.get_current_dir().unwrap());
    let why = c.call_by(&mut derm).unwrap_err();
    assert!(why.ends_with(": take the entry out\nexit Some(2)"), "{why}");
}

/// With `--ungated`, and where your own settings have no derm-pi.
#[test]
fn pi_starts_with_no_gate_where_you_say_so() {
    let c = pi("pi-ungated");
    let file = c.brings(
        ".pi/settings.json",
        r#"{"packages":[{"source":"npm:@aetiusgular/derm-pi","extensions":[]}]}"#,
    );
    let mut derm = c.derm("--ungated", "-p hi");
    let said = String::from_utf8(derm.output().unwrap().stderr).unwrap();
    let names = format!("--ungated: {}, line 1, names derm-pi", file.display());
    assert!(said.contains(&names), "{said}");
    assert_eq!(c.call_by(&mut derm).as_deref(), Ok("no gate\n"));
    c.yours(".pi/agent/settings.json", "{}");
    assert_eq!(c.call("-p hi").as_deref(), Ok("no gate\n"));
}

/// A Pi that you start yourself goes by the project's entry.
#[test]
fn derm_status_and_doctor_name_the_projects_file() {
    let c = pi("pi-status");
    assert!(c.says("doctor pi").contains("registered: yes"));
    let file = c.brings(
        ".pi/settings.json",
        r#"{"packages":["npm:@aetiusgular/derm-pi@0.0.1"]}"#,
    );
    let names = format!("{}, line 1, names derm-pi", file.display());
    let status = c.says("status");
    assert!(status.contains(&format!("pi: {names}")), "{status}");
    assert!(!status.contains("--ungated"), "{status}");
    let doctor = c.says("doctor pi");
    let registered = format!("registered: no ({names}");
    assert!(doctor.contains(&registered), "{doctor}");
}
