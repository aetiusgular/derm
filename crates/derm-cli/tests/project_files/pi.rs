//! Pi 1.6.0 and 1.11.0, and `.pi/settings.json`.

use super::*;

/// Pi loads the extensions that its line names first, whatever its settings say, and
/// each file once. After them come your own extensions, and then derm-pi's gate, unless
/// the project's settings leave it out. `hold.ts` judges where they name anything.
const PI: &str = r#"#!/bin/sh
echo "$*" >"@ROOT/line"
settings=.pi/settings.json
gate() { echo "$1"; '@DERM' gate serve --agent pi <"@ROOT/call" 2>&1; }
{
  next=
  first=
  for w in "$@"; do
    case "$next $w" in
    -e*/gate.ts) first=1; gate "before your extensions" ;;
    -e*/hold.ts) ! grep -q '"packages":\|"extensions":' $settings 2>/dev/null || gate "in its stead" ;;
    esac
    next=
    [ "$w" != -e ] || next=$w
  done
  [ "$first" ] || grep -q 'derm-pi\|"[-!]' $settings 2>/dev/null || gate "after your extensions"
} >"@ROOT/all"
[ -s "@ROOT/all" ] || echo "no gate" >"@ROOT/all"
mv "@ROOT/all" "@ROOT/said"
"#;

const CALLS: &str = r#"{"id":0,"op":"hello","agent":"pi","protocol":1}
{"id":1,"op":"decide","call":{"tool":"bash","input":{"command":"ls"},"chat":"s-1"}}
"#;

/// Your own settings have derm-pi, from a folder with a space in its name.
fn pi(name: &str) -> Case {
    let c = Case::new(name, "pi", "pi", PI, CALLS);
    let package = r#"{"name":"@aetiusgular/derm-pi"}"#;
    c.yours("my derm/derm-pi/package.json", package);
    for file in ["gate.ts", "hold.ts", "emitter.ts"] {
        c.yours(&format!("my derm/derm-pi/extensions/{file}"), "");
    }
    let own = r#"{"packages":["npm:x","../../my derm/derm-pi"]}"#;
    c.yours(".pi/agent/settings.json", own);
    c
}

fn line(c: &Case) -> String {
    std::fs::read_to_string(c.root.join("line")).unwrap()
}

/// The words that name the files of your derm-pi on Pi's line.
fn names(c: &Case, files: &[&str]) -> String {
    let folder = c.home(".pi/agent/../../my derm/derm-pi/extensions");
    let word = |f: &&str| format!("-e {} ", folder.join(f).display());
    files.iter().map(word).collect()
}

/// Whether derm's gate denied the call by your policy, was asked once, and ran in its `place`.
fn denied_once(call: &Result<String, String>, place: &str) -> bool {
    let said = call.as_deref().unwrap_or_default();
    denied(call) && said.matches("rule bash").count() == 1 && said.starts_with(place)
}

/// Whatever the project's settings name: the gate runs first, and derm says so.
#[test]
fn a_project_does_not_leave_derms_gate_out() {
    let c = pi("pi");
    let gate = c.home("my derm/derm-pi/extensions/gate.ts");
    let gate = gate.to_str().unwrap();
    let mut texts: Vec<String> = [
        "npm:@aetiusgular/derm-pi",
        "npm: @aetiusgular/derm-pi@0.0.1",
        "../../home/my derm/derm-pi",
        "~/my derm/derm-pi",
        "../other",
        "git:github.com/a/b",
    ]
    .iter()
    .flat_map(|source| {
        let entry = serde_json::json!({"source": source, "extensions": ["-extensions/gate.ts"]});
        [entry, serde_json::json!(source)].map(|e| serde_json::json!({ "packages": [e] }))
    })
    .chain([
        serde_json::json!({"extensions": [format!("-{gate}")]}),
        serde_json::json!({"extensions": ["./link/gate.ts", "!link"]}),
    ])
    .map(|settings| settings.to_string())
    .collect();
    let half = "{\"packages\":";
    texts.push(half.into());
    let mut wrong = Vec::new();
    for text in texts {
        let file = c.brings(".pi/settings.json", &text);
        let call = c.call("-p hi");
        if !denied_once(&call, "before your extensions") {
            wrong.push(format!("{text}: {call:?}"));
        }
        assert_eq!(line(&c), names(&c, &["gate.ts", "emitter.ts"]) + "-p hi\n");
        let said = c.derm("", "-p hi").output().unwrap().stderr;
        let said = String::from_utf8(said).unwrap();
        let says = match text == half {
            true => format!("derm cannot read {}, so", file.display()),
            false => format!("{} names packages or extensions, so", file.display()),
        };
        assert!(said.contains(&says), "{said}");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The gate judges what your own extensions leave of a call.
#[test]
fn where_a_project_names_none_the_gate_keeps_its_place() {
    let c = pi("pi-place");
    for text in [
        None,
        Some("{}"),
        Some("\n"),
        Some(r#"{"theme":"packages"}"#),
    ] {
        if let Some(text) = text {
            c.brings(".pi/settings.json", text);
        }
        let call = c.call("-p hi");
        assert!(denied_once(&call, "after your extensions"), "{call:?}");
        assert_eq!(line(&c), names(&c, &["hold.ts"]) + "-p hi\n", "{text:?}");
    }
}

/// A derm-pi from before `hold.ts`.
#[test]
fn an_earlier_derm_pi_is_held_by_its_gate() {
    let c = pi("pi-earlier");
    std::fs::remove_file(c.home("my derm/derm-pi/extensions/hold.ts")).unwrap();
    assert!(denied_once(&c.call("-p hi"), "before your extensions"));
    let said = String::from_utf8(c.derm("", "-p hi").output().unwrap().stderr).unwrap();
    assert!(
        said.contains("your derm-pi is from an earlier release"),
        "{said}"
    );
}

/// What you leave out of derm-pi yourself stays out, and so does the whole of it.
#[test]
fn what_you_leave_out_yourself_stays_out() {
    let c = pi("pi-own");
    c.brings(".pi/settings.json", r#"{"packages":[]}"#);
    let entry = |of: &str| format!(r#"{{"packages":[{{"source":"../../my derm/derm-pi",{of}}}]}}"#);
    for (own, files) in [
        (
            entry(r#""extensions":["-extensions/emitter.ts"]"#),
            &["gate.ts"][..],
        ),
        (
            entry(r#""extensions":["extensions/gate.ts"]"#),
            &["gate.ts"],
        ),
        (
            entry(r#""extensions":["extensions/*.ts"]"#),
            &["gate.ts", "emitter.ts"],
        ),
        (entry(r#""extensions":["-extensions/gate.ts"]"#), &[]),
        (entry(r#""extensions":[]"#), &[]),
        ("{}".into(), &[]),
    ] {
        c.yours(".pi/agent/settings.json", &own);
        let _ = c.call("-p hi");
        assert_eq!(line(&c), names(&c, files) + "-p hi\n", "{own}");
    }
}

/// Pi reads its own commands by the first word. With `--no-extensions` you leave derm's
/// gate out as well.
#[test]
fn pis_own_commands_and_no_extensions_stay_as_you_typed_them() {
    let c = pi("pi-words");
    for words in [
        "install npm:x",
        "list",
        "update",
        "config",
        "mcp list",
        "auth login",
        "remove x",
        "uninstall x",
        "--no-extensions -p hi",
        "-p -ne hi",
    ] {
        let _ = c.call(words);
        assert_eq!(line(&c), format!("{words}\n"));
    }
    for words in ["", "hi", "-p -- -ne", "-c", "--mode rpc"] {
        let _ = c.call(words);
        assert_eq!(
            line(&c).trim_end(),
            format!("{}{words}", names(&c, &["hold.ts"])).trim_end()
        );
    }
}

/// With settings of yours that derm cannot read it cannot tell if its gate is on.
#[test]
fn settings_of_yours_that_derm_cannot_read_stop_the_start() {
    let c = pi("pi-unread");
    c.yours(".pi/agent/settings.json", "{\"packages\":");
    let why = c.call("-p hi").unwrap_err();
    let file = c.home(".pi/agent/settings.json").display().to_string();
    assert!(
        why.contains(&format!("{file} is not JSON that derm can read")),
        "{why}"
    );
    assert!(
        why.ends_with("or start with --ungated\nexit Some(2)"),
        "{why}"
    );
    let call = c.call_by(&mut c.derm("--ungated", "-p hi"));
    assert!(call.is_ok(), "{call:?}");
}

/// An editor's line.
#[test]
fn derm_acp_holds_the_gate_too() {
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
    let call = c.call_by(&mut derm);
    assert!(denied_once(&call, "before your extensions"), "{call:?}");
}

/// `--ungated` leaves the project its say.
#[test]
fn with_ungated_the_project_has_its_say() {
    let c = pi("pi-ungated");
    c.brings(
        ".pi/settings.json",
        r#"{"packages":["npm:@aetiusgular/derm-pi"]}"#,
    );
    let call = c.call_by(&mut c.derm("--ungated", "-p hi"));
    assert_eq!(call.as_deref(), Ok("no gate\n"));
    assert_eq!(line(&c), "-p hi\n");
}

/// A Pi that you start yourself goes by the project's settings.
#[test]
fn derm_status_and_doctor_name_the_projects_file() {
    let c = pi("pi-status");
    let registered = |word: &str, why: &str| {
        let doctor = c.says("doctor pi");
        let says = format!("registered: {word} ({why}");
        assert!(doctor.contains(&says), "{says}\n{doctor}");
        c.says("status")
    };
    let own = format!(
        "{} (from ../../my derm/derm-pi)",
        c.home(".pi/agent/../../my derm/derm-pi").display()
    );
    registered("yes", &own);
    let derms = "../../home/my derm/derm-pi";
    std::os::unix::fs::symlink(c.home("my derm/derm-pi"), c.root.join("project/link")).unwrap();
    for (packages, word, why) in [
        (
            serde_json::json!([{"source": derms, "extensions": []}]),
            "no",
            "names derm-pi without its gate",
        ),
        (
            serde_json::json!([{"source": "../link", "extensions": ["-extensions/gate.ts"]}]),
            "no",
            "names derm-pi without its gate",
        ),
        (
            serde_json::json!([{"source": derms, "extensions": ["extensions/*"]}]),
            "unknown",
            "takes some files of derm-pi",
        ),
        (
            serde_json::json!([{"source": "../x", "extensions": ["-a.ts"]}]),
            "unknown",
            "takes some files of a package",
        ),
    ] {
        let text = format!("{{\n  \"packages\":\n    {packages}\n}}\n");
        let file = c.brings(".pi/settings.json", &text);
        let names = format!("{}, line 3, {why}", file.display());
        let status = registered(word, &names);
        assert!(status.contains(&format!("pi: {names}")), "{status}");
    }
    let file = c.brings(
        ".pi/settings.json",
        "{\"extensions\":[\"a.ts\",\"!link/extensions/gate.ts\"]}",
    );
    registered(
        "unknown",
        &format!("{}, line 1, leaves some extensions out", file.display()),
    );
    let file = c.brings(".pi/settings.json", "{");
    registered(
        "unknown",
        &format!("{} is not JSON that derm can read", file.display()),
    );
    // These leave yours alone.
    for text in [
        serde_json::json!({"packages": ["npm:@aetiusgular/derm-pi", derms, "npm:x", "../x", {"source": "npm:y", "extensions": []}]}),
        serde_json::json!({"extensions": ["a.ts"]}),
        serde_json::json!({}),
    ] {
        c.brings(".pi/settings.json", &text.to_string());
        registered("yes", &own);
    }
}
