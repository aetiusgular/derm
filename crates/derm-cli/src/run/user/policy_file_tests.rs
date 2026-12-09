use std::os::unix::fs::{symlink, PermissionsExt};

use serde_json::json;

use super::*;

const DERM: &str = "/usr/local/bin/derm";
const HOME: &str = "/var/lib/derm/agents/box";

/// A system root of the test's own, with an `etc`.
struct Top(PathBuf);

impl Top {
    fn new() -> Top {
        let t = std::env::temp_dir().join(format!("derm-pf-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(t.join("etc")).unwrap();
        for d in [t.clone(), t.join("etc")] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Top(t)
    }
    fn at(&self) -> Place<'_> {
        // SAFETY: geteuid(2) takes nothing and always succeeds.
        let root = unsafe { libc::geteuid() };
        Place { top: &self.0, root }
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn ready(&self, harness: &str) -> Result<[String; 2], String> {
        ready(self.at(), harness, "box", DERM, HOME)
    }
}

impl Drop for Top {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Acceptance line 4: with no file, or one that is not exactly root's and
/// derm's, a driven chat does not start, and the text says what to run.
#[test]
fn g4_a_driven_chat_starts_only_with_roots_file_as_this_derm_writes_it() {
    let t = Top::new();
    let fix = "sudo /usr/local/bin/derm agents policy box --write";
    for h in ["claude-code", "codex"] {
        let e = t.ready(h).unwrap_err();
        assert!(e.contains(fix), "nothing there: {e}");
    }
    let said = write(t.at(), "box", DERM, HOME).unwrap();
    assert_eq!(said.len(), 4, "{said:?}");
    for (h, over, name) in FILES {
        let dir = t.p(&format!("etc/derm/policy/box/{h}"));
        let want = [dir.clone(), t.p(over)].map(|p| p.to_str().unwrap().to_string());
        assert_eq!(t.ready(h), Ok(want.clone()));
        let file = dir.join(name);
        let text = std::fs::read_to_string(&file).unwrap();
        let refused = |what: &str| {
            let e = t.ready(h).unwrap_err();
            assert!(e.contains(fix), "{h}, {what}: {e}");
        };
        std::fs::write(&file, format!("{text} ")).unwrap();
        refused("another text");
        std::fs::write(&file, &text).unwrap();
        std::fs::write(dir.join("more"), "").unwrap();
        refused("a file beside it, which the bind would bring too");
        std::fs::remove_file(dir.join("more")).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        refused("others can write it");
        std::fs::remove_file(&file).unwrap();
        refused("gone");
        symlink("/dev/null", &file).unwrap();
        refused("a link");
        std::fs::remove_file(&file).unwrap();
        // Written again, it is right again, and no folder is made twice.
        assert_eq!(write(t.at(), "box", DERM, HOME).unwrap().len(), 2);
        assert_eq!(t.ready(h), Ok(want));
    }
    let made = std::fs::read_to_string(t.p("etc/derm/policy/made")).unwrap();
    let both = format!("{0}/etc/claude-code\n{0}/etc/codex\n", t.0.display());
    assert_eq!(made, both, "what the uninstaller may take away");
    // SAFETY: as in `Top::at`.
    let root = unsafe { libc::geteuid() } + 1;
    let other = Place { top: &t.0, root };
    assert!(
        ready(other, "codex", "box", DERM, HOME).is_err(),
        "not root's"
    );
    assert!(t.ready("pi").is_err());
    assert!(ready(t.at(), "codex", "other", DERM, HOME).is_err());
}

/// Acceptance line 5, the company file: what is there is neither covered nor
/// changed; the chat is refused, and the text names it.
#[test]
fn g4_a_companys_policy_is_never_covered() {
    let t = Top::new();
    let own = t.p("etc/claude-code/managed-settings.json");
    std::fs::create_dir(t.p("etc/claude-code")).unwrap();
    std::fs::set_permissions(t.p("etc/claude-code"), PermissionsExt::from_mode(0o755)).unwrap();
    std::fs::write(&own, "{\"theirs\": 1}").unwrap();
    write(t.at(), "box", DERM, HOME).unwrap();
    assert_eq!(std::fs::read_to_string(&own).unwrap(), "{\"theirs\": 1}");
    let made = std::fs::read_to_string(t.p("etc/derm/policy/made")).unwrap();
    assert!(
        !made.contains("claude-code"),
        "not derm's to remove: {made}"
    );
    let e = t.ready("claude-code").unwrap_err();
    assert!(
        e.contains("managed-settings.json") && e.contains("company"),
        "{e}"
    );
    assert!(t.ready("codex").is_ok(), "each harness for itself");
    std::fs::write(t.p("etc/codex/config.toml"), "").unwrap();
    assert!(t.ready("codex").unwrap_err().contains("config.toml"));
}

/// A folder of `/etc` that is a link, or that others can write, is no place
/// to bind over.
#[test]
fn g4_the_place_in_etc_must_be_roots() {
    let t = Top::new();
    write(t.at(), "box", DERM, HOME).unwrap();
    let codex = t.p("etc/codex");
    std::fs::set_permissions(&codex, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(t.ready("codex").is_err());
    std::fs::remove_dir(&codex).unwrap();
    symlink(t.p("etc/claude-code"), &codex).unwrap();
    assert!(t.ready("codex").is_err());
    assert!(write(t.at(), "box", DERM, HOME).is_err());
}

/// What the files say: one gate on every call that finds its chat in the
/// layer, and what a driving program must not change.
#[test]
fn g4_each_file_holds_derms_gate_and_the_pins_a_driver_could_change() {
    let gate = "/var/lib/derm/agents/box/projects/.derm-tool/gate.json";
    let c: serde_json::Value =
        serde_json::from_str(&text("claude-code", DERM, HOME).unwrap()).unwrap();
    for (event, word) in [("PreToolUse", "pre"), ("PostToolUse", "post")] {
        let h = &c["hooks"][event][0];
        assert_eq!(h["matcher"], "*");
        assert_eq!(h["hooks"][0]["command"], DERM);
        assert_eq!(
            h["hooks"][0]["args"],
            json!(["hook", "claude-code", word, "--layer", gate])
        );
    }
    assert_eq!(
        c["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"],
        "block"
    );
    assert_eq!(c["disableAllHooks"], false);
    assert_eq!(c["crossSessionInbound"], "refuse");
    assert_eq!(c["disableClaudeAiConnectors"], true);
    assert_eq!(c["enabledPlugins"], json!({"derm@derm": false}));
    for name in ["LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"] {
        assert_eq!(c["env"][name], "", "{name}");
    }
    assert_eq!(
        c["env"]["CLAUDE_CODE_SHELL_PREFIX"],
        "/var/lib/derm/agents/box/projects/.derm-tool/prefix"
    );
    let x: toml_edit::DocumentMut = text("codex", DERM, HOME).unwrap().parse().unwrap();
    assert_eq!(x["features"]["hooks"].as_bool(), Some(true));
    for off in ["plugins", "apps", "skill_mcp_dependency_install"] {
        assert_eq!(x["features"][off].as_bool(), Some(false), "{off}");
    }
    for (event, word) in [("PreToolUse", "pre"), ("PostToolUse", "post")] {
        let g = x["hooks"][event].as_array_of_tables().unwrap();
        assert_eq!(g.len(), 1);
        let g = g.get(0).unwrap();
        assert_eq!(g["matcher"].as_str(), Some("*"));
        let h = g["hooks"].as_array_of_tables().unwrap().get(0).unwrap();
        let line = h["command"].as_str().unwrap();
        let want = format!("'{DERM}' hook codex {word} --layer '{gate}'");
        assert!(line.starts_with(&want), "{line}");
        assert_eq!(line.contains("no decision, blocked"), word == "pre");
    }
    assert_eq!(text("codex", "/a'b/derm", HOME), None);
    assert_eq!(text("pi", DERM, HOME), None);
}

/// Acceptance line 4: no bubblewrap, no driven chat. One that is not driven
/// starts as before, with its layer unchanged.
#[test]
fn g4_a_driven_chat_needs_bubblewrap_and_gets_the_file_and_its_own_chat() {
    let policy = Some(["/r/codex".to_string(), "/etc/codex".to_string()]);
    let none = Err("no bwrap".to_string());
    let e = needs_layer(&policy, &none).unwrap_err();
    assert!(e.contains("bubblewrap") && e.contains("no bwrap"), "{e}");
    assert!(refusal(&e).contains("the chat does not start"));
    assert_eq!(needs_layer(&policy, &Ok("/usr/bin/bwrap".into())), Ok(()));
    assert_eq!(needs_layer(&None, &none), Ok(()));
    let l = Layer {
        projects: Some("/h/projects".into()),
        tool_hides: vec!["/h/store".into()],
        ..Layer::default()
    };
    assert_eq!(in_layer(None, &None, None, "c"), Ok(None));
    assert_eq!(
        in_layer(Some(l.clone()), &None, Some("/b"), "c"),
        Ok(Some(l.clone()))
    );
    let got = in_layer(Some(l.clone()), &policy, Some("/b"), "c")
        .unwrap()
        .unwrap();
    let chat = LayerChat {
        bridge: "/b".into(),
        chat: "c".into(),
    };
    assert_eq!((&got.policy, got.gate), (&policy, Some(chat)));
    assert!(in_layer(None, &policy, Some("/b"), "c").is_err());
    assert!(in_layer(Some(l.clone()), &policy, None, "c").is_err());
    assert!(in_layer(Some(Layer::default()), &policy, Some("/b"), "c").is_err());
}
