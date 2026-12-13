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

/// Review B-1: an organization's settings from claude.ai outrank root's
/// policy file, and a driven chat has no gate of derm's on its line. So no
/// driven Claude Code chat starts on an account until the plan check is
/// built and says the sign-in is a personal one.
#[test]
fn g4_b1_a_driven_claude_code_chat_waits_for_the_plan_check() {
    let e = plan_known("claude-code").unwrap_err();
    for w in [
        "Team or Enterprise",
        "outrank",
        "not starting",
        "in a terminal",
    ] {
        assert!(e.contains(w), "{w}: {e}");
    }
    assert_eq!(
        plan_known("codex"),
        Ok(()),
        "C47 refuses a driven Codex chat"
    );
}

/// Review B-4: under sudo a person's umask (077) stays, and a folder of `/etc`
/// that others cannot read breaks Codex for every user of the machine. Run
/// in a child, since a umask is the whole process's.
#[test]
fn g4_b4_the_folders_are_open_to_read_whatever_the_umask() {
    use std::os::unix::fs::MetadataExt;
    const CHILD: &str = "DERM_G4_B4_CHILD";
    if let Ok(top) = std::env::var(CHILD) {
        // SAFETY: umask(2) always succeeds.
        unsafe { libc::umask(0o077) };
        let root = unsafe { libc::geteuid() };
        let at = Place {
            top: Path::new(&top),
            root,
        };
        write(at, "box", DERM, HOME).unwrap();
        return;
    }
    let t = Top::new();
    let ok = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "run::user::policy_file::tests::g4_b4_the_folders_are_open_to_read_whatever_the_umask",
        ])
        .env(CHILD, &t.0)
        .status()
        .unwrap();
    assert!(ok.success());
    for rel in [
        "etc/claude-code",
        "etc/codex",
        "etc/derm",
        "etc/derm/policy",
        "etc/derm/policy/box",
        "etc/derm/policy/box/codex",
    ] {
        let m = std::fs::metadata(t.p(rel)).unwrap();
        assert_eq!(m.mode() & 0o777, 0o755, "{rel}");
    }
    for (_, over, _) in FILES {
        assert_eq!(std::fs::metadata(t.p(over)).unwrap().mode() & 0o777, 0o755);
    }
    let m = std::fs::metadata(t.p("etc/derm/policy/made")).unwrap();
    assert_eq!(m.mode() & 0o777, 0o644);
    assert!(t.ready("codex").is_ok());
}

/// Review B-5: a file a cut-off write left beside the policy file refused
/// every driven chat, and the command the refusal names did not remove it.
/// A company folder that its group can write stopped `write` before the
/// other harness's file.
#[test]
fn g4_b5_write_clears_its_own_leftovers_and_goes_on_past_one_harness() {
    let t = Top::new();
    write(t.at(), "box", DERM, HOME).unwrap();
    let left = t.p("etc/derm/policy/box/codex/requirements.0123456789abcdef0123456789abcdef.new");
    std::fs::write(&left, "half").unwrap();
    assert!(t.ready("codex").is_err());
    write(t.at(), "box", DERM, HOME).unwrap();
    assert!(!left.exists(), "derm's own leftover is gone");
    assert!(t.ready("codex").is_ok());
    // Not derm's: kept, and still refused.
    let theirs = t.p("etc/derm/policy/box/codex/notes.txt");
    std::fs::write(&theirs, "x").unwrap();
    write(t.at(), "box", DERM, HOME).unwrap();
    assert!(theirs.exists());
    std::fs::remove_file(&theirs).unwrap();

    let t = Top::new();
    std::fs::create_dir(t.p("etc/claude-code")).unwrap();
    std::fs::set_permissions(t.p("etc/claude-code"), PermissionsExt::from_mode(0o775)).unwrap();
    let e = write(t.at(), "box", DERM, HOME).unwrap_err();
    assert!(e.contains("claude-code"), "{e}");
    assert!(t.ready("codex").is_ok(), "Codex's file was written: {e}");
}

/// C50 (Tony, 12 Dec): in a driven account chat only root's own hooks run.
/// Claude Code's `allowManagedHooksOnly`; Codex 0.167.2's top-level
/// `allow_managed_hooks_only` in `requirements.toml`
/// (`config/src/config_requirements.rs:1125`, `hooks/src/engine/discovery.rs:113-115`).
#[test]
fn g4_c50_root_lets_only_its_own_hooks_run() {
    let c: serde_json::Value =
        serde_json::from_str(&text("claude-code", DERM, HOME).unwrap()).unwrap();
    assert_eq!(c["allowManagedHooksOnly"], true);
    let t = text("codex", DERM, HOME).unwrap();
    let x: toml_edit::DocumentMut = t.parse().unwrap();
    assert_eq!(x["allow_managed_hooks_only"].as_bool(), Some(true));
    assert!(
        t.starts_with("allow_managed_hooks_only = true\n"),
        "a key of the top table: {t}"
    );
}

/// G4 v3, review H-1 (red first): Codex's file pins the sign-in the plan
/// check saw, with the local-only requirements a company's cloud config
/// cannot set (Codex 0.167.2 `config/src/requirements_layers/layer.rs:14-19`,
/// stripped from cloud layers at `:296-301`): `allowed_login_methods` and,
/// for a ChatGPT sign-in, `allowed_chatgpt_workspaces` with its account id.
#[test]
fn v3_h1_codexs_file_pins_the_checked_sign_in() {
    let chatgpt = crate::run::user::codex_plan::Pin::chatgpt("acct-1234abcd").unwrap();
    let api = crate::run::user::codex_plan::Pin::api_key();
    let t = text_pinned("codex", DERM, HOME, Some(&chatgpt)).unwrap();
    let x: toml_edit::DocumentMut = t.parse().unwrap();
    let methods: Vec<_> = x["allowed_login_methods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(methods, ["chatgpt"]);
    let ws: Vec<_> = x["allowed_chatgpt_workspaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(ws, ["acct-1234abcd"]);
    assert_eq!(
        x["features"]["hooks"].as_bool(),
        Some(true),
        "the rest of the file stays"
    );
    let x: toml_edit::DocumentMut = text_pinned("codex", DERM, HOME, Some(&api))
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        x["allowed_login_methods"]
            .as_array()
            .unwrap()
            .get(0)
            .unwrap()
            .as_str(),
        Some("api")
    );
    assert!(x.get("allowed_chatgpt_workspaces").is_none());
    // Claude Code's file takes no pin; an unpinned Codex file is today's.
    assert_eq!(
        text_pinned("claude-code", DERM, HOME, Some(&chatgpt)),
        text("claude-code", DERM, HOME)
    );
    assert_eq!(
        text_pinned("codex", DERM, HOME, None),
        text("codex", DERM, HOME)
    );
    assert!(crate::run::user::codex_plan::Pin::chatgpt("a\"b").is_none());
    assert!(crate::run::user::codex_plan::Pin::chatgpt("").is_none());
}

/// Review H-1: a driven Codex chat starts only on root's file pinned to the
/// sign-in its own check saw; an unpinned file, or one pinned to another
/// account, is refused with the command that writes it again.
#[test]
fn v3_h1_a_driven_codex_chat_needs_the_file_pinned_to_its_own_sign_in() {
    let t = Top::new();
    let mine = crate::run::user::codex_plan::Pin::chatgpt("acct-mine").unwrap();
    let other = crate::run::user::codex_plan::Pin::chatgpt("acct-other").unwrap();
    write(t.at(), "box", DERM, HOME).unwrap();
    let e = ready_pinned(t.at(), "codex", "box", DERM, HOME, Some(&mine)).unwrap_err();
    assert!(e.contains("agents policy box --write"), "{e}");
    write_pinned(t.at(), "box", DERM, HOME, Some(&mine)).unwrap();
    assert!(ready_pinned(t.at(), "codex", "box", DERM, HOME, Some(&mine)).is_ok());
    let e = ready_pinned(t.at(), "codex", "box", DERM, HOME, Some(&other)).unwrap_err();
    assert!(e.contains("agents policy box --write"), "{e}");
    assert!(ready_pinned(t.at(), "claude-code", "box", DERM, HOME, Some(&mine)).is_ok());
}

/// Review M-2 of H-1: a ChatGPT pin also fixes `chatgpt_base_url` to Codex's
/// default, a local-only requirement too (Codex 0.167.2
/// `config/src/requirements_layers/layer.rs:18`; the default at
/// `model-provider/src/chatgpt_base_url.rs:6`), so a driver cannot point the
/// sign-in's backend elsewhere.
#[test]
fn v3_m2_a_chatgpt_pin_fixes_the_backend_url() {
    let chatgpt = crate::run::user::codex_plan::Pin::chatgpt("acct-1").unwrap();
    let x: toml_edit::DocumentMut = text_pinned("codex", DERM, HOME, Some(&chatgpt))
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        x["chatgpt_base_url"].as_str(),
        Some("https://chatgpt.com/backend-api/")
    );
    let api = crate::run::user::codex_plan::Pin::api_key();
    let x: toml_edit::DocumentMut = text_pinned("codex", DERM, HOME, Some(&api))
        .unwrap()
        .parse()
        .unwrap();
    assert!(x.get("chatgpt_base_url").is_none());
}
