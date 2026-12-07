//! What `derm run` writes for a chat's gate, written by a test: this process
//! stands for the `derm run` above the hook (`gate::given`).

use std::path::Path;

/// The names a hook takes from its chat's file, not from its environment.
pub fn is_given(name: &str) -> bool {
    name.starts_with("DERM_") && !name.starts_with("DERM_TEST_")
        || name == "GEMINI_CLI_DERM_CHAT_TOKEN_FILE"
}

/// Writes `<home>/.derm/run/chats/<chat>.json` with `vars`.
pub fn give(home: &Path, chat: &str, vars: &[(String, String)]) {
    let dir = home.join(".derm/run/chats");
    std::fs::create_dir_all(&dir).unwrap();
    for d in [home.join(".derm/run"), dir.clone()] {
        derm_core::platform::set_private_dir(&d).unwrap();
    }
    let pid = std::process::id();
    let text = serde_json::json!({
        "version": 1,
        "chat": chat,
        "pid": pid,
        "start": derm_core::platform::peer::start_time(pid).unwrap(),
        "vars": vars.iter().cloned().collect::<std::collections::BTreeMap<_, _>>(),
    });
    let file = dir.join(format!("{chat}.json"));
    std::fs::write(&file, text.to_string()).unwrap();
    derm_core::platform::set_private_file(&file).unwrap();
}

/// Puts a copy of `policy` in `<home>/.derm` and names it in `gate.json`.
pub fn policy(home: &Path, policy: &Path) {
    let file = home.join(".derm/gate.json");
    std::fs::create_dir_all(home.join(".derm")).unwrap();
    derm_core::platform::set_private_dir(&home.join(".derm")).unwrap();
    let named = home.join(".derm/named.json");
    std::fs::write(&named, std::fs::read(policy).unwrap()).unwrap();
    derm_core::platform::set_private_file(&named).unwrap();
    let text = serde_json::json!({"version": 1, "policy": "named.json"});
    std::fs::write(&file, text.to_string()).unwrap();
    derm_core::platform::set_private_file(&file).unwrap();
}
