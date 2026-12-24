//! Mistral Vibe 3.2.9 and `.vibe/hooks.toml`. `derm run` has no such agent.

use super::*;

/// A Vibe that you start yourself keeps the first hook of a name, the project's. A chat
/// can read the name of derm's in your home.
#[test]
fn derm_status_and_doctor_name_the_projects_file() {
    let c = Case::new("vibe", "mistral-vibe", "vibe", "#!/bin/sh\n", "");
    let name = "derm-0123456789abcdef";
    let own = |name: &str| {
        format!(
            "[[hooks]]\nname = \"x\"\ntype = \"pre_tool\"\ncommand = \"true\"\n\n[[hooks]]\nname = \"{name}\"\ntype = \"pre_tool\"\ncommand = '{DERM} hook mistral-vibe pre'\ntimeout = 120.0\nstrict = true\n"
        )
    };
    c.yours(".vibe/hooks.toml", &own(name));
    let says = "has a hook by the name of derm's own, and Vibe then runs it in place of yours";
    let tables = |name: &str| format!("[[hooks]]\nname = \"{name}\"\ncommand = \"true\"\n");
    let inline = format!("hooks = [{{ name = '{name}', command = 'true' }}]\n");
    for text in [tables(name), inline] {
        let file = c.brings(".vibe/hooks.toml", &text);
        c.is_said("no", &format!("{} {says}", file.display()));
    }
    c.brings(".vibe/hooks.toml", &tables("derm-gate"));
    assert!(!c.says("status").contains(says));
    // An older derm wrote its hook with a name that anyone knows.
    c.yours(".vibe/hooks.toml", &own("derm-gate"));
    assert!(c.says("status").contains(says));
}
