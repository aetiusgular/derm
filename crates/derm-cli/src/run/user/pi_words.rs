//! The person's own Pi words that would leave an agent account's Pi chat
//! without derm's gate (high finding of the lane 4 review, G3), as Pi 1.6.0
//! reads them (`@earendil-works/pi-coding-agent` 1.6.0, `dist/cli/args.js`).

/// Why `words` (the person's own, after `derm run pi ... --`) would start Pi
/// without derm's gate, or `None`.
///
/// Every word is read, wherever it stands: Pi stops reading options at `--`
/// (`args.js:24-33`), but its value options take the next word whatever it
/// is (`args[++i]`, e.g. `--append-system-prompt`, `args.js:75-77`), so a
/// `--` can be a value and the words after it options (the lane 4 review's
/// second high finding, by run). A message that is `-e` is refused too. Of Pi's options only
/// `-e`/`--extension` load code (`args.js:156-158`; the loader, `core/
/// resource-loader.js:406-429`, puts the line's extensions first, then the
/// settings' ones). `-ex` is not one: Pi refuses a short word it does not
/// know (`args.js:258-259`). `--skill`, `--prompt-template`, `--theme` and
/// `--append-system-prompt` (`args.js:75, 166-177`) read Markdown, JSON or
/// text and import nothing (`core/skills.js`, `core/prompt-templates.js`, by
/// search). Settings that name extensions are the per-chat agent folder's,
/// which derm makes, and the project's, which `--no-approve` leaves unread
/// (`pi_trust_args`). The chat's environment is derm's own list (sudo's
/// `--preserve-env`, `chat::rewrite`), so `PI_CODING_AGENT_DIR` and
/// `PI_PACKAGE_DIR` (`config.js:336, 495-511`) are not the caller's.
pub(crate) fn gate_off(words: &[String]) -> Option<String> {
    extension_word(words).map(|w| format!("{}, or with --ungated on purpose", extension_refusal(w)))
}

/// G2b P-A (Pi design 2.2 (2)): [`gate_off`] for a macOS account chat,
/// which has no `--ungated` (`macos::wire`), so the same words without it.
pub(crate) fn gate_off_no_ungated(words: &[String]) -> Option<String> {
    extension_word(words).map(extension_refusal)
}

/// The first word of `words` that loads a Pi extension, read as
/// [`gate_off`] says.
fn extension_word(words: &[String]) -> Option<&str> {
    words
        .iter()
        .find(|w| *w == "-e" || *w == "--extension" || w.starts_with("--extension="))
        .map(String::as_str)
}

fn extension_refusal(w: &str) -> String {
    let flag = w.split('=').next().unwrap_or(w);
    format!(
        "{w} loads another Pi extension after derm's, which could answer for derm's gate in this chat: start the Pi chat without {flag}"
    )
}

/// Review P2R-4: a Pi account chat gets `--no-approve`, so Pi reads none of
/// the project's own files (its `.pi/settings.json` could name another
/// `shellPath`, its `.pi/extensions` run code); `-a` or `--approve` on its
/// line is refused. Pi 1.6.0 reads the flag's override before the trust
/// store (`main.js:653-658`), so a trust.json written later does not undo
/// it. 0.2.1, review round 4, L-8: with or without the tool shell; with no
/// mount layer Pi would otherwise ask the person to trust what a chat
/// planted, and run it in its own domain (`core/project-trust.js:50-56`).
pub(crate) fn pi_trust_args(args: &[String]) -> Result<Option<&'static str>, String> {
    if let Some(a) = args.iter().find(|a| *a == "-a" || *a == "--approve") {
        return Err(format!(
            "{a} would have Pi read this project's own .pi/settings.json, whose shellPath could run Pi's commands outside derm's tool shell, where its sign-in store is in reach; derm runs Pi account chats with --no-approve, so leave {a} out"
        ));
    }
    Ok(Some("--no-approve"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| s.to_string()).collect()
    }

    /// Pi 1.6.0 loads `-e <path>` and `--extension <path>` (`args.js:156-
    /// 158`) after derm's own, and such an extension could put its own answer
    /// where derm's gate looks for one. `--extension=<path>` is not a load in
    /// 1.6.0 (`args.js:241-245` keeps it as an extension's own flag), and is
    /// refused too, for a later Pi that reads it.
    #[test]
    fn a_callers_extension_is_refused_in_every_spelling() {
        for line in [
            &["-e", "./y.ts"][..],
            &["--extension", "./y.ts"],
            &["--extension=./y.ts"],
            &["-p", "hi", "-e", "npm:x"],
            &["--model", "m", "--extension", "git:x"],
            // Second high finding of the lane 4 review: Pi's value options
            // take the next word whatever it is (`args.js`, `args[++i]`), so
            // a `--` there is a value and the `-e` after it loads (shown by
            // run with Pi 1.6.0).
            &["--append-system-prompt", "--", "-e", "./y.ts"],
            &["--", "-e", "x"],
        ] {
            let why = gate_off(&w(line)).unwrap_or_else(|| panic!("{line:?} started"));
            assert!(why.contains("another Pi extension"), "{why}");
            assert!(why.contains("derm's gate"), "{why}");
        }
    }

    /// Words Pi reads as a message (after its `--`, `args.js:24-33`), and
    /// words that load no code, start as before.
    #[test]
    fn other_words_start_as_before() {
        for line in [
            &[][..],
            &["-p", "hi"],
            // (It held `["--", "-e", "x"]`, which is now refused: see above.)
            &["--no-extensions"],
            &[
                "--skill",
                "s.md",
                "--prompt-template",
                "t.md",
                "--theme",
                "t.json",
            ],
            &["--append-system-prompt", "be brief"],
            &["--model", "m", "fix the -e flag"],
        ] {
            assert_eq!(gate_off(&w(line)), None, "{line:?}");
        }
    }
}
