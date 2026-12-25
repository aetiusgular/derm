//! A shell's own options: which of its words is the text it runs. The rules, derm's
//! own checks and the taint state go by this one reader.

/// What a shell runs, by the words after its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Given {
    /// The script at this place.
    Script(usize),
    /// The file at this place.
    File(usize),
    /// What it reads from its input.
    Input,
}

/// Read in the shells' manuals and run on 23 Dec 2026 (bash 5.2.21, dash,
/// zsh 5.9, mksh R59c): `-c` stands anywhere in a cluster and before or after
/// other options, and the script is the first word that is no option. bash
/// takes a name from the words after for each `o` of a cluster (`-euo
/// pipefail`), zsh only where the word ends with it.
pub fn given(shell: &str, args: &[String]) -> Given {
    // Options with a name, which bash takes with one dash too, and those of
    // them with a value.
    const LONG: &[&str] = &[
        "login",
        "norc",
        "noprofile",
        "noediting",
        "posix",
        "restricted",
        "verbose",
    ];
    const VALUED: &[&str] = &["rcfile", "init-file", "emulate"];
    let (mut i, mut script, mut input) = (0, false, false);
    while let Some(name) = args.get(i).and_then(|a| a.strip_prefix(['-', '+'])) {
        let set = args[i].starts_with('-');
        i += 1;
        let long = name.strip_prefix('-').unwrap_or(name);
        if long.is_empty() {
            break;
        }
        if VALUED.contains(&long) {
            i += 1;
        } else if name.starts_with('-') || LONG.contains(&long) {
            // fish's name for `-c`.
            script |= long == "command";
        } else {
            let own = match shell {
                "zsh" => name.split_inclusive('o').next().unwrap_or(name),
                _ => name,
            };
            script |= set && own.contains('c');
            input |= set && own.contains('s');
            i += match shell {
                "zsh" => usize::from(name.ends_with('o') && own == name),
                _ => name.matches(['o', 'O']).count(),
            };
        }
    }
    match args.get(i) {
        Some(_) if script => Given::Script(i),
        Some(file) if !input && file != "/dev/stdin" => Given::File(i),
        _ => Given::Input,
    }
}

/// The texts that `shell` may run out of `args`: by [`given`], and the first word behind
/// options of which one has a `c`, as far as only `-o` and its like alone take a name
/// (`ksh -oerrexit -c '<text>'`). More read only asks more.
pub fn scripts(shell: &str, args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    if let Given::Script(at) = given(shell, args) {
        out.extend(args.get(at).cloned());
    }
    out.extend(first_behind_c(args).filter(|text| !out.contains(text)));
    out
}

/// The second of [`scripts`]'s two readings.
pub fn first_behind_c(words: &[String]) -> Option<String> {
    // The first word that is not an option, once `-c` has been seen; options
    // before or after `-c`, `+x` style too; `-o`, `+o`, `--rcfile` and
    // `--init-file` take a value; `--` ends the options (integration w5's
    // close, review W5-S3).
    let mut saw_c = false;
    let mut i = 0;
    while i < words.len() {
        let w = words[i].as_str();
        if w == "--" {
            return if saw_c {
                words.get(i + 1).cloned()
            } else {
                None
            };
        }
        if !w.starts_with('-') && !w.starts_with('+') {
            return if saw_c { Some(w.to_string()) } else { None };
        }
        if matches!(w, "-o" | "+o" | "--rcfile" | "--init-file") {
            i += 2;
            continue;
        }
        let letters = &w[1..];
        if w.starts_with('-')
            && !letters.is_empty()
            && letters.bytes().all(|b| b.is_ascii_alphabetic())
            && letters.contains('c')
        {
            saw_c = true;
        }
        i += 1;
    }
    None
}
