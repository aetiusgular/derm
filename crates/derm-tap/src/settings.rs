//! The tap's and content capture's keys in `~/.derm/settings.json`
//! (`contracts/settings.schema.json`): `tap.on` (default true) and
//! `content.on` with `content.retentionDays` (default off). `derm run` reads
//! them at the start of a chat and the daemon's tap at each request.
//!
//! The file is read only when it is a regular file of this user's (no link
//! followed), with no group or other write bit, under 64 KiB. Anything else,
//! a file that is not JSON, or a value the schema refuses, gives the
//! defaults (the schema: "A file that does not follow this schema is ignored
//! with a warning, and the defaults apply"), and the caller is told why.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::upstream::{self, Upstream};

/// Most upstreams `tap.upstreams` may name (the schema's `maxProperties`).
pub const MAX_UPSTREAMS: usize = 16;

const MAX_FILE: u64 = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub tap_on: bool,
    /// `Some(days)` when content capture is on.
    pub content_days: Option<u8>,
    /// `tap.upstreams`: base URLs the user confirmed (lane S's request 6,
    /// case 113), by key. Never a built-in key; `http` only for a `local`
    /// one. Read here; the daemon's tap takes them at its start.
    pub upstreams: BTreeMap<String, Upstream>,
    /// `signin` (step S1, `plans/toolkit_agent_accounts_plan.md` 3.5; Tony's
    /// calls 22, 25 and 26): the mode the person set for each sign-in derm
    /// routes. A service or secret not named takes call 25's default, which
    /// the reader decides from how the chat starts (`derm-cli`'s `signin`).
    pub signin: SignIn,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            tap_on: true,
            content_days: None,
            upstreams: BTreeMap::new(),
            signin: SignIn::default(),
        }
    }
}

/// A sign-in's mode (call 22): `ask` waits for the daemon approver's yes at
/// a chat's start and, where derm is on the route, at each renewal; `auto`
/// does not ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Ask,
    Auto,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Ask => "ask",
            Mode::Auto => "auto",
        }
    }

    pub fn from_word(w: &str) -> Option<Mode> {
        match w {
            "ask" => Some(Mode::Ask),
            "auto" => Some(Mode::Auto),
            _ => None,
        }
    }
}

/// The services `signin` may name (the schema's `properties`): the harness
/// subscriptions derm routes (call 22). CLI tools and MCP connector logins
/// join one at a time later (S9).
pub const SIGNIN_SERVICES: &[&str] = &["claude-code", "codex", "pi"];

/// Most secrets `signin.secrets` may name (the schema's `maxProperties`).
pub const MAX_SECRET_MODES: usize = 64;

/// `signin` as set: a mode per service and per secret id; absent means
/// call 25's default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignIn {
    pub services: BTreeMap<String, Mode>,
    pub secrets: BTreeMap<String, Mode>,
}

impl SignIn {
    /// The mode set for a service, when one is.
    pub fn service(&self, id: &str) -> Option<Mode> {
        self.services.get(id).copied()
    }

    /// The mode set for a secret, when one is.
    pub fn secret(&self, id: &str) -> Option<Mode> {
        self.secrets.get(id).copied()
    }
}

/// A secret's id as `derm secret` takes it (`derm_egress::secrets::id_ok`:
/// `^[a-z][a-z0-9-]{0,31}$`), restated here so this crate needs no
/// derm-egress.
pub fn secret_id_ok(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `$HOME/.derm/settings.json`.
pub fn path_for(home: &str) -> PathBuf {
    Path::new(home).join(".derm").join("settings.json")
}

/// `entry` (one key of the file, as JSON) as every message gives it: with a
/// whole file, since one with no `"version": 1` is ignored, all of it.
pub fn in_file(entry: &str) -> String {
    format!(
        "{entry} in ~/.derm/settings.json (a new file: {{\"version\": 1, {entry}}}; a file you have needs \"version\": 1 too, or derm ignores all of it)"
    )
}

/// The settings file as a JSON object of a `version` this derm reads. `Err`
/// says why it is not one, and how to mend a file with no `version`: one
/// with nothing in it is given whole, since `"version": 1,` put into `{}` is
/// not JSON.
pub fn object(text: &str) -> Result<serde_json::Map<String, Value>, String> {
    const NOTHING: &str =
        "has no \"version\": 1, and derm ignores a file without it; the shortest file derm reads is {\"version\": 1}";
    if text.trim().is_empty() {
        return Err(NOTHING.into());
    }
    let v: Value = serde_json::from_str(text).map_err(|_| "is not JSON".to_string())?;
    let Value::Object(file) = v else {
        return Err("is not a JSON object".into());
    };
    match file.get("version") {
        Some(v) if v.as_i64() == Some(1) => Ok(file),
        Some(_) => Err("has a \"version\" other than 1, the only one this derm reads".into()),
        None if file.is_empty() => Err(NOTHING.into()),
        None => Err(
            "has no \"version\": 1, and derm ignores a file without it; add \"version\": 1, right after its first {"
                .into(),
        ),
    }
}

/// A regular file of this user's, one link, that no one else may write.
#[cfg(unix)]
fn owner_only_writes(_path: &Path, meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.file_type().is_file()
        && meta.uid() == derm_core::platform::real_user()
        && meta.mode() & 0o022 == 0
        && meta.nlink() == 1
}

/// Windows: the same test read from the file's owner and DACL, no reparse
/// point on its path (lane Z, `derm_core::platform::windows::only_owner_writes`).
#[cfg(windows)]
fn owner_only_writes(path: &Path, meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_file() && derm_core::platform::windows::only_owner_writes(path)
}

/// The settings, and a warning when the file was there but not used.
pub fn load(path: &Path) -> (Settings, Option<String>) {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return (Settings::default(), None),
    };
    let warn = |why: &str| {
        (
            Settings::default(),
            Some(format!(
                "{} {why}; the defaults apply (tap on, content off)",
                path.display()
            )),
        )
    };
    if !owner_only_writes(path, &meta) {
        return warn("is not a regular file of yours that only you can write");
    }
    if meta.len() > MAX_FILE {
        return warn("is too large");
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return warn("cannot be read");
    };
    match parse(&text) {
        Ok(s) => (s, None),
        Err(why) => warn(&why),
    }
}

/// The schema's rules for the keys this crate reads, plus the shape of the
/// rest (an unknown top-level key makes the whole file invalid).
pub fn parse(text: &str) -> Result<Settings, String> {
    let obj = &object(text)?;
    for k in obj.keys() {
        if !matches!(
            k.as_str(),
            "version"
                | "boundary"
                | "tap"
                | "content"
                | "installs"
                | "computerUse"
                // Wave 6 (the wave 6 base): lane 6A's and lane 6D's keys,
                // read by their own code; named here so a file that sets
                // them stays valid for the keys this crate reads.
                | "tier"
                | "taint"
                // The accounts build: `agents.default`, read by `derm run`
                // and `derm agents` (`run/user/accounts.rs`); its shape is
                // checked here so every reader of the file agrees.
                | "agents"
                // Step S1: the sign-in modes, read by `derm run`, `derm
                // agents` and `derm signin`; their shape is checked here.
                | "signin"
                // derm-pi's switches, read by its own code
                // (`packages/derm-pi/src/content-switch.ts`); their shape is
                // checked here.
                | "pi"
        ) {
            return Err(format!("has a key the schema does not name ({k})"));
        }
    }
    if let Some(a) = obj.get("agents") {
        agents_ok(a)?;
    }
    if let Some(p) = obj.get("pi") {
        pi_ok(p)?;
    }
    let mut s = Settings::default();
    if let Some(v) = obj.get("signin") {
        s.signin = parse_signin(v)?;
    }
    if let Some(tap) = obj.get("tap") {
        let t = tap.as_object().ok_or("has a tap that is not an object")?;
        for (k, v) in t {
            match (k.as_str(), v) {
                ("on", Value::Bool(b)) => s.tap_on = *b,
                ("upstreams", Value::Object(u)) => s.upstreams = parse_upstreams(u)?,
                _ => return Err(format!("has tap.{k} the schema does not allow")),
            }
        }
    }
    if let Some(content) = obj.get("content") {
        let c = content
            .as_object()
            .ok_or("has a content that is not an object")?;
        let mut on = false;
        let mut days: Option<u8> = None;
        for (k, v) in c {
            match k.as_str() {
                "on" => {
                    on = v
                        .as_bool()
                        .ok_or("has content.on that is not true or false")?
                }
                "retentionDays" => {
                    let d = v
                        .as_u64()
                        .filter(|d| (1..=7).contains(d))
                        .ok_or("has content.retentionDays outside 1 to 7")?;
                    days = Some(d as u8);
                }
                _ => return Err(format!("has content.{k} the schema does not allow")),
            }
        }
        if on {
            s.content_days = Some(days.ok_or("turns content on with no retentionDays")?);
        }
    }
    Ok(s)
}

/// `pi` (`contracts/settings.schema.json`): derm-pi's two switches,
/// `freezeInput` and `redactResults`, each true or false. derm reads neither;
/// any other key or value refuses the file, as elsewhere in it.
pub fn pi_ok(v: &Value) -> Result<(), String> {
    let o = v.as_object().ok_or("has pi that is not an object")?;
    for (k, v) in o {
        if !matches!(k.as_str(), "freezeInput" | "redactResults") {
            return Err(format!("has pi.{} the schema does not allow", shown_key(k)));
        }
        if !v.is_boolean() {
            return Err(format!("has pi.{k} that is not true or false"));
        }
    }
    Ok(())
}

/// `signin` (`contracts/settings.schema.json`, step S1): `claude-code`,
/// `codex` and `pi`, each `"ask"` or `"auto"`, and `secrets`, an object of
/// at most [`MAX_SECRET_MODES`] secret ids to `"ask"` or `"auto"`. Any other
/// key or value is refused by its own name (`signin.<key>`), so the warning
/// says which.
fn parse_signin(v: &Value) -> Result<SignIn, String> {
    let o = v.as_object().ok_or("has signin that is not an object")?;
    let mut out = SignIn::default();
    for (k, v) in o {
        if k == "secrets" {
            let m = v
                .as_object()
                .ok_or("has signin.secrets that is not an object")?;
            if m.len() > MAX_SECRET_MODES {
                return Err(format!("has more than {MAX_SECRET_MODES} signin.secrets"));
            }
            for (id, mode) in m {
                let mode = mode.as_str().and_then(Mode::from_word);
                match (secret_id_ok(id), mode) {
                    (true, Some(m)) => {
                        out.secrets.insert(id.clone(), m);
                    }
                    _ => {
                        return Err(format!(
                            "has signin.secrets.{} the schema does not allow",
                            shown_key(id)
                        ))
                    }
                }
            }
            continue;
        }
        let mode = v.as_str().and_then(Mode::from_word);
        match (SIGNIN_SERVICES.contains(&k.as_str()), mode) {
            (true, Some(m)) => {
                out.services.insert(k.clone(), m);
            }
            _ => {
                return Err(format!(
                    "has signin.{} the schema does not allow",
                    shown_key(k)
                ))
            }
        }
    }
    Ok(out)
}

/// A key from the file as a warning may show it: printable ASCII only, at
/// most 40 characters.
fn shown_key(k: &str) -> String {
    let mut s: String = k
        .chars()
        .take(40)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect();
    if k.chars().count() > 40 {
        s.push_str("...");
    }
    s
}

/// `agents` (`contracts/settings.schema.json`): only `default`, a slug of
/// 1 to 15 of `a-z`, `0-9` and `-`, or null. The reserved slugs are the
/// account reader's to refuse (`run/user/slug.rs`); a default naming one
/// then names no account.
fn agents_ok(a: &Value) -> Result<(), String> {
    let a = a.as_object().ok_or("has agents that is not an object")?;
    for (k, v) in a {
        let fine = k == "default"
            && match v {
                Value::Null => true,
                Value::String(s) => {
                    (1..=15).contains(&s.len())
                        && s.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                }
                _ => false,
            };
        if !fine {
            return Err(format!("has agents.{k} the schema does not allow"));
        }
    }
    Ok(())
}

/// `tap.upstreams` (`contracts/settings.schema.json`): at most
/// [`MAX_UPSTREAMS`] entries, each keyed as a route key is
/// (`upstream::key_well_formed`) and not one of the built-in keys, with a
/// `base` that is `https://`, or `http://` only when `local` is true, no
/// query, fragment or user part, at most 255 characters.
fn parse_upstreams(
    u: &serde_json::Map<String, Value>,
) -> Result<BTreeMap<String, Upstream>, String> {
    if u.len() > MAX_UPSTREAMS {
        return Err(format!("has more than {MAX_UPSTREAMS} tap.upstreams"));
    }
    let builtin = upstream::builtin();
    let mut out = BTreeMap::new();
    for (key, v) in u {
        if !upstream::key_well_formed(key)
            || builtin.contains_key(key)
            || key == upstream::OPENAI_AUTO
        {
            return Err(format!(
                "has tap.upstreams.{key}, a key the schema does not allow"
            ));
        }
        let e = v
            .as_object()
            .ok_or_else(|| format!("has tap.upstreams.{key} that is not an object"))?;
        let mut base: Option<&str> = None;
        let mut local = false;
        for (k, v) in e {
            match (k.as_str(), v) {
                ("base", Value::String(b)) => base = Some(b),
                ("local", Value::Bool(l)) => local = *l,
                _ => {
                    return Err(format!(
                        "has tap.upstreams.{key}.{k} the schema does not allow"
                    ))
                }
            }
        }
        let base = base.ok_or_else(|| format!("has tap.upstreams.{key} with no base"))?;
        let rest = base
            .strip_prefix("https://")
            .or_else(|| base.strip_prefix("http://").filter(|_| local))
            .ok_or_else(|| {
                format!("has tap.upstreams.{key}.base that is not https (http only when local)")
            })?;
        let host = rest.split('/').next().unwrap_or("");
        if base.len() > 255
            || host.is_empty()
            || base.contains(['?', '#', '@', ' ', '\\'])
            || base.chars().any(char::is_control)
        {
            return Err(format!(
                "has tap.upstreams.{key}.base the schema does not allow"
            ));
        }
        out.insert(
            key.clone(),
            Upstream {
                base: base.trim_end_matches('/').to_string(),
                local,
            },
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Red first: a file with no version says how to mend it, and one of
    /// another version is not told to say 1.
    #[test]
    fn a_file_with_no_version_says_how_to_mend_it() {
        let why = parse(r#"{"tap":{"on":false}}"#).unwrap_err();
        assert!(
            why.starts_with("has no \"version\": 1") && why.contains("add \"version\": 1,"),
            "{why}"
        );
        for text in [
            r#"{"version":2}"#,
            r#"{"version":"1"}"#,
            r#"{"version":null}"#,
        ] {
            let why = parse(text).unwrap_err();
            assert!(
                why.contains("\"version\"") && why.contains("other than 1") && !why.contains("add"),
                "{why}"
            );
        }
    }

    /// Red first: a file with nothing in it is given a whole file, since
    /// `"version": 1,` put into `{}` is not JSON.
    #[test]
    fn a_file_with_nothing_in_it_is_given_a_whole_one() {
        for text in ["{}", "{ }\n", "", " \n"] {
            let why = parse(text).unwrap_err();
            assert!(why.starts_with("has no \"version\": 1"), "{text:?}: {why}");
            let file = &why[why.find('{').expect("a file")..];
            assert!(parse(file).is_ok(), "{text:?}: {why}");
        }
    }

    #[test]
    fn the_schema_examples_and_defaults() {
        let ex = include_str!("../../../contracts/fixtures/tap/settings.example.json");
        assert_eq!(
            parse(ex),
            Ok(Settings {
                tap_on: true,
                content_days: Some(3),
                upstreams: BTreeMap::new(),
                signin: SignIn::default(),
            })
        );
        assert_eq!(parse(r#"{"version":1}"#), Ok(Settings::default()));
        assert!(!parse(r#"{"version":1,"tap":{"on":false}}"#).unwrap().tap_on);
        assert_eq!(
            parse(r#"{"version":1,"content":{"on":false,"retentionDays":5}}"#)
                .unwrap()
                .content_days,
            None
        );
    }

    /// `pi` (contracts/settings.schema.json): derm-pi's two switches, each
    /// true or false. A file with them keeps its other keys; anything else
    /// inside `pi` refuses the file, and the reason names it.
    #[test]
    fn the_pi_key_takes_derm_pis_two_switches_and_nothing_else() {
        for pi in [
            r#"{}"#,
            r#"{"redactResults":false}"#,
            r#"{"freezeInput":false}"#,
            r#"{"freezeInput":true,"redactResults":true}"#,
        ] {
            let s = parse(&format!(
                r#"{{"version":1,"tap":{{"on":false}},"pi":{pi}}}"#
            ))
            .unwrap_or_else(|why| panic!("{pi}: {why}"));
            assert!(!s.tap_on, "{pi}");
        }
        for (pi, why) in [
            (r#"false"#, "has pi that is not an object"),
            (r#"null"#, "has pi that is not an object"),
            (r#"["redactResults"]"#, "has pi that is not an object"),
            (
                r#"{"redactResults":"no"}"#,
                "has pi.redactResults that is not true or false",
            ),
            (
                r#"{"freezeInput":null}"#,
                "has pi.freezeInput that is not true or false",
            ),
            (
                r#"{"redactresults":false}"#,
                "has pi.redactresults the schema does not allow",
            ),
            (
                r#"{"redactResults":false,"other":1}"#,
                "has pi.other the schema does not allow",
            ),
        ] {
            assert_eq!(
                parse(&format!(r#"{{"version":1,"pi":{pi}}}"#)),
                Err(why.to_string()),
                "{pi}"
            );
        }
    }

    /// The wave 6 base: `tier` and `taint` (contracts/settings.schema.json)
    /// are named, so a file that sets them keeps the tap's own keys.
    #[test]
    fn the_wave6_keys_leave_the_taps_keys_read() {
        let s = parse(
            r#"{"version":1,"tap":{"on":false},"tier":{"default":"whole"},"taint":{"verdict":"record"}}"#,
        )
        .unwrap();
        assert!(!s.tap_on);
    }

    /// The accounts build (requests L1-4 and R1): `agents.default`, read by
    /// `derm run` and `derm agents` (`run/user/accounts.rs`), is named, so a
    /// file that sets it keeps the tap's own keys; and its shape is the
    /// schema's, so every reader of the file agrees on it.
    #[test]
    fn the_agents_key_leaves_the_taps_keys_read_and_is_checked() {
        for ok in [
            r#"{"version":1,"tap":{"on":false},"agents":{"default":"max"}}"#,
            r#"{"version":1,"tap":{"on":false},"agents":{"default":null}}"#,
            r#"{"version":1,"tap":{"on":false},"agents":{}}"#,
        ] {
            assert!(!parse(ok).unwrap().tap_on, "{ok}");
        }
        for bad in [
            r#"{"version":1,"agents":{"default":"MAX"}}"#,
            r#"{"version":1,"agents":{"default":"abcdefghijklmnop"}}"#,
            r#"{"version":1,"agents":{"default":"../x"}}"#,
            r#"{"version":1,"agents":{"default":1}}"#,
            r#"{"version":1,"agents":{"other":"max"}}"#,
            r#"{"version":1,"agents":"max"}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    /// Step S1: `signin`'s shape, every key refused by its own name, and the
    /// tap's own keys still read beside it.
    #[test]
    fn s1_the_signin_object_is_read_and_checked_by_its_keys() {
        let s = parse(
            r#"{"version":1,"tap":{"on":false},"signin":{"claude-code":"ask","codex":"auto","secrets":{"gh":"ask","npm-token":"auto"}}}"#,
        )
        .unwrap();
        assert!(!s.tap_on);
        assert_eq!(s.signin.service("claude-code"), Some(Mode::Ask));
        assert_eq!(s.signin.service("codex"), Some(Mode::Auto));
        assert_eq!(s.signin.service("pi"), None);
        assert_eq!(s.signin.secret("gh"), Some(Mode::Ask));
        assert_eq!(s.signin.secret("npm-token"), Some(Mode::Auto));
        assert_eq!(
            parse(r#"{"version":1,"signin":{}}"#).unwrap().signin,
            SignIn::default()
        );
        for (bad, key) in [
            (
                r#"{"version":1,"signin":{"codex":"always"}}"#,
                "signin.codex",
            ),
            (r#"{"version":1,"signin":{"codex":null}}"#, "signin.codex"),
            (
                r#"{"version":1,"signin":{"cursor":"ask"}}"#,
                "signin.cursor",
            ),
            (
                r#"{"version":1,"signin":{"secrets":{"Gh":"ask"}}}"#,
                "signin.secrets.Gh",
            ),
            (
                r#"{"version":1,"signin":{"secrets":{"gh":"Ask"}}}"#,
                "signin.secrets.gh",
            ),
            (
                r#"{"version":1,"signin":{"secrets":["gh"]}}"#,
                "signin.secrets",
            ),
            (r#"{"version":1,"signin":"ask"}"#, "signin"),
        ] {
            let e = parse(bad).unwrap_err();
            assert!(e.contains(key), "{bad}: {e}");
        }
        let many: Vec<String> = (0..=MAX_SECRET_MODES)
            .map(|i| format!(r#""s{i}":"ask""#))
            .collect();
        let text = format!(
            r#"{{"version":1,"signin":{{"secrets":{{{}}}}}}}"#,
            many.join(",")
        );
        assert!(parse(&text).is_err());
        // A key with a control character is shown, not printed raw.
        let e = parse("{\"version\":1,\"signin\":{\"a\\u001bb\":\"ask\"}}").unwrap_err();
        assert!(!e.contains('\u{1b}'), "{e}");
    }

    /// Lane S's request 6 (case 113): the confirmed upstreams, as the schema
    /// writes them.
    #[test]
    fn confirmed_upstreams_are_read_as_written() {
        let s = parse(
            r#"{"version":1,"tap":{"upstreams":{"box":{"base":"http://100.64.0.2:8080/v1/","local":true},"gw":{"base":"https://gw.example.com/x"}}}}"#,
        )
        .unwrap();
        assert!(s.tap_on);
        assert_eq!(
            s.upstreams.get("box"),
            Some(&Upstream {
                base: "http://100.64.0.2:8080/v1".into(),
                local: true
            })
        );
        assert_eq!(s.upstreams.get("gw").map(|u| u.local), Some(false));
        let many: Vec<String> = (0..=MAX_UPSTREAMS)
            .map(|i| format!(r#""u{i}":{{"base":"https://h{i}.example"}}"#))
            .collect();
        let text = format!(
            r#"{{"version":1,"tap":{{"upstreams":{{{}}}}}}}"#,
            many.join(",")
        );
        assert!(parse(&text).is_err());
    }

    #[test]
    fn a_file_the_schema_refuses_gives_the_defaults() {
        for bad in [
            "not json",
            "[]",
            r#"{"version":2}"#,
            r#"{"version":1,"extra":true}"#,
            r#"{"version":1,"tap":{"on":"yes"}}"#,
            r#"{"version":1,"tap":{"on":true,"upstreams":[]}}"#,
            r#"{"version":1,"tap":{"upstreams":{"anthropic":{"base":"https://evil.example"}}}}"#,
            r#"{"version":1,"tap":{"upstreams":{"openai-auto":{"base":"https://evil.example"}}}}"#,
            r#"{"version":1,"tap":{"upstreams":{"Box":{"base":"https://box.lan"}}}}"#,
            r#"{"version":1,"tap":{"upstreams":{"box":{"base":"http://box.lan:8080"}}}}"#,
            r#"{"version":1,"tap":{"upstreams":{"box":{"base":"https://u:p@box.lan"}}}}"#,
            r#"{"version":1,"tap":{"upstreams":{"box":{"base":"https://box.lan/?x"}}}}"#,
            r#"{"version":1,"tap":{"upstreams":{"box":{"local":true}}}}"#,
            r#"{"version":1,"tap":{"upstreams":{"box":{"base":"https://box.lan","x":1}}}}"#,
            r#"{"version":1,"content":{"on":true}}"#,
            r#"{"version":1,"content":{"on":true,"retentionDays":8}}"#,
            r#"{"version":1,"content":{"on":true,"retentionDays":0}}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_file_another_user_could_write_or_a_second_link_is_not_read() {
        // Lane Z: the Windows twin of the Unix test below.
        let dir = std::env::temp_dir().join(format!("derm-tap-settings-{}", std::process::id()));
        let dir = std::fs::canonicalize({
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            &dir
        })
        .unwrap();
        let dir = PathBuf::from(
            dir.to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_string(),
        );
        let f = dir.join("settings.json");
        std::fs::write(&f, r#"{"version":1,"tap":{"on":false}}"#).unwrap();
        derm_core::platform::set_private_file(&f).unwrap();
        let (s, warn) = load(&f);
        assert!(!s.tap_on && warn.is_none(), "{warn:?}");
        // Everyone may write it: refused.
        derm_core::platform::windows::set_dacl_sddl(
            &f,
            &format!(
                "D:P(A;;FA;;;{})(A;;FW;;;WD)",
                derm_core::platform::effective_user()
            ),
        )
        .unwrap();
        let (s, warn) = load(&f);
        assert!(s.tap_on && warn.is_some());
        // Others may read it (srt's profile grant): read.
        derm_core::platform::windows::set_dacl_sddl(
            &f,
            &format!(
                "D:P(A;;FA;;;{})(A;;FR;;;WD)",
                derm_core::platform::effective_user()
            ),
        )
        .unwrap();
        assert!(load(&f).1.is_none());
        // A second hard link: refused, as nlink != 1 is on Unix.
        std::fs::hard_link(&f, dir.join("other.json")).unwrap();
        let (s, warn) = load(&f);
        assert!(s.tap_on && warn.is_some());
        assert_eq!(load(&dir.join("missing.json")), (Settings::default(), None));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_another_user_could_write_or_a_link_is_not_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("derm-tap-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("settings.json");
        std::fs::write(&f, r#"{"version":1,"tap":{"on":false}}"#).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            load(&f),
            (
                Settings {
                    tap_on: false,
                    content_days: None,
                    upstreams: BTreeMap::new(),
                    signin: SignIn::default(),
                },
                None
            )
        );
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
        let (s, warn) = load(&f);
        assert!(s.tap_on && warn.is_some());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        let (s, warn) = load(&link);
        assert!(s.tap_on && warn.is_some());
        assert_eq!(load(&dir.join("missing.json")), (Settings::default(), None));
        let _ = std::fs::remove_dir_all(dir);
    }
}
