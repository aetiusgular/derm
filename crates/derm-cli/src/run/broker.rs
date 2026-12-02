//! The secrets broker for one chat (integration w6's close: lane 6C's
//! request R1, hosted as Tony chose for R2 on 12 Nov, 23:53 PST: "option 2",
//! one broker per chat inside `derm run`, not in the daemon).
//!
//! For a chat with entries in `~/.derm/secrets.json`: read every value now
//! (`secrets::for_chat`; one unreadable value refuses the start), load derm's
//! CA (missing or expiring within a day refuses the start, naming `derm
//! secret ca create`), write the CA and a root bundle into a folder of this
//! chat's that the harness's sandbox can read (never under `~/.derm`, which
//! the Standard tier's blocks and srt deny), start derm-egress on loopback,
//! and apply `secret::chain::plan`: the placeholders and proxy and trust
//! variables for the harness, srt's `network.parentProxy`, the variables of
//! env-sourced secrets taken out where the chat is not brokered, and the
//! start line. The values stay in this process and die with it: no value
//! crosses a socket. derm-egress's records reach the daemon through `derm
//! run`'s own daemon-scope connection as source `run`, which no chat token
//! may post (`contracts/daemon-protocol.md` rule 2).
//!
//! A dry run reads no value and starts nothing: it names what the chat would
//! get. Under sbx and in a chat with neither the Standard tier nor srt the
//! plan brokers nothing (case 218; `chain::brokered`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use derm_egress::ca::{self, Ca};
use derm_egress::secrets::{self, Entry};
use derm_egress::{Config, Egress, Policy, Sink};
use serde_json::{json, Value};

use super::plan::Plan;
use crate::secret::chain;

/// What a chat's start set up.
pub struct Broker {
    /// The running proxy; dropping it stops it.
    pub egress: Option<Egress>,
    /// `run.start`'s `broker`: the ids, whether brokered, the port and the
    /// CA's SHA-256 (`contracts/events.md` section 6.3).
    pub record: Option<Value>,
    /// The trust folder this run made, removed when the run ends.
    pub trust_dir: Option<PathBuf>,
}

impl Broker {
    fn none() -> Broker {
        Broker {
            egress: None,
            record: None,
            trust_dir: None,
        }
    }
}

/// The chat's facts the broker reads.
pub struct Chat<'a> {
    pub chat: &'a str,
    pub harness: &'a str,
    /// `run.start`'s `tier` (`standard`, else `whole`).
    pub tier: &'a str,
    /// `sbx`, `srt` or `none`.
    pub boundary: &'a str,
    pub home: &'a Path,
    pub dry_run: bool,
    /// Where the trust folder goes (the system's temporary folder; `/tmp`
    /// for an agent account's chat, which its Landlock domain reads).
    pub temp: &'a Path,
    /// The agent account the chat runs as (`derm-<slug>`), when it is one
    /// (the accounts build, lane L4's request R4).
    pub account: Option<&'a str>,
    /// The chat's project id, `""` in no project (step P, I-4): a chat gets
    /// only the secrets bound to its project, or the unbound ones.
    pub project: &'a str,
    /// Step S4: how the chat starts, for call 25's default mode of a secret
    /// the settings do not name: at a terminal, and from inside a chat.
    pub terminal: bool,
    pub in_chat: bool,
    /// Step S4: the approver said yes to the chat's start, so its secrets in
    /// ask mode may be read and swapped. `false` on the first call.
    pub approved: bool,
    /// Step S3: the renewal ask derm-egress holds a pass-through CONNECT
    /// for, when the chat's sign-in is in ask mode.
    pub renewal: Option<derm_egress::PassGate>,
}

/// Sets up the chat's broker and applies the chain to `p`. `env` reads `derm
/// run`'s own environment (env-sourced values); `sink` takes derm-egress's
/// records (`None` with `--no-daemon`, when they are dropped).
pub fn wire(
    c: &Chat<'_>,
    p: &mut Plan,
    env: &dyn Fn(&str) -> Option<String>,
    sink: Option<Sink>,
) -> Result<Broker, String> {
    let path = secrets::path_for(c.home);
    let file = secrets::load(&path).map_err(|e| {
        format!("{e}; fix it with `derm secret`, or move it away to run with no secrets")
    })?;
    // Request PB-1 (lane PB's request 1; I-4): the bindings are read as
    // `secrets.json` is, and a refused file stops the start the same way.
    // Values and placeholders are made from the kept file only, so they pair.
    let bindings = derm_egress::bind::load(&derm_egress::bind::path_for(c.home)).map_err(|e| {
        format!("{e}; fix it with `derm secret bind` or `derm secret unbind`, or move it away")
    })?;
    let (file, left) = derm_egress::bind::for_project(&file, &bindings, c.project);
    if let Some(line) = chain::left_out_line(&bindings, &left, c.project) {
        p.notes.push(format!("derm run: {line}"));
    }
    if file.secrets.is_empty() {
        return Ok(Broker::none());
    }
    let ids: Vec<String> = file.secrets.iter().map(|e| e.id.clone()).collect();
    let brokered = chain::brokered_for(c.tier, c.boundary, c.account);
    // Step S4 (Tony's calls 22 and 23): a brokered chat's secrets follow the
    // sign-in modes. One in ask mode is named on the chat's start ask, and
    // before the approver's yes no value is read and derm-egress does not
    // start, so nothing is swapped.
    let ask = secrets_in_ask(c, &ids);
    if brokered && !c.dry_run && !c.approved && !ask.is_empty() {
        p.notes.push(format!(
            "derm run: the secret{} {} {} in ask mode: derm reads no value and starts no derm-egress until the approver says yes to this chat's start",
            if ask.len() == 1 { "" } else { "s" },
            ask.join(", "),
            if ask.len() == 1 { "is" } else { "are" }
        ));
        return Ok(Broker {
            egress: None,
            record: Some(json!({
                "ids": ids,
                "brokered": true,
                "ask": ask,
                "approved": false,
            })),
            trust_dir: None,
        });
    }
    if brokered && c.dry_run && !ask.is_empty() {
        p.notes.push(format!(
            "derm run: a run would ask the approver about the secret{} {} at the chat's start (ask mode)",
            if ask.len() == 1 { "" } else { "s" },
            ask.join(", ")
        ));
    }
    let ca_dir = ca::dir_for(c.home);
    if !brokered || c.dry_run {
        // No value is read: the plan needs only the entries and a placeholder.
        let mut with_ph: Vec<(Entry, String)> = Vec::new();
        for e in &file.secrets {
            with_ph.push((e.clone(), secrets::mint_placeholder(&e.id)?));
        }
        let fingerprint = Ca::load(&ca_dir)
            .ok()
            .flatten()
            .map(|ca| ca.fingerprint())
            .unwrap_or_else(|| "(none yet: derm secret ca create)".into());
        let trust = c.temp.join(format!("derm-trust-{}-<random>", c.chat));
        let ca_file = trust.join("derm-ca.pem").to_string_lossy().into_owned();
        let bundle_file = trust.join("derm-bundle.pem").to_string_lossy().into_owned();
        let url = "http://127.0.0.1:<port at the start>";
        let plan = chain::plan_for(
            &chain::Input {
                harness: c.harness,
                tier: c.tier,
                boundary: c.boundary,
                secrets: &with_ph,
                egress_url: brokered.then_some(url),
                ca_file: &ca_file,
                bundle_file: &bundle_file,
                fingerprint: &fingerprint,
            },
            c.account,
        )?;
        apply(p, &plan)?;
        return Ok(Broker {
            egress: None,
            record: (!brokered).then(|| json!({"ids": ids, "brokered": false})),
            trust_dir: None,
        });
    }
    let ca = Ca::load(&ca_dir)?.ok_or_else(|| {
        format!(
            "this chat has secrets ({}) but derm has no CA; run `derm secret ca create` from a terminal",
            ids.join(", ")
        )
    })?;
    if !ca.valid_for(1) {
        return Err(
            "derm's CA expires within a day; run `derm secret ca create --replace` from a terminal"
                .into(),
        );
    }
    // A Claude subscription token in an agent account's chat is refused
    // before any value is read (note CB 4.1; `chain::plan_for` says so too).
    if let Some(why) = chain::subscription_refusal(&file.secrets, c.boundary, c.account) {
        return Err(why);
    }
    // F4R-12 (P fix 4's review): a secret bound to this chat's sign-in
    // route's own host, from before `derm secret add` refused one, would
    // take that host out of the pass-through and have derm-egress terminate
    // the harness's renewal with derm's CA; refused before any value is read.
    if let Some(why) = sign_in_binding_refusal(&file.secrets, c.harness, c.account) {
        return Err(why);
    }
    let values = secrets::for_chat(&file, env)?;
    // A name no one can make first (review W6C-S9), removed again on any
    // error below, since `make_trust_dir` refuses a folder already there.
    let trust = c.temp.join(format!(
        "derm-trust-{}-{}",
        c.chat,
        uuid::Uuid::new_v4().simple()
    ));
    make_trust_dir(&trust)?;
    let mut guard = RemoveOnError(Some(trust.clone()));
    let (ca_file, bundle_file) = chain::write_trust(&trust, &ca.cert_pem()).inspect_err(|_| {
        let _ = std::fs::remove_dir_all(&trust);
    })?;
    let fingerprint = ca.fingerprint();
    let with_ph: Vec<(Entry, String)> = file
        .secrets
        .iter()
        .zip(&values)
        .map(|(e, s)| (e.clone(), s.placeholder.clone()))
        .collect();
    let mut config = Config::new(
        c.chat,
        c.harness,
        values,
        Arc::new(ca),
        sink.unwrap_or_else(|| Arc::new(|_| {})),
    )?;
    // Every brokered chat (case 283; Tony's call 2a): its harness's sign-in
    // host passes through unread; an agent account's chat also has
    // claude.ai's connector proxy closed (Tony's 22 Nov call) and reaches
    // only its secrets' hosts and that pass-through (BT-12).
    let (policy, pass) = egress_rules(&file.secrets, c.harness, c.account);
    let deny = policy.deny.clone();
    config.policy = policy;
    config.pass_through = pass;
    // Step S3: a sign-in renewal in ask mode waits for the approver before
    // derm-egress dials the vendor.
    config.pass_through_gate = c.renewal.clone();
    let passed: Vec<String> = config
        .pass_through
        .iter()
        .map(|(h, p)| format!("{h}:{p}"))
        .collect();
    // MP-1 (P Mac test): the note names only a pass-through the boundary
    // admits. srt's own allow list (already in the plan) leaves the sign-in
    // host out where derm keeps it shut (srt on macOS with a keychain store,
    // case 186; Codex with a keyring, FP5R-5), and a route srt never opens is
    // not one to name.
    let named: Vec<&String> = passed
        .iter()
        .filter(|hp| c.boundary != "srt" || srt_admits(p.srt_settings.as_deref(), hp))
        .collect();
    // MP-3 (P Mac test 2): the record says the same as the note: what the
    // boundary admits is `passThrough`, what it keeps shut `passThroughShut`.
    let shut: Vec<&String> = passed.iter().filter(|hp| !named.contains(hp)).collect();
    if c.account.is_some() || !named.is_empty() {
        p.notes.push(format!(
            "derm run: derm-egress passes {} through unread for {}'s own sign-in renewal (it checks the TLS server name, never the bytes){}{}",
            if named.is_empty() {
                "no host".to_string()
            } else {
                named.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            },
            c.harness,
            if deny.is_empty() {
                String::new()
            } else {
                format!(", and closes {}", deny.join(", "))
            },
            if c.account.is_some() {
                "; the account's chat reaches no other host through it but its secrets' own (BT-12)"
            } else {
                ""
            }
        ));
    }
    if c.account.is_some()
        && named
            .iter()
            .any(|h| h.as_str() == super::harness::CODEX_BACKEND)
    {
        if let Some(line) = super::harness::unread_backend_line(
            c.harness,
            "derm-egress",
            "egress.connect with passThrough: true",
        ) {
            p.notes.push(line);
        }
    }
    let egress = Egress::start(config)?;
    let url = egress.url();
    let plan = chain::plan_for(
        &chain::Input {
            harness: c.harness,
            tier: c.tier,
            boundary: c.boundary,
            secrets: &with_ph,
            egress_url: Some(&url),
            ca_file: &ca_file,
            bundle_file: &bundle_file,
            fingerprint: &fingerprint,
        },
        c.account,
    )?;
    apply(p, &plan)?;
    guard.0 = None;
    let mut record = json!({
        "ids": ids,
        "brokered": true,
        "port": egress.port(),
        "caSha256": fingerprint,
        "passThrough": named,
        "closed": deny,
    });
    if !shut.is_empty() {
        record["passThroughShut"] = json!(shut);
    }
    if !ask.is_empty() {
        record["ask"] = json!(ask);
        record["approved"] = json!(c.approved);
    }
    Ok(Broker {
        record: Some(record),
        egress: Some(egress),
        trust_dir: Some(trust),
    })
}

/// The chat's secrets whose mode is `ask`: set so, or by call 25's default
/// (with no terminal, or from inside a chat), from the settings every reader
/// reads (`signin::load`).
pub fn secrets_in_ask(c: &Chat<'_>, ids: &[String]) -> Vec<String> {
    let (modes, _) = crate::signin::load(c.home);
    ids.iter()
        .filter(|id| {
            crate::signin::resolve(modes.secret(id), c.terminal, c.in_chat).mode
                == crate::signin::Mode::Ask
        })
        .cloned()
        .collect()
}

/// What derm-egress relays unread and what it closes, for a brokered chat:
/// the harness's own sign-in host relayed unread for every brokered chat
/// (case 283 for an account's; Tony's call 2a, 24 Nov 2026, for the
/// person's own, whose renewal before this went through derm-egress's TLS
/// termination, `acctP_fix.md` Look out for 9), and claude.ai's connector
/// proxy closed for an agent account's chat only (Tony's 22 Nov call): a
/// person's own chat keeps its claude.ai connectors.
pub fn account_egress(harness: &str, account: Option<&str>) -> (Vec<(String, u16)>, Vec<String>) {
    // BT-13 (Tony's call 34): an account's Codex chat reaches its ChatGPT
    // backend unread too (`harness::account_sign_in_hosts`).
    let hosts = if account.is_some() {
        super::harness::account_sign_in_hosts(harness)
    } else {
        super::harness::sign_in_hosts(harness)
    };
    let pass = hosts
        .iter()
        .filter_map(|hp| {
            let (h, p) = hp.rsplit_once(':')?;
            Some((h.to_string(), p.parse().ok()?))
        })
        .collect();
    let deny = if account.is_some() {
        vec![MCP_PROXY.to_string()]
    } else {
        Vec::new()
    };
    (pass, deny)
}

/// F4R-12: why a chat's secrets may not be brokered when one is bound to a
/// host its sign-in route passes through unread, or `None`.
pub fn sign_in_binding_refusal(
    entries: &[Entry],
    harness: &str,
    account: Option<&str>,
) -> Option<String> {
    let (pass, _) = account_egress(harness, account);
    entries.iter().find_map(|e| {
        e.hosts
            .iter()
            .find(|h| {
                let h = derm_egress::normal_host(h);
                pass.iter().any(|(p, _)| *p == h)
            })
            .map(|h| {
                format!(
                    "the secret {} is bound to {h}, which this chat's {harness} reaches unread for its own sign-in route, so derm would read that route; `derm secret remove {}` and add it again for its own host",
                    e.id, e.id
                )
            })
    })
}

/// Whether srt's settings admit `host:port` (`network.allowedDomains`).
fn srt_admits(settings: Option<&str>, host_port: &str) -> bool {
    settings
        .and_then(|t| serde_json::from_str::<Value>(t).ok())
        .and_then(|v| v.pointer("/network/allowedDomains").cloned())
        .and_then(|l| l.as_array().cloned())
        .is_some_and(|l| l.iter().any(|x| x.as_str() == Some(host_port)))
}

/// derm-egress's rules and pass-through for a brokered chat: [`policy_for`],
/// the sign-in pass-through and the closed hosts of [`account_egress`] (a
/// secret's own host is never passed through, so its value is still swapped
/// there), and, for an agent account's chat, an allow list of its secrets'
/// own hosts and the pass-through (BT-12, P box test: derm-egress runs as the
/// person, outside the account's nftables table, so with no allow list a
/// binding of any secret gave the account's chats every host its firewall
/// denies, `example.com` 200 in box step 15). The tap's model route is
/// loopback and goes direct (`NO_PROXY`, `secret/chain.rs`), so it needs no
/// entry. A person's own chat keeps no allow list, as before.
pub fn egress_rules(
    entries: &[Entry],
    harness: &str,
    account: Option<&str>,
) -> (Policy, Vec<(String, u16)>) {
    let mut policy = policy_for(entries);
    let (pass, deny) = account_egress(harness, account);
    let pass: Vec<(String, u16)> = pass
        .into_iter()
        .filter(|(h, _)| !entries.iter().any(|e| e.hosts.iter().any(|x| x == h)))
        .collect();
    policy.deny = deny;
    if account.is_some() {
        let mut allow: Vec<String> = entries.iter().flat_map(|e| e.hosts.clone()).collect();
        allow.extend(pass.iter().map(|(h, _)| h.clone()));
        allow.sort();
        allow.dedup();
        policy.allow = Some(allow);
    }
    (policy, pass)
}

/// claude.ai's connector proxy (Claude Code 2.1.322's `MCP_PROXY_URL`),
/// closed to agent accounts' chats (Tony, 22 Nov 2026).
pub const MCP_PROXY: &str = "mcp-proxy.anthropic.com";

/// derm-egress's rules for the chat: the tap's model hosts (decision 2's
/// body-only pass) and each secret's placement (decision 2, item 2).
pub fn policy_for(entries: &[Entry]) -> Policy {
    use derm_egress::place::Spot;
    let mut swap_body = Vec::new();
    let mut swap_query = Vec::new();
    for e in entries {
        for s in e.spots() {
            match s {
                Spot::Body(p) => swap_body.push((e.id.clone(), p)),
                Spot::Query(q) => swap_query.push((e.id.clone(), q)),
            }
        }
    }
    Policy {
        allow: None,
        model_hosts: derm_tap::upstream::builtin()
            .values()
            .map(|u| u.host())
            .collect(),
        swap_body,
        swap_query,
        deny: Vec::new(),
    }
}

/// The plan's variables into the harness's environment (a variable it sets
/// replaces one set before), the removals, srt's `parentProxy`, and its
/// start line as a note.
fn apply(p: &mut Plan, plan: &chain::Plan) -> Result<(), String> {
    for (k, v) in &plan.env {
        p.env_set.retain(|(n, _)| n != k);
        p.env_set.push((k.clone(), v.clone()));
    }
    for k in &plan.remove {
        if !p.env_remove.contains(k) {
            p.env_remove.push(k.clone());
        }
        p.env_set.retain(|(n, _)| n != k);
    }
    if let Some(net) = &plan.srt_network {
        let text = p
            .srt_settings
            .as_deref()
            .ok_or("srt's settings are missing for the broker's parentProxy")?;
        let mut v: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
        for (k, x) in net.as_object().into_iter().flatten() {
            v["network"][k] = x.clone();
        }
        if let Some(list) = v
            .pointer_mut("/network/allowedDomains")
            .and_then(Value::as_array_mut)
        {
            for h in &plan.srt_allow {
                if !list.iter().any(|x| x.as_str() == Some(h.as_str())) {
                    list.push(json!(h));
                }
            }
        }
        p.srt_settings = Some(serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?);
    }
    if let Some(line) = &plan.line {
        p.notes.push(format!("derm run: {line}"));
    }
    Ok(())
}

/// Removes a folder when dropped, unless taken back first.
struct RemoveOnError(Option<PathBuf>);

impl Drop for RemoveOnError {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_dir_all(p);
        }
    }
}

/// A new folder for the chat's public trust files: made fresh (never one
/// already there), readable by the harness, writable by no one else.
fn make_trust_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests;

/// Step S4: the wiring again after the approver's yes (`c.approved`), with
/// the plan's notes from the first wiring taken back to `mark` (review
/// SR-7).
pub fn wire_after_yes(
    c: &Chat<'_>,
    p: &mut Plan,
    env: &dyn Fn(&str) -> Option<String>,
    sink: Option<Sink>,
    mark: usize,
) -> Result<Broker, String> {
    p.notes.truncate(mark);
    wire(c, p, env, sink)
}
