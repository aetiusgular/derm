//! Step S (sign-in modes, `plans/toolkit_agent_accounts_plan.md` 3.5; Tony's
//! calls 23 to 30; note CF): the daemon's side of a sign-in ask. `derm run`
//! asks with `signin.ask` (daemon scope only) at a chat's start, when the
//! chat's sign-in or one of its secrets is in ask mode (S2, S4), and at a
//! renewal its route holds (S3). The approvers see an ordinary `approve`
//! push whose tool is [`SIGNIN_TOOL`]; only the daemon writes one, since a
//! chat's own `approve` naming it is refused (a gate could otherwise dress a
//! tool's ask as a sign-in's).
//!
//! What the daemon adds to a plain approval:
//!
//! - **One card per sign-in at a renewal (S-C3).** While a renewal ask for a
//!   sign-in (service and account) waits, a second chat's renewal of the
//!   same sign-in joins it: no new card, and the one answer decides both.
//! - **The quiet window (call 30, S-C4).** After a renewal ask ends in a no
//!   (the person's, or a timeout), that sign-in's renewals are refused at
//!   once, with no card, for [`QUIET`]; each refusal is recorded until
//!   [`MAX_QUIET_RECORDS`] in one window, then counted (Codex made 60
//!   renewals in 21.7 s at one start, note CF section 3).
//! - **The person check before a chat starts.** A start ask's chat has no
//!   `run.start` yet, which `person::needed` reads as a chat derm did not
//!   start; a start ask comes from `derm run` itself (daemon scope), so its
//!   check asks only what every other yes asks: whether a chat that runs as
//!   the person is running or has run (`person::needed_before_start`).
//!
//! Every ask writes one `signin.ask` record (source `approval`, which only
//! the daemon writes), then the answer under the same id (case 35). Nothing
//! here reads, opens or changes a sign-in store (S8; case 282).

use super::*;

use std::sync::Condvar;

/// The tool name a sign-in ask's card carries.
pub const SIGNIN_TOOL: &str = "derm.signin";

/// After a renewal ask ends in a no, that sign-in's renewals are refused
/// with no card this long (call 30).
pub const QUIET: Duration = Duration::from_secs(600);

/// Quiet refusals recorded one by one in a window; the rest are counted.
pub const MAX_QUIET_RECORDS: u64 = 64;

/// The longest a start ask waits (Tony's call 28).
pub const START_MAX_SECONDS: u32 = 120;

/// The longest a renewal ask waits: below every harness's own renewal wait
/// (note CF section 4), so derm answers before the harness gives up.
pub const RENEWAL_MAX_SECONDS: u32 = 30;

/// How long a sign-in card takes no yes after its push (SBT-7; the driver's
/// call F-3 (a), 6 Dec 2026). A renewal card can follow a start card at
/// once (the box saw 0.38 s, `acctP2_fix.md`), and a yes typed for the first
/// must not land on the second. A no is taken at once (review C3-1). Prior
/// art: Firefox's `security.dialog_enable_delay`, 1000 ms.
pub const ANSWER_DELAY: Duration = Duration::from_millis(1000);

/// The error an early yes gets; the card keeps waiting, and every approver
/// keeps it open and takes the next answer (review C3-2). Approvers match
/// "too soon".
pub const TOO_SOON: &str =
    "too soon: a sign-in card takes no yes in its first second; it still waits, answer again";

/// The services a sign-in ask may name (call 22).
const SERVICES: &[&str] = &["claude-code", "codex", "pi"];

/// One sign-in's renewal asks.
#[derive(Default)]
struct Entry {
    inflight: Option<Arc<Shared>>,
    quiet_until: Option<Instant>,
    refused_in_window: u64,
}

/// A renewal ask's answer, for the chats that joined it.
#[derive(Default)]
struct Shared {
    done: Mutex<Option<(Answer, AnsweredBy)>>,
    cv: Condvar,
}

/// The daemon's sign-in state: renewal asks by sign-in.
pub struct State {
    by_key: Mutex<HashMap<String, Entry>>,
    quiet: Mutex<Duration>,
}

impl Default for State {
    fn default() -> Self {
        State {
            by_key: Mutex::new(HashMap::new()),
            quiet: Mutex::new(QUIET),
        }
    }
}

impl State {
    /// Tests: a shorter quiet window.
    #[cfg(test)]
    pub fn set_quiet(&self, d: Duration) {
        if let Ok(mut q) = self.quiet.lock() {
            *q = d;
        }
    }

    fn quiet(&self) -> Duration {
        self.quiet.lock().map(|q| *q).unwrap_or(QUIET)
    }
}

/// Whether `tool` names a sign-in ask: in any case, with spaces, controls
/// or format characters anywhere (a zero-width space, a word joiner, a BOM:
/// review SR-13), and as part of a longer name. Only ASCII letters, digits
/// and punctuation are kept before the match, so a name that reads as
/// `derm.signin` on a card is refused.
pub fn names_signin(tool: &str) -> bool {
    let kept: String = tool
        .chars()
        .filter(char::is_ascii_graphic)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    kept.contains(SIGNIN_TOOL)
}

/// What an ask is about, as a card and a record say it.
fn what(ask: &SigninAsk) -> String {
    let mut parts = Vec::new();
    if let Some(s) = &ask.service {
        parts.push(match &ask.account {
            Some(a) => format!("the {s} sign-in of {a}"),
            None => format!("the {s} sign-in"),
        });
    }
    if !ask.secrets.is_empty() {
        parts.push(format!("the secrets {}", ask.secrets.join(", ")));
    }
    parts.join(" and ")
}

/// Why the fields cannot be asked about, or `None`.
fn refusal(ask: &SigninAsk) -> Option<String> {
    if ask.chat.is_empty() || ask.chat.len() > 128 || ask.chat.chars().any(char::is_control) {
        return Some("a sign-in ask names one chat".into());
    }
    if let Some(s) = &ask.service {
        if !SERVICES.contains(&s.as_str()) {
            return Some("not a sign-in derm routes".into());
        }
    }
    if let Some(a) = &ask.account {
        let slug = a.strip_prefix("derm-").unwrap_or("");
        if slug.is_empty()
            || slug.len() > 15
            || !slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Some("an account is derm-<slug>".into());
        }
    }
    if ask.secrets.len() > 64
        || ask.secrets.iter().any(|id| {
            let b = id.as_bytes();
            b.is_empty()
                || b.len() > 32
                || !b[0].is_ascii_lowercase()
                || !b
                    .iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        })
    {
        return Some("secrets are named by their ids".into());
    }
    match ask.at {
        SigninAt::Start if ask.service.is_none() && ask.secrets.is_empty() => {
            Some("a start ask names a sign-in or a secret".into())
        }
        SigninAt::Renewal if ask.service.is_none() || !ask.secrets.is_empty() => {
            Some("a renewal ask names one sign-in and no secret".into())
        }
        _ => None,
    }
}

impl Daemon {
    /// `signin.ask` (daemon scope only).
    pub(crate) fn op_signin_ask(&self, who: &Who, mut ask: SigninAsk) -> Reply {
        if *who != Who::Daemon {
            return error("signin.ask needs daemon scope");
        }
        if let Some(why) = refusal(&ask) {
            return error(why);
        }
        ask.harness = clip(&ask.harness, 64);
        let max = match ask.at {
            SigninAt::Start => START_MAX_SECONDS,
            SigninAt::Renewal => RENEWAL_MAX_SECONDS,
        };
        ask.timeout_seconds = ask.timeout_seconds.clamp(1, max);
        match ask.at {
            SigninAt::Start => self.signin_start(&ask),
            SigninAt::Renewal => self.signin_renewal(&ask),
        }
    }

    fn signin_request(&self, ask: &SigninAsk, id: &str) -> ApprovalRequest {
        let summary = match ask.at {
            SigninAt::Start => format!(
                "start chat {} ({}) with {}; no answer in {} s is a no, and the sign-in is not touched",
                clip(&ask.chat, 64),
                ask.harness,
                what(ask),
                ask.timeout_seconds
            ),
            // Review SR-4: derm sees a CONNECT to the sign-in host, not what
            // goes in it (Claude Code 2.1.322 also sends its connectivity
            // check, the code exchange and the revoke there).
            SigninAt::Renewal => format!(
                "a connection to the {} sign-in host{} (a renewal, or another request the harness makes there) for chat {} ({}); no answer in {} s is a no, and the sign-in is not touched",
                ask.service.as_deref().unwrap_or(""),
                ask.account
                    .as_deref()
                    .map(|a| format!(", account {a}"))
                    .unwrap_or_default(),
                clip(&ask.chat, 64),
                ask.harness,
                ask.timeout_seconds
            ),
        };
        ApprovalRequest {
            id: id.to_string(),
            chat: ask.chat.clone(),
            harness: ask.harness.clone(),
            tool: SIGNIN_TOOL.into(),
            summary: clip(&summary, 500),
            timeout_seconds: ask.timeout_seconds,
            boundary_only: false,
            offers: Vec::new(),
        }
    }

    fn signin_start(&self, ask: &SigninAsk) -> Reply {
        let id = format!("signin-{}", uuid::Uuid::new_v4().simple());
        self.signin_record(&id, ask, None, json!({}));
        let request = self.signin_request(ask, &id);
        let (answer, _, by, approver) = self.wait_for_answer_kind(&request, &|| false, true);
        self.signin_record(
            &id,
            ask,
            Some((answer, by)),
            json!({ "approver": approver }),
        );
        signin_reply(&id, answer, by, json!({ "quiet": false, "joined": false }))
    }

    fn signin_renewal(&self, ask: &SigninAsk) -> Reply {
        let key = format!(
            "{}|{}",
            ask.service.as_deref().unwrap_or(""),
            ask.account.as_deref().unwrap_or("")
        );
        let id = format!("signin-{}", uuid::Uuid::new_v4().simple());
        let now = Instant::now();
        // The quiet window, or a card already waiting, or a new card.
        let (shared, first) = {
            let Ok(mut map) = self.signin.by_key.lock() else {
                return signin_reply(&id, Answer::No, AnsweredBy::None, json!({"quiet": false}));
            };
            let e = map.entry(key.clone()).or_default();
            if let Some(until) = e.quiet_until {
                if now < until {
                    e.refused_in_window += 1;
                    let n = e.refused_in_window;
                    let left = until.saturating_duration_since(now).as_secs();
                    drop(map);
                    let extra = json!({
                        "quiet": true,
                        "refusedInWindow": n,
                        "quietSecondsLeft": left,
                    });
                    if n <= MAX_QUIET_RECORDS {
                        self.signin_record(
                            &id,
                            ask,
                            Some((Answer::No, AnsweredBy::None)),
                            extra.clone(),
                        );
                    }
                    return signin_reply(&id, Answer::No, AnsweredBy::None, extra);
                }
                e.quiet_until = None;
                e.refused_in_window = 0;
            }
            match &e.inflight {
                Some(s) => (s.clone(), false),
                None => {
                    let s = Arc::new(Shared::default());
                    e.inflight = Some(s.clone());
                    (s, true)
                }
            }
        };
        self.signin_record(&id, ask, None, json!({ "joined": !first }));
        let (answer, by) = if first {
            let request = self.signin_request(ask, &id);
            let (answer, _, by, _) = self.wait_for_answer_kind(&request, &|| false, false);
            if let Ok(mut done) = shared.done.lock() {
                *done = Some((answer, by));
            }
            shared.cv.notify_all();
            if let Ok(mut map) = self.signin.by_key.lock() {
                let e = map.entry(key).or_default();
                e.inflight = None;
                // Review SR-3: only the person's no or a timeout starts the
                // window; a no by no one (no approver, a full table) refuses
                // this attempt alone.
                if answer == Answer::No && by != AnsweredBy::None {
                    e.quiet_until = Some(Instant::now() + self.signin.quiet());
                    e.refused_in_window = 0;
                }
            }
            (answer, by)
        } else {
            // S-C3: wait on the first chat's card, at most this ask's own
            // time, which is this harness's own answer-by.
            let deadline = now + Duration::from_secs(u64::from(ask.timeout_seconds));
            let got = shared.done.lock().ok().and_then(|g| {
                let (g, _) = shared
                    .cv
                    .wait_timeout_while(
                        g,
                        deadline.saturating_duration_since(Instant::now()),
                        |d| d.is_none(),
                    )
                    .ok()?;
                *g
            });
            got.unwrap_or((Answer::No, AnsweredBy::Timeout))
        };
        let extra = json!({ "quiet": false, "joined": !first });
        self.signin_record(&id, ask, Some((answer, by)), extra.clone());
        signin_reply(&id, answer, by, extra)
    }

    /// One `signin.ask` record: asked, then the answer under the same id.
    fn signin_record(
        &self,
        id: &str,
        ask: &SigninAsk,
        outcome: Option<(Answer, AnsweredBy)>,
        extra: Value,
    ) {
        let word = |v: Option<Value>| v.and_then(|v| v.as_str().map(str::to_string));
        let answer = outcome.and_then(|(a, _)| word(serde_json::to_value(a).ok()));
        let by = outcome.and_then(|(_, b)| word(serde_json::to_value(b).ok()));
        let at = match ask.at {
            SigninAt::Start => "start",
            SigninAt::Renewal => "renewal",
        };
        let summary = match (&answer, &by) {
            (Some(a), Some(b)) => format!("{at}: {}: {a} ({b})", what(ask)),
            _ => format!("{at}: {}: asked", what(ask)),
        };
        let mut detail = json!({
            "service": ask.service,
            "account": ask.account,
            "secrets": ask.secrets,
            "at": at,
            "timeoutSeconds": ask.timeout_seconds,
            "answer": answer,
            "by": by,
            "timedOut": by.as_deref() == Some("timeout"),
        });
        if let (Value::Object(d), Value::Object(x)) = (&mut detail, extra) {
            for (k, v) in x {
                d.insert(k, v);
            }
        }
        self.ingest(Event {
            project: String::new(),
            id: id.to_string(),
            at: 0,
            chat_id: clip(&ask.chat, 128),
            harness: ask.harness.clone(),
            source: Source::Approval,
            kind: "signin.ask".into(),
            summary: clip(&summary, 200),
            detail,
            pid: None,
            approval_id: None,
        });
    }
}

fn signin_reply(id: &str, answer: Answer, by: AnsweredBy, result: Value) -> Reply {
    Reply {
        id: Some(id.to_string()),
        answer: Some(answer),
        by: Some(by),
        result: Some(result),
        ..ok()
    }
}

#[cfg(test)]
#[path = "signin_tests.rs"]
mod tests;
