//! The socket protocol: JSON lines, one object per line, as
//! `contracts/daemon-protocol.md` section 2 defines. These types are the
//! contract's Rust form; lane B's server and lane D's and J's clients use
//! them. The fixture `contracts/fixtures/daemon/exchange.jsonl` is parsed by
//! the test at the bottom.

use derm_core::event::Event;
use serde::{Deserialize, Serialize};

/// A client line. `op` selects the variant.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    /// First line on every connection. `token` is the daemon's token or a
    /// chat token; the reply says which scope it got.
    Hello { token: String, client: String },
    /// Store one event. The id is the client's; a second event with the same
    /// id replaces the first (case 35).
    Event { event: Event },
    /// Stream events as they arrive, after a backlog from `since`
    /// (milliseconds since the epoch) when given. `chat` filters.
    Tail {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        chat: Option<String>,
        /// `run` records only, backlog and live (the Linux feed; fp13's
        /// review, FP13R-1, FP13R-11).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runs: Option<bool>,
    },
    /// One JSON report over a window.
    Report {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        chat: Option<String>,
        since: i64,
        until: i64,
    },
    /// Ask a connected approver. The daemon answers when the first approver
    /// answers, or `no` at the timeout, or `no` at once when none is
    /// connected (case 63).
    Approve { request: ApprovalRequest },
    /// Become an approver: the daemon then sends `approve` lines on this
    /// connection and reads `answer` lines back.
    Approver {},
    /// C38 (b): how many running chats a program drives (daemon scope).
    Driven {},
    /// An approver's answer to one request. `chat` names the request's chat;
    /// it may be left out while only one chat waits on that id (integration
    /// w2, security finding S8).
    Answer {
        id: String,
        answer: Answer,
        #[serde(default)]
        chat: Option<String>,
        /// How far a `yes` reaches (request PE-R3,
        /// `contracts/daemon-protocol.md` 6.2): `once` (the default) or
        /// `session`, which counts only for a request whose push offered it
        /// (`offers`); anywhere else it is `once`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<AnswerScope>,
        /// The person's proof, sent only after the daemon refused a `yes`
        /// for want of it (S2 part b, wave 5 lane V). Never logged.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proof: Option<Proof>,
    },
    /// A chat's taint (wave 6, lane 6D's request 6D-1;
    /// `contracts/daemon-protocol.md` section 2): read it, ask which of
    /// `hosts` an untrusted result in the chat named, and add to it. A chat
    /// token names only its own chat and only adds
    /// (`crate::taint::Taints::handle`, which checks every field again).
    Taint {
        chat: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hosts: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        add: Option<serde_json::Value>,
    },
    /// Mint a chat token. Needs the daemon scope. `project` (step P's base;
    /// `contracts/daemon-protocol.md` section 6.1) is the chat's project id,
    /// 16 lowercase hex, or `""` for a chat outside accounts; absent from an
    /// older `derm run`. An older daemon refuses it (unknown field), so
    /// `derm run` and the daemon change together.
    #[serde(rename = "token.mint")]
    TokenMint {
        chat: String,
        harness: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<String>,
    },
    /// Step P (`contracts/daemon-protocol.md` section 6; lane PE): a message
    /// from the caller's chat to a chat of its project, or `"*"`. Chat scope.
    #[serde(rename = "msg.send")]
    MsgSend {
        to: String,
        text: String,
        #[serde(default, rename = "replyTo", skip_serializing_if = "Option::is_none")]
        reply_to: Option<String>,
    },
    /// Step P: the caller's chat's waiting messages, removed as they are
    /// returned. Chat scope.
    #[serde(rename = "msg.take")]
    MsgTake {},
    /// Step P: another chat's rendered screen. Chat scope.
    #[serde(rename = "screen.read")]
    ScreenRead {
        chat: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lines: Option<u32>,
    },
    /// Step P: the chats of the caller's project that serve a screen.
    #[serde(rename = "screen.list")]
    ScreenList {},
    /// Step P: `derm run`'s rendered screen for one chat (lane PD's client).
    /// Daemon scope.
    #[serde(rename = "screen.put")]
    ScreenPut(ScreenPut),
    /// Step S (sign-in modes; `contracts/daemon-protocol.md` section 7):
    /// `derm run` asks the approver whether a chat may use a sign-in, at the
    /// chat's start (S2, S4) or at a renewal its route holds (S3). Daemon
    /// scope only. The reply's `answer` and `by` say what was decided;
    /// `result` says whether the quiet window refused it with no card and
    /// whether it joined another chat's card (S-C3).
    #[serde(rename = "signin.ask")]
    SigninAsk(SigninAsk),
    /// The tools behind derm's own MCP entry (`crate::tools`), a page from the one
    /// numbered `from` on, or none of them where `since` is still their version. Chat
    /// scope.
    #[serde(rename = "tools.list")]
    ToolsList {
        #[serde(default)]
        from: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<String>,
    },
    /// One call of such a tool in the caller's chat, made once the daemon has checked it
    /// again; `call` is the id the harness gave it. Chat scope.
    #[serde(rename = "tools.call")]
    ToolsCall {
        name: String,
        #[serde(default)]
        arguments: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call: Option<String>,
    },
    /// Starts the person's sign-in to the tool `name`: `result` has the page for their
    /// browser and an id. Daemon scope, as the three below.
    #[serde(rename = "tools.signin")]
    ToolsSignin { name: String },
    /// Waits for the end of that sign-in.
    #[serde(rename = "tools.signed")]
    ToolsSigned { name: String, id: String },
    /// The tools with a sign-in, and how each is.
    #[serde(rename = "tools.added")]
    ToolsAdded {},
    /// Deletes a tool's sign-in, and so the tool.
    #[serde(rename = "tools.remove")]
    ToolsRemove { name: String },
    /// Computer use's controls, which went with the fork's menu bar (lane
    /// K's request 3, integration w2): its status, stop one chat or every
    /// chat, take one app back from a chat. Needs the daemon scope.
    Cu {
        action: CuAction,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        chat: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app: Option<String>,
    },
}

/// `signin.ask`'s fields (step S; `contracts/daemon-protocol.md` 7.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigninAsk {
    pub chat: String,
    pub harness: String,
    /// `claude-code`, `codex` or `pi`, when the chat uses that sign-in.
    #[serde(default)]
    pub service: Option<String>,
    /// The agent account (`derm-<slug>`), for an account chat.
    #[serde(default)]
    pub account: Option<String>,
    /// The secrets the chat's broker would swap, by id (S4).
    #[serde(default)]
    pub secrets: Vec<String>,
    pub at: SigninAt,
    /// At most 120 at a start (Tony's call 28), less at a renewal (the
    /// harness's own wait, note CF section 4).
    pub timeout_seconds: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SigninAt {
    Start,
    Renewal,
}

/// `screen.put`'s fields (`contracts/project-tools.md` section 3.2).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScreenPut {
    pub chat: String,
    pub rows: u16,
    pub cols: u16,
    /// Rendered text, at most `derm_core::project::screen::MAX_TEXT_BYTES`.
    pub text: String,
    pub scrollback_lines: u32,
    /// `derm run`'s clock, milliseconds since the epoch.
    pub at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CuAction {
    Status,
    Stop,
    StopAll,
    Revoke,
}

/// What an approver sends to show a person answers (S2 part b): the
/// daemon's user's login password, checked by the system's own helper.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Proof {
    pub password: String,
}

/// Never prints the password.
impl std::fmt::Debug for Proof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Proof(..)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Answer {
    Yes,
    No,
}

/// How far an approver's `yes` reaches (request PE-R3). Only step P's two
/// project tools offer `session` (`ApprovalRequest::offers`): a grant for
/// the ordered pair of projects and the asking chat, until that chat's
/// `run.stop`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnswerScope {
    #[default]
    Once,
    Session,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovalRequest {
    pub id: String,
    pub chat: String,
    pub harness: String,
    /// Normalized tool name (`contracts/policy.md`).
    pub tool: String,
    pub summary: String,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u32,
    /// The gate of a chat that runs in full access asks only whether the
    /// chat's own boundary answers for it (`run.start`'s `asks: "allow"`).
    /// The daemon answers at once and no approver is shown the request.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub boundary_only: bool,
    /// The answers the approver may give beyond `no` (request PE-R3): left
    /// out, only `once`; `["once", "session"]` for step P's project asks.
    /// Set by the daemon only: a gate's `approve` that names it has it
    /// cleared.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offers: Vec<AnswerScope>,
}

fn default_timeout() -> u32 {
    60
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Daemon,
    Chat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnsweredBy {
    Approver,
    Timeout,
    None,
    /// No one answered: the chat runs unattended inside a boundary that
    /// `derm run` named as the answer to its asks.
    Boundary,
}

/// A daemon line. Every request gets exactly one `Reply`; `tail` and
/// `approver` then stream `Push` lines until the client closes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ServerLine {
    Reply(Reply),
    Push(Push),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Reply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon: Option<DaemonInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<Answer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<AnsweredBy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<serde_json::Value>,
    /// Step P's ops answer here (`msg.send`, `msg.take`, `screen.read`,
    /// `screen.list`; `contracts/daemon-protocol.md` section 6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DaemonInfo {
    pub version: String,
    pub pid: u32,
    pub protocol: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Push {
    Event(Event),
    Approve(ApprovalRequest),
}

pub const PROTOCOL_VERSION: u32 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../contracts/fixtures/daemon/exchange.jsonl");

    #[test]
    fn the_recorded_exchange_parses_line_by_line() {
        let mut requests = 0;
        let mut replies = 0;
        for (n, line) in FIXTURE.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (dir, body) = line.split_at(2);
            match dir {
                "> " => {
                    serde_json::from_str::<Request>(body)
                        .unwrap_or_else(|e| panic!("line {}: {e}: {body}", n + 1));
                    requests += 1;
                }
                "< " => {
                    serde_json::from_str::<ServerLine>(body)
                        .unwrap_or_else(|e| panic!("line {}: {e}: {body}", n + 1));
                    replies += 1;
                }
                _ => panic!("line {}: no direction marker", n + 1),
            }
        }
        assert!(requests >= 8, "{requests} requests");
        assert!(
            replies >= requests,
            "{replies} replies for {requests} requests"
        );
    }

    #[test]
    fn token_mint_op_name_has_a_dot() {
        let r = Request::TokenMint {
            chat: "c1".into(),
            harness: "pi".into(),
            project: None,
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"op":"token.mint","chat":"c1","harness":"pi"}"#
        );
    }

    #[test]
    fn unknown_ops_and_fields_are_refused() {
        assert!(serde_json::from_str::<Request>(r#"{"op":"shutdown"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"op":"approver","force":true}"#).is_err());
    }
}
