// Stand-in source for tests/auto/standins/codex/rollout-0.167.2.jsonl.
//
// Built against Codex's own crates at the tag rust-v0.167.2 (ce21072,
// github.com/openai/codex), by path: codex-history, codex-protocol and
// codex-utils-path-uri, with Codex's own serializer (RolloutLine,
// history/src/lib.rs:375-382 and history/src/rollout_payload.rs). Each line
// is one rollout record in the exact shape `codex exec` writes it; values
// are placeholders the tests fill in (`@...@`). Run (cloud, 6 Dec 2026):
//   cargo new shapes; depend on the three crates by path, serde_json, uuid;
//   cargo run > rollout-0.167.2.jsonl
// It is not built by derm; it records how the fixture was made (rules 9.12).
use codex_history::{ResponseItemEnvelope, RolloutItem, RolloutLine};
use codex_protocol::ThreadId;
use codex_protocol::items::{CommandExecutionItem, CommandExecutionStatus, FileChangeItem, TurnItem};
use codex_protocol::models::{FunctionCallOutputPayload, ResponseItem};
use codex_protocol::protocol::{EventMsg, ExecCommandSource, FileChange, ItemCompletedEvent, PatchApplyStatus};
use codex_utils_path_uri::PathUri;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

fn line(item: RolloutItem) {
    let l = RolloutLine { timestamp: "2026-12-06T08:53:44.000Z".into(), ordinal: None, item };
    println!("{}", serde_json::to_string(&l).unwrap());
}

fn completed(item: TurnItem) {
    line(RolloutItem::EventMsg(EventMsg::ItemCompleted(ItemCompletedEvent {
        thread_id: ThreadId::from_u128(0x01a2_4a8f_17b1_7431_9c26_30ff_9842_515c),
        turn_id: "@TURN@".into(),
        item,
        started_at_ms: Some(1796546024000),
        completed_at_ms: 1796546024003,
    })));
}

fn main() {
    // 1. The code-mode `exec` call (core/src/tools/code_mode/execute_spec.rs,
    //    a freeform tool; core/src/tools/router.rs:325-337).
    line(RolloutItem::ResponseItem(ResponseItemEnvelope::new(ResponseItem::CustomToolCall {
        encrypted_content: None, id: None, status: None,
        call_id: "@CALL@".into(), name: "exec".into(), namespace: None, input: "@INPUT@".into(),
        internal_chat_message_metadata_passthrough: None,
    })));
    // 2. Its output (core/src/tools/code_mode/delegate.rs:466-478 for notify;
    //    the cell's result the same way).
    line(RolloutItem::ResponseItem(ResponseItemEnvelope::new(ResponseItem::CustomToolCallOutput {
        id: None, call_id: "@CALL@".into(), name: Some("exec".into()),
        output: FunctionCallOutputPayload::from_text("@OUTPUT@".into()),
        internal_chat_message_metadata_passthrough: None,
    })));
    // 3. A nested exec_command's end (core/src/tools/events.rs:561-590,
    //    unified_exec/async_watcher.rs:331-380), id `exec-<uuid v4>`
    //    (code_mode/delegate.rs:323).
    completed(TurnItem::CommandExecution(CommandExecutionItem {
        sandbox_type: None, model_context: None,
        id: format!("exec-{}", uuid::Uuid::from_u128(0x5f0c_2d1e_8b7a_4c39_9e21_0d4b_6a7f_3c88)),
        plugin_id: None, script_path: None, process_id: Some("@PROCESS@".into()),
        command: vec!["@ARGV@".into()],
        cwd: PathUri::parse("file:///@CWD@").unwrap(),
        parsed_cmd: vec![], source: ExecCommandSource::UnifiedExecStartup, interaction_input: None,
        status: CommandExecutionStatus::Failed,
        aggregated_output: Some("@AGGREGATED@".into()),
        exit_code: Some(1), duration: Some(Duration::from_millis(3)),
    }));
    // 4. The `wait` tool (core/src/tools/code_mode/wait_spec.rs, a function tool).
    line(RolloutItem::ResponseItem(ResponseItemEnvelope::new(ResponseItem::FunctionCall {
        encrypted_content: None, status: None, id: None, name: "wait".into(), namespace: None,
        arguments: "{\"cell_id\":\"1\"}".into(), encrypted_function_args: None, call_id: "@CALL@".into(),
        internal_chat_message_metadata_passthrough: None,
    })));
    // 5. An applied patch's end (core/src/tools/events.rs:603-617).
    let mut changes = HashMap::new();
    changes.insert(PathBuf::from("@PATH@"), FileChange::Update { unified_diff: "@DIFF@".into(), move_path: None });
    completed(TurnItem::FileChange(FileChangeItem {
        id: format!("exec-{}", uuid::Uuid::from_u128(0x7a41_93c2_0f5e_4b18_a6d3_2e90_c1b8_4f07)),
        changes, status: Some(PatchApplyStatus::Completed), auto_approved: None,
        stdout: Some("@STDOUT@".into()), stderr: Some(String::new()),
    }));
}
