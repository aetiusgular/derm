"""Every field of every record the account's token can post into derm's log,
with root's evidence for it and the self-test that holds it (call C22). The
daemon's approval pairs are here too: their text comes from the account.

tapcmp fails on a record with a field that is not here (`unnamed` in
scripted_steps.py), and its log names each field whose evidence is "none".
The table in the status doc is printed from this file:

    python3 -I tests/vm/record_fields.py

derm: crates/derm-cli/src/{hook,gate} and derm-daemon at ff625db. Codex:
codex-rs at rust-v0.167.2, CODEX below; for another Codex a field not here is
logged by name, not failed, since nobody has read that source for it.
"""

import re

CODEX = "0.167.2"
SHAPE, GATE, PAIRS, RAN, FIXED, INSTALL, OTEL, TIMES = (
    "test_c22s_a_field_the_table_does_not_name_fails", "test_c22_each_fact_an_account_posted_record_states_...",
    "test_c22r1_c22r3_every_adapter_record_and_approval_is_held", "test_c22r2_c22r5_commands_are_matched_...",
    "test_c22_each_fact_...", "test_c22s2_an_install_record_names_what_the_command_installs",
    "test_c22s1_every_otel_field_root_has_evidence_for_is_held", "test_c22s1_telemetry_times_fit_audits_and_the_daemons")

FIELDS = {
    # The event around the detail.
    "every record": {
        "at": ("the daemon's own stamp; inside run.start to run.stop, after its hook started", GATE),
        "chatId": ("the daemon sets it from the token; of_chat", PAIRS),
        "harness": ("the daemon sets it from the token: codex", SHAPE),
        "project": ("the daemon sets it: the folder's own id", SHAPE),
        "source": ("the daemon lets a chat token post adapter and otel only", PAIRS),
        "kind": ("one that derm's hook or Codex can post in this chat", PAIRS),
        "id": ("made of its call's toolUseId, or the receiver's otel-<uuid>", SHAPE),
        "summary": ("written anew from the detail, but for install and taint records", SHAPE),
        "approvalId": ("the pair's requestId", SHAPE),
        "detail": ("an object with the fields below", PAIRS),
    },
    "adapter approval": {
        "tool": ("whether Codex started a command", RAN),
        "decision": ("the same; the daemon's pair", RAN),
        "policyAction": ("the daemon has one pair for each ask, and no other", PAIRS),
        "toolUseId": ("none for its value: Codex makes it up. One for each decision, and its other records agree", PAIRS),
        "reason": ("fixed call: the file the patch names. Else none: derm's own words", FIXED),
        "permission": ("none: derm's name for the rule that asked; the halves are compared", FIXED),
        "redacted": ("fixed call: 0, its text has no secret. Else none: root has no copy of the input", OTEL),
        "trust": ("derm's hook always says client", SHAPE),
    },
    "adapter tool.call": {
        "tool": ("the decision it belongs to", GATE),
        "toolUseId": ("the same", GATE),
        "resultBytes": ("fixed call: the two refusals' text. Else none: root has no copy of a nested result", FIXED),
        "resultSha256": ("the same", FIXED),
        "redacted": ("as a decision's", OTEL),
        "trust": ("derm's hook always says client", SHAPE),
    },
    "adapter install.call": {
        "toolUseId": ("a bash decision", INSTALL),
        "decision": ("that decision's", INSTALL),
        "manager": ("the text of that decision's command, from audit; of a refused one, its request", INSTALL),
        "packages": ("the same, each name and version", INSTALL),
        "form": ("none: whether derm reads the text as add or run", SHAPE),
        "check": ("none: derm's online check, not used by the hook", SHAPE),
        "redacted": ("none: how many names derm left out", SHAPE),
        "trust": ("derm's hook always says client", SHAPE),
    },
    "adapter taint.mark": {
        "tool": ("the decision it belongs to", PAIRS),
        "toolUseId": ("the same", PAIRS),
        "via": ("derm's hook always says hook", SHAPE),
        "trust": ("derm's hook always says client", SHAPE),
        "reason": ("none: derm's own class of the tool", SHAPE),
        "kind": ("none: the same", SHAPE),
    },
    "adapter taint.review": {
        "toolUseId": ("a decision", PAIRS),
        "trust": ("derm's hook always says client", SHAPE),
        **{k: ("none: derm's own rule and its setting", SHAPE)
           for k in ("verdict", "from", "gave", "wouldBe", "rule", "rules", "marks", "paths")},
    },
    "approval approval": {
        "requestId": ("ap-codex-<toolUseId> of one ask decision", PAIRS),
        "tool": ("that decision's", PAIRS),
        "request": ("fixed call: the patch root knows. A refused command's text does not start afterwards. "
                    "Else none: a refused call leaves no trace but its record", FIXED),
        "answer": ("the daemon's own; fits the decision", PAIRS),
        "by": ("the daemon's own: no approver is connected", FIXED),
        "timeoutSeconds": ("none: the person's policy", SHAPE),
    },
    "otel": {
        "event": ("one Codex can log in this chat, by its line", OTEL),
        "attributes": ("an object with the fields below", OTEL),
        "harnessAt": ("inside the turn, at most `at`", OTEL),
        "service": ("codex exec, on Codex's line", OTEL),
        "trust": ("the receiver always says harness", OTEL),
    },
    # What shared.rs:14 (log_event!) adds to each event.
    "otel, each event": {
        "event.name": ("the same as event", OTEL),
        "event.timestamp": ("the same as harnessAt", TIMES),
        "conversation.id": ("the name of the shell snapshot Codex tested, from audit", OTEL),
        "app.version": ("root's own package.json of Codex", OTEL),
        "originator": ("codex exec, on Codex's line", OTEL),
        "model": ("untapped: Codex's line. Tapped: the model that answered, by the tap", OTEL),
        "slug": ("the same", OTEL),
        "auth_mode": ("none: it is in the sign-in file, which no step reads", OTEL),
        "terminal.type": ("none: Codex's environment is not on a command line", OTEL),
    },
    "codex.conversation_starts": {  # session_telemetry.rs:698
        "provider_name": ("Codex's line", OTEL),
        "sandbox_policy": ("Codex's line", OTEL),
        "approval_policy": ("codex exec sets never (exec/src/lib.rs:597)", OTEL),
        "mcp_servers": ("Codex's line", OTEL),
        **{k: ("none: the model's own defaults", OTEL)
           for k in ("reasoning_effort", "reasoning_summary", "context_window", "auto_compact_token_limit")},
    },
    "codex.user_prompt": {"prompt_length": ("the prompt on Codex's line", OTEL)},  # :1190; `prompt` is dropped
    "codex.api_request": {  # :793; for /models, model-provider/src/models_endpoint.rs:428
        "endpoint": ("/responses: counted against the tap's requests. /models: none, the tap keeps no record of it", OTEL),
        "http.response.status_code": ("the tap's status; untapped, root's script", OTEL),
        "duration_ms": ("the tap's request began inside it; not before Codex or the request before it", TIMES),
        "attempt": ("no more than the answers that were not 200", OTEL),
        "auth.header_attached": ("requires_openai_auth on Codex's line", OTEL),
        "auth.header_name": ("authorization where one is attached", OTEL),
        "success": ("/models only: fits its status", OTEL),
        "auth.mode": ("none: /models only, as auth_mode", OTEL),
        **{k: ("only beside an answer that was not 200; its text: none", OTEL)
           for k in ("error.message", "auth.request_id", "auth.cf_ray", "auth.error", "auth.error_code")},
        "auth.retry_after_unauthorized": ("true only after a 401 the tap saw", OTEL),
        **{k: ("only after a 401 the tap saw; its text: none", OTEL) for k in ("auth.recovery_mode", "auth.recovery_phase")},
        **{k: ("none: an agent identity's, in the sign-in file", OTEL) for k in ("auth.agent_id", "auth.task_id")},
    },
    "codex.tool_decision": {  # :1215
        "tool_name": ("a call the gate allowed; for exec_command, one command Codex started", OTEL),
        "call_id": ("that call's toolUseId, once", OTEL),
        "decision": ("approved: Codex asks nobody under never", OTEL),
        "source": ("Config, the same (core/src/tools/orchestrator.rs:201)", OTEL),
        "tool_namespace": ("functions", OTEL),
    },
    "codex.tool_result": {  # tool_result.rs:54; `arguments` and `output` are dropped by the receiver
        "tool_name": ("the gate's decision, or the tap's call", OTEL),
        "call_id": ("the same. write_stdin's: none, it has no hook", OTEL),
        "success": ("a command: its program started. Another gated tool: its result hook started. The model's own call: "
                    "fixed call only, else none", OTEL),
        "duration_ms": ("a command starts inside it, its result hook after it; the model's own call: between two of the "
                        "tap's requests", TIMES),
        "output_truncated": ("fixed call: false, 170 bytes. Else none", OTEL),
        "tool_result_seq": ("1 to the number of results, in order of time", OTEL),
        "agent_name": ("/root: one session", OTEL),
        "tool_namespace": ("functions, or the MCP server of the call", OTEL),
        "mcp_server": ("the gate's decision", OTEL),
        "mcp_server_origin": ("stdio, by Codex's line", OTEL),
        "product_sku": ("none: a setting of Codex's apps, off here", OTEL),
    },
    # ChatGPT sign-in: app-server/src/turn_cost_worker_chatgpt.rs:14 asks for
    # the turn's cost and logs it (session_telemetry.rs:449).
    "codex.turn_cost": {
        "turn.interrupted": ("false where run.stop says exit 0", OTEL),
        **{k: ("none: OpenAI's answer to Codex", OTEL) for k in ("turn.id", "usage.estimated_usd", "speed", "reasoning_effort")},
    },
    # :935, from core/src/client.rs:3012-3092: a 401 and what Codex did.
    "codex.auth_recovery": {
        k: ("only after a 401 the tap saw; its text: none", OTEL)
        for k in ("auth.mode", "auth.step", "auth.outcome", "auth.request_id", "auth.cf_ray", "auth.error", "auth.error_code",
                  "auth.recovery_reason", "auth.state_changed")
    },
    # http-client/src/client_builder.rs:345: no field but its name.
    "codex.http_client.custom_ca_fallback": {"event.name": ("the same as event", OTEL)},
}
for name in ("codex.conversation_starts", "codex.api_request"):
    FIELDS[name].update({k: ("none: Codex's environment is not on a command line", OTEL) for k in (
        "auth.env_openai_api_key_present", "auth.env_codex_api_key_present", "auth.env_refresh_token_url_override_present")})
    FIELDS[name]["auth.env_codex_api_key_enabled"] = ("codex exec always says true", OTEL)
    FIELDS[name].update({k: ("absent: no env_key on Codex's line", OTEL)
                         for k in ("auth.env_provider_key_name", "auth.env_provider_key_present")})

# What Codex 0.167.2 can export besides (targets.rs:5: every codex_otel target
# that is not trace_safe), and why not in this chat. One of these fails.
NOT_HERE = {
    "codex.guardian_assessment": "approval_policy is never, so nothing is reviewed (guardian_assessment.rs:50)",
    "codex.sandbox_outcome": "Codex's sandbox is off on its line (session_telemetry.rs:1246)",
    "codex.agent_response": "needs otel.log_agent_responses, not on Codex's line (agent_response.rs:96)",
    "codex.plugin_install_elicitation_sent": "features.plugins is false on Codex's line (:472)",
    "codex.plugin_install_suggestion": "the same (:505)",
    "codex.network_proxy.policy_decision": "Codex's own network proxy needs its sandbox (network_policy.rs:285)",
    "codex.agent_communication": "one agent (core/src/agent_communication.rs:61)",
    "codex.exec_server.process_start": "no exec server: commands are Codex's own children (process_telemetry.rs:63)",
    "codex.openai_file_blob_upload_recovered": "no file is uploaded (codex-api/src/files.rs:268)",
}


def unchecked():
    """One line for each group: the fields root has no evidence for, at least in a stray attempt."""
    out = []
    for group, fields in FIELDS.items():
        no = [k for k, (why, _) in fields.items() if re.search(r"\bnone\b", why, re.I)]
        if no:
            out.append(f"{group}: {', '.join(no)}")
    return out


if __name__ == "__main__":
    print("| Record | Field | Root's evidence | Held by |\n|---|---|---|---|")
    for group, fields in FIELDS.items():
        for field, (why, test) in fields.items():
            print(f"| {group} | `{field}` | {why} | `{test}` |")
    print("\n| Event that fails here | Why Codex cannot log it in this chat |\n|---|---|")
    for name, why in NOT_HERE.items():
        print(f"| `{name}` | {why} |")
