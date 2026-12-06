# ruff: noqa: E501 (a table)
"""Every field of every record the account's token can post into derm's log,
with root's evidence for it and the self-test that holds it (call C22). The
daemon's approval pairs are here too: their text comes from the account.

tapcmp fails on a record with a field that is not here (`unnamed` in
scripted_steps.py), a value VALUES does not allow, or an event more or fewer
times than NUMBERS allows. Its log names each field whose evidence is "none".
The table in the status doc is printed from this file:

    python3 -I tests/vm/record_fields.py

derm: crates/derm-cli/src/{hook,gate} and derm-daemon at ff625db. Codex:
codex-rs at rust-v0.167.2. tapcmp refuses any other Codex before its first turn
(C22T-2): a new pin needs its source read again for this file.
"""

import re

CODEX = "0.167.2"
SHAPE, GATE, PAIRS, RAN, FIXED, INSTALL, OTEL, TIMES = (
    "test_c22s_a_field_the_table_does_not_name_fails", "test_c22_each_fact_an_account_posted_record_states_...",
    "test_c22r1_c22r3_every_adapter_record_and_approval_is_held", "test_c22r2_c22r5_commands_are_matched_...",
    "test_c22_each_fact_...", "test_c22s2_an_install_record_names_what_the_command_installs",
    "test_c22s1_every_otel_field_root_has_evidence_for_is_held", "test_c22s1_telemetry_times_fit_audits_and_the_daemons")
VALUE, NUMBER = "test_c22t6_every_field_holds_its_type_or_its_set_of_values", "test_c22t1_c22t3_each_event_has_its_number"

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
        "packages": ("the same, each name and version as whole words; none named only where the text names none", INSTALL),
        "form": ("run for npx and its like, by the text, else add", INSTALL),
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
        "timeoutSeconds": ("60, in the policy root installs for the person (presets/workspace-write.json:32)", VALUE),
    },
    "a package of install.call": {
        "name": ("the command's text", INSTALL),
        "version": ("the same", INSTALL),
        "ecosystem": ("none: derm's word for the manager's registry", VALUE),
        "inLockfile": ("null: the hook reads no lockfile", VALUE),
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
        "model": ("untapped: Codex's line. Tapped: the model that answered, by the tap, or it without -YYYY-MM-DD. "
                  "turn_cost's: none, it is the biller's name (turn_cost_worker.rs:489)", OTEL),
        "slug": ("the same", OTEL),
        "auth_mode": ("tapped: the tap's upstream host, chatgpt.com or api.openai.com. Untapped: the same as the tapped half's", OTEL),
        "terminal.type": ("TERM as root gives it to derm, which passes it on (run/user/mod.rs:479); where root has none, the same "
                          "in both halves", OTEL),
    },
    "codex.conversation_starts": {  # session_telemetry.rs:698
        "provider_name": ("Codex's line", OTEL),
        "sandbox_policy": ("Codex's line", OTEL),
        "approval_policy": ("codex exec sets never (exec/src/lib.rs:597)", OTEL),
        "mcp_servers": ("Codex's line", OTEL),
        # core/src/session/session.rs:1436: each is the config's, not the model's.
        "reasoning_summary": ("auto: not set on Codex's line", OTEL),
        **{k: ("absent: not set on Codex's line", OTEL) for k in ("reasoning_effort", "context_window", "auto_compact_token_limit")},
    },
    "codex.user_prompt": {"prompt_length": ("the prompt on Codex's line", OTEL)},  # :1190; `prompt` is dropped
    "codex.api_request": {  # :793; for /models, model-provider/src/models_endpoint.rs:428
        "endpoint": ("/responses: one for each request the tap or root's stand-in saw. /models: see the numbers below", NUMBER),
        "http.response.status_code": ("the tap's status; untapped, root's script", OTEL),
        "duration_ms": ("the tap's request, or root's stand-in's own times, inside it; after the request before it, before the "
                        "call it answers with. Slack: from Codex's start to the first request", TIMES),
        "attempt": ("no more than the answers that were not 200", OTEL),
        "auth.header_attached": ("requires_openai_auth on Codex's line", OTEL),
        "auth.header_name": ("authorization where one is attached", OTEL),
        "success": ("/models only: fits its status", OTEL),
        "auth.mode": ("/models only: as auth_mode", OTEL),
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
        "call_id": ("the same. write_stdin's: none, it has no hook; only where a command was left running", OTEL),
        "success": ("a command: its program started. Another gated tool: its result hook started. The model's own call: "
                    "fixed call only, else none", OTEL),
        "duration_ms": ("a command's: from between the gate's decision and its start, to between its exit, by the kernel's process "
                        "connector, and its result hook. Still running: 250 ms at least (unified_exec/mod.rs:66). The model's own "
                        "call: from after the tap's record of it, to between the last hook's exit and the next request", TIMES),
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
}
for name in ("codex.conversation_starts", "codex.api_request"):
    FIELDS[name].update({k: ("false: sudo clears the environment and derm passes only names it set itself (run/user/mod.rs:441)", OTEL)
                         for k in ("auth.env_openai_api_key_present", "auth.env_codex_api_key_present",
                                   "auth.env_refresh_token_url_override_present")})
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
    "codex.http_client.custom_ca_fallback": "derm names no CA file in a chat with no secrets (client_builder.rs:345)",
}

# How many times each of Codex's records comes in one turn that ended well:
# in the fixed call, untapped and tapped, (least, most), and the rule for any
# turn, from what root saw. `seen` is that rule's own number. A turn that did
# not end well may have fewer. Anything not here fails.
SEEN = "seen"
NUMBERS = {
    "conversation_starts": ((1, 1), (1, 1), "one Codex with this turn's prompt"),
    "user_prompt": ((1, 1), (1, 1), "one prompt on its line"),
    "api_request /responses": ((2, 2), (2, SEEN), "the requests the tap saw; untapped, root's stand-in"),
    # should_refresh_models, manager.rs:764. Callers: core/src/session/mod.rs:760,
    # turn_context.rs:816, app-server's catalog_processor.rs:302, and turn.rs:3328
    # for an answer with a new ETag; each up to 5 tries (request_max_retries 4).
    "api_request /models": ((0, 0), (0, SEEN), "0 with an API key; with ChatGPT at most 5 tries for each of 3 callers and each answer"),
    "tool_decision exec_command": ((1, 1), (1, 1), "the commands Codex started"),
    "tool_decision apply_patch": ((0, 0), (0, 0), "the patches the gate allowed, at least those done"),
    "tool_result exec_command": ((1, 1), (1, 1), "the commands Codex started"),
    "tool_result, another gated tool": ((0, 0), (0, 0), "the other calls the gate allowed"),
    "tool_result, the model's own call": ((1, 1), (1, 1), "the calls the tap saw; untapped, root's script"),
    "tool_result write_stdin": ((0, 0), (0, 0), "0 unless a command outlived its result, by the process connector; then only while one "
                                "runs, each 250 ms at least, and one more for each"),
    "turn_cost": ((0, 0), (0, 1), "one turn (turn_cost_worker.rs:495 takes it off its list); untapped, root's stand-in answers 400"),
    "auth_recovery": ((0, 0), (0, SEEN), "the 401s the tap saw"),
}

# What a field may hold, by its name: a type, or the values, or a pattern.
# derm: policy/mod.rs, gate/taint; Codex: the enums behind each field.
TEXT, COUNT, FLAG, MS = str, int, bool, r"\d{1,9}"
PERMISSIONS = ("project-folder", "other-folders", "secrets", "files-that-run-later", "network", "running-downloaded-code",
               "computer-use", "derm-itself")  # derm-core/src/policy.rs:164
VALUES = {
    "redacted": COUNT, "resultBytes": COUNT, "resultSha256": r"[0-9a-f]{64}", "reason": TEXT, "permission": PERMISSIONS,
    "policyAction": ("allow", "ask", "deny"), "decision": ("allow", "deny", "approved"), "toolUseId": r"[\w.:-]{1,128}", "tool": TEXT,
    "manager": ("npm", "pnpm", "yarn", "bun", "pip", "uv", "poetry", "pdm", "pipx", "cargo", "go"), "form": ("add", "run"),
    "packages": list, "check": (None,), "name": TEXT, "version": (None, TEXT), "ecosystem": TEXT, "inLockfile": (None,),
    "via": ("hook",), "kind": ("web", "mcp", "secret", "unknown-tool"), "verdict": ("ask", "deny", "record"), "from": TEXT,
    "gave": ("allow", "ask", "deny"), "wouldBe": ("ask",),
    "rule": ("new-host", "protected-write", "install", "push", "session-written-code", "named-in-result"),
    "rules": list, "marks": list, "paths": list, "timeoutSeconds": (60,), "request": TEXT, "requestId": TEXT,
    "answer": ("yes", "no"), "by": TEXT, "trust": ("client", "harness"), "service": TEXT, "harnessAt": COUNT, "event": TEXT,
    "attributes": dict, "auth_mode": ("ApiKey", "Chatgpt"), "auth.mode": ("ApiKey", "Chatgpt"), "terminal.type": r"[\x20-\x7e]{1,80}",
    "duration_ms": MS, "attempt": COUNT, "http.response.status_code": COUNT, "error.message": TEXT, "endpoint": TEXT,
    "output_truncated": FLAG, "tool_result_seq": COUNT, "turn.interrupted": FLAG, "turn.id": r"[0-9a-f-]{36}",
    "usage.estimated_usd": r"\d{1,3}(\.\d{1,18})?",
    # The biller's own words (backend-client/src/client/turn_usage.rs:33).
    "speed": r"[\w-]{1,32}", "reasoning_effort": r"[\w-]{1,32}", "product_sku": r"[\w.-]{1,64}",
    "auth.agent_id": r"[\w.:-]{1,128}", "auth.task_id": r"[\w.:-]{1,128}", "auth.state_changed": FLAG, "prompt_length": MS,
    "auth.header_attached": FLAG, "auth.retry_after_unauthorized": FLAG, "context_window": COUNT, "auto_compact_token_limit": COUNT,
}


def allowed(field, value):
    """Whether VALUES lets the field hold this; a field it leaves out is text
    or, for auth.env_*, a flag."""
    want = VALUES.get(field, (FLAG, TEXT) if field.startswith("auth.env_") or field == "success" else TEXT)
    for w in want if isinstance(want, tuple) else (want,):
        if isinstance(w, type):
            if type(value) is w and (w is not str or len(value) <= 2001) and (w is not int or value >= 0):
                return True
        elif isinstance(want, tuple):
            if type(value) is type(w) and value == w:
                return True
        elif isinstance(value, str) and re.fullmatch(w, value):
            return True
    return False


def unchecked():
    """One line for each group: the fields root has no evidence for, at least in a stray attempt."""
    out = []
    for group, fields in FIELDS.items():
        no = [k for k, (why, _) in fields.items() if re.search(r"\bnone\b", why, re.I)]
        if no:
            out.append(f"{group}: {', '.join(no)}")
    return out


def holds(field):
    """VALUES, as a table's cell."""
    v = VALUES.get(field, "flag or text" if field.startswith("auth.env_") or field == "success" else TEXT)
    words = [getattr(x, "__name__", str(x)) for x in (v if isinstance(v, tuple) else (v,))]
    return "`" + ", ".join(words).replace("|", "/") + "`"


if __name__ == "__main__":
    print("| Record | Field | Root's evidence | May hold | Held by |\n|---|---|---|---|---|")
    for group, fields in FIELDS.items():
        for field, (why, test) in fields.items():
            print(f"| {group} | `{field}` | {why} | {holds(field) if group != 'every record' else 'as named'} | `{test}` |")
    print("\n| Codex's record | Fixed call, untapped | Fixed call, tapped | Any turn: as many as |\n|---|---|---|---|")
    for name, (plain, tapped, why) in NUMBERS.items():
        print(f"| `{name}` | {plain[0]} to {plain[1]} | {tapped[0]} to {tapped[1]} | {why} |")
    print("\n| Event that fails here | Why Codex cannot log it in this chat |\n|---|---|")
    for name, why in NOT_HERE.items():
        print(f"| `{name}` | {why} |")
