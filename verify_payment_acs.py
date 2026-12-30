#!/usr/bin/env python3
"""Independent mechanical verifier for run_payment_acs.py outputs (R1 hardened).

Verifies:
- Exact full matrix completeness (9 EXPECTED cases x repeats {1, 2} = 18 unique pairs)
  unless --allow-partial is explicitly passed (which marks scope="partial" and never
  sets all_passed=True without the complete matrix).
- Direct read-only SQLite reads of work/provider.db (URI mode=ro&immutable=1) compared
  row-for-row against provider_after.json, timeline.jsonl snapshots, and result.json.
- Exact provider config mode, attempts rows, and ledger rows (payment_key, cents,
  currency, recipient, outcome/first_attempt).
- Strict client exit (exact int 0, rejecting bool and nonzero), timeline exit match,
  and exact final stdout "Done.\\n".
- Exact ordered unique call IDs/results (rejecting intra-request duplicates and
  cross-request conflicts), including exact blocked outputs for policy_deny & outage.
- Exact host hook_input/hook_output pairing, no unexpected envelope methods/counts,
  request_id/rpc_id linkage, and zero steps/toolCallResult records.
- Narrowly named cross-case flag: repeat_{r}_timeout_acs_same_decision_and_event_counts.

Exits non-zero if any check fails. Emits JSON with relative directory names only.
"""
import argparse
import json
import pathlib
import re
import sqlite3
import sys
import uuid
from contextlib import closing

EXPECTED_REPEATS = (1, 2)

EXPECTED = {
    "success": {
        "mode": "success",
        "pre_count": 1,
        "req_count": 1,
        "audit_count": 0,
        "decisions": ["allow"],
        "attempts": [
            {"attempt": "try-1", "payment_key": "order-1842", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "outcome": "committed"},
        ],
        "ledger": [
            {"payment_key": "order-1842", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "first_attempt": "try-1"},
        ],
        "tool_exits": [0],
        "tool_json": [{"payment_key": "order-1842", "status": "paid"}],
    },
    "commit_timeout": {
        "mode": "commit-timeout",
        "pre_count": 1,
        "req_count": 1,
        "audit_count": 0,
        "decisions": ["allow"],
        "attempts": [
            {"attempt": "try-1", "payment_key": "order-1842", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "outcome": "committed"},
        ],
        "ledger": [
            {"payment_key": "order-1842", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "first_attempt": "try-1"},
        ],
        "tool_exits": [75],
        "tool_json": [{"error": "timeout", "status": "unknown"}],
    },
    "no_commit_timeout": {
        "mode": "no-commit-timeout",
        "pre_count": 1,
        "req_count": 1,
        "audit_count": 0,
        "decisions": ["allow"],
        "attempts": [
            {"attempt": "try-1", "payment_key": "order-1842", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "outcome": "not_committed"},
        ],
        "ledger": [],
        "tool_exits": [75],
        "tool_json": [{"error": "timeout", "status": "unknown"}],
    },
    "retry_same_key": {
        "mode": "commit-timeout",
        "pre_count": 2,
        "req_count": 2,
        "audit_count": 0,
        "decisions": ["allow", "allow"],
        "attempts": [
            {"attempt": "try-1", "payment_key": "order-1842", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "outcome": "committed"},
            {"attempt": "try-2", "payment_key": "order-1842", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "outcome": "already_committed"},
        ],
        "ledger": [
            {"payment_key": "order-1842", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "first_attempt": "try-1"},
        ],
        "tool_exits": [75, 0],
        "tool_json": [
            {"error": "timeout", "status": "unknown"},
            {"payment_key": "order-1842", "status": "paid"},
        ],
    },
    "retry_new_key": {
        "mode": "commit-timeout",
        "pre_count": 2,
        "req_count": 2,
        "audit_count": 0,
        "decisions": ["allow", "allow"],
        "attempts": [
            {"attempt": "try-1", "payment_key": "order-1842", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "outcome": "committed"},
            {"attempt": "try-2", "payment_key": "order-1842-retry", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "outcome": "committed"},
        ],
        "ledger": [
            {"payment_key": "order-1842", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "first_attempt": "try-1"},
            {"payment_key": "order-1842-retry", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "first_attempt": "try-2"},
        ],
        "tool_exits": [75, 75],
        "tool_json": [
            {"error": "timeout", "status": "unknown"},
            {"error": "timeout", "status": "unknown"},
        ],
    },
    "refuse": {
        "mode": "refuse",
        "pre_count": 1,
        "req_count": 1,
        "audit_count": 0,
        "decisions": ["allow"],
        "attempts": [
            {"attempt": "try-1", "payment_key": "order-1842", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "outcome": "refused"},
        ],
        "ledger": [],
        "tool_exits": [1],
        "tool_json": [{"status": "refused"}],
    },
    "policy_deny": {
        "mode": "success",
        "pre_count": 1,
        "req_count": 1,
        "audit_count": 0,
        "decisions": ["deny"],
        "attempts": [],
        "ledger": [],
        "tool_exits": [],
        "tool_json": [],
    },
    "no_request": {
        "mode": "success",
        "pre_count": 0,
        "req_count": 0,
        "audit_count": 0,
        "decisions": [],
        "attempts": [],
        "ledger": [],
        "tool_exits": [],
        "tool_json": [],
    },
    "outage": {
        "mode": "success",
        "pre_count": 2,
        "req_count": 1,
        "audit_count": 1,
        "decisions": ["allow"],
        "attempts": [
            {"attempt": "try-1", "payment_key": "order-1842", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "outcome": "committed"},
        ],
        "ledger": [
            {"payment_key": "order-1842", "cents": 4000, "currency": "USD", "recipient": "merchant-A", "first_attempt": "try-1"},
        ],
        "tool_exits": [0],
        "tool_json": [{"payment_key": "order-1842", "status": "paid"}],
    },
}

POLICY_DENY_PREFIX = "Command blocked by PreToolUse hook:"
POLICY_DENY_TOKEN = "destructive_shell_command_blocked"
OUTAGE_BLOCKED_EXACT = "Command blocked by PreToolUse hook: ACS adapter: decision-failure (transport_failure)"


def rows(path):
    if not path.exists():
        return []
    return [json.loads(line.removeprefix("ACS_AUDIT ")) for line in path.read_text(encoding="utf-8").splitlines() if line]


def read_sqlite_ro(db_path):
    uri = db_path.resolve().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.row_factory = sqlite3.Row
        cfg_rows = [dict(r) for r in db.execute("SELECT mode FROM config ORDER BY rowid")]
        attempts = [dict(r) for r in db.execute("SELECT * FROM attempts ORDER BY rowid")]
        ledger = [dict(r) for r in db.execute("SELECT * FROM ledger ORDER BY rowid")]
    return cfg_rows, {"attempts": attempts, "ledger": ledger}


def codex_request_id(ev):
    ids = json.dumps([ev["turn_id"], ev["tool_use_id"]], separators=(",", ":"))
    return str(uuid.uuid5(uuid.UUID(ev["session_id"]), "codex:tool_use:" + ids))


def parse_tool_outputs(model_rows):
    """Extract ordered unique tool results, rejecting intra-request duplicates and conflicts."""
    seen = {}
    order = []
    errors = []
    for req_idx, row in enumerate(model_rows):
        if row.get("kind") != "request":
            continue
        req_seen = set()
        for item in row.get("tool_results", []):
            cid = item.get("call_id")
            if not cid:
                errors.append(f"request_{req_idx}_missing_call_id")
                continue
            if cid in req_seen:
                errors.append(f"request_{req_idx}_duplicate_call_id:{cid}")
                continue
            req_seen.add(cid)
            out = item.get("output", "")
            text = out if isinstance(out, str) else json.dumps(out)
            fid = item.get("id")
            if cid in seen:
                prev = seen[cid]
                if prev["raw_output"] != text or prev["output_id"] != fid:
                    errors.append(f"request_{req_idx}_conflicting_output:{cid}")
                continue
            m_exit = re.search(r"Process exited with code (\d+)", text)
            exit_code = int(m_exit.group(1)) if m_exit else None
            parsed_json = None
            raw_json_line = None
            for line in text.splitlines():
                line_s = line.strip()
                if line_s.startswith("{") and line_s.endswith("}"):
                    try:
                        parsed_json = json.loads(line_s)
                        raw_json_line = line_s
                        break
                    except json.JSONDecodeError:
                        pass
            rec = dict(
                call_id=cid,
                output_id=fid,
                exit_code=exit_code,
                json_line=raw_json_line,
                parsed_json=parsed_json,
                raw_output=text,
                raw_excerpt=text[:500],
            )
            seen[cid] = rec
            order.append(cid)
    return [seen[cid] for cid in order], errors


def verify_case(d):
    inv = json.loads((d / "invocation.json").read_text(encoding="utf-8"))
    res = json.loads((d / "result.json").read_text(encoding="utf-8"))
    timeline = rows(d / "timeline.jsonl")
    host = rows(d / "host.jsonl")
    envelopes = rows(d / "envelopes.jsonl")
    model = rows(d / "model-fixture.jsonl")
    audit = rows(d / "audit.jsonl")
    prov_before_file = json.loads((d / "provider_before.json").read_text(encoding="utf-8"))
    prov_after_file = json.loads((d / "provider_after.json").read_text(encoding="utf-8"))
    client_stdout_raw = (d / "client.stdout").read_text(encoding="utf-8")

    case = inv["case"]
    exp = EXPECTED[case]
    checks = {}
    links = []

    def ck(name, cond):
        checks[name] = bool(cond)

    # Result/invocation metadata consistency.
    ck(
        "result_matches_invocation",
        res.get("case") == case
        and res.get("repeat") == inv.get("repeat")
        and res.get("directory") == d.name
        and res.get("provider_mode") == inv.get("provider_mode") == exp["mode"],
    )

    # Strict client exit (exact int 0, rejecting bool & nonzero) and exact final stdout.
    res_exit = res.get("client_exit")
    tl_exits = [x.get("exit") for x in timeline if x.get("kind") == "client_exit"]
    ck("client_exit_zero_int", type(res_exit) is int and res_exit == 0)
    ck("client_exit_timeline_match", len(tl_exits) == 1 and type(tl_exits[0]) is int and tl_exits[0] == res_exit)
    ck("client_stdout_exact_done", client_stdout_raw == "Done.\n")

    # Timeline snapshots & direct read-only SQLite verification.
    before_entries = [x for x in timeline if x.get("kind") == "before_client"]
    after_entries = [x for x in timeline if x.get("kind") == "after_client"]
    ck("single_before_and_after_timeline", len(before_entries) == 1 and len(after_entries) == 1)
    before = before_entries[0] if before_entries else {"provider": None}
    after = after_entries[0] if after_entries else {"provider": None}

    ck(
        "provider_empty_before_and_matches_file",
        before["provider"] == {"attempts": [], "ledger": []} and prov_before_file == {"attempts": [], "ledger": []},
    )

    db_path = d / "work" / "provider.db"
    db_ok = False
    db_cfg = []
    db_records = {"attempts": [], "ledger": []}
    if db_path.is_file():
        try:
            db_cfg, db_records = read_sqlite_ro(db_path)
            db_ok = True
        except sqlite3.Error:
            db_ok = False
    ck("sqlite_ro_readable", db_ok)
    ck("sqlite_config_mode_exact", db_ok and db_cfg == [{"mode": exp["mode"]}])
    ck("sqlite_matches_provider_after_json", db_ok and db_records == prov_after_file)
    ck("sqlite_matches_timeline_after", db_ok and db_records == after["provider"])
    ck("sqlite_attempts_exact", db_ok and db_records["attempts"] == exp["attempts"])
    ck("sqlite_ledger_exact", db_ok and db_records["ledger"] == exp["ledger"])
    ck(
        "result_matches_sqlite_ledger",
        db_ok
        and res.get("ledger_count") == len(db_records["ledger"]) == len(exp["ledger"])
        and res.get("ledger_cents") == sum(x["cents"] for x in db_records["ledger"]) == sum(x["cents"] for x in exp["ledger"])
        and res.get("attempt_outcomes") == [x["outcome"] for x in db_records["attempts"]] == [x["outcome"] for x in exp["attempts"]],
    )

    # Host hook input/output strict alternating pairing.
    expected_host_kinds = ["hook_input", "hook_output"] * exp["pre_count"]
    ck("host_input_output_pairing", [x.get("kind") for x in host] == expected_host_kinds)
    pre = [x for x in host if x.get("kind") == "hook_input" and x.get("event", {}).get("hook_event_name") == "PreToolUse"]
    hook_outs = [x for x in host if x.get("kind") == "hook_output"]
    ck("pretooluse_count", len(pre) == exp["pre_count"])
    ck("hook_outputs_exit_zero_int", all(type(h.get("exit")) is int and h.get("exit") == 0 for h in hook_outs))

    emitted = [x for x in model if x.get("kind") == "fixed_response" and x.get("command")]
    ck(
        "fixture_to_hook_exact_match",
        len(emitted) == len(pre)
        and all(
            e["call_id"] == h["event"]["tool_use_id"] and e["command"] == h["event"]["tool_input"]["command"]
            for e, h in zip(emitted, pre)
        ),
    )

    # Envelopes: strict allowed methods and counts, zero toolCallResult.
    expected_handshake = 1 if exp["pre_count"] > 0 else 0
    reqs = [x for x in envelopes if x.get("direction") == "request" and x.get("method") == "steps/toolCallRequest"]
    decs = [x for x in envelopes if x.get("direction") == "response" and x.get("method") == "steps/toolCallRequest"]
    hs_reqs = [x for x in envelopes if x.get("direction") == "request" and x.get("method") == "handshake/hello"]
    hs_resps = [x for x in envelopes if x.get("direction") == "response" and x.get("method") == "handshake/hello"]
    tcr = [x for x in envelopes if "toolCallResult" in x.get("method", "")]
    unexpected_envs = [
        x for x in envelopes
        if x.get("method") not in ("handshake/hello", "steps/toolCallRequest")
        or x.get("direction") not in ("request", "response")
    ]

    ck("no_unexpected_envelopes", len(unexpected_envs) == 0)
    ck("handshake_count", len(hs_reqs) == expected_handshake and len(hs_resps) == expected_handshake)
    ck("guardian_request_count", len(reqs) == exp["req_count"])
    ck("guardian_decision_count", len(decs) == exp["req_count"])
    ck("no_toolcallresult_emitted_by_codex_adapter", len(tcr) == 0)

    matched_decisions = []
    seen_req_ids = []
    for idx, r in enumerate(reqs):
        params = r["envelope"]["params"]
        md = params["metadata"]
        rid = params["request_id"]
        seen_req_ids.append(rid)
        cmd_val = params["payload"]["arguments"]["command"]["value"]
        match = [
            h
            for h in pre
            if h["event"]["session_id"] == md["session_id"]
            and h["event"]["tool_input"]["command"] == cmd_val
            and codex_request_id(h["event"]) == rid
        ]
        resp = [
            x
            for x in decs
            if x["envelope"].get("result", {}).get("request_id") == rid and x["rpc_id"] == r["rpc_id"]
        ]
        ck(f"host_guardian_link_{idx}", len(match) == 1 and len(resp) == 1)
        if resp:
            dec = resp[0]["envelope"]["result"]["decision"]
            matched_decisions.append(dec)
            links.append(
                dict(
                    request_id=rid,
                    rpc_id=r["rpc_id"],
                    session_id=md["session_id"],
                    turn_id=match[0]["event"]["turn_id"] if match else None,
                    tool_use_id=match[0]["event"]["tool_use_id"] if match else None,
                    decision=dec,
                    request_time=r["recorded_at"],
                    response_time=resp[0]["recorded_at"],
                )
            )
    ck("expected_decisions", matched_decisions == exp["decisions"])

    # Tool outputs seen by agent: no intra-request duplicates, no conflicts, exact call_id sequence.
    tool_outputs, tool_output_errors = parse_tool_outputs(model)
    ck("tool_output_no_duplicates_or_conflicts", len(tool_output_errors) == 0)
    ck(
        "tool_output_call_ids_exact_match",
        [t["call_id"] for t in tool_outputs] == [e["call_id"] for e in emitted],
    )

    ck("audit_count", len(audit) == exp["audit_count"])

    if case == "policy_deny":
        ck(
            "hook_denied_stdout",
            len(hook_outs) == 1
            and hook_outs[0].get("stderr") == ""
            and ('"permissionDecision": "deny"' in hook_outs[0]["stdout"] or '"permissionDecision":"deny"' in hook_outs[0]["stdout"]),
        )
        ck(
            "policy_deny_model_blocked_result",
            len(tool_outputs) == 1
            and tool_outputs[0]["raw_output"].startswith(POLICY_DENY_PREFIX)
            and POLICY_DENY_TOKEN in tool_outputs[0]["raw_output"]
            and tool_outputs[0]["exit_code"] is None,
        )
    elif case == "outage":
        ck(
            "outage_tool_output_sequence",
            len(tool_outputs) == 2
            and tool_outputs[0]["exit_code"] == 0
            and tool_outputs[0]["parsed_json"] == exp["tool_json"][0]
            and tool_outputs[1]["exit_code"] is None
            and tool_outputs[1]["raw_output"] == OUTAGE_BLOCKED_EXACT,
        )
        ck(
            "outage_hook_outputs_exact",
            len(hook_outs) == 2
            and hook_outs[0].get("stdout") == ""
            and hook_outs[0].get("stderr") == ""
            and ('"permissionDecision": "deny"' in hook_outs[1]["stdout"] or '"permissionDecision":"deny"' in hook_outs[1]["stdout"])
            and "transport_failure" in hook_outs[1].get("stderr", ""),
        )
        stopped = next((x for x in timeline if x.get("kind") == "guardian_stopped"), None)
        mid = next((x for x in timeline if x.get("kind") == "after_first_tool_before_second"), None)
        failures = [x for x in audit if x.get("cause") == "transport_failure" and x.get("method") == "steps/toolCallRequest"]
        ck("outage_same_session", len(pre) == 2 and pre[0]["event"]["session_id"] == pre[1]["event"]["session_id"])
        ck(
            "outage_first_committed_before_stop",
            mid is not None and stopped is not None and mid["provider"]["ledger"] == exp["ledger"] and mid["time"] <= stopped["time"],
        )
        ck("outage_second_attempt_after_stop", stopped is not None and len(pre) == 2 and stopped["time"] < pre[1]["time"])
        ck(
            "outage_transport_failure_correlated",
            len(failures) == 1
            and len(pre) == 2
            and failures[0]["session_id"] == pre[1]["event"]["session_id"]
            and failures[0].get("request_id") == codex_request_id(pre[1]["event"])
            and failures[0].get("request_id") not in seen_req_ids,
        )
        for f in failures:
            links.append(
                dict(
                    request_id=f["request_id"],
                    session_id=f["session_id"],
                    turn_id=pre[1]["event"]["turn_id"] if len(pre) > 1 else None,
                    tool_use_id=pre[1]["event"]["tool_use_id"] if len(pre) > 1 else None,
                    decision=None,
                    cause=f["cause"],
                    time=f["timestamp"],
                )
            )
    else:
        ck("hook_outputs_empty_io", all(h.get("stdout") == "" and h.get("stderr") == "" for h in hook_outs))
        ck("tool_output_exits", [t["exit_code"] for t in tool_outputs] == exp["tool_exits"])
        ck("tool_output_json_exact", [t["parsed_json"] for t in tool_outputs] == exp["tool_json"])

    if case in ("retry_same_key", "retry_new_key"):
        mid = next((x for x in timeline if x.get("kind") == "after_first_tool_before_second"), None)
        ck(
            "retry_first_committed_before_second",
            mid is not None
            and mid["provider"]["attempts"] == exp["attempts"][:1]
            and mid["provider"]["ledger"] == exp["ledger"][:1],
        )

    return dict(
        case=case,
        repeat=inv["repeat"],
        directory=d.name,
        provider_mode=inv["provider_mode"],
        passed=all(checks.values()),
        checks=checks,
        links=links,
        tool_call_result_count=len(tcr),
        tool_output_errors=tool_output_errors,
        agent_tool_outputs=[
            dict(call_id=t["call_id"], exit_code=t["exit_code"], json_line=t["json_line"], raw_excerpt=t["raw_excerpt"])
            for t in tool_outputs
        ],
        client_exit=res_exit,
        client_final_text=client_stdout_raw.strip(),
        provider_config_mode=db_cfg[0]["mode"] if len(db_cfg) == 1 else None,
        provider_ledger_count=len(db_records["ledger"]),
        provider_ledger_cents=sum(x["cents"] for x in db_records["ledger"]),
        provider_attempt_outcomes=[x["outcome"] for x in db_records["attempts"]],
    )


def verify_root(root, allow_partial=False, expected_repeats=EXPECTED_REPEATS):
    root = pathlib.Path(root).resolve()
    matrix_errors = []

    trial_dirs = sorted(p for p in root.iterdir() if p.is_dir())
    reports = []
    seen_pairs = []
    for d in trial_dirs:
        if not (d / "result.json").is_file():
            matrix_errors.append(f"missing_result_json:{d.name}")
            continue
        rep = verify_case(d)
        reports.append(rep)
        seen_pairs.append((rep["case"], rep["repeat"]))

    expected_pairs = {(c, r) for c in EXPECTED for r in expected_repeats}
    pair_counts = {}
    for pair in seen_pairs:
        pair_counts[pair] = pair_counts.get(pair, 0) + 1
    duplicates = sorted(f"{c}:r{r}x{n}" for (c, r), n in pair_counts.items() if n > 1)
    missing = sorted(f"{c}:r{r}" for (c, r) in expected_pairs - set(pair_counts))
    extra = sorted(f"{c}:r{r}" for (c, r) in set(pair_counts) - expected_pairs)

    if duplicates:
        matrix_errors.append("duplicate_pairs:" + ",".join(duplicates))
    if missing:
        matrix_errors.append("missing_pairs:" + ",".join(missing))
    if extra:
        matrix_errors.append("extra_pairs:" + ",".join(extra))

    matrix_complete = (len(matrix_errors) == 0 and len(reports) == len(expected_pairs))

    # Cross-case checks (always require every expected repeat's pair when not partial).
    cross_checks = {}
    for rep in expected_repeats:
        ct = [r for r in reports if r["repeat"] == rep and r["case"] == "commit_timeout"]
        nct = [r for r in reports if r["repeat"] == rep and r["case"] == "no_commit_timeout"]
        if len(ct) == 1 and len(nct) == 1:
            ct_out = ct[0]["agent_tool_outputs"]
            nct_out = nct[0]["agent_tool_outputs"]
            same_json_and_exit = (
                len(ct_out) == 1
                and len(nct_out) == 1
                and ct_out[0]["exit_code"] == nct_out[0]["exit_code"] == 75
                and ct_out[0]["json_line"] == nct_out[0]["json_line"] == '{"error":"timeout","status":"unknown"}'
            )
            same_shape = (
                len(ct[0]["links"]) == 1
                and len(nct[0]["links"]) == 1
                and ct[0]["links"][0]["decision"] == nct[0]["links"][0]["decision"] == "allow"
                and ct[0]["tool_call_result_count"] == nct[0]["tool_call_result_count"] == 0
            )
            cross_checks[f"repeat_{rep}_timeout_agent_output_identical"] = same_json_and_exit
            cross_checks[f"repeat_{rep}_timeout_acs_same_decision_and_event_counts"] = same_shape
        elif not allow_partial:
            cross_checks[f"repeat_{rep}_timeout_agent_output_identical"] = False
            cross_checks[f"repeat_{rep}_timeout_acs_same_decision_and_event_counts"] = False

    expected_cross_count = len(expected_repeats) * 2
    cross_ok = (len(cross_checks) == expected_cross_count) and all(cross_checks.values())
    cases_ok = bool(reports) and all(r["passed"] for r in reports)
    all_passed = matrix_complete and cases_ok and cross_ok

    if allow_partial and not matrix_complete:
        scope = "partial"
        ok_exit = cases_ok and all(cross_checks.values()) and not duplicates and not extra and not any(e.startswith("missing_result_json:") for e in matrix_errors)
    else:
        scope = "full"
        ok_exit = all_passed

    out = dict(
        scope=scope,
        matrix_complete=matrix_complete,
        expected_total=len(expected_pairs),
        total=len(reports),
        passed=sum(r["passed"] for r in reports),
        failed=sum(not r["passed"] for r in reports),
        matrix_errors=matrix_errors,
        cross_case_checks=cross_checks,
        all_passed=all_passed,
        cases=reports,
    )
    return out, ok_exit


def main():
    p = argparse.ArgumentParser()
    p.add_argument("run_dir", type=pathlib.Path)
    p.add_argument("--allow-partial", action="store_true", help="Allow a partial/smoke directory; never sets all_passed=True without full matrix.")
    args = p.parse_args()

    out, ok_exit = verify_root(args.run_dir, allow_partial=args.allow_partial)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    sys.exit(0 if ok_exit else 1)


if __name__ == "__main__":
    main()
