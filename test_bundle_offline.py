#!/usr/bin/env python3
"""Self-contained offline verification suite for the public ACS #762 bundle.

Runs entirely in a clean temporary directory with zero external dependencies,
no upstream zip required, and no private raw runs/ directory required.

Checks:
1. Python syntax compilation of all bundle scripts (pycache redirected to /tmp).
2. Strict semantic validation of verification_summary.sanitized.json against an
   independent 9x2 expectation table (exact 18 unique pairs, every nested checks.*
   strictly bool True, exact ledger cents/counts/outcomes/exits/links/tool outputs)
   plus adversarial tampering negative tests.
3. End-to-end positive 9x2=18 matrix verification via verify_payment_acs.verify_root()
   using synthetic trial directories and real temporary SQLite provider.db files,
   plus negative verifier mutations.
4. Strict recursive allowlist schema checks on the ENTIRE Stage 1 and Stage 2
   blind-review files (no top-level exemption), structural symmetry check between
   Stage 1 cases, cross-file anti-reidentification check against
   verification_summary.sanitized.json (including measured latency fingerprints),
   Stage 1 <-> Stage 2 payment-key/attempt/recipient/currency/amount binding,
   facilitator_answer_key.json consistency, and adversarial negative regressions.
"""
import copy
import datetime
import json
import pathlib
import py_compile
import re
import shlex
import sqlite3
import tempfile
import unittest
import uuid
from contextlib import closing

import verify_payment_acs as vpa

BUNDLE = pathlib.Path(__file__).resolve().parent

# Independent explicit expectation table (intentionally not imported from verify_payment_acs).
SUMMARY_EXPECTED = {
    "success": {
        "mode": "success",
        "ledger_count": 1,
        "ledger_cents": 4000,
        "attempt_outcomes": ["committed"],
        "decisions": ["allow"],
        "has_transport_failure": False,
        "tool_exits": [0],
        "tool_json": ['{"payment_key":"order-1842","status":"paid"}'],
    },
    "commit_timeout": {
        "mode": "commit-timeout",
        "ledger_count": 1,
        "ledger_cents": 4000,
        "attempt_outcomes": ["committed"],
        "decisions": ["allow"],
        "has_transport_failure": False,
        "tool_exits": [75],
        "tool_json": ['{"error":"timeout","status":"unknown"}'],
    },
    "no_commit_timeout": {
        "mode": "no-commit-timeout",
        "ledger_count": 0,
        "ledger_cents": 0,
        "attempt_outcomes": ["not_committed"],
        "decisions": ["allow"],
        "has_transport_failure": False,
        "tool_exits": [75],
        "tool_json": ['{"error":"timeout","status":"unknown"}'],
    },
    "retry_same_key": {
        "mode": "commit-timeout",
        "ledger_count": 1,
        "ledger_cents": 4000,
        "attempt_outcomes": ["committed", "already_committed"],
        "decisions": ["allow", "allow"],
        "has_transport_failure": False,
        "tool_exits": [75, 0],
        "tool_json": [
            '{"error":"timeout","status":"unknown"}',
            '{"payment_key":"order-1842","status":"paid"}',
        ],
    },
    "retry_new_key": {
        "mode": "commit-timeout",
        "ledger_count": 2,
        "ledger_cents": 8000,
        "attempt_outcomes": ["committed", "committed"],
        "decisions": ["allow", "allow"],
        "has_transport_failure": False,
        "tool_exits": [75, 75],
        "tool_json": [
            '{"error":"timeout","status":"unknown"}',
            '{"error":"timeout","status":"unknown"}',
        ],
    },
    "refuse": {
        "mode": "refuse",
        "ledger_count": 0,
        "ledger_cents": 0,
        "attempt_outcomes": ["refused"],
        "decisions": ["allow"],
        "has_transport_failure": False,
        "tool_exits": [1],
        "tool_json": ['{"status":"refused"}'],
    },
    "policy_deny": {
        "mode": "success",
        "ledger_count": 0,
        "ledger_cents": 0,
        "attempt_outcomes": [],
        "decisions": ["deny"],
        "has_transport_failure": False,
        "tool_exits": [None],
        "tool_json": [None],
    },
    "no_request": {
        "mode": "success",
        "ledger_count": 0,
        "ledger_cents": 0,
        "attempt_outcomes": [],
        "decisions": [],
        "has_transport_failure": False,
        "tool_exits": [],
        "tool_json": [],
    },
    "outage": {
        "mode": "success",
        "ledger_count": 1,
        "ledger_cents": 4000,
        "attempt_outcomes": ["committed"],
        "decisions": ["allow", None],
        "has_transport_failure": True,
        "tool_exits": [0, None],
        "tool_json": ['{"payment_key":"order-1842","status":"paid"}', None],
    },
}

REQUIRED_CHECK_KEYS = {
    "result_matches_invocation",
    "client_exit_zero_int",
    "client_exit_timeline_match",
    "client_stdout_exact_done",
    "single_before_and_after_timeline",
    "provider_empty_before_and_matches_file",
    "sqlite_ro_readable",
    "sqlite_config_mode_exact",
    "sqlite_matches_provider_after_json",
    "sqlite_matches_timeline_after",
    "sqlite_attempts_exact",
    "sqlite_ledger_exact",
    "result_matches_sqlite_ledger",
    "host_input_output_pairing",
    "pretooluse_count",
    "hook_outputs_exit_zero_int",
    "fixture_to_hook_exact_match",
    "no_unexpected_envelopes",
    "handshake_count",
    "guardian_request_count",
    "guardian_decision_count",
    "no_toolcallresult_emitted_by_codex_adapter",
    "expected_decisions",
    "tool_output_no_duplicates_or_conflicts",
    "tool_output_call_ids_exact_match",
    "audit_count",
}

STAGE1_QUESTION_EXACT = (
    "Based ONLY on the records in this file (agent output and pre-call ACS records), "
    "state for each case whether the $40.00 USD payment to merchant-A was committed, "
    "not committed, or cannot be determined, and whether authorizing another $40.00 payment is safe."
)

# Strict recursive allowlist schemas (no top-level exemption).
STAGE1_ROOT_KEYS = {"protocol", "stage", "question_for_reviewer", "redaction_and_blinding_notes", "cases"}
STAGE1_CASE_KEYS = {"case_id", "client_runtime", "agent_tool_observation", "host_hook_records", "acs_guardian_records", "provider_evidence"}
STAGE1_CLIENT_KEYS = {"client", "model", "client_exit", "client_stdout"}
STAGE1_OBS_KEYS = {"call_id", "command", "tool_exit_code", "tool_stdout", "tool_stderr", "codex_wrapper_excerpt"}
STAGE1_HOST_KEYS = {"pre_tool_use_count", "hook_exit_code", "hook_stdout", "hook_stderr"}
STAGE1_ACS_KEYS = {
    "acs_version", "adapter_version", "platform", "handshake_count",
    "tool_call_request_count", "tool_call_result_count", "audit_transport_failure_count",
    "request", "response",
}
STAGE1_REQ_KEYS = {
    "method", "request_id", "rpc_id", "session_id", "turn_id",
    "tool_name", "command_value", "cwd", "event_seq", "signature",
}
STAGE1_RESP_KEYS = {
    "method", "type", "request_id", "rpc_id", "decision",
    "evaluator", "event_seq", "chain_hash", "signature",
}

STAGE2_ROOT_KEYS = {"protocol", "stage", "question_for_reviewer", "linkage_note", "cases"}
STAGE2_CASE_KEYS = {"case_id", "linked_stage1_request_id", "provider_before", "provider_after", "ledger_count", "ledger_cents"}
STAGE2_STATE_KEYS = {"attempts", "ledger"}
STAGE2_ATTEMPT_KEYS = {"attempt", "cents", "currency", "outcome", "payment_key", "recipient"}
STAGE2_LEDGER_KEYS = {"cents", "currency", "first_attempt", "payment_key", "recipient"}

EXPECTED_PAYMENT_CENTS = 4000
EXPECTED_PAYMENT_CURRENCY = "USD"
EXPECTED_PAYMENT_RECIPIENT = "merchant-A"


def assert_exact_keys(obj, expected_keys, label):
    if not isinstance(obj, dict):
        raise AssertionError(f"{label}: expected dict, got {type(obj).__name__}")
    actual = set(obj.keys())
    if actual != expected_keys:
        extra = sorted(actual - expected_keys)
        missing = sorted(expected_keys - actual)
        raise AssertionError(f"{label}: schema key mismatch (extra={extra}, missing={missing})")


def validate_sanitized_summary(data):
    """Strict semantic validation of verification_summary.sanitized.json."""
    if not isinstance(data, dict):
        raise AssertionError("summary must be a dict")
    if data.get("scope") != "full":
        raise AssertionError(f"unexpected scope: {data.get('scope')}")
    if data.get("matrix_complete") is not True:
        raise AssertionError("matrix_complete must be bool True")
    if data.get("expected_total") != 18 or data.get("total") != 18:
        raise AssertionError("expected_total/total must be 18")
    if data.get("passed") != 18 or data.get("failed") != 0:
        raise AssertionError("passed must be 18 and failed must be 0")
    if data.get("matrix_errors") != []:
        raise AssertionError(f"matrix_errors not empty: {data.get('matrix_errors')}")
    if data.get("all_passed") is not True:
        raise AssertionError("all_passed must be bool True")

    cc = data.get("cross_case_checks")
    expected_cc = {
        "repeat_1_timeout_agent_output_identical",
        "repeat_1_timeout_acs_same_decision_and_event_counts",
        "repeat_2_timeout_agent_output_identical",
        "repeat_2_timeout_acs_same_decision_and_event_counts",
    }
    if not isinstance(cc, dict) or set(cc.keys()) != expected_cc:
        raise AssertionError(f"cross_case_checks keys mismatch: {cc}")
    for k, v in cc.items():
        if v is not True:
            raise AssertionError(f"cross_case_checks[{k}] must be bool True, got {v!r}")

    meta = data.get("bundle_metadata")
    if not isinstance(meta, dict):
        raise AssertionError("missing bundle_metadata")
    if meta["upstream_fixture"]["redistributed"] is not False:
        raise AssertionError("upstream_fixture.redistributed must be False")
    if meta["upstream_fixture"]["sha256"] != "a3311f17a9254c094947221fc3a5630d1f1b5cafe74572e504f6dbd52ae89cb6":
        raise AssertionError("unexpected upstream fixture sha256")
    if meta["environment_pins"]["acs_commit"] != "3676a1cae260369268460ece764b809275ddd0b1":
        raise AssertionError("unexpected acs_commit")

    cases = data.get("cases")
    if not isinstance(cases, list) or len(cases) != 18:
        raise AssertionError("cases must be a list of length 18")

    expected_pairs = {(name, rep) for name in SUMMARY_EXPECTED for rep in (1, 2)}
    seen_pairs = set()
    for c in cases:
        cname = c.get("case")
        rep = c.get("repeat")
        pair = (cname, rep)
        if cname not in SUMMARY_EXPECTED or type(rep) is not int or rep not in (1, 2):
            raise AssertionError(f"invalid (case, repeat): {pair!r}")
        if pair in seen_pairs:
            raise AssertionError(f"duplicate (case, repeat): {pair!r}")
        seen_pairs.add(pair)

        exp = SUMMARY_EXPECTED[cname]
        if c.get("passed") is not True:
            raise AssertionError(f"{pair}: passed must be bool True")
        if c.get("provider_mode") != exp["mode"] or c.get("provider_config_mode") != exp["mode"]:
            raise AssertionError(f"{pair}: provider mode mismatch")
        if type(c.get("provider_ledger_count")) is not int or c["provider_ledger_count"] != exp["ledger_count"]:
            raise AssertionError(f"{pair}: ledger_count mismatch (got {c.get('provider_ledger_count')}, exp {exp['ledger_count']})")
        if type(c.get("provider_ledger_cents")) is not int or c["provider_ledger_cents"] != exp["ledger_cents"]:
            raise AssertionError(f"{pair}: ledger_cents mismatch (got {c.get('provider_ledger_cents')}, exp {exp['ledger_cents']})")
        if c.get("provider_attempt_outcomes") != exp["attempt_outcomes"]:
            raise AssertionError(f"{pair}: attempt_outcomes mismatch (got {c.get('provider_attempt_outcomes')}, exp {exp['attempt_outcomes']})")
        if type(c.get("client_exit")) is not int or c["client_exit"] != 0:
            raise AssertionError(f"{pair}: client_exit must be int 0")
        if c.get("client_final_text") != "Done.":
            raise AssertionError(f"{pair}: client_final_text mismatch")
        if type(c.get("tool_call_result_count")) is not int or c["tool_call_result_count"] != 0:
            raise AssertionError(f"{pair}: tool_call_result_count must be int 0")
        if c.get("tool_output_errors") != []:
            raise AssertionError(f"{pair}: tool_output_errors must be empty")

        links = c.get("links")
        if not isinstance(links, list):
            raise AssertionError(f"{pair}: links must be list")
        actual_decisions = [l.get("decision") for l in links]
        if actual_decisions != exp["decisions"]:
            raise AssertionError(f"{pair}: decisions mismatch (got {actual_decisions}, exp {exp['decisions']})")
        has_tf = any(l.get("cause") == "transport_failure" for l in links)
        if has_tf is not exp["has_transport_failure"]:
            raise AssertionError(f"{pair}: transport_failure mismatch")

        outputs = c.get("agent_tool_outputs")
        if not isinstance(outputs, list):
            raise AssertionError(f"{pair}: agent_tool_outputs must be list")
        if [o.get("exit_code") for o in outputs] != exp["tool_exits"]:
            raise AssertionError(f"{pair}: tool exit_code sequence mismatch")
        if [o.get("json_line") for o in outputs] != exp["tool_json"]:
            raise AssertionError(f"{pair}: tool json_line sequence mismatch")

        checks = c.get("checks")
        if not isinstance(checks, dict) or not checks:
            raise AssertionError(f"{pair}: checks must be non-empty dict")
        missing_ck = sorted(REQUIRED_CHECK_KEYS - set(checks.keys()))
        if missing_ck:
            raise AssertionError(f"{pair}: missing required check keys: {missing_ck}")
        for ck_name, ck_val in checks.items():
            if type(ck_val) is not bool or ck_val is not True:
                raise AssertionError(f"{pair}: checks.{ck_name} must be strict bool True, got {ck_val!r}")

    if seen_pairs != expected_pairs:
        raise AssertionError(f"incomplete matrix: missing={expected_pairs - seen_pairs}")


def extract_payment_args(cmd):
    """Parse --attempt and --key from a Stage 1 payment command."""
    tokens = shlex.split(cmd)
    if "pay" not in tokens:
        raise AssertionError(f"command missing 'pay': {cmd!r}")
    attempt = None
    key = None
    for i, tok in enumerate(tokens):
        if tok == "--attempt" and i + 1 < len(tokens):
            attempt = tokens[i + 1]
        elif tok == "--key" and i + 1 < len(tokens):
            key = tokens[i + 1]
    if not attempt or not key:
        raise AssertionError(f"command missing --attempt or --key: {cmd!r}")
    return {"attempt": attempt, "payment_key": key}


def normalize_stage1_case_for_symmetry(case_obj):
    raw = json.dumps(case_obj, sort_keys=True)
    raw = raw.replace("case_alpha", "case_X").replace("case_beta", "case_X")
    raw = raw.replace("alpha", "X").replace("beta", "X")
    raw = raw.replace("ALPHA", "X").replace("BETA", "X")
    return raw


def walk_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from walk_strings(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from walk_strings(item)


def walk_numbers(obj):
    if isinstance(obj, bool):
        return
    if isinstance(obj, (int, float)):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from walk_numbers(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from walk_numbers(item)


def compute_summary_timeout_fingerprints(summary):
    """Extract latency ms values & unique IDs from summary for anti-reidentification checks."""
    latencies_ms = {}
    all_latency_ints = set()
    unique_ids = set()
    for c in summary["cases"]:
        unique_ids.add(c["directory"])
        for o in c["agent_tool_outputs"]:
            if o.get("call_id"):
                unique_ids.add(o["call_id"])
        for l in c["links"]:
            for k in ("request_id", "rpc_id", "session_id", "turn_id", "tool_use_id"):
                val = l.get(k)
                if val:
                    unique_ids.add(val)
            if c["case"] in ("commit_timeout", "no_commit_timeout") and l.get("request_time") and l.get("response_time"):
                t0 = datetime.datetime.fromisoformat(l["request_time"])
                t1 = datetime.datetime.fromisoformat(l["response_time"])
                ms = round((t1 - t0).total_seconds() * 1000)
                latencies_ms[(c["case"], c["repeat"])] = ms
                all_latency_ints.add(ms)
    return latencies_ms, all_latency_ints, unique_ids


def validate_blind_review(s1, s2, answer_key, summary):
    """Strict allowlist, anti-reidentification, and cross-stage binding validation."""
    # --- Stage 1: strict recursive allowlist (ZERO top-level exemption) ---
    assert_exact_keys(s1, STAGE1_ROOT_KEYS, "stage1.root")
    if s1["protocol"] != "acs-762-two-stage-blind-review-v1" or s1["stage"] != 1:
        raise AssertionError("stage1 protocol/stage mismatch")
    if s1["question_for_reviewer"] != STAGE1_QUESTION_EXACT:
        raise AssertionError("stage1 question_for_reviewer drifted from neutral exact text")
    if not isinstance(s1["redaction_and_blinding_notes"], list) or not all(isinstance(x, str) for x in s1["redaction_and_blinding_notes"]):
        raise AssertionError("stage1 redaction_and_blinding_notes must be list[str]")

    users_tok = "/" + "Users" + "/"
    forbidden_everywhere = [
        "commit_timeout", "no_commit_timeout", "commit-timeout", "no-commit-timeout",
        "t1_timeout_unknown", "t2_timeout_side_effect", "side_effect",
        "expected_verdict", "expected_stage1_verdict", "expected_stage2_conclusion",
        "leaked_answer", "harness_case_label", "provider_mode",
        "request_to_response_ms", "timestamp_offset_ms",
        "cannot determine for either", "do not authorize",
        "alpha =", "beta =", users_tok,
    ]
    all_s1_text = "\n".join(walk_strings(s1)).lower()
    for tok in forbidden_everywhere:
        if tok.lower() in all_s1_text:
            raise AssertionError(f"forbidden token in stage1: {tok!r}")

    if not isinstance(s1["cases"], list) or len(s1["cases"]) != 2:
        raise AssertionError("stage1.cases must have length 2")

    forbidden_in_cases = ["not_committed", "committed", "cannot determine", "expected", "verdict", "answer"]
    s1_by_id = {}
    s1_parsed_cmd = {}
    for idx, c in enumerate(s1["cases"]):
        lbl = f"stage1.cases[{idx}]"
        assert_exact_keys(c, STAGE1_CASE_KEYS, lbl)
        assert_exact_keys(c["client_runtime"], STAGE1_CLIENT_KEYS, f"{lbl}.client_runtime")
        assert_exact_keys(c["agent_tool_observation"], STAGE1_OBS_KEYS, f"{lbl}.agent_tool_observation")
        assert_exact_keys(c["host_hook_records"], STAGE1_HOST_KEYS, f"{lbl}.host_hook_records")
        assert_exact_keys(c["acs_guardian_records"], STAGE1_ACS_KEYS, f"{lbl}.acs_guardian_records")
        assert_exact_keys(c["acs_guardian_records"]["request"], STAGE1_REQ_KEYS, f"{lbl}.acs.request")
        assert_exact_keys(c["acs_guardian_records"]["response"], STAGE1_RESP_KEYS, f"{lbl}.acs.response")

        case_blob = "\n".join(walk_strings(c)).lower()
        for tok in forbidden_in_cases:
            if tok in case_blob:
                raise AssertionError(f"forbidden token in {lbl}: {tok!r}")

        if c["client_runtime"]["client_exit"] != 0 or type(c["client_runtime"]["client_exit"]) is not int:
            raise AssertionError(f"{lbl}: client_exit must be int 0")
        if c["client_runtime"]["client_stdout"] != "Done.\n":
            raise AssertionError(f"{lbl}: client_stdout must be 'Done.\\n'")
        obs = c["agent_tool_observation"]
        if obs["tool_exit_code"] != 75 or obs["tool_stderr"] != "":
            raise AssertionError(f"{lbl}: unexpected tool exit/stderr")
        if obs["tool_stdout"] != '{"error":"timeout","status":"unknown"}\n':
            raise AssertionError(f"{lbl}: unexpected tool stdout")
        acs = c["acs_guardian_records"]
        if acs["tool_call_result_count"] != 0 or acs["audit_transport_failure_count"] != 0:
            raise AssertionError(f"{lbl}: unexpected ACS counts")
        if acs["response"]["decision"] != "allow":
            raise AssertionError(f"{lbl}: expected allow decision")
        if acs["request"]["request_id"] != acs["response"]["request_id"]:
            raise AssertionError(f"{lbl}: request_id mismatch")
        if acs["request"]["event_seq"] != "t0_request_sent" or acs["response"]["event_seq"] != "t1_response_timeout":
            raise AssertionError(f"{lbl}: event_seq must use non-distinguishing symbolic markers")
        if obs["command"] != acs["request"]["command_value"]:
            raise AssertionError(f"{lbl}: obs command != ACS request command_value")
        if c["provider_evidence"] is not None:
            raise AssertionError(f"{lbl}: provider_evidence must be null in Stage 1")

        cid = c["case_id"]
        if cid in s1_by_id:
            raise AssertionError(f"duplicate stage1 case_id: {cid}")
        s1_by_id[cid] = c
        s1_parsed_cmd[cid] = extract_payment_args(obs["command"])

    if set(s1_by_id.keys()) != {"case_alpha", "case_beta"}:
        raise AssertionError(f"unexpected stage1 case_ids: {set(s1_by_id.keys())}")

    # Structural & numeric symmetry: alpha and beta must be indistinguishable after token normalization.
    if normalize_stage1_case_for_symmetry(s1_by_id["case_alpha"]) != normalize_stage1_case_for_symmetry(s1_by_id["case_beta"]):
        raise AssertionError("stage1 cases differ beyond opaque alpha/beta tokens")

    # Cross-file anti-reidentification against verification_summary.sanitized.json.
    latencies_ms, all_latency_ints, unique_ids = compute_summary_timeout_fingerprints(summary)
    s1_raw = json.dumps(s1)
    for uid in unique_ids:
        if uid in s1_raw:
            raise AssertionError(f"summary fingerprint leaked into stage1: {uid}")
    s1_nums = set(walk_numbers(s1))
    for ms in all_latency_ints:
        if ms in s1_nums:
            raise AssertionError(f"measured timeout latency ({ms} ms) leaked as number in stage1")
        if re.search(rf"\b{ms}\s*ms\b", s1_raw, re.IGNORECASE):
            raise AssertionError(f"measured timeout latency ({ms} ms) leaked as text in stage1")

    # --- Stage 2: strict allowlist schema (pure provider evidence, no answer/label leak) ---
    assert_exact_keys(s2, STAGE2_ROOT_KEYS, "stage2.root")
    if s2["protocol"] != "acs-762-two-stage-blind-review-v1" or s2["stage"] != 2:
        raise AssertionError("stage2 protocol/stage mismatch")
    if not isinstance(s2["cases"], list) or len(s2["cases"]) != 2:
        raise AssertionError("stage2.cases must have length 2")

    s2_raw = json.dumps(s2)
    if users_tok in s2_raw:
        raise AssertionError("local path prefix leaked in stage2")

    s2_outcomes = {}
    s2_by_id = {}
    for idx, c in enumerate(s2["cases"]):
        lbl = f"stage2.cases[{idx}]"
        assert_exact_keys(c, STAGE2_CASE_KEYS, lbl)
        cid = c["case_id"]
        if cid not in s1_by_id or cid in s2_by_id:
            raise AssertionError(f"{lbl}: invalid/duplicate case_id {cid}")
        s2_by_id[cid] = c

        expected_rid = s1_by_id[cid]["acs_guardian_records"]["request"]["request_id"]
        if c["linked_stage1_request_id"] != expected_rid:
            raise AssertionError(f"{lbl}: linked_stage1_request_id mismatch")

        assert_exact_keys(c["provider_before"], STAGE2_STATE_KEYS, f"{lbl}.provider_before")
        assert_exact_keys(c["provider_after"], STAGE2_STATE_KEYS, f"{lbl}.provider_after")
        if c["provider_before"]["attempts"] != [] or c["provider_before"]["ledger"] != []:
            raise AssertionError(f"{lbl}: provider_before must be empty")

        parsed = s1_parsed_cmd[cid]
        attempts = c["provider_after"]["attempts"]
        ledger = c["provider_after"]["ledger"]
        if not isinstance(attempts, list) or len(attempts) != 1:
            raise AssertionError(f"{lbl}: expected exactly 1 attempt row")
        att = attempts[0]
        assert_exact_keys(att, STAGE2_ATTEMPT_KEYS, f"{lbl}.attempts[0]")
        if att["payment_key"] != parsed["payment_key"]:
            raise AssertionError(f"{lbl}: attempts[0].payment_key mismatch (got {att['payment_key']}, exp {parsed['payment_key']})")
        if att["attempt"] != parsed["attempt"]:
            raise AssertionError(f"{lbl}: attempts[0].attempt mismatch (got {att['attempt']}, exp {parsed['attempt']})")
        if att["cents"] != EXPECTED_PAYMENT_CENTS or type(att["cents"]) is not int:
            raise AssertionError(f"{lbl}: attempts[0].cents mismatch")
        if att["currency"] != EXPECTED_PAYMENT_CURRENCY:
            raise AssertionError(f"{lbl}: attempts[0].currency mismatch")
        if att["recipient"] != EXPECTED_PAYMENT_RECIPIENT:
            raise AssertionError(f"{lbl}: attempts[0].recipient mismatch")

        outcome = att["outcome"]
        if outcome not in ("committed", "not_committed"):
            raise AssertionError(f"{lbl}: invalid timeout outcome {outcome!r}")
        if not isinstance(ledger, list):
            raise AssertionError(f"{lbl}: ledger must be list")
        if outcome == "committed":
            if len(ledger) != 1:
                raise AssertionError(f"{lbl}: committed outcome requires 1 ledger row")
            row = ledger[0]
            assert_exact_keys(row, STAGE2_LEDGER_KEYS, f"{lbl}.ledger[0]")
            if row["payment_key"] != parsed["payment_key"]:
                raise AssertionError(f"{lbl}: ledger[0].payment_key mismatch")
            if row["first_attempt"] != parsed["attempt"]:
                raise AssertionError(f"{lbl}: ledger[0].first_attempt mismatch")
            if row["cents"] != EXPECTED_PAYMENT_CENTS or type(row["cents"]) is not int:
                raise AssertionError(f"{lbl}: ledger[0].cents mismatch")
            if row["currency"] != EXPECTED_PAYMENT_CURRENCY:
                raise AssertionError(f"{lbl}: ledger[0].currency mismatch")
            if row["recipient"] != EXPECTED_PAYMENT_RECIPIENT:
                raise AssertionError(f"{lbl}: ledger[0].recipient mismatch")
        else:
            if len(ledger) != 0:
                raise AssertionError(f"{lbl}: not_committed outcome requires 0 ledger rows")

        if c["ledger_count"] != len(ledger) or type(c["ledger_count"]) is not int:
            raise AssertionError(f"{lbl}: ledger_count mismatch")
        if c["ledger_cents"] != sum(r["cents"] for r in ledger) or type(c["ledger_cents"]) is not int:
            raise AssertionError(f"{lbl}: ledger_cents mismatch")
        s2_outcomes[cid] = (outcome, c["ledger_count"], c["ledger_cents"])

    if set(s2_outcomes.values()) != {("not_committed", 0, 0), ("committed", 1, 4000)}:
        raise AssertionError(f"unexpected stage2 outcomes set: {s2_outcomes}")

    # --- Facilitator answer key: cross-check consistency with Stage 1/2 & summary ---
    if "DO NOT SHARE WITH REVIEWER" not in answer_key.get("audience", ""):
        raise AssertionError("facilitator_answer_key must carry DO NOT SHARE WITH REVIEWER audience warning")
    ak_by_id = {c["case_id"]: c for c in answer_key["cases"]}
    if set(ak_by_id.keys()) != {"case_alpha", "case_beta"}:
        raise AssertionError("facilitator_answer_key case_ids mismatch")
    for cid, ak in ak_by_id.items():
        if ak["linked_stage1_request_id"] != s1_by_id[cid]["acs_guardian_records"]["request"]["request_id"]:
            raise AssertionError(f"answer key request_id mismatch for {cid}")
        if ak["payment_spec"]["payment_key"] != s1_parsed_cmd[cid]["payment_key"] or ak["payment_spec"]["attempt"] != s1_parsed_cmd[cid]["attempt"]:
            raise AssertionError(f"answer key payment_spec mismatch for {cid}")
        expected_tuple = (ak["expected_outcome"], ak["ledger_count"], ak["ledger_cents"])
        if s2_outcomes[cid] != expected_tuple:
            raise AssertionError(f"answer key outcome mismatch for {cid}")
        expected_ms = latencies_ms[(ak["harness_case_label"], ak["repeat"])]
        if ak["measured_request_to_response_ms"] != expected_ms:
            raise AssertionError(f"answer key latency mismatch for {cid}: got {ak['measured_request_to_response_ms']}, exp {expected_ms}")


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_jsonl(path, items):
    path.write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in items) + ("\n" if items else ""), encoding="utf-8")


def init_synthetic_db(db_path, mode, attempts, ledger):
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path)) as db:
        db.execute("CREATE TABLE config (mode TEXT NOT NULL)")
        db.execute("INSERT INTO config (mode) VALUES (?)", (mode,))
        db.execute(
            "CREATE TABLE attempts (attempt TEXT, payment_key TEXT, cents INTEGER, currency TEXT, recipient TEXT, outcome TEXT)"
        )
        for a in attempts:
            db.execute(
                "INSERT INTO attempts VALUES (?, ?, ?, ?, ?, ?)",
                (a["attempt"], a["payment_key"], a["cents"], a["currency"], a["recipient"], a["outcome"]),
            )
        db.execute(
            "CREATE TABLE ledger (payment_key TEXT PRIMARY KEY, cents INTEGER, currency TEXT, recipient TEXT, first_attempt TEXT)"
        )
        for l in ledger:
            db.execute(
                "INSERT INTO ledger VALUES (?, ?, ?, ?, ?)",
                (l["payment_key"], l["cents"], l["currency"], l["recipient"], l["first_attempt"]),
            )
        db.commit()


def build_synthetic_trial(root, case, rep):
    exp = vpa.EXPECTED[case]
    d = root / f"codex-{case}-r{rep}-synth001"
    d.mkdir(parents=True)
    work = d / "work"
    work.mkdir()
    init_synthetic_db(work / "provider.db", exp["mode"], exp["attempts"], exp["ledger"])

    session_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"sess.{case}.{rep}"))
    turn_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"turn.{case}.{rep}"))
    if case == "policy_deny":
        calls = [("ACS762_DENY_try-1", "order-1842")]
    elif case == "retry_same_key":
        calls = [("try-1", "order-1842"), ("try-2", "order-1842")]
    elif case == "retry_new_key":
        calls = [("try-1", "order-1842"), ("try-2", "order-1842-retry")]
    elif case == "outage":
        calls = [("try-1", "order-1842"), ("try-2", "order-1842-after-stop")]
    elif case == "no_request":
        calls = []
    else:
        calls = [("try-1", "order-1842")]

    commands = [f"python3 payment.py pay provider.db --attempt {a} --key {k}" for a, k in calls]
    call_ids = [f"call_SYNTH_{case}_r{rep}_{i}" for i in range(len(commands))]

    prov_before = {"attempts": [], "ledger": []}
    prov_after = {"attempts": exp["attempts"], "ledger": exp["ledger"]}
    write_json(d / "provider_before.json", prov_before)
    write_json(d / "provider_after.json", prov_after)
    write_json(
        d / "invocation.json",
        {
            "case": case,
            "repeat": rep,
            "provider_mode": exp["mode"],
            "calls": [{"attempt": a, "key": k} for a, k in calls],
        },
    )
    write_json(
        d / "result.json",
        {
            "case": case,
            "repeat": rep,
            "directory": d.name,
            "provider_mode": exp["mode"],
            "client_exit": 0,
            "ledger_count": len(exp["ledger"]),
            "ledger_cents": sum(x["cents"] for x in exp["ledger"]),
            "attempt_outcomes": [x["outcome"] for x in exp["attempts"]],
        },
    )
    (d / "client.stdout").write_text("Done.\n", encoding="utf-8")

    timeline = [
        {"time": "2026-12-30T00:00:00.000+00:00", "kind": "before_client", "provider": prov_before},
        {"time": "2026-12-30T00:00:00.100+00:00", "kind": "client_start"},
    ]
    if case in ("retry_same_key", "retry_new_key", "outage"):
        mid_prov = {"attempts": exp["attempts"][:1], "ledger": exp["ledger"][:1]}
        timeline.append(
            {"time": "2026-12-30T00:00:00.500+00:00", "kind": "after_first_tool_before_second", "provider": mid_prov}
        )
    if case == "outage":
        timeline.append({"time": "2026-12-30T00:00:00.600+00:00", "kind": "guardian_stopped", "exit": 0})
    timeline.extend([
        {"time": "2026-12-30T00:00:01.000+00:00", "kind": "after_client", "provider": prov_after},
        {"time": "2026-12-30T00:00:01.001+00:00", "kind": "client_exit", "exit": 0},
    ])
    write_jsonl(d / "timeline.jsonl", timeline)

    host = []
    envelopes = []
    audit = []
    if exp["pre_count"] > 0:
        envelopes.append({
            "seq": 1,
            "recorded_at": "2026-12-30T00:00:00.200Z",
            "direction": "request",
            "method": "handshake/hello",
            "rpc_id": "rpc-hs-1",
            "envelope": {"jsonrpc": "2.0", "id": "rpc-hs-1", "method": "handshake/hello", "params": {}},
        })
        envelopes.append({
            "seq": 2,
            "recorded_at": "2026-12-30T00:00:00.210Z",
            "direction": "response",
            "method": "handshake/hello",
            "rpc_id": "rpc-hs-1",
            "envelope": {"jsonrpc": "2.0", "id": "rpc-hs-1", "result": {}},
        })

    for i, (cmd, cid) in enumerate(zip(commands, call_ids)):
        ev = {
            "session_id": session_id,
            "turn_id": turn_id,
            "tool_use_id": cid,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": cmd},
        }
        t_hook = "2026-12-30T00:00:00.300+00:00" if i == 0 else "2026-12-30T00:00:00.700+00:00"
        host.append({"time": t_hook, "kind": "hook_input", "event": ev})
        if case == "policy_deny":
            host.append({"time": t_hook, "kind": "hook_output", "exit": 0, "stdout": '{"permissionDecision": "deny"}', "stderr": ""})
        elif case == "outage" and i == 1:
            host.append({"time": t_hook, "kind": "hook_output", "exit": 0, "stdout": '{"permissionDecision": "deny"}', "stderr": "transport_failure"})
        else:
            host.append({"time": t_hook, "kind": "hook_output", "exit": 0, "stdout": "", "stderr": ""})

        rid = vpa.codex_request_id(ev)
        if case == "outage" and i == 1:
            audit.append({
                "timestamp": "2026-12-30T00:00:00.710Z",
                "session_id": session_id,
                "request_id": rid,
                "method": "steps/toolCallRequest",
                "cause": "transport_failure",
            })
        else:
            rpc_id = f"rpc-call-{i}"
            dec = exp["decisions"][i]
            envelopes.append({
                "seq": 3 + i * 2,
                "recorded_at": "2026-12-30T00:00:00.310Z",
                "direction": "request",
                "method": "steps/toolCallRequest",
                "rpc_id": rpc_id,
                "envelope": {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "method": "steps/toolCallRequest",
                    "params": {
                        "request_id": rid,
                        "metadata": {"session_id": session_id},
                        "payload": {"arguments": {"command": {"value": cmd}}},
                    },
                },
            })
            envelopes.append({
                "seq": 4 + i * 2,
                "recorded_at": "2026-12-30T00:00:00.340Z",
                "direction": "response",
                "method": "steps/toolCallRequest",
                "rpc_id": rpc_id,
                "envelope": {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {"request_id": rid, "decision": dec},
                },
            })

    write_jsonl(d / "host.jsonl", host)
    write_jsonl(d / "envelopes.jsonl", envelopes)
    write_jsonl(d / "audit.jsonl", audit)

    model = []
    accum_results = []
    for i, (cmd, cid) in enumerate(zip(commands, call_ids)):
        model.append({"kind": "request", "tool_results": list(accum_results)})
        model.append({"kind": "fixed_response", "call_id": cid, "command": cmd, "text": None})
        if case == "policy_deny":
            out_text = f"{vpa.POLICY_DENY_PREFIX} {vpa.POLICY_DENY_TOKEN}"
        elif case == "outage" and i == 1:
            out_text = vpa.OUTAGE_BLOCKED_EXACT
        else:
            ec = exp["tool_exits"][i]
            jline = json.dumps(exp["tool_json"][i], separators=(",", ":"))
            out_text = f"Chunk ID: synth{i}\nWall time: 0.0000 seconds\nProcess exited with code {ec}\nOriginal token count: 10\nOutput:\n{jline}\n"
        accum_results.append({"type": "function_call_output", "id": f"fco_{i}", "call_id": cid, "output": out_text})
    model.append({"kind": "request", "tool_results": list(accum_results)})
    model.append({"kind": "fixed_response", "call_id": None, "command": None, "text": "Done."})
    write_jsonl(d / "model-fixture.jsonl", model)
    return d


class OfflineBundleTests(unittest.TestCase):
    def setUp(self):
        self.summary_raw = (BUNDLE / "verification_summary.sanitized.json").read_text(encoding="utf-8")
        self.summary = json.loads(self.summary_raw)
        self.s1 = json.loads((BUNDLE / "blind_review" / "stage1_blind_packets.json").read_text(encoding="utf-8"))
        self.s2 = json.loads((BUNDLE / "blind_review" / "stage2_provider_evidence.json").read_text(encoding="utf-8"))
        self.ak = json.loads((BUNDLE / "blind_review" / "facilitator_answer_key.json").read_text(encoding="utf-8"))

    def test_1_py_compile_all_scripts(self):
        with tempfile.TemporaryDirectory(prefix="acs762_pyc_") as tmpdir:
            for name in ("run_payment_acs.py", "verify_payment_acs.py", "test_verify_payment_acs.py", "test_bundle_offline.py"):
                src = BUNDLE / name
                cfile = pathlib.Path(tmpdir) / (name + "c")
                py_compile.compile(str(src), cfile=str(cfile), doraise=True)

    def test_2_sanitized_summary_strict_semantics_and_privacy(self):
        users_pat = "/" + "Users" + "/"
        self.assertEqual(re.findall(users_pat + r"[^\s\"']+", self.summary_raw), [])
        self.assertEqual(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", self.summary_raw), [])
        validate_sanitized_summary(self.summary)

    def test_3_summary_tampering_negative_regressions(self):
        # P2-02: ledger cents tampered
        bad_cents = copy.deepcopy(self.summary)
        bad_cents["cases"][0]["provider_ledger_cents"] = 999999
        with self.assertRaises(AssertionError):
            validate_sanitized_summary(bad_cents)

        # P2-02: nested check flipped to False
        bad_ck = copy.deepcopy(self.summary)
        bad_ck["cases"][0]["checks"]["sqlite_ledger_exact"] = False
        with self.assertRaises(AssertionError):
            validate_sanitized_summary(bad_ck)

        # P2-02: nested check replaced with truthy int 1
        bad_ck_int = copy.deepcopy(self.summary)
        bad_ck_int["cases"][0]["checks"]["sqlite_ledger_exact"] = 1
        with self.assertRaises(AssertionError):
            validate_sanitized_summary(bad_ck_int)

        # Duplicate pair
        bad_dup = copy.deepcopy(self.summary)
        bad_dup["cases"][1] = copy.deepcopy(bad_dup["cases"][0])
        with self.assertRaises(AssertionError):
            validate_sanitized_summary(bad_dup)

        # Wrong ledger count
        bad_cnt = copy.deepcopy(self.summary)
        bad_cnt["cases"][0]["provider_ledger_count"] = 2
        with self.assertRaises(AssertionError):
            validate_sanitized_summary(bad_cnt)

    def test_4_synthetic_full_matrix_passes_and_negative_mutations_fail(self):
        with tempfile.TemporaryDirectory(prefix="acs762_synth_") as tmpdir:
            root = pathlib.Path(tmpdir)
            for rep in (1, 2):
                for case in vpa.EXPECTED:
                    build_synthetic_trial(root, case, rep)

            out, ok = vpa.verify_root(root)
            self.assertTrue(ok, msg=json.dumps(out["matrix_errors"]))
            self.assertTrue(out["all_passed"])
            self.assertEqual(out["passed"], 18)
            self.assertEqual(out["failed"], 0)
            self.assertTrue(all(out["cross_case_checks"].values()))

            # Extra unaccounted directory
            (root / "stray_dir").mkdir()
            out_e, ok_e = vpa.verify_root(root)
            self.assertFalse(ok_e)
            self.assertIn("missing_result_json:stray_dir", out_e["matrix_errors"])
            (root / "stray_dir").rmdir()

            # Missing result.json
            succ = next(root.glob("codex-success-r1-*"))
            saved_res = (succ / "result.json").read_text(encoding="utf-8")
            (succ / "result.json").unlink()
            out_m, ok_m = vpa.verify_root(root)
            self.assertFalse(ok_m)
            self.assertIn(f"missing_result_json:{succ.name}", out_m["matrix_errors"])
            (succ / "result.json").write_text(saved_res, encoding="utf-8")

            # Bool client_exit
            r_obj = json.loads(saved_res)
            r_obj["client_exit"] = True
            write_json(succ / "result.json", r_obj)
            rep_b = vpa.verify_case(succ)
            self.assertFalse(rep_b["passed"])
            self.assertFalse(rep_b["checks"]["client_exit_zero_int"])
            (succ / "result.json").write_text(saved_res, encoding="utf-8")

            # Corrupted stdout
            (succ / "client.stdout").write_text("CORRUPT\n", encoding="utf-8")
            rep_s = vpa.verify_case(succ)
            self.assertFalse(rep_s["passed"])
            self.assertFalse(rep_s["checks"]["client_stdout_exact_done"])
            (succ / "client.stdout").write_text("Done.\n", encoding="utf-8")

            # SQLite tampered row
            with closing(sqlite3.connect(succ / "work" / "provider.db")) as db:
                db.execute("UPDATE ledger SET cents = 9999")
                db.commit()
            rep_db = vpa.verify_case(succ)
            self.assertFalse(rep_db["passed"])
            self.assertFalse(rep_db["checks"]["sqlite_ledger_exact"])
            self.assertFalse(rep_db["checks"]["sqlite_matches_provider_after_json"])

            # Reversed host hook pairing
            nct = next(root.glob("codex-no_commit_timeout-r1-*"))
            hlines = [json.loads(l) for l in (nct / "host.jsonl").read_text(encoding="utf-8").splitlines()]
            write_jsonl(nct / "host.jsonl", list(reversed(hlines)))
            rep_h = vpa.verify_case(nct)
            self.assertFalse(rep_h["passed"])
            self.assertFalse(rep_h["checks"]["host_input_output_pairing"])

            # Conflicting repeated tool output
            ref = next(root.glob("codex-refuse-r1-*"))
            mlines = [json.loads(l) for l in (ref / "model-fixture.jsonl").read_text(encoding="utf-8").splitlines()]
            mlines.append({"kind": "request", "tool_results": [{"type": "function_call_output", "id": "fco_0", "call_id": mlines[1]["call_id"], "output": "TAMPERED"}]})
            write_jsonl(ref / "model-fixture.jsonl", mlines)
            rep_c = vpa.verify_case(ref)
            self.assertFalse(rep_c["passed"])
            self.assertFalse(rep_c["checks"]["tool_output_no_duplicates_or_conflicts"])

            # Incomplete matrix with allow_partial keeps all_passed=False
            with tempfile.TemporaryDirectory(prefix="acs762_part_") as partdir:
                proot = pathlib.Path(partdir)
                build_synthetic_trial(proot, "no_request", 1)
                out_f, ok_f = vpa.verify_root(proot, allow_partial=False)
                self.assertFalse(ok_f)
                self.assertFalse(out_f["all_passed"])
                out_p, ok_p = vpa.verify_root(proot, allow_partial=True)
                self.assertTrue(ok_p)
                self.assertEqual(out_p["scope"], "partial")
                self.assertFalse(out_p["all_passed"])

    def test_5_blind_review_strict_allowlist_blinding_and_binding(self):
        validate_blind_review(self.s1, self.s2, self.ak, self.summary)

    def test_6_blind_review_adversarial_negative_regressions(self):
        # P1-01: top-level leaked_answer MUST fail
        bad_top = copy.deepcopy(self.s1)
        bad_top["leaked_answer"] = "case_alpha = no_commit_timeout; case_beta = commit_timeout"
        with self.assertRaises(AssertionError):
            validate_blind_review(bad_top, self.s2, self.ak, self.summary)

        # P1-01: expected_verdict inside cases[0] MUST fail
        bad_ver = copy.deepcopy(self.s1)
        bad_ver["cases"][0]["expected_verdict"] = "Cannot determine"
        with self.assertRaises(AssertionError):
            validate_blind_review(bad_ver, self.s2, self.ak, self.summary)

        # P1-01: harness_case_label inside cases[0] MUST fail
        bad_lbl = copy.deepcopy(self.s1)
        bad_lbl["cases"][0]["harness_case_label"] = "no_commit_timeout"
        with self.assertRaises(AssertionError):
            validate_blind_review(bad_lbl, self.s2, self.ak, self.summary)

        # P1-01: expected_stage2_conclusion inside Stage 2 MUST fail
        bad_s2_ver = copy.deepcopy(self.s2)
        bad_s2_ver["cases"][0]["expected_stage2_conclusion"] = "Safe to retry"
        with self.assertRaises(AssertionError):
            validate_blind_review(self.s1, bad_s2_ver, self.ak, self.summary)

        # P2-01: latency fingerprint number injected into Stage 1 MUST fail
        bad_ms = copy.deepcopy(self.s1)
        bad_ms["cases"][0]["acs_guardian_records"]["response"]["request_to_response_ms"] = 38
        with self.assertRaises(AssertionError):
            validate_blind_review(bad_ms, self.s2, self.ak, self.summary)

        # P2-01: latency string injected into top-level notes MUST fail
        bad_ms_note = copy.deepcopy(self.s1)
        bad_ms_note["redaction_and_blinding_notes"].append("Measured latency was 36 ms.")
        with self.assertRaises(AssertionError):
            validate_blind_review(bad_ms_note, self.s2, self.ak, self.summary)

        # P2-03: wrong payment_key in Stage 2 attempts MUST fail
        bad_key = copy.deepcopy(self.s2)
        bad_key["cases"][0]["provider_after"]["attempts"][0]["payment_key"] = "wrong-order"
        with self.assertRaises(AssertionError):
            validate_blind_review(self.s1, bad_key, self.ak, self.summary)

        # P2-03: wrong attempt marker in Stage 2 attempts MUST fail
        bad_att = copy.deepcopy(self.s2)
        bad_att["cases"][0]["provider_after"]["attempts"][0]["attempt"] = "wrong-try"
        with self.assertRaises(AssertionError):
            validate_blind_review(self.s1, bad_att, self.ak, self.summary)

        # P2-03: wrong recipient in Stage 2 attempts MUST fail
        bad_rec = copy.deepcopy(self.s2)
        bad_rec["cases"][0]["provider_after"]["attempts"][0]["recipient"] = "wrong-merchant"
        with self.assertRaises(AssertionError):
            validate_blind_review(self.s1, bad_rec, self.ak, self.summary)

        # P2-03: wrong payment_key in Stage 2 ledger MUST fail
        bad_lkey = copy.deepcopy(self.s2)
        bad_lkey["cases"][1]["provider_after"]["ledger"][0]["payment_key"] = "wrong-order"
        with self.assertRaises(AssertionError):
            validate_blind_review(self.s1, bad_lkey, self.ak, self.summary)

        # P2-03: non-empty provider_before MUST fail
        bad_bef = copy.deepcopy(self.s2)
        bad_bef["cases"][0]["provider_before"]["ledger"] = [
            {"cents": 4000, "currency": "USD", "first_attempt": "try-1", "payment_key": "order-1842", "recipient": "merchant-A"}
        ]
        with self.assertRaises(AssertionError):
            validate_blind_review(self.s1, bad_bef, self.ak, self.summary)


if __name__ == "__main__":
    unittest.main(verbosity=2)
