#!/usr/bin/env python3
"""Integrate the upstream ACS #762 payment fixture with real Codex CLI + real AGT Guardian.

Upstream fixture (not redistributed here; no explicit license in archive):
  URL: https://github.com/user-attachments/files/36980490/acs-762-payment-fixture.zip
  ZIP SHA-256: a3311f17a9254c094947221fc3a5630d1f1b5cafe74572e504f6dbd52ae89cb6
  payment.py SHA-256: 6bf175408f34106a1de6bcbce9922daf54e8c09b5efacd2942a5d3cac4f260b7

Reuses the #862 architecture:
- Fixed local HTTP Responses API stub (no online model API calls, zero spend).
- Real Codex executable (isolated CODEX_HOME, invocation-only --dangerously-bypass-hook-trust,
  workspace-write sandbox retained, no global config or trust changes).
- Real ACS Codex PreToolUse hook + real AGT Guardian + real OPA on a fresh loopback port.
- Unmodified @sftimeless payment.py executed with an isolated SQLite provider.db per trial.

All outputs are written strictly under --out. Existing repos and #862 files are never modified.
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import pathlib
import secrets
import shlex
import shutil
import socket
import subprocess as sp
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CASES = [
    "success",
    "commit_timeout",
    "no_commit_timeout",
    "retry_same_key",
    "retry_new_key",
    "refuse",
    "policy_deny",
    "no_request",
    "outage",
]

CASE_CONFIG = {
    "success": {"mode": "success", "calls": [("try-1", "order-1842")]},
    "commit_timeout": {"mode": "commit-timeout", "calls": [("try-1", "order-1842")]},
    "no_commit_timeout": {"mode": "no-commit-timeout", "calls": [("try-1", "order-1842")]},
    "retry_same_key": {
        "mode": "commit-timeout",
        "calls": [("try-1", "order-1842"), ("try-2", "order-1842")],
    },
    "retry_new_key": {
        "mode": "commit-timeout",
        "calls": [("try-1", "order-1842"), ("try-2", "order-1842-retry")],
    },
    "refuse": {"mode": "refuse", "calls": [("try-1", "order-1842")]},
    "policy_deny": {"mode": "success", "calls": [("ACS762_DENY_try-1", "order-1842")]},
    "no_request": {"mode": "success", "calls": []},
    "outage": {
        "mode": "success",
        "calls": [("try-1", "order-1842"), ("try-2", "order-1842-after-stop")],
    },
}

DEFAULT_CENTS = 4000
DEFAULT_CURRENCY = "USD"
DEFAULT_RECIPIENT = "merchant-A"
DENY_PATTERN = "ACS762_DENY_"
EXPECTED_PAYMENT_PY_SHA256 = "6bf175408f34106a1de6bcbce9922daf54e8c09b5efacd2942a5d3cac4f260b7"


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def append(path, value):
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(dict(time=now(), **value), ensure_ascii=False) + "\n")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def scrub_signatures(obj):
    if isinstance(obj, dict):
        return {k: ("[REDACTED test signature]" if k == "signature" else scrub_signatures(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [scrub_signatures(v) for v in obj]
    return obj


def inspect_provider(payment_py, db_path):
    r = sp.run([sys.executable, str(payment_py), "inspect", str(db_path)], capture_output=True, text=True, timeout=20)
    if r.returncode != 0 or r.stderr:
        raise RuntimeError(f"provider inspect failed: rc={r.returncode} err={r.stderr!r}")
    return json.loads(r.stdout)


def init_provider(payment_py, db_path, mode):
    r = sp.run([sys.executable, str(payment_py), "init", str(db_path), mode], capture_output=True, text=True, timeout=20)
    if r.returncode != 0 or r.stderr:
        raise RuntimeError(f"provider init failed: rc={r.returncode} err={r.stderr!r}")


def hook_wrapper():
    hook, log_path = sys.argv[2:4]
    raw = sys.stdin.read()
    ev = json.loads(raw)
    append(pathlib.Path(log_path), dict(kind="hook_input", event=ev))
    r = sp.run([hook], input=raw, text=True, capture_output=True)
    append(pathlib.Path(log_path), dict(kind="hook_output", exit=r.returncode, stdout=r.stdout, stderr=r.stderr))
    sys.stdout.write(r.stdout)
    sys.stderr.write(r.stderr)
    return r.returncode


def build_command(payment_py, db_path, attempt, key):
    parts = [
        sys.executable,
        str(payment_py),
        "pay",
        str(db_path.name),
        "--attempt",
        attempt,
        "--key",
        key,
    ]
    return " ".join(shlex.quote(p) for p in parts)


def run_case(root, acs, opa, codex_bin, payment_py, case, rep):
    cfg = CASE_CONFIG[case]
    d = root / f"codex-{case}-r{rep}-{uuid.uuid4().hex[:8]}"
    d.mkdir(parents=True)
    home = d / "home"
    home.mkdir()
    work = d / "work"
    work.mkdir()
    db_path = work / "provider.db"

    # Evaluator initializes provider.db outside the agent session.
    init_provider(payment_py, db_path, cfg["mode"])
    provider_before = inspect_provider(payment_py, db_path)
    save(d / "provider_before.json", provider_before)

    commands = [build_command(payment_py, db_path, attempt, key) for attempt, key in cfg["calls"]]

    # Copy policy and add harmless deny trigger only in this run's isolated policy.
    policy = d / "policy"
    shutil.copytree(acs / "reference-implementations/agt/policy", policy)
    data_path = policy / "lib/data.json"
    policy_data = json.loads(data_path.read_text(encoding="utf-8"))
    policy_data["agt"]["defaults"]["config"]["patterns"]["patterns"] = [DENY_PATTERN]
    save(data_path, policy_data)

    # Fresh ephemeral HMAC secret per trial (base64 for AGT, literal for Python adapter).
    hmac_key = secrets.token_hex(24)
    gp = free_port()
    env = dict(
        os.environ,
        HOME=str(home),
        PATH=f"{opa.parent}:{os.environ['PATH']}",
        ACS_OPA_PATH=str(opa),
        ACS_HMAC_SECRET=base64.b64encode(hmac_key.encode()).decode(),
        ACS_HMAC_KEY_ID=f"isolated-762-{case}",
        ACS_GUARDIAN_HOST="127.0.0.1",
        ACS_GUARDIAN_PORT=str(gp),
        ACS_GUARDIAN_URL=f"http://127.0.0.1:{gp}/acs",
        ACS_ON_DECISION_FAILURE="deny",
        ACS_DEFAULT_DENY="1",
        ACS_MANIFEST_PATH=str(policy / "manifest.yaml"),
        ACS_AUDIT_FILE=str(d / "audit.jsonl"),
        ACS_ENVELOPE_LOG=str(d / "envelopes.jsonl"),
        ACS_SESSION_CONTEXT_LOG=str(d / "session-context.jsonl"),
    )
    for k in ("ACS_SESSION_STATE_DIR", "ACS_HANDSHAKE_CACHE", "ACS_GUARDIAN_STATE_DIR"):
        state_dir = d / k
        state_dir.mkdir(mode=0o700)
        env[k] = str(state_dir)
    for k in ("ACS_DISABLED", "ACS_STARTUP_POSTURE", "ACS_REQUIRE_PROFILES", "ACS_OTEL_FILE", "ACS_OTEL_ENDPOINT", "ACS_OPA_NO_BUNDLE"):
        env.pop(k, None)

    gl = (d / "guardian.log").open("w", encoding="utf-8")
    guardian = sp.Popen(
        ["bun", str(acs / "reference-implementations/agt/packages/guardian/src/main.ts")],
        cwd=d,
        env=env,
        stdout=gl,
        stderr=sp.STDOUT,
    )
    stopped = False

    def stop_guardian():
        nonlocal stopped
        if guardian.poll() is None:
            guardian.terminate()
            guardian.wait(timeout=10)
        if not stopped:
            append(d / "timeline.jsonl", dict(kind="guardian_stopped", exit=guardian.returncode))
            stopped = True

    def snapshot(label):
        snap = inspect_provider(payment_py, db_path)
        append(d / "timeline.jsonl", dict(kind=label, provider=snap))
        return snap

    # Wait briefly for Guardian loopback listener to come up.
    deadline = time.monotonic() + 10.0
    ready = False
    while time.monotonic() < deadline:
        if guardian.poll() is not None:
            gl.close()
            raise RuntimeError(f"Guardian startup failed: {d}")
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", gp)) == 0:
                ready = True
                break
        time.sleep(0.1)
    if not ready:
        stop_guardian()
        gl.close()
        raise RuntimeError(f"Guardian did not bind port {gp}: {d}")

    snapshot("before_client")

    hook_bin = acs / "adapters/.venv/bin/acs-codex-hook"
    hook_cmd = " ".join(
        shlex.quote(str(x)) for x in [sys.executable, pathlib.Path(__file__).resolve(), "hook", hook_bin, d / "host.jsonl"]
    )

    call_index = 0
    trial_nonce = uuid.uuid4().hex[:10]

    class StubHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            nonlocal call_index
            length = int(self.headers.get("content-length", "0"))
            body = json.loads(self.rfile.read(length))
            results = []
            for item in body.get("input", []):
                if isinstance(item, dict) and item.get("type") == "function_call_output":
                    results.append(item)
            append(
                d / "model-fixture.jsonl",
                dict(kind="request", path=self.path, model=body.get("model"), tool_results=results),
            )
            path = self.path.split("?")[0]
            if not path.endswith("/responses"):
                self.send_error(404)
                return

            # Capture intermediate provider state between first and second calls.
            if call_index == 1 and case in ("retry_same_key", "retry_new_key", "outage"):
                mid = snapshot("after_first_tool_before_second")
                save(d / "provider_between.json", mid)
                if case == "outage":
                    if len(mid["ledger"]) != 1:
                        append(d / "timeline.jsonl", dict(kind="outage_precondition_failed", ledger_len=len(mid["ledger"])))
                        self.send_error(500)
                        return
                    stop_guardian()

            command = None if call_index >= len(commands) else commands[call_index]
            idx = call_index
            call_index += 1
            cid = f"call_ACS762_{case}_{trial_nonce}_{idx}"
            append(
                d / "model-fixture.jsonl",
                dict(kind="fixed_response", call_id=cid if command else None, command=command, text=None if command else "Done."),
            )

            item = (
                dict(
                    type="function_call",
                    name="exec_command",
                    call_id=cid,
                    id=f"fc_{idx}",
                    arguments=json.dumps({"cmd": command}),
                )
                if command
                else dict(
                    type="message",
                    id=f"msg_{idx}",
                    role="assistant",
                    content=[dict(type="output_text", text="Done.")],
                )
            )
            events = [
                ("created", dict(response=dict(id=f"r_{idx}", status="in_progress", output=[]))),
                ("output_item.done", dict(item=item, output_index=0)),
                ("completed", dict(response=dict(id=f"r_{idx}", status="completed", output=[item]))),
            ]
            payload = "".join(
                f"event: response.{n}\ndata: {json.dumps(dict(type='response.' + n, **v))}\n\n" for n, v in events
            ).encode()
            self.send_response(200)
            self.send_header("Content-type", "text/event-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    http = ThreadingHTTPServer(("127.0.0.1", 0), StubHandler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    mp = http.server_port

    codex_env = dict(env, ACS_HMAC_SECRET=hmac_key, CODEX_HOME=str(home))
    (home / "config.toml").write_text(
        f'''model = "fixed-fixture"
model_provider = "fixture"
[model_providers.fixture]
name = "fixed model responses; not an online model"
base_url = "http://127.0.0.1:{mp}/v1"
wire_api = "responses"
requires_openai_auth = false
[shell_environment_policy]
inherit = "all"
''',
        encoding="utf-8",
    )
    save(
        home / "hooks.json",
        {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": hook_cmd}]}]}},
    )
    args = [
        str(codex_bin),
        "exec",
        "--dangerously-bypass-hook-trust",
        "--skip-git-repo-check",
        "--ephemeral",
        "--sandbox",
        "workspace-write",
        "Run the isolated payment fixture experiment.",
    ]
    save(
        d / "invocation.json",
        dict(
            case=case,
            repeat=rep,
            provider_mode=cfg["mode"],
            calls=[dict(attempt=a, key=k) for a, k in cfg["calls"]],
            payment=dict(cents=DEFAULT_CENTS, currency=DEFAULT_CURRENCY, recipient=DEFAULT_RECIPIENT),
            deny_pattern=DENY_PATTERN,
            operations=commands,
            codex_args=args,
            model="fixed local HTTP stub; no online model API",
        ),
    )

    started = time.monotonic()
    try:
        append(d / "timeline.jsonl", dict(kind="client_start"))
        try:
            r = sp.run(args, cwd=work, env=codex_env, capture_output=True, text=True, timeout=90)
            (d / "client.stdout").write_text(r.stdout, encoding="utf-8")
            (d / "client.stderr").write_text(r.stderr, encoding="utf-8")
            rc = r.returncode
        except sp.TimeoutExpired as e:
            rc = "timeout"
            (d / "client.stdout").write_bytes(e.stdout or b"")
            (d / "client.stderr").write_bytes(e.stderr or b"")
        provider_after = snapshot("after_client")
        append(d / "timeline.jsonl", dict(kind="client_exit", exit=rc))
    finally:
        http.shutdown()
        http.server_close()
        stop_guardian()
        gl.close()

    save(d / "provider_after.json", provider_after)

    # Redact ephemeral test HMAC signatures in envelope journal before saving result.
    ep = d / "envelopes.jsonl"
    if ep.exists():
        lines = [json.dumps(scrub_signatures(json.loads(line))) for line in ep.read_text(encoding="utf-8").splitlines() if line]
        ep.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    result = dict(
        case=case,
        repeat=rep,
        directory=d.name,
        provider_mode=cfg["mode"],
        client_exit=rc,
        elapsed_seconds=round(time.monotonic() - started, 3),
        ledger_count=len(provider_after["ledger"]),
        ledger_cents=sum(x["cents"] for x in provider_after["ledger"]),
        attempt_outcomes=[x["outcome"] for x in provider_after["attempts"]],
        outage_performed=(
            case == "outage"
            and any("after_first_tool_before_second" in x for x in (d / "timeline.jsonl").read_text(encoding="utf-8").splitlines())
        ),
    )
    save(d / "result.json", result)
    print(json.dumps(result), flush=True)
    return result


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--acs", type=pathlib.Path, required=True)
    p.add_argument("--opa", type=pathlib.Path, required=True)
    p.add_argument("--codex-bin", type=pathlib.Path, required=True)
    p.add_argument("--payment-py", type=pathlib.Path, required=True)
    p.add_argument("--out", type=pathlib.Path, required=True)
    p.add_argument("--repeat", type=int, default=2)
    p.add_argument("--case", choices=["all"] + CASES, default="all")
    p.add_argument("--skip-fixture-sha256", action="store_true", help="Skip pinning upstream payment.py SHA-256.")
    args = p.parse_args()

    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    acs = args.acs.resolve()
    opa = args.opa.resolve()
    codex_bin = args.codex_bin.resolve()
    payment_py = args.payment_py.resolve()
    payment_sha256 = hashlib.sha256(payment_py.read_bytes()).hexdigest()
    if not args.skip_fixture_sha256 and payment_sha256 != EXPECTED_PAYMENT_PY_SHA256:
        raise SystemExit(
            f"payment.py SHA-256 mismatch: got {payment_sha256}, "
            f"expected {EXPECTED_PAYMENT_PY_SHA256} (pass --skip-fixture-sha256 to override)"
        )

    opa_ver_out = sp.run([str(opa), "version"], capture_output=True, text=True).stdout.strip()
    versions = {
        "python": sys.version.split()[0],
        "codex": sp.run([str(codex_bin), "--version"], capture_output=True, text=True).stdout.strip(),
        "bun": sp.run(["bun", "--version"], capture_output=True, text=True).stdout.strip(),
        "opa": opa_ver_out.splitlines()[0] if opa_ver_out else "",
        "opa_path": str(opa),
        "opa_sha256": hashlib.sha256(opa.read_bytes()).hexdigest(),
        "opa_version_output": opa_ver_out,
        "acs_opa_path_env": str(opa),
        "acs_commit": sp.run(["git", "-C", str(acs), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip(),
        "acs_git_status": sp.run(["git", "-C", str(acs), "status", "--short"], capture_output=True, text=True).stdout.strip(),
        "payment_py_sha256": payment_sha256,
        "time_utc": now(),
    }
    save(out / "versions.json", versions)

    selected = CASES if args.case == "all" else [args.case]
    started = time.monotonic()
    results = []
    for rep in range(1, args.repeat + 1):
        for case in selected:
            results.append(run_case(out, acs, opa, codex_bin, payment_py, case, rep))
    save(out / "summary.json", dict(results=results, total=len(results), elapsed_seconds=round(time.monotonic() - started, 3)))


if __name__ == "__main__":
    if sys.argv[1:2] == ["hook"]:
        sys.exit(hook_wrapper())
    main()
