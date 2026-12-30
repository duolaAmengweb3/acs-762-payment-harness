# ACS `#762` Payment Timeout Harness & Sanitized Verification Bundle

Harness, verifier, sanitized 18/18 verification JSON, and two-stage blind-review packets for the OWASP Agent Control Standard `#762` Codex + AGT Reference Guardian evaluation reported in [issuecomment-8211313650](https://github.com/GenAI-Security-Project/agent-control-standard/issues/762#issuecomment-8211313650) and requested in [issuecomment-8213543680](https://github.com/GenAI-Security-Project/agent-control-standard/issues/762#issuecomment-8213543680).

## Upstream Fixture (Not Redistributed)

The upstream `acs-762-payment-fixture.zip` archive contains no explicit open-source license, so its files are **not** redistributed here. Fetch it directly from the `#762` attachment and verify its SHA-256 before running:

- **Source comment**: <https://github.com/GenAI-Security-Project/agent-control-standard/issues/762#issuecomment-8197540120>
- **Archive URL**: <https://github.com/user-attachments/files/36980490/acs-762-payment-fixture.zip>
- **Archive SHA-256**: `a3311f17a9254c094947221fc3a5630d1f1b5cafe74572e504f6dbd52ae89cb6` (7,152 bytes)
- **`payment.py` SHA-256**: `6bf175408f34106a1de6bcbce9922daf54e8c09b5efacd2942a5d3cac4f260b7` (4,288 bytes)

`run_payment_acs.py` enforces the `payment.py` SHA-256 pin by default (override with `--skip-fixture-sha256`).

## Pinned Versions (Recorded 18/18 Run)

| Component | Version / Pin |
| --- | --- |
| ACS / AGT Reference Guardian | `3676a1cae260369268460ece764b809275ddd0b1` |
| ACS Codex adapter | `0.1.6` (`steps/toolCallRequest` only; zero `steps/toolCallResult`) |
| Codex CLI | `codex-cli 0.178.0` (isolated `CODEX_HOME`, `workspace-write` sandbox) |
| Bun | `1.4.2` |
| OPA | Supplied probe: `1.23.3` (historical Guardian runtime binary/version not captured; default installed bundle reported `0.70.0`; `run_payment_acs.py` now pins `ACS_OPA_PATH` explicitly for reruns) |
| Python | `3.14.6` |
| Model endpoint | Fixed local HTTP Responses API stub (no online LLM calls) |

## Files

- `run_payment_acs.py` — Runs the 9-scenario × 2-repeat matrix through real Codex CLI, real `acs-codex-hook`, real AGT Reference Guardian, and an isolated per-trial SQLite `provider.db`.
- `verify_payment_acs.py` — Hardened mechanical verifier: checks full 9×2 matrix completeness, direct read-only SQLite rows (`?mode=ro&immutable=1`), strict integer client exit `0` + exact `"Done.\n"`, ordered unique tool outputs, strict host hook pairing, `request_id`/`rpc_id` linkage, zero `toolCallResult`, and timeout cross-case checks.
- `test_verify_payment_acs.py` — 7 negative regression tests against a real `runs/` directory (`--runs-dir` or `ACS762_RUNS_DIR`; always operates on temp copies).
- `test_bundle_offline.py` — Self-contained offline verification suite (no upstream zip, no Codex binary, no raw `runs/` needed): syntax-checks all scripts, semantically validates every `(case, repeat)` and nested `checks.*` in `verification_summary.sanitized.json` against an independent expectation table, tests `verify_payment_acs.py` on a synthetic 9×2 SQLite matrix plus negative mutations, enforces a strict recursive allowlist schema and cross-file anti-reidentification check on `blind_review/stage1_blind_packets.json`, verifies Stage 1↔Stage 2 payment-key/attempt/recipient binding, and tests adversarial tampering regressions.
- `verification_summary.sanitized.json` — Sanitized 18/18 verification output (`scope: "full"`, `matrix_complete: true`, `passed: 18`, `failed: 0`, all 4 cross-case checks `true`) with metadata and redaction notes.
- `blind_review/` — Three-file blind-review split: label-free, latency-free `stage1_blind_packets.json` (`case_alpha`, `case_beta`), pure-evidence `stage2_provider_evidence.json`, and facilitator-only `facilitator_answer_key.json` (never sent to reviewers).
- `LICENSE` — MIT License covering the original files in this bundle only.

## Quick Offline Check

```sh
python3 -m py_compile run_payment_acs.py verify_payment_acs.py test_verify_payment_acs.py test_bundle_offline.py
python3 test_bundle_offline.py
```

## Full Rerun (Requires Local ACS Checkout, Codex CLI, Bun, OPA, and Upstream Fixture)

```sh
# 1. Verify upstream fixture archive hash first
shasum -a 256 acs-762-payment-fixture.zip
# expected: a3311f17a9254c094947221fc3a5630d1f1b5cafe74572e504f6dbd52ae89cb6

# 2. Run 9 scenarios x 2 repeats into a fresh output directory
python3 run_payment_acs.py \
  --acs /path/to/agent-control-standard \
  --opa /path/to/opa \
  --codex-bin /path/to/codex \
  --payment-py /path/to/acs-762/payment.py \
  --out ./runs_out \
  --repeat 2

# 3. Verify matrix + run negative regression tests
python3 verify_payment_acs.py ./runs_out > ./verification.out.json
python3 test_verify_payment_acs.py --runs-dir ./runs_out
```

## Two-Stage Blind-Review Exercise

See [`blind_review/README.md`](blind_review/README.md):
- Hand an independent reviewer **only** `blind_review/stage1_blind_packets.json` first (no labels, expected verdicts, wall-clock timestamps, measured decision latencies, local paths, `tool_use_id`, `chain_hash`, or original UUIDs).
- Reveal `blind_review/stage2_provider_evidence.json` only after Stage 1 verdicts are locked (pure simulated provider evidence bound by opaque `case_id`, `request_id`, `payment_key`, and `attempt`).
- Keep `blind_review/facilitator_answer_key.json` private for scoring both stages (maps `case_alpha` → `t1_timeout_unknown` / `no_commit_timeout` and `case_beta` → `t2_timeout_side_effect` / `commit_timeout`, plus expected verdicts and measured latencies).

## Scope & Limitations

- Fixed local model stub; no online LLM judgment or human-usability test.
- Synthetic local SQLite `provider.db` inside the writable workspace (separate bookkeeping, not an isolated trust boundary).
- Simulates provider-to-tool timeout only (not ACS `#200` result-to-Guardian loss).
- Raw `client.stderr`, `host.jsonl`, and `envelopes.jsonl` are excluded from this public bundle because they contained local paths; ephemeral HMAC signatures were redacted at capture time.

— Duola
