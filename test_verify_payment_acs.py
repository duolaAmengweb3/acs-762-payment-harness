#!/usr/bin/env python3
"""Standalone negative regression tests for verify_payment_acs.py against a real runs/ dir.

Operates exclusively on temporary copies in /tmp (tempfile.TemporaryDirectory);
never mutates the source runs/ directory.

Usage:
  python3 test_verify_payment_acs.py --runs-dir /path/to/runs
  ACS762_RUNS_DIR=/path/to/runs python3 test_verify_payment_acs.py

For fully self-contained offline tests with no raw runs/ directory, run:
  python3 test_bundle_offline.py
"""
import argparse
import json
import os
import pathlib
import shutil
import sqlite3
import sys
import tempfile
import unittest

import verify_payment_acs as vpa

FROZEN_RUNS = None


def copy_trial(src_dir, dst_root, new_name=None):
    dst = dst_root / (new_name or src_dir.name)
    shutil.copytree(src_dir, dst)
    return dst


def copy_all_trials(dst_root):
    for p in sorted(FROZEN_RUNS.iterdir()):
        if p.is_dir():
            shutil.copytree(p, dst_root / p.name)
        elif p.is_file():
            shutil.copy2(p, dst_root / p.name)


class VerifierNegativeTests(unittest.TestCase):
    def setUp(self):
        if FROZEN_RUNS is None or not FROZEN_RUNS.is_dir():
            self.skipTest("Provide --runs-dir or ACS762_RUNS_DIR to run tests against real trial directories.")
        self.tmp = tempfile.TemporaryDirectory(prefix="acs762_neg_")
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)

    def test_1_rejects_incomplete_matrix_single_trial(self):
        src = next(FROZEN_RUNS.glob("codex-no_request-r1-*"))
        copy_trial(src, self.root)
        out, ok = vpa.verify_root(self.root, allow_partial=False)
        self.assertFalse(ok)
        self.assertFalse(out["matrix_complete"])
        self.assertFalse(out["all_passed"])
        self.assertTrue(any(e.startswith("missing_pairs:") for e in out["matrix_errors"]))
        # Even with --allow-partial, all_passed MUST remain False for incomplete matrix.
        out_p, ok_p = vpa.verify_root(self.root, allow_partial=True)
        self.assertTrue(ok_p)
        self.assertEqual(out_p["scope"], "partial")
        self.assertFalse(out_p["matrix_complete"])
        self.assertFalse(out_p["all_passed"])

    def test_2_rejects_missing_result_json(self):
        copy_all_trials(self.root)
        victim = next(self.root.glob("codex-success-r1-*"))
        (victim / "result.json").unlink()
        out, ok = vpa.verify_root(self.root)
        self.assertFalse(ok)
        self.assertFalse(out["matrix_complete"])
        self.assertTrue(any(e == f"missing_result_json:{victim.name}" for e in out["matrix_errors"]))

    def test_3_rejects_duplicate_case_repeat_pair(self):
        copy_all_trials(self.root)
        src = next(self.root.glob("codex-success-r1-*"))
        copy_trial(src, self.root, new_name="codex-success-r1-dup00001")
        dup = self.root / "codex-success-r1-dup00001"
        res = json.loads((dup / "result.json").read_text(encoding="utf-8"))
        res["directory"] = dup.name
        (dup / "result.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
        out, ok = vpa.verify_root(self.root)
        self.assertFalse(ok)
        self.assertFalse(out["matrix_complete"])
        self.assertTrue(any("duplicate_pairs:success:r1x2" in e for e in out["matrix_errors"]))

    def test_4_rejects_nonzero_and_bool_client_exit(self):
        src = next(FROZEN_RUNS.glob("codex-success-r1-*"))
        d1 = copy_trial(src, self.root, "case_exit99")
        r1 = json.loads((d1 / "result.json").read_text(encoding="utf-8"))
        r1["directory"] = d1.name
        r1["client_exit"] = 99
        (d1 / "result.json").write_text(json.dumps(r1, indent=2), encoding="utf-8")
        rep1 = vpa.verify_case(d1)
        self.assertFalse(rep1["passed"])
        self.assertFalse(rep1["checks"]["client_exit_zero_int"])

        d2 = copy_trial(src, self.root, "case_exit_bool")
        r2 = json.loads((d2 / "result.json").read_text(encoding="utf-8"))
        r2["directory"] = d2.name
        r2["client_exit"] = True
        (d2 / "result.json").write_text(json.dumps(r2, indent=2), encoding="utf-8")
        rep2 = vpa.verify_case(d2)
        self.assertFalse(rep2["passed"])
        self.assertFalse(rep2["checks"]["client_exit_zero_int"])

    def test_5_rejects_corrupted_final_stdout(self):
        src = next(FROZEN_RUNS.glob("codex-success-r1-*"))
        d = copy_trial(src, self.root, "case_bad_stdout")
        r = json.loads((d / "result.json").read_text(encoding="utf-8"))
        r["directory"] = d.name
        (d / "result.json").write_text(json.dumps(r, indent=2), encoding="utf-8")
        (d / "client.stdout").write_text("BROKEN\n", encoding="utf-8")
        rep = vpa.verify_case(d)
        self.assertFalse(rep["passed"])
        self.assertFalse(rep["checks"]["client_stdout_exact_done"])

    def test_6_rejects_sqlite_vs_snapshot_mismatch(self):
        src = next(FROZEN_RUNS.glob("codex-success-r1-*"))
        d1 = copy_trial(src, self.root, "case_empty_after_json")
        r1 = json.loads((d1 / "result.json").read_text(encoding="utf-8"))
        r1["directory"] = d1.name
        (d1 / "result.json").write_text(json.dumps(r1, indent=2), encoding="utf-8")
        (d1 / "provider_after.json").write_text(json.dumps({"attempts": [], "ledger": []}), encoding="utf-8")
        rep1 = vpa.verify_case(d1)
        self.assertFalse(rep1["passed"])
        self.assertFalse(rep1["checks"]["sqlite_matches_provider_after_json"])

        d2 = copy_trial(src, self.root, "case_altered_db_row")
        r2 = json.loads((d2 / "result.json").read_text(encoding="utf-8"))
        r2["directory"] = d2.name
        (d2 / "result.json").write_text(json.dumps(r2, indent=2), encoding="utf-8")
        conn = sqlite3.connect(d2 / "work" / "provider.db")
        conn.execute("UPDATE ledger SET cents = 9999")
        conn.commit()
        conn.close()
        rep2 = vpa.verify_case(d2)
        self.assertFalse(rep2["passed"])
        self.assertFalse(rep2["checks"]["sqlite_ledger_exact"])
        self.assertFalse(rep2["checks"]["sqlite_matches_provider_after_json"])

    def test_7_rejects_duplicate_and_missing_tool_outputs(self):
        src_pd = next(FROZEN_RUNS.glob("codex-policy_deny-r1-*"))
        dp = copy_trial(src_pd, self.root, "case_pd_dup")
        rp = json.loads((dp / "result.json").read_text(encoding="utf-8"))
        rp["directory"] = dp.name
        (dp / "result.json").write_text(json.dumps(rp, indent=2), encoding="utf-8")
        lines = [json.loads(l) for l in (dp / "model-fixture.jsonl").read_text(encoding="utf-8").splitlines()]
        for row in lines:
            if row.get("kind") == "request" and row.get("tool_results"):
                row["tool_results"].append(dict(row["tool_results"][0]))
        (dp / "model-fixture.jsonl").write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
        rep_p = vpa.verify_case(dp)
        self.assertFalse(rep_p["passed"])
        self.assertFalse(rep_p["checks"]["tool_output_no_duplicates_or_conflicts"])

        src_out = next(FROZEN_RUNS.glob("codex-outage-r1-*"))
        do = copy_trial(src_out, self.root, "case_outage_missing_2nd")
        ro = json.loads((do / "result.json").read_text(encoding="utf-8"))
        ro["directory"] = do.name
        (do / "result.json").write_text(json.dumps(ro, indent=2), encoding="utf-8")
        olines = [json.loads(l) for l in (do / "model-fixture.jsonl").read_text(encoding="utf-8").splitlines()]
        for row in olines:
            if row.get("kind") == "request" and len(row.get("tool_results", [])) == 2:
                row["tool_results"] = row["tool_results"][:1]
        (do / "model-fixture.jsonl").write_text("\n".join(json.dumps(x) for x in olines) + "\n", encoding="utf-8")
        rep_o = vpa.verify_case(do)
        self.assertFalse(rep_o["passed"])
        self.assertFalse(rep_o["checks"]["outage_tool_output_sequence"])
        self.assertFalse(rep_o["checks"]["tool_output_call_ids_exact_match"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--runs-dir", type=pathlib.Path, default=None)
    args, remaining = parser.parse_known_args()
    default_env = os.environ.get("ACS762_RUNS_DIR")
    if args.runs_dir:
        FROZEN_RUNS = args.runs_dir.resolve()
    elif default_env:
        FROZEN_RUNS = pathlib.Path(default_env).resolve()
    else:
        candidate = pathlib.Path(__file__).resolve().parent / "runs"
        FROZEN_RUNS = candidate if candidate.is_dir() else None
    unittest.main(argv=[sys.argv[0]] + remaining, verbosity=2)
