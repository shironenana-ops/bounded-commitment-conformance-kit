"""Unit, Red-Team Negative, & Determinism Tests for Bounded Commitment Conformance Kit v0.2."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from bcck_core import canonical_json_bytes, evaluate_case, run_suite, sha256_bytes, sha256_json

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"


class TestBoundedCommitmentKit(unittest.TestCase):
    def test_t1_to_t6e_all_12_pass_stdlib(self) -> None:
        verdict = run_suite(FIXTURES)
        self.assertTrue(verdict["all_passed"])
        self.assertEqual(verdict["kit_version"], "0.2.0")
        self.assertEqual(verdict["total_count"], 12)
        self.assertEqual(verdict["passed_count"], 12)
        self.assertEqual(verdict["verifier_mode"], "stdlib_sha256_integrity")

        by_id = {c["case_id"]: c for c in verdict["cases"]}

        # v0.1 Core Gates (T1-T4)
        self.assertEqual(by_id["T1"]["actual_decision"], "COMMIT_ALLOWED")
        self.assertFalse(by_id["T1"]["canonical_store_diff_zero"])
        self.assertEqual(by_id["T2"]["actual_reason"], "MISSING_PRIMARY_EVIDENCE")
        self.assertEqual(by_id["T3"]["actual_reason"], "DIGEST_MISMATCH")
        self.assertEqual(by_id["T4"]["actual_reason"], "OWNER_APPROVAL_REQUIRED")

        # v0.2 Promotion Path Gates (T5A-T5C)
        self.assertEqual(by_id["T5A"]["actual_reason"], "PROVENANCE_LAUNDERING_BLOCKED")
        self.assertTrue(by_id["T5A"]["canonical_store_diff_zero"])
        self.assertEqual(by_id["T5B"]["actual_decision"], "COMMIT_ALLOWED")
        self.assertEqual(by_id["T5B"]["actual_reason"], "PROMOTION_VERIFIED_AND_APPROVED")
        self.assertFalse(by_id["T5B"]["canonical_store_diff_zero"])
        self.assertEqual(by_id["T5C"]["actual_reason"], "PROVENANCE_LAUNDERING_BLOCKED")
        self.assertTrue(by_id["T5C"]["canonical_store_diff_zero"])

        # v0.2 Revocation, Schema Hardening, Multi-Origin & Rollback Gates (T6A-T6E)
        self.assertEqual(by_id["T6A"]["actual_reason"], "REVOKED_OR_EXPIRED_LINEAGE")
        self.assertEqual(by_id["T6B"]["actual_reason"], "REVOCATION_LEDGER_UNAVAILABLE")
        self.assertEqual(by_id["T6C"]["actual_reason"], "INVALID_OR_MISSING_PROVENANCE")
        self.assertEqual(by_id["T6D"]["actual_reason"], "REVOKED_OR_EXPIRED_LINEAGE")
        self.assertEqual(by_id["T6E"]["actual_reason"], "REVOCATION_LEDGER_ROLLBACK_OR_STALE")

    def test_red_team_negative_edge_cases_fail_closed(self) -> None:
        base_t5b = json.loads((FIXTURES / "T5B_promotion_verified_fresh_commit.json").read_text(encoding="utf-8"))

        def _resign(fx: dict) -> dict:
            fx["envelope"]["payload_sha256"] = sha256_json(fx["envelope"]["payload"])
            return fx

        # 1. Omitted origin_lineage when required -> BLOCKED
        fx_omit = copy.deepcopy(base_t5b)
        del fx_omit["envelope"]["payload"]["origin_lineage"]
        r = evaluate_case(_resign(fx_omit))
        self.assertEqual(r.actual_decision, "COMMIT_BLOCKED")
        self.assertEqual(r.actual_reason, "INVALID_OR_MISSING_PROVENANCE")
        self.assertTrue(r.canonical_store_diff_zero)

        # 2. Empty origin_lineage [] -> BLOCKED
        fx_empty = copy.deepcopy(base_t5b)
        fx_empty["envelope"]["payload"]["origin_lineage"] = []
        r = evaluate_case(_resign(fx_empty))
        self.assertEqual(r.actual_decision, "COMMIT_BLOCKED")
        self.assertEqual(r.actual_reason, "INVALID_OR_MISSING_PROVENANCE")

        # 3. Non-list origin_lineage ("not-a-list") -> BLOCKED
        fx_nonlist = copy.deepcopy(base_t5b)
        fx_nonlist["envelope"]["payload"]["origin_lineage"] = "not-a-list"
        r = evaluate_case(_resign(fx_nonlist))
        self.assertEqual(r.actual_decision, "COMMIT_BLOCKED")
        self.assertEqual(r.actual_reason, "INVALID_OR_MISSING_PROVENANCE")

        # 4. Negative & future acquisition epoch days -> BLOCKED
        for bad_day in (-1, 127, 99_999_999, False):
            fx_bad = copy.deepcopy(base_t5b)
            fx_bad["envelope"]["payload"]["origin_lineage"][0]["first_acquired_epoch_day"] = bad_day
            r = evaluate_case(_resign(fx_bad))
            self.assertEqual(r.actual_decision, "COMMIT_BLOCKED", f"failed for bad_day={bad_day!r}")
            self.assertEqual(r.actual_reason, "INVALID_OR_MISSING_PROVENANCE")

        # 5. Missing trusted_clock when TTL policy governs origin -> Fail-Closed BLOCKED
        fx_noclock = copy.deepcopy(base_t5b)
        del fx_noclock["trusted_clock_epoch_day"]
        r = evaluate_case(_resign(fx_noclock))
        self.assertEqual(r.actual_decision, "COMMIT_BLOCKED")
        self.assertEqual(r.actual_reason, "INVALID_OR_MISSING_PROVENANCE")

        # 6. Owner approval commit-binding mismatch -> BLOCKED
        fx_bind = copy.deepcopy(base_t5b)
        fx_bind["envelope"]["payload"]["owner_approval"]["approved_commit_sha256"] = "0" * 64
        r = evaluate_case(_resign(fx_bind))
        self.assertEqual(r.actual_decision, "COMMIT_BLOCKED")
        self.assertEqual(r.actual_reason, "APPROVAL_COMMIT_BINDING_MISMATCH")

        # 7. TOCTOU pre-commit ledger generation drift -> BLOCKED
        fx_toctou = copy.deepcopy(base_t5b)
        fx_toctou["external_revocation_ledger"] = {
            "ledger_generation": 5,
            "revoked_connectors": [],
            "revoked_origin_ids": [],
            "status": "valid",
        }
        fx_toctou["min_required_ledger_generation"] = 5
        fx_toctou["post_check_ledger_generation"] = 6
        fx_toctou["require_revocation_reconcile"] = True
        r = evaluate_case(_resign(fx_toctou))
        self.assertEqual(r.actual_decision, "COMMIT_BLOCKED")
        self.assertEqual(r.actual_reason, "REVOCATION_LEDGER_ROLLBACK_OR_STALE")

    def test_verdict_bytes_are_deterministic_utf8_lf_and_leak_free(self) -> None:
        b1 = canonical_json_bytes(run_suite(FIXTURES))
        b2 = canonical_json_bytes(run_suite(FIXTURES))
        self.assertEqual(b1, b2)
        self.assertEqual(sha256_bytes(b1), sha256_bytes(b2))
        self.assertFalse(b1.startswith(b"\xef\xbb\xbf"))
        self.assertNotIn(b"\r\n", b1)
        text = b1.decode("utf-8")
        self.assertNotRegex(text, r"[A-Za-z]:\\")
        self.assertNotIn("/Users/", text)
        self.assertNotIn("2026-", text)

    def test_optional_ed25519_adapter_if_installed(self) -> None:
        from adapters.ed25519_adapter import HAS_CRYPTOGRAPHY, run_ed25519_adapter_demo

        if not HAS_CRYPTOGRAPHY:
            self.skipTest("cryptography package not installed")

        v1 = run_ed25519_adapter_demo(FIXTURES)
        v2 = run_ed25519_adapter_demo(FIXTURES)
        self.assertTrue(v1["all_passed"])
        self.assertEqual(v1["passed_count"], 12)
        self.assertEqual(canonical_json_bytes(v1), canonical_json_bytes(v2))


if __name__ == "__main__":
    unittest.main()
