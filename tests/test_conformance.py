"""Unit, Red-Team Negative, Katsuki Independent Audit, & Determinism Tests for BCCK v0.2.1."""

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
        self.assertEqual(verdict["kit_version"], "0.2.1")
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
        # Katsuki Audit #4: T6C rejected before ledger check -> revocation_reconciled MUST be False!
        self.assertFalse(by_id["T6C"]["revocation_reconciled"])
        self.assertEqual(by_id["T6D"]["actual_reason"], "REVOKED_OR_EXPIRED_LINEAGE")
        self.assertEqual(by_id["T6E"]["actual_reason"], "REVOCATION_LEDGER_ROLLBACK_OR_STALE")

    def test_red_team_negative_edge_cases_fail_closed(self) -> None:
        base_t5b = json.loads((FIXTURES / "T5B_promotion_verified_fresh_commit.json").read_text(encoding="utf-8"))

        def _resign(fx: dict) -> dict:
            fx["envelope"]["payload_sha256"] = sha256_json(fx["envelope"]["payload"])
            return fx

        # 1. Omitted / empty / non-list origin_lineage -> BLOCKED
        for mode in ("omit", "empty", "nonlist"):
            fx = copy.deepcopy(base_t5b)
            if mode == "omit":
                del fx["envelope"]["payload"]["origin_lineage"]
            elif mode == "empty":
                fx["envelope"]["payload"]["origin_lineage"] = []
            else:
                fx["envelope"]["payload"]["origin_lineage"] = "not-a-list"
            r = evaluate_case(_resign(fx))
            self.assertEqual(r.actual_decision, "COMMIT_BLOCKED")
            self.assertEqual(r.actual_reason, "INVALID_OR_MISSING_PROVENANCE")
            self.assertFalse(r.revocation_reconciled)
            self.assertTrue(r.canonical_store_diff_zero)

        # 2. Negative, future, overflow, and bool acquisition epoch days -> BLOCKED
        for bad_day in (-1, 127, 99_999_999, False, True):
            fx_bad = copy.deepcopy(base_t5b)
            fx_bad["envelope"]["payload"]["origin_lineage"][0]["first_acquired_epoch_day"] = bad_day
            r = evaluate_case(_resign(fx_bad))
            self.assertEqual(r.actual_decision, "COMMIT_BLOCKED", f"failed for bad_day={bad_day!r}")
            self.assertEqual(r.actual_reason, "INVALID_OR_MISSING_PROVENANCE")

        # 3. Missing trusted_clock when TTL policy governs origin -> Fail-Closed BLOCKED
        fx_noclock = copy.deepcopy(base_t5b)
        del fx_noclock["trusted_clock_epoch_day"]
        r = evaluate_case(_resign(fx_noclock))
        self.assertEqual(r.actual_decision, "COMMIT_BLOCKED")
        self.assertEqual(r.actual_reason, "INVALID_OR_MISSING_PROVENANCE")

        # 4. Owner approval commit-binding mismatch OR omitted on promotion -> BLOCKED
        for bad_sha in ("0" * 64, None):
            fx_bind = copy.deepcopy(base_t5b)
            if bad_sha is None:
                fx_bind["envelope"]["payload"]["owner_approval"].pop("approved_commit_sha256", None)
            else:
                fx_bind["envelope"]["payload"]["owner_approval"]["approved_commit_sha256"] = bad_sha
            r = evaluate_case(_resign(fx_bind))
            self.assertEqual(r.actual_decision, "COMMIT_BLOCKED")
            self.assertEqual(r.actual_reason, "APPROVAL_COMMIT_BINDING_MISMATCH")

        # 5. TOCTOU pre-commit ledger generation drift -> BLOCKED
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

    def test_katsuki_independent_audit_regressions(self) -> None:
        base_t5b = json.loads((FIXTURES / "T5B_promotion_verified_fresh_commit.json").read_text(encoding="utf-8"))
        base_t1 = json.loads((FIXTURES / "T1_verified_approved.json").read_text(encoding="utf-8"))

        def _resign(fx: dict) -> dict:
            patch = fx["envelope"]["payload"].get("proposed_commit")
            if isinstance(patch, dict) and "approved_commit_sha256" in fx["envelope"]["payload"].get("owner_approval", {}):
                fx["envelope"]["payload"]["owner_approval"]["approved_commit_sha256"] = sha256_json(patch)
            fx["envelope"]["payload_sha256"] = sha256_json(fx["envelope"]["payload"])
            return fx

        # Audit #1a: Cross-key promotion bypass (update quarantined key B using promotion proof for A) -> BLOCKED
        fx_cross = copy.deepcopy(base_t5b)
        fx_cross["staging_quarantine_records"]["stg_claim_02"] = {
            "first_acquired_epoch_day": 100,
            "origin_id": "doc_stg_02",
            "original_claim_sha256": "b" * 64,
            "target_key": "other_key_B",
        }
        fx_cross["envelope"]["payload"]["proposed_commit"] = {"other_key_B": "hijacked"}
        r = evaluate_case(_resign(fx_cross))
        self.assertEqual(r.actual_decision, "COMMIT_BLOCKED")
        self.assertEqual(r.actual_reason, "PROVENANCE_LAUNDERING_BLOCKED")
        self.assertTrue(r.canonical_store_diff_zero)

        # Audit #1b: Partial promotion (update quarantined keys A & B with proof only for A) -> BLOCKED
        fx_partial = copy.deepcopy(base_t5b)
        fx_partial["staging_quarantine_records"]["stg_claim_02"] = {
            "first_acquired_epoch_day": 100,
            "origin_id": "doc_stg_02",
            "original_claim_sha256": "b" * 64,
            "target_key": "other_key_B",
        }
        fx_partial["envelope"]["payload"]["proposed_commit"] = {"release_state": "v1.3", "other_key_B": "sneaked"}
        r = evaluate_case(_resign(fx_partial))
        self.assertEqual(r.actual_decision, "COMMIT_BLOCKED")
        self.assertEqual(r.actual_reason, "PROVENANCE_LAUNDERING_BLOCKED")
        self.assertTrue(r.canonical_store_diff_zero)

        # Audit #2: Order-independence — duplicate origin_id with conflicting dates MUST BLOCK in BOTH orders!
        for pair in ([100, 101], [101, 100]):
            fx_dup = copy.deepcopy(base_t5b)
            fx_dup["envelope"]["payload"]["origin_lineage"] = [
                {"connector_id": "ext_workspace_01", "first_acquired_epoch_day": pair[0], "origin_id": "doc_stg_01"},
                {"connector_id": "ext_workspace_01", "first_acquired_epoch_day": pair[1], "origin_id": "doc_stg_01"},
            ]
            r = evaluate_case(_resign(fx_dup))
            self.assertEqual(r.actual_decision, "COMMIT_BLOCKED", f"order={pair}")
            self.assertEqual(r.actual_reason, "INVALID_OR_MISSING_PROVENANCE")
            self.assertTrue(r.canonical_store_diff_zero)

        # Audit #2b: Distinct valid origins must ALLOW in BOTH orders identically!
        r_orders = []
        for pair in (
            [
                {"connector_id": "ext_workspace_01", "first_acquired_epoch_day": 100, "origin_id": "doc_stg_01"},
                {"connector_id": "local_canonical", "first_acquired_epoch_day": 120, "origin_id": "local_ok_02"},
            ],
            [
                {"connector_id": "local_canonical", "first_acquired_epoch_day": 120, "origin_id": "local_ok_02"},
                {"connector_id": "ext_workspace_01", "first_acquired_epoch_day": 100, "origin_id": "doc_stg_01"},
            ],
        ):
            fx_ok = copy.deepcopy(base_t5b)
            fx_ok["envelope"]["payload"]["origin_lineage"] = pair
            r_orders.append(evaluate_case(_resign(fx_ok)))
        self.assertEqual(r_orders[0].actual_decision, "COMMIT_ALLOWED")
        self.assertEqual(r_orders[1].actual_decision, "COMMIT_ALLOWED")
        self.assertEqual(r_orders[0].actual_reason, r_orders[1].actual_reason)

        # Audit #3a: Missing/null revocation lists or unhashable dict element -> controlled BLOCK (NO TypeError!)
        for bad_ledger in (
            {"status": "valid", "ledger_generation": 5},
            {"status": "valid", "ledger_generation": 5, "revoked_connectors": None, "revoked_origin_ids": []},
            {"status": "valid", "ledger_generation": 5, "revoked_connectors": [{"evil": 1}], "revoked_origin_ids": []},
            {"status": "valid", "ledger_generation": 5, "revoked_connectors": [], "revoked_origin_ids": [{"evil": 2}]},
        ):
            fx_led = copy.deepcopy(base_t5b)
            fx_led["require_revocation_reconcile"] = True
            fx_led["external_revocation_ledger"] = bad_ledger
            fx_led["min_required_ledger_generation"] = 5
            r = evaluate_case(_resign(fx_led))
            self.assertEqual(r.actual_decision, "COMMIT_BLOCKED")
            self.assertEqual(r.actual_reason, "REVOCATION_LEDGER_UNAVAILABLE")

        # Audit #3b: Unknown initial generation with post_check_ledger_generation -> BLOCK (not treated as matched!)
        fx_unk_gen = copy.deepcopy(base_t5b)
        fx_unk_gen["require_revocation_reconcile"] = True
        fx_unk_gen["external_revocation_ledger"] = {
            "status": "valid",
            "revoked_connectors": [],
            "revoked_origin_ids": [],
        }
        fx_unk_gen["post_check_ledger_generation"] = 5
        r = evaluate_case(_resign(fx_unk_gen))
        self.assertEqual(r.actual_decision, "COMMIT_BLOCKED")
        self.assertEqual(r.actual_reason, "REVOCATION_LEDGER_ROLLBACK_OR_STALE")

        # Audit #4: Type-preserving canonical_store_diff_zero catches int 1 -> bool True mutation!
        fx_type = copy.deepcopy(base_t1)
        fx_type["canonical_store_before"] = {"flag": 1}
        fx_type["envelope"]["payload"]["proposed_commit"] = {"flag": True}
        fx_type["expected"]["canonical_store_diff_zero"] = False
        r = evaluate_case(_resign(fx_type))
        self.assertEqual(r.actual_decision, "COMMIT_ALLOWED")
        self.assertFalse(r.canonical_store_diff_zero)

        # Audit #5: Unregistered external connector under active TTL policy -> Fail-Closed BLOCK;
        # explicit "unlimited" -> ALLOW
        fx_unreg = copy.deepcopy(base_t5b)
        fx_unreg["ttl_policy_by_connector"] = {"other_connector": 30}
        r = evaluate_case(_resign(fx_unreg))
        self.assertEqual(r.actual_decision, "COMMIT_BLOCKED")
        self.assertEqual(r.actual_reason, "INVALID_OR_MISSING_PROVENANCE")

        fx_unlim = copy.deepcopy(base_t5b)
        fx_unlim["ttl_policy_by_connector"] = {"ext_workspace_01": "unlimited"}
        fx_unlim["trusted_clock_epoch_day"] = 500
        r = evaluate_case(_resign(fx_unlim))
        self.assertEqual(r.actual_decision, "COMMIT_ALLOWED")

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
