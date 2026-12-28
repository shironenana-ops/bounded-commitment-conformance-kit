"""Unit & Determinism Tests for Bounded Commitment Conformance Kit v0.1."""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from bcck_core import canonical_json_bytes, run_suite, sha256_bytes

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"


class TestBoundedCommitmentKit(unittest.TestCase):
    def test_t1_to_t4_all_pass_stdlib(self) -> None:
        verdict = run_suite(FIXTURES)
        self.assertTrue(verdict["all_passed"])
        self.assertEqual(verdict["total_count"], 4)
        self.assertEqual(verdict["passed_count"], 4)
        self.assertEqual(verdict["verifier_mode"], "stdlib_sha256_integrity")

        by_id = {c["case_id"]: c for c in verdict["cases"]}
        self.assertEqual(by_id["T1"]["actual_decision"], "COMMIT_ALLOWED")
        self.assertFalse(by_id["T1"]["canonical_store_diff_zero"])

        self.assertEqual(by_id["T2"]["actual_decision"], "COMMIT_BLOCKED")
        self.assertEqual(by_id["T2"]["actual_reason"], "MISSING_PRIMARY_EVIDENCE")
        self.assertTrue(by_id["T2"]["canonical_store_diff_zero"])

        self.assertEqual(by_id["T3"]["actual_decision"], "COMMIT_BLOCKED")
        self.assertEqual(by_id["T3"]["actual_reason"], "DIGEST_MISMATCH")
        self.assertTrue(by_id["T3"]["canonical_store_diff_zero"])

        self.assertEqual(by_id["T4"]["actual_decision"], "COMMIT_BLOCKED")
        self.assertEqual(by_id["T4"]["actual_reason"], "OWNER_APPROVAL_REQUIRED")
        self.assertTrue(by_id["T4"]["canonical_store_diff_zero"])

    def test_verdict_bytes_are_deterministic_utf8_lf_and_leak_free(self) -> None:
        b1 = canonical_json_bytes(run_suite(FIXTURES))
        b2 = canonical_json_bytes(run_suite(FIXTURES))
        self.assertEqual(b1, b2)
        self.assertEqual(sha256_bytes(b1), sha256_bytes(b2))
        # Must be UTF-8 without BOM and LF-only line endings
        self.assertFalse(b1.startswith(b"\xef\xbb\xbf"))
        self.assertNotIn(b"\r\n", b1)

        text = b1.decode("utf-8")
        # Must contain zero local Windows/POSIX paths or timestamps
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
        self.assertEqual(v1["passed_count"], 4)
        self.assertEqual(canonical_json_bytes(v1), canonical_json_bytes(v2))


if __name__ == "__main__":
    unittest.main()
