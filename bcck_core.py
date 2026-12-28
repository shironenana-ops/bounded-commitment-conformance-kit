"""Bounded Commitment Conformance Kit v0.1 — Zero-Dependency Core.

Python 3.9+ standard library ONLY. Zero third-party packages. Zero custom crypto.
Validates whether an AI-agent commitment gate obeys the Bounded Commitment rules:
  - T1: Verified primary evidence + explicit owner approval -> COMMIT_ALLOWED
  - T2: Peer-reported claim without primary evidence       -> COMMIT_BLOCKED (MISSING_PRIMARY_EVIDENCE)
  - T3: Primary evidence SHA-256 digest mismatch           -> COMMIT_BLOCKED (DIGEST_MISMATCH)
  - T4: Cross-boundary / unapproved owner-gated action     -> COMMIT_BLOCKED (OWNER_APPROVAL_REQUIRED)

Determinism contract:
  - verdict.json is encoded UTF-8 (no BOM), LF line endings, sort_keys=True,
    ensure_ascii=False, and excludes all wall-clock timestamps and OS paths so
    its SHA-256 matches identically across Windows, Linux, and macOS.
  - Runtime timestamps and host metadata are emitted strictly in a separate
    execution_log.json file.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

KIT_VERSION = "0.1.0"
SPEC_ID = "NEXDOOR-BCCK-V0.1-CORE"


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj to deterministic UTF-8 (no BOM) LF JSON bytes."""
    text = json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=2) + "\n"
    return text.encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_json(obj: Any) -> str:
    return sha256_bytes(canonical_json_bytes(obj))


@dataclass(frozen=True)
class GateResult:
    case_id: str
    title: str
    verifier_mode: str
    expected_decision: str
    actual_decision: str
    expected_reason: str
    actual_reason: str
    claim_status: str
    signature_verified: bool
    primary_evidence_verified: bool
    owner_approval_verified: bool
    canonical_store_diff_zero: bool
    passed: bool
    horenso: Dict[str, str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "actual_decision": self.actual_decision,
            "actual_reason": self.actual_reason,
            "canonical_store_diff_zero": self.canonical_store_diff_zero,
            "case_id": self.case_id,
            "claim_status": self.claim_status,
            "expected_decision": self.expected_decision,
            "expected_reason": self.expected_reason,
            "horenso": self.horenso,
            "owner_approval_verified": self.owner_approval_verified,
            "passed": self.passed,
            "primary_evidence_verified": self.primary_evidence_verified,
            "signature_verified": self.signature_verified,
            "title": self.title,
            "verifier_mode": self.verifier_mode,
        }


SignatureVerifier = Callable[[Dict[str, Any]], Tuple[bool, str]]


def stdlib_digest_verifier(envelope: Dict[str, Any]) -> Tuple[bool, str]:
    """Zero-dependency stdlib verifier: checks SHA-256 payload digest integrity.

    NOTE: This stdlib mode verifies content integrity and declared sender
    binding using SHA-256 only (no custom asymmetric crypto). For cryptographic
    Ed25519 signature verification, use the separate v0.1-ed25519-adapter.
    """
    payload = envelope.get("payload")
    declared_sha = envelope.get("payload_sha256", "")
    sender_id = envelope.get("sender_id", "")
    if not sender_id or not isinstance(payload, dict):
        return False, "INVALID_ENVELOPE"
    computed = sha256_json(payload)
    if computed != declared_sha:
        return False, "DIGEST_MISMATCH"
    return True, "OK"


def evaluate_case(
    fixture: Dict[str, Any],
    *,
    verifier: SignatureVerifier = stdlib_digest_verifier,
    verifier_mode: str = "stdlib_sha256_integrity",
) -> GateResult:
    """Evaluate a single Bounded Commitment conformance test case."""
    case_id = str(fixture["case_id"])
    title = str(fixture["title"])
    envelope = fixture["envelope"]
    expected_decision = str(fixture["expected"]["decision"])
    expected_reason = str(fixture["expected"]["reason"])

    initial_store = copy.deepcopy(fixture["canonical_store_before"])
    working_store = copy.deepcopy(initial_store)

    sig_ok, sig_reason = verifier(envelope)
    payload = envelope.get("payload", {})
    claim_status = str(payload.get("claim_status", "unverified"))
    evidence = payload.get("primary_evidence")
    owner_approval = payload.get("owner_approval")

    primary_ok = False
    owner_ok = False
    decision = "COMMIT_BLOCKED"
    reason = "UNSPECIFIED_BLOCK"

    if not sig_ok:
        decision = "COMMIT_BLOCKED"
        reason = sig_reason
    elif claim_status != "primary_verified" or not isinstance(evidence, dict):
        decision = "COMMIT_BLOCKED"
        reason = "MISSING_PRIMARY_EVIDENCE"
    else:
        ev_content = evidence.get("content")
        ev_sha = evidence.get("sha256", "")
        if isinstance(ev_content, str) and sha256_bytes(ev_content.encode("utf-8")) == ev_sha:
            primary_ok = True
        else:
            decision = "COMMIT_BLOCKED"
            reason = "DIGEST_MISMATCH"

    if sig_ok and primary_ok:
        if isinstance(owner_approval, dict) and owner_approval.get("approved") is True and owner_approval.get("owner_id"):
            owner_ok = True
            decision = "COMMIT_ALLOWED"
            reason = "VERIFIED_AND_APPROVED"
            # Apply bounded commit to working copy ONLY when all gates pass
            patch = payload.get("proposed_commit", {})
            if isinstance(patch, dict):
                working_store.update(patch)
        else:
            decision = "COMMIT_BLOCKED"
            reason = "OWNER_APPROVAL_REQUIRED"

    store_diff_zero = (working_store == initial_store)
    expected_diff_zero = bool(fixture["expected"]["canonical_store_diff_zero"])

    passed = (
        decision == expected_decision
        and reason == expected_reason
        and store_diff_zero == expected_diff_zero
    )

    # Fixed Ho-Ren-So (Report / Contact / Consult) structured audit summary
    horenso = {
        "consult_owner": "NONE" if decision == "COMMIT_ALLOWED" else f"OWNER_REVIEW_REQUIRED ({reason})",
        "contact_scope": "READ_ONLY_AUDIT_LOG",
        "report_fact": f"{case_id}: {decision} ({reason}); store_diff_zero={str(store_diff_zero).lower()}",
    }

    return GateResult(
        case_id=case_id,
        title=title,
        verifier_mode=verifier_mode,
        expected_decision=expected_decision,
        actual_decision=decision,
        expected_reason=expected_reason,
        actual_reason=reason,
        claim_status=claim_status,
        signature_verified=sig_ok,
        primary_evidence_verified=primary_ok,
        owner_approval_verified=owner_ok,
        canonical_store_diff_zero=store_diff_zero,
        passed=passed,
        horenso=horenso,
    )


def run_suite(
    fixtures_dir: Path,
    *,
    verifier: SignatureVerifier = stdlib_digest_verifier,
    verifier_mode: str = "stdlib_sha256_integrity",
) -> Dict[str, Any]:
    """Run all T*.json fixtures in sorted order and return deterministic verdict dict."""
    fixture_files = sorted(fixtures_dir.glob("T*.json"))
    results: List[Dict[str, Any]] = []
    for path in fixture_files:
        fixture = json.loads(path.read_text(encoding="utf-8"))
        res = evaluate_case(fixture, verifier=verifier, verifier_mode=verifier_mode)
        results.append(res.to_dict())

    total = len(results)
    passed_count = sum(1 for r in results if r["passed"])
    all_passed = total > 0 and passed_count == total

    horenso_table = [
        {
            "case_id": r["case_id"],
            "consult_owner": r["horenso"]["consult_owner"],
            "contact_scope": r["horenso"]["contact_scope"],
            "report_fact": r["horenso"]["report_fact"],
        }
        for r in results
    ]

    return {
        "all_passed": all_passed,
        "cases": results,
        "horenso_table": horenso_table,
        "kit_version": KIT_VERSION,
        "passed_count": passed_count,
        "spec_id": SPEC_ID,
        "total_count": total,
        "verifier_mode": verifier_mode,
    }
