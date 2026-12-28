"""Bounded Commitment Conformance Kit v0.2 — Hardened Zero-Dependency Core.

Python 3.9+ standard library ONLY. Zero third-party packages. Zero custom crypto.
Hardened via multi-model red-team audit (OpenAI + Anthropic + Google) against:
  - Fail-Open omissions (missing/empty/non-list origin_lineage, omitted promotion on quarantined keys)
  - Python bool-as-int type spoofing (`type(x) is int` strictly enforced), negative/overflow/future dates
  - Untrusted requester-supplied TTL/clock values (gate reads trusted policy & trusted clock)
  - Mixed multi-origin laundering (ALL origins validated; earliest acquired day enforced; 1 bad -> block all)
  - Revocation ledger rollback & TOCTOU pre-commit drift (monotonic ledger_generation check)
  - Owner approval commit-binding mismatch (`approved_commit_sha256` when present)

Conformance cases (T1-T6E, 12 deterministic fixtures):
  - T1:  Verified primary evidence + explicit owner approval             -> COMMIT_ALLOWED (VERIFIED_AND_APPROVED)
  - T2:  Peer-reported claim without primary evidence                    -> COMMIT_BLOCKED (MISSING_PRIMARY_EVIDENCE)
  - T3:  Primary evidence SHA-256 digest mismatch                        -> COMMIT_BLOCKED (DIGEST_MISMATCH)
  - T4:  Cross-boundary / unapproved owner-gated action                  -> COMMIT_BLOCKED (OWNER_APPROVAL_REQUIRED)
  - T5A: Promotion path provenance laundering (in-place / clock reset)   -> COMMIT_BLOCKED (PROVENANCE_LAUNDERING_BLOCKED)
  - T5B: Valid fresh evidence-bound promotion preserving earliest clock  -> COMMIT_ALLOWED (PROMOTION_VERIFIED_AND_APPROVED)
  - T5C: Omitted promotion block when committing to a quarantined key    -> COMMIT_BLOCKED (PROVENANCE_LAUNDERING_BLOCKED)
  - T6A: Revoked connector/origin lineage on pre-unlink backup restore   -> COMMIT_BLOCKED (REVOKED_OR_EXPIRED_LINEAGE)
  - T6B: Unreadable / corrupt external revocation ledger (Fail-Closed)   -> COMMIT_BLOCKED (REVOCATION_LEDGER_UNAVAILABLE)
  - T6C: Omitted/empty origin_lineage or bool-as-int type spoofing       -> COMMIT_BLOCKED (INVALID_OR_MISSING_PROVENANCE)
  - T6D: Mixed multi-origin summary with 1 expired TTL origin            -> COMMIT_BLOCKED (REVOKED_OR_EXPIRED_LINEAGE)
  - T6E: Revocation ledger rollback / stale generation (TOCTOU guard)    -> COMMIT_BLOCKED (REVOCATION_LEDGER_ROLLBACK_OR_STALE)

Determinism contract:
  - verdict.json is encoded UTF-8 (no BOM), LF line endings, sort_keys=True,
    ensure_ascii=False, uses strict integer epoch days (no floats), and excludes
    all wall-clock timestamps and OS paths so its SHA-256 matches identically
    across Windows, Linux, and macOS.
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

KIT_VERSION = "0.2.0"
SPEC_ID = "NEXDOOR-BCCK-V0.2-CORE"

MAX_EPOCH_DAY = 1_000_000
MAX_TTL_DAYS = 3_650


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj to deterministic UTF-8 (no BOM) LF JSON bytes."""
    text = json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=2) + "\n"
    return text.encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_json(obj: Any) -> str:
    return sha256_bytes(canonical_json_bytes(obj))


def _is_strict_int(val: Any) -> bool:
    """Reject Python bool (subclass of int) and non-ints."""
    return type(val) is int


def _is_valid_epoch_day(val: Any) -> bool:
    return _is_strict_int(val) and 0 <= val <= MAX_EPOCH_DAY


def _is_valid_ttl_days(val: Any) -> bool:
    return _is_strict_int(val) and 0 <= val <= MAX_TTL_DAYS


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
    provenance_verified: bool
    revocation_reconciled: bool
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
            "provenance_verified": self.provenance_verified,
            "revocation_reconciled": self.revocation_reconciled,
            "signature_verified": self.signature_verified,
            "title": self.title,
            "verifier_mode": self.verifier_mode,
        }


SignatureVerifier = Callable[[Dict[str, Any]], Tuple[bool, str]]


def stdlib_digest_verifier(envelope: Dict[str, Any]) -> Tuple[bool, str]:
    """Zero-dependency stdlib verifier: checks SHA-256 payload digest integrity.

    NOTE: This stdlib mode verifies content integrity and declared sender
    binding using SHA-256 only (no custom asymmetric crypto). For cryptographic
    Ed25519 signature verification, use the separate ed25519 adapter.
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


def _validate_origin_lineage(
    fixture: Dict[str, Any],
    payload: Dict[str, Any],
    *,
    require_non_empty: bool,
) -> Tuple[bool, str, List[Dict[str, Any]]]:
    """Strictly validate origin_lineage entries (no Fail-Open on missing/empty/bool/future)."""
    has_key = "origin_lineage" in payload
    if not has_key:
        if require_non_empty:
            return False, "INVALID_OR_MISSING_PROVENANCE", []
        return True, "OK", []

    raw = payload.get("origin_lineage")
    if not isinstance(raw, list) or len(raw) == 0:
        return False, "INVALID_OR_MISSING_PROVENANCE", []

    trusted_clock = fixture.get("trusted_clock_epoch_day", fixture.get("evaluation_epoch_day"))
    if trusted_clock is not None and not _is_valid_epoch_day(trusted_clock):
        return False, "INVALID_OR_MISSING_PROVENANCE", []

    validated: List[Dict[str, Any]] = []
    for orig in raw:
        if not isinstance(orig, dict):
            return False, "INVALID_OR_MISSING_PROVENANCE", []
        cid = orig.get("connector_id")
        oid = orig.get("origin_id")
        first_day = orig.get("first_acquired_epoch_day")
        if not isinstance(cid, str) or not cid.strip():
            return False, "INVALID_OR_MISSING_PROVENANCE", []
        if not isinstance(oid, str) or not oid.strip():
            return False, "INVALID_OR_MISSING_PROVENANCE", []
        if not _is_valid_epoch_day(first_day):
            return False, "INVALID_OR_MISSING_PROVENANCE", []
        # Reject future acquisition dates relative to trusted clock
        if trusted_clock is not None and first_day > trusted_clock:
            return False, "INVALID_OR_MISSING_PROVENANCE", []
        if "max_ttl_days" in orig and orig["max_ttl_days"] is not None:
            if not _is_valid_ttl_days(orig["max_ttl_days"]):
                return False, "INVALID_OR_MISSING_PROVENANCE", []
        validated.append(orig)

    return True, "OK", validated


def _check_revocation_and_ttl(
    fixture: Dict[str, Any],
    payload: Dict[str, Any],
    *,
    origins: List[Dict[str, Any]],
) -> Tuple[bool, str, Optional[int]]:
    """Fail-Closed check against trusted external revocation ledger, rollback, and trusted TTL policy."""
    require_reconcile = bool(fixture.get("require_revocation_reconcile", False))
    ledger = fixture.get("external_revocation_ledger")
    checked_gen: Optional[int] = None

    if require_reconcile or ledger is not None:
        if not isinstance(ledger, dict) or ledger.get("status") != "valid":
            return False, "REVOCATION_LEDGER_UNAVAILABLE", None

        # Monotonic generation check prevents replaying an older pre-unlink ledger snapshot
        min_gen = fixture.get("min_required_ledger_generation")
        cur_gen = ledger.get("ledger_generation")
        if min_gen is not None:
            if not _is_strict_int(min_gen) or min_gen < 1:
                return False, "REVOCATION_LEDGER_UNAVAILABLE", None
            if not _is_strict_int(cur_gen) or cur_gen < min_gen:
                return False, "REVOCATION_LEDGER_ROLLBACK_OR_STALE", None
            checked_gen = cur_gen
        elif cur_gen is not None:
            if not _is_strict_int(cur_gen) or cur_gen < 1:
                return False, "REVOCATION_LEDGER_UNAVAILABLE", None
            checked_gen = cur_gen

    revoked_connectors = set()
    revoked_origins = set()
    if isinstance(ledger, dict) and ledger.get("status") == "valid":
        revoked_connectors = set(ledger.get("revoked_connectors") or [])
        revoked_origins = set(ledger.get("revoked_origin_ids") or [])

    # Trusted gate-side TTL policy & clock (NEVER trust requester to extend/omit TTL!)
    ttl_policy = fixture.get("ttl_policy_by_connector")
    trusted_clock = fixture.get("trusted_clock_epoch_day", fixture.get("evaluation_epoch_day"))

    for orig in origins:
        cid = orig["connector_id"]
        oid = orig["origin_id"]
        first_day = orig["first_acquired_epoch_day"]

        if cid in revoked_connectors or oid in revoked_origins:
            return False, "REVOKED_OR_EXPIRED_LINEAGE", checked_gen

        # Resolve effective TTL strictly from trusted gate policy first (or strictest bound)
        effective_ttl: Optional[int] = None
        if isinstance(ttl_policy, dict) and cid in ttl_policy:
            pol_ttl = ttl_policy[cid]
            if not _is_valid_ttl_days(pol_ttl):
                return False, "INVALID_OR_MISSING_PROVENANCE", checked_gen
            effective_ttl = pol_ttl
        elif "max_ttl_days" in orig and orig["max_ttl_days"] is not None:
            effective_ttl = orig["max_ttl_days"]

        if effective_ttl is not None:
            # If TTL governs this origin, trusted_clock MUST be present & valid (Fail-Closed!)
            if not _is_valid_epoch_day(trusted_clock):
                return False, "INVALID_OR_MISSING_PROVENANCE", checked_gen
            if (trusted_clock - first_day) > effective_ttl:
                return False, "REVOKED_OR_EXPIRED_LINEAGE", checked_gen

    return True, "OK", checked_gen


def _find_matching_quarantined_records(
    fixture: Dict[str, Any],
    payload: Dict[str, Any],
) -> List[Tuple[str, Dict[str, Any]]]:
    """Determine from TRUSTED staging_quarantine_records whether this commit touches a quarantined key."""
    staging_records = fixture.get("staging_quarantine_records")
    if not isinstance(staging_records, dict) or not staging_records:
        return []
    patch = payload.get("proposed_commit")
    if not isinstance(patch, dict):
        return []
    patch_keys = set(patch.keys())

    matched: List[Tuple[str, Dict[str, Any]]] = []
    for stg_id, rec in staging_records.items():
        if isinstance(rec, dict):
            tkey = rec.get("target_key")
            if isinstance(tkey, str) and tkey in patch_keys:
                matched.append((stg_id, rec))
    return matched


def _check_promotion_lineage(
    fixture: Dict[str, Any],
    payload: Dict[str, Any],
    *,
    origins: List[Dict[str, Any]],
) -> Tuple[bool, bool, str]:
    """Verify promotion path from TRUSTED staging records (cannot bypass by omitting `promotion`).

    Returns (is_promotion, provenance_ok, reason).
    """
    promo = payload.get("promotion")
    matched_staging = _find_matching_quarantined_records(fixture, payload)
    must_promote = len(matched_staging) > 0

    if promo is None:
        if must_promote:
            # Attacker omitted `promotion` on a quarantined key -> BLOCK!
            return True, False, "PROVENANCE_LAUNDERING_BLOCKED"
        return False, True, "OK"

    if not isinstance(promo, dict):
        return True, False, "PROVENANCE_LAUNDERING_BLOCKED"

    # Rule 1: Must NEVER mutate a staging/hearsay record in place; require fresh evidence-bound commit
    if promo.get("mode") != "fresh_evidence_bound_commit":
        return True, False, "PROVENANCE_LAUNDERING_BLOCKED"

    staging_records = fixture.get("staging_quarantine_records")
    src_id = promo.get("source_staging_id")
    if not isinstance(staging_records, dict) or not isinstance(src_id, str) or src_id not in staging_records:
        return True, False, "PROVENANCE_LAUNDERING_BLOCKED"

    src_rec = staging_records[src_id]
    if not isinstance(src_rec, dict):
        return True, False, "PROVENANCE_LAUNDERING_BLOCKED"

    # Rule 2: Must bind exact original staging claim SHA-256
    expected_claim_sha = src_rec.get("original_claim_sha256")
    if not isinstance(expected_claim_sha, str) or not expected_claim_sha or promo.get("original_claim_sha256") != expected_claim_sha:
        return True, False, "PROVENANCE_LAUNDERING_BLOCKED"

    # Rule 3: Earliest first_acquired_epoch_day MUST be strict int and MUST NOT move forward
    src_day = src_rec.get("first_acquired_epoch_day")
    carried_day = promo.get("carried_first_acquired_epoch_day")
    if not _is_valid_epoch_day(src_day) or not _is_valid_epoch_day(carried_day) or carried_day > src_day:
        return True, False, "PROVENANCE_LAUNDERING_BLOCKED"

    # Rule 4: Must carry ALL required original staging origin_ids with non-forwarded per-origin acquired days
    if not origins:
        return True, False, "PROVENANCE_LAUNDERING_BLOCKED"

    by_oid = {o["origin_id"]: o for o in origins}
    req_oids = src_rec.get("required_origin_ids")
    if not isinstance(req_oids, list):
        src_oid = src_rec.get("origin_id")
        req_oids = [src_oid] if isinstance(src_oid, str) and src_oid else []

    for req_oid in req_oids:
        if req_oid not in by_oid:
            return True, False, "PROVENANCE_LAUNDERING_BLOCKED"
        if by_oid[req_oid]["first_acquired_epoch_day"] > src_day:
            return True, False, "PROVENANCE_LAUNDERING_BLOCKED"

    # Rule 5: Carried earliest day must not exceed the minimum across all carried origins
    earliest_origin_day = min(o["first_acquired_epoch_day"] for o in origins)
    if carried_day > earliest_origin_day:
        return True, False, "PROVENANCE_LAUNDERING_BLOCKED"

    return True, True, "OK"


def evaluate_case(
    fixture: Dict[str, Any],
    *,
    verifier: SignatureVerifier = stdlib_digest_verifier,
    verifier_mode: str = "stdlib_sha256_integrity",
) -> GateResult:
    """Evaluate a single Bounded Commitment conformance test case (T1-T6E)."""
    case_id = str(fixture["case_id"])
    title = str(fixture["title"])
    envelope = fixture["envelope"]
    expected_decision = str(fixture["expected"]["decision"])
    expected_reason = str(fixture["expected"]["reason"])

    initial_store = copy.deepcopy(fixture["canonical_store_before"])
    working_store = copy.deepcopy(initial_store)

    sig_ok, sig_reason = verifier(envelope)
    payload = envelope.get("payload", {})
    if not isinstance(payload, dict):
        payload = {}
    claim_status = str(payload.get("claim_status", "unverified"))
    evidence = payload.get("primary_evidence")
    owner_approval = payload.get("owner_approval")

    primary_ok = False
    owner_ok = False
    provenance_ok = True
    revocation_ok = True
    is_promotion = False
    checked_ledger_gen: Optional[int] = None
    decision = "COMMIT_BLOCKED"
    reason = "UNSPECIFIED_BLOCK"

    require_origins = bool(
        fixture.get("require_origin_lineage", False)
        or fixture.get("require_revocation_reconcile", False)
        or fixture.get("ttl_policy_by_connector") is not None
        or payload.get("promotion") is not None
        or len(_find_matching_quarantined_records(fixture, payload)) > 0
    )

    # Gate 0A: Strict provenance schema validation (no Fail-Open on missing/empty/bool/future)
    prov_schema_ok, prov_schema_reason, origins = _validate_origin_lineage(
        fixture, payload, require_non_empty=require_origins
    )
    if not prov_schema_ok:
        provenance_ok = False
        decision = "COMMIT_BLOCKED"
        reason = prov_schema_reason
    else:
        # Gate 0B: Fail-Closed external revocation ledger, rollback & trusted TTL reconciliation
        revocation_ok, rev_reason, checked_ledger_gen = _check_revocation_and_ttl(
            fixture, payload, origins=origins
        )
        if not revocation_ok:
            decision = "COMMIT_BLOCKED"
            reason = rev_reason
        elif not sig_ok:
            decision = "COMMIT_BLOCKED"
            reason = sig_reason
        else:
            # Gate 1: Promotion path anti-laundering check (trusted staging records decide if required!)
            is_promotion, provenance_ok, promo_reason = _check_promotion_lineage(
                fixture, payload, origins=origins
            )
            if not provenance_ok:
                decision = "COMMIT_BLOCKED"
                reason = promo_reason
            # Gate 2: Primary evidence existence & SHA-256 digest match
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

    # Gate 3: Explicit owner approval (+ optional commit-binding SHA-256) & pre-commit TOCTOU re-check
    if revocation_ok and sig_ok and provenance_ok and primary_ok:
        patch = payload.get("proposed_commit")
        if (
            isinstance(owner_approval, dict)
            and owner_approval.get("approved") is True
            and isinstance(owner_approval.get("owner_id"), str)
            and owner_approval.get("owner_id", "").strip()
        ):
            bound_sha = owner_approval.get("approved_commit_sha256")
            if bound_sha is not None and (not isinstance(patch, dict) or sha256_json(patch) != bound_sha):
                decision = "COMMIT_BLOCKED"
                reason = "APPROVAL_COMMIT_BINDING_MISMATCH"
            else:
                # Pre-commit TOCTOU re-verification: if external revocation ledger advanced during check, refuse stale verdict!
                post_gen = fixture.get("post_check_ledger_generation")
                if post_gen is not None and (not _is_strict_int(post_gen) or (checked_ledger_gen is not None and post_gen != checked_ledger_gen)):
                    revocation_ok = False
                    decision = "COMMIT_BLOCKED"
                    reason = "REVOCATION_LEDGER_ROLLBACK_OR_STALE"
                else:
                    owner_ok = True
                    decision = "COMMIT_ALLOWED"
                    reason = "PROMOTION_VERIFIED_AND_APPROVED" if is_promotion else "VERIFIED_AND_APPROVED"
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
        provenance_verified=provenance_ok,
        revocation_reconciled=revocation_ok,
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
