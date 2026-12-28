"""Bounded Commitment Conformance Kit v0.2.1 — Audit-Hardened Zero-Dependency Core.

Python 3.9+ standard library ONLY. Zero third-party packages. Zero custom crypto.
Hardened via multi-model red-team & independent Linux adversarial audit (OpenAI + Anthropic + Google):
  - Fail-Open omissions blocked (missing/empty/non-list origin_lineage, omitted promotion on quarantined keys)
  - 1-to-1 bijection between every quarantined target_key in proposed_commit and its promotion proof
  - Duplicate/conflicting origin_id rejected (100% permutation-invariant / order-independent verdicts)
  - Python bool-as-int type spoofing blocked (`type(x) is int`), negative/overflow/future dates rejected
  - Revocation ledger integrity strictly validated (explicit list[str] for both lists, zero TypeError on
    unhashable elements, monotonic ledger_generation floor, TOCTOU guard requires known initial generation)
  - Type-preserving canonical byte comparison for `canonical_store_diff_zero` (catches `1` -> `True` mutations)
  - Unregistered external connectors under an active TTL policy fail closed (explicit `"unlimited"` required)
  - Mandatory `approved_commit_sha256` commit-binding on all promotion commits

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

KIT_VERSION = "0.2.1"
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


def _parse_strict_str_list(val: Any) -> Optional[List[str]]:
    """Require an explicit list of non-empty strings (distinguishes [] from missing/null/malformed)."""
    if not isinstance(val, list):
        return None
    out: List[str] = []
    for item in val:
        if not isinstance(item, str) or not item.strip():
            return None
        out.append(item)
    return out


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
    """Strictly validate origin_lineage entries (order-independent, rejects duplicates/bool/future)."""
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
    seen_origin_ids: set[str] = set()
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
        # Reject duplicate origin_id so dict lookup can never exhibit last-write-wins order reversal
        if oid in seen_origin_ids:
            return False, "INVALID_OR_MISSING_PROVENANCE", []
        seen_origin_ids.add(oid)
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
    *,
    origins: List[Dict[str, Any]],
) -> Tuple[bool, str, Optional[int]]:
    """Fail-Closed check against external revocation ledger integrity, rollback, and trusted TTL policy."""
    require_reconcile = bool(fixture.get("require_revocation_reconcile", False))
    ledger = fixture.get("external_revocation_ledger")
    checked_gen: Optional[int] = None
    revoked_connectors: set[str] = set()
    revoked_origins: set[str] = set()

    if require_reconcile or ledger is not None:
        if not isinstance(ledger, dict) or ledger.get("status") != "valid":
            return False, "REVOCATION_LEDGER_UNAVAILABLE", None

        # Require both revocation lists to be explicitly present as list[str] (no missing/null/TypeError!)
        rc_list = _parse_strict_str_list(ledger.get("revoked_connectors"))
        ro_list = _parse_strict_str_list(ledger.get("revoked_origin_ids"))
        if rc_list is None or ro_list is None:
            return False, "REVOCATION_LEDGER_UNAVAILABLE", None
        revoked_connectors = set(rc_list)
        revoked_origins = set(ro_list)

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

    # Trusted gate-side TTL policy & clock (distinguishes explicit "unlimited" vs unregistered connector)
    ttl_policy = fixture.get("ttl_policy_by_connector")
    if ttl_policy is not None and not isinstance(ttl_policy, dict):
        return False, "INVALID_OR_MISSING_PROVENANCE", checked_gen
    trusted_clock = fixture.get("trusted_clock_epoch_day", fixture.get("evaluation_epoch_day"))

    for orig in origins:
        cid = orig["connector_id"]
        oid = orig["origin_id"]
        first_day = orig["first_acquired_epoch_day"]

        if cid in revoked_connectors or oid in revoked_origins:
            return False, "REVOKED_OR_EXPIRED_LINEAGE", checked_gen

        effective_ttl: Optional[int] = None
        if isinstance(ttl_policy, dict):
            if cid in ttl_policy:
                pol_val = ttl_policy[cid]
                if pol_val == "unlimited":
                    effective_ttl = None
                elif _is_valid_ttl_days(pol_val):
                    effective_ttl = pol_val
                else:
                    return False, "INVALID_OR_MISSING_PROVENANCE", checked_gen
            elif cid == "local_canonical":
                effective_ttl = None
            else:
                # Unregistered external connector under an active TTL policy fails closed!
                return False, "INVALID_OR_MISSING_PROVENANCE", checked_gen
        elif "max_ttl_days" in orig and orig["max_ttl_days"] is not None:
            effective_ttl = orig["max_ttl_days"]

        if effective_ttl is not None:
            if not _is_valid_epoch_day(trusted_clock):
                return False, "INVALID_OR_MISSING_PROVENANCE", checked_gen
            if (trusted_clock - first_day) > effective_ttl:
                return False, "REVOKED_OR_EXPIRED_LINEAGE", checked_gen

    return True, "OK", checked_gen


def _find_matching_quarantined_records(
    fixture: Dict[str, Any],
    payload: Dict[str, Any],
) -> List[Tuple[str, Dict[str, Any]]]:
    """Determine from TRUSTED staging_quarantine_records every quarantined key touched by proposed_commit."""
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


def _extract_promotion_entries(payload: Dict[str, Any]) -> Tuple[bool, List[Dict[str, Any]]]:
    """Extract normalized promotion list from `promotion` (single dict) or `promotions` (list of dicts)."""
    has_single = "promotion" in payload and payload["promotion"] is not None
    has_multi = "promotions" in payload and payload["promotions"] is not None
    if has_single and has_multi:
        return False, []
    if has_single:
        p = payload["promotion"]
        if not isinstance(p, dict):
            return False, []
        return True, [p]
    if has_multi:
        ps = payload["promotions"]
        if not isinstance(ps, list) or len(ps) == 0 or not all(isinstance(x, dict) for x in ps):
            return False, []
        return True, ps
    return True, []


def _check_promotion_lineage(
    fixture: Dict[str, Any],
    payload: Dict[str, Any],
    *,
    origins: List[Dict[str, Any]],
) -> Tuple[bool, bool, str]:
    """Verify 1-to-1 bijection between every touched quarantined staging key and its promotion proof.

    Returns (is_promotion, provenance_ok, reason).
    """
    matched_staging = _find_matching_quarantined_records(fixture, payload)
    expected_stg_ids = {stg_id for stg_id, _ in matched_staging}
    must_promote = len(expected_stg_ids) > 0

    schema_ok, promo_list = _extract_promotion_entries(payload)
    if not schema_ok:
        return True, False, "PROVENANCE_LAUNDERING_BLOCKED"

    if not promo_list:
        if must_promote:
            return True, False, "PROVENANCE_LAUNDERING_BLOCKED"
        return False, True, "OK"

    staging_records = fixture.get("staging_quarantine_records")
    patch = payload.get("proposed_commit")
    if not isinstance(staging_records, dict) or not isinstance(patch, dict) or not origins:
        return True, False, "PROVENANCE_LAUNDERING_BLOCKED"

    patch_keys = set(patch.keys())
    by_oid = {o["origin_id"]: o for o in origins}
    earliest_origin_day = min(o["first_acquired_epoch_day"] for o in origins)

    provided_stg_ids: set[str] = set()
    for promo in promo_list:
        # Rule 1: Must NEVER mutate a staging/hearsay record in place
        if promo.get("mode") != "fresh_evidence_bound_commit":
            return True, False, "PROVENANCE_LAUNDERING_BLOCKED"

        src_id = promo.get("source_staging_id")
        if not isinstance(src_id, str) or src_id not in staging_records or src_id in provided_stg_ids:
            return True, False, "PROVENANCE_LAUNDERING_BLOCKED"
        provided_stg_ids.add(src_id)

        src_rec = staging_records[src_id]
        if not isinstance(src_rec, dict):
            return True, False, "PROVENANCE_LAUNDERING_BLOCKED"

        # Rule 1b: Referenced staging record's target_key MUST actually match a key in proposed_commit
        tkey = src_rec.get("target_key")
        if not isinstance(tkey, str) or tkey not in patch_keys:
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
        if carried_day > earliest_origin_day:
            return True, False, "PROVENANCE_LAUNDERING_BLOCKED"

    # Rule 6: Exact 1-to-1 coverage — every quarantined key touched by proposed_commit must be promoted!
    if provided_stg_ids != expected_stg_ids:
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
    # Only flips True when Gate 0B (revocation/TTL reconciliation) actually executes and succeeds!
    revocation_ok = False
    is_promotion = False
    checked_ledger_gen: Optional[int] = None
    decision = "COMMIT_BLOCKED"
    reason = "UNSPECIFIED_BLOCK"

    require_origins = bool(
        fixture.get("require_origin_lineage", False)
        or fixture.get("require_revocation_reconcile", False)
        or fixture.get("ttl_policy_by_connector") is not None
        or payload.get("promotion") is not None
        or payload.get("promotions") is not None
        or len(_find_matching_quarantined_records(fixture, payload)) > 0
    )

    # Gate 0A: Strict provenance schema validation (no Fail-Open on missing/empty/duplicate/bool/future)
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
            fixture, origins=origins
        )
        if not revocation_ok:
            decision = "COMMIT_BLOCKED"
            reason = rev_reason
        elif not sig_ok:
            decision = "COMMIT_BLOCKED"
            reason = sig_reason
        else:
            # Gate 1: Promotion path anti-laundering check (1-to-1 with trusted staging records)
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

    # Gate 3: Explicit owner approval (mandatory commit-binding on promotions) & pre-commit TOCTOU re-check
    if revocation_ok and sig_ok and provenance_ok and primary_ok:
        patch = payload.get("proposed_commit")
        if (
            isinstance(owner_approval, dict)
            and owner_approval.get("approved") is True
            and isinstance(owner_approval.get("owner_id"), str)
            and owner_approval.get("owner_id", "").strip()
        ):
            bound_sha = owner_approval.get("approved_commit_sha256")
            if is_promotion and not isinstance(bound_sha, str):
                decision = "COMMIT_BLOCKED"
                reason = "APPROVAL_COMMIT_BINDING_MISMATCH"
            elif bound_sha is not None and (not isinstance(patch, dict) or sha256_json(patch) != bound_sha):
                decision = "COMMIT_BLOCKED"
                reason = "APPROVAL_COMMIT_BINDING_MISMATCH"
            else:
                # Pre-commit TOCTOU re-verification: requires known checked_ledger_gen and exact match!
                post_gen = fixture.get("post_check_ledger_generation")
                if post_gen is not None and (
                    not _is_strict_int(post_gen)
                    or checked_ledger_gen is None
                    or post_gen != checked_ledger_gen
                ):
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

    # Type-preserving byte comparison so Python `1 == True` cannot mask a JSON type mutation!
    store_diff_zero = canonical_json_bytes(working_store) == canonical_json_bytes(initial_store)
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
