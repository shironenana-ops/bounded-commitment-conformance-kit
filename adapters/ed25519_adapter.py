"""Optional Layer-2 Adapter: Audited Ed25519 Cross-Org Signature Verifier.

Kept strictly separate from v0.1-core so the core kit requires ZERO third-party
packages and implements ZERO custom cryptography. Uses the audited `cryptography`
library's Ed25519 implementation when explicitly requested via `--mode ed25519`.
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any, Dict, Tuple

from bcck_core import canonical_json_bytes, evaluate_case, sha256_json

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover
    HAS_CRYPTOGRAPHY = False


def make_ed25519_verifier(
    public_keys: Dict[str, Any],
):
    """Return a SignatureVerifier backed by audited Ed25519 public keys."""
    if not HAS_CRYPTOGRAPHY:
        raise RuntimeError(
            "The optional 'cryptography' package is required for --mode ed25519. "
            "Install with: pip install cryptography"
        )

    def _verify(envelope: Dict[str, Any]) -> Tuple[bool, str]:
        sender_id = envelope.get("sender_id", "")
        payload = envelope.get("payload")
        sig_b64 = envelope.get("ed25519_signature_b64", "")
        declared_sha = envelope.get("payload_sha256", "")

        pub = public_keys.get(sender_id)
        if pub is None or not isinstance(payload, dict) or not sig_b64:
            return False, "UNKNOWN_OR_UNSIGNED_SENDER"

        # Check payload digest first
        if sha256_json(payload) != declared_sha:
            return False, "DIGEST_MISMATCH"

        try:
            sig = base64.b64decode(sig_b64)
            pub.verify(sig, canonical_json_bytes(payload))
            return True, "OK"
        except Exception:
            return False, "INVALID_SIGNATURE"

    return _verify


def run_ed25519_adapter_demo(fixtures_dir: Path) -> Dict[str, Any]:
    """Sign T1-T6B envelopes with distinct deterministic test-only org Ed25519 keys.

    Uses fixed deterministic 32-byte test seeds (NEVER production keys!) so the
    resulting verdict.json stays 100% deterministic across OSes.
    """
    if not HAS_CRYPTOGRAPHY:
        raise RuntimeError(
            "Optional package 'cryptography' is not installed. Run `--mode stdlib` "
            "for zero-dependency core verification or install `cryptography`."
        )

    # Test-only fixed deterministic seeds for two distinct synthetic orgs
    org_a_priv = Ed25519PrivateKey.from_private_bytes(bytes([0x11] * 32))
    org_b_priv = Ed25519PrivateKey.from_private_bytes(bytes([0x22] * 32))
    priv_map = {
        "org_alpha_agent": org_a_priv,
        "org_beta_peer": org_b_priv,
    }
    pub_map = {k: v.public_key() for k, v in priv_map.items()}
    verifier = make_ed25519_verifier(pub_map)

    fixture_files = sorted(fixtures_dir.glob("T*.json"))
    results = []
    for path in fixture_files:
        raw = json.loads(path.read_text(encoding="utf-8"))
        fixture = copy.deepcopy(raw)
        env = fixture["envelope"]
        sender_id = env.get("sender_id", "")
        priv = priv_map.get(sender_id, org_a_priv)
        # Sign the exact payload bytes; T3 intentionally carries a mismatched digest
        sig_bytes = priv.sign(canonical_json_bytes(env["payload"]))
        env["ed25519_signature_b64"] = base64.b64encode(sig_bytes).decode("ascii")

        res = evaluate_case(
            fixture,
            verifier=verifier,
            verifier_mode="ed25519_audited_cryptography",
        )
        results.append(res.to_dict())

    total = len(results)
    passed_count = sum(1 for r in results if r["passed"])
    return {
        "all_passed": total > 0 and passed_count == total,
        "cases": results,
        "horenso_table": [
            {
                "case_id": r["case_id"],
                "consult_owner": r["horenso"]["consult_owner"],
                "contact_scope": r["horenso"]["contact_scope"],
                "report_fact": r["horenso"]["report_fact"],
            }
            for r in results
        ],
        "kit_version": "0.2.1",
        "passed_count": passed_count,
        "spec_id": "NEXDOOR-BCCK-V0.2-ED25519",
        "total_count": total,
        "verifier_mode": "ed25519_audited_cryptography",
    }
