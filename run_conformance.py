#!/usr/bin/env python3
"""1-Command Runner for Bounded Commitment Conformance Kit v0.2.

Usage:
    python run_conformance.py
    python run_conformance.py --out out --mode stdlib
    python run_conformance.py --out out --mode ed25519
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

from bcck_core import canonical_json_bytes, run_suite, sha256_bytes, stdlib_digest_verifier


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run Bounded Commitment Conformance Kit v0.2 (T1-T6B)."
    )
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=Path(__file__).resolve().parent / "fixtures",
        help="Path to fixtures directory containing T*.json files.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent / "out",
        help="Output directory for verdict.json and execution_log.json.",
    )
    parser.add_argument(
        "--mode",
        choices=["stdlib", "ed25519"],
        default="stdlib",
        help="Verifier layer: 'stdlib' (zero-dep core) or 'ed25519' (optional cryptography adapter).",
    )
    args = parser.parse_args()

    if args.mode == "ed25519":
        from adapters.ed25519_adapter import run_ed25519_adapter_demo

        verdict = run_ed25519_adapter_demo(args.fixtures)
    else:
        verdict = run_suite(
            args.fixtures,
            verifier=stdlib_digest_verifier,
            verifier_mode="stdlib_sha256_integrity",
        )

    args.out.mkdir(parents=True, exist_ok=True)
    verdict_bytes = canonical_json_bytes(verdict)
    verdict_sha256 = sha256_bytes(verdict_bytes)

    verdict_path = args.out / "verdict.json"
    verdict_path.write_bytes(verdict_bytes)

    # Separate non-deterministic runtime metadata strictly out of verdict.json
    exec_log = {
        "executed_at_utc": datetime.now(timezone.utc).isoformat(),
        "os_platform": platform.system(),
        "python_version": platform.python_version(),
        "verifier_mode": verdict["verifier_mode"],
        "verdict_sha256": verdict_sha256,
        "all_passed": verdict["all_passed"],
        "passed_count": verdict["passed_count"],
        "total_count": verdict["total_count"],
    }
    exec_log_path = args.out / "execution_log.json"
    exec_log_path.write_bytes(canonical_json_bytes(exec_log))

    print(f"SPEC:           {verdict['spec_id']} (v{verdict['kit_version']})")
    print(f"VERIFIER_MODE:  {verdict['verifier_mode']}")
    print(f"PASSED:         {verdict['passed_count']}/{verdict['total_count']} (all_passed={verdict['all_passed']})")
    print(f"VERDICT_SHA256: {verdict_sha256}")
    for row in verdict["horenso_table"]:
        print(f"  - {row['report_fact']} | consult={row['consult_owner']}")

    return 0 if verdict["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
