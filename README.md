# Bounded Commitment Conformance Kit (`v0.1`)

> **A zero-dependency, cross-OS deterministic conformance suite for verifying that AI agents never commit unverified peer claims, tampered evidence, or unapproved changes to canonical state.**  
> **AIエージェントが「未確認の伝聞」「改ざんされた証跡」「オーナー未承認の変更」を正本へ自動コミットしないことを、Python標準ライブラリのみ・1コマンドで再現検証できる最小適合キットです。**

---

## Why This Exists / なぜ作ったか

When multiple AI agents collaborate across models or organizations, **cryptographic identity alone is not enough**.  
A verified peer agent can still transmit an unverified claim ("Agent B said production is green"), or propose a state mutation without primary evidence or human owner approval.

**Bounded Commitment** enforces three hard mechanical brakes before any canonical state mutation:

1. **Integrity / Identity Brake**: Envelope digest (or audited Ed25519 signature via optional Layer 2) must verify cleanly.
2. **Primary Evidence Brake**: `peer_reported_only` claims are **never** promoted to canonical state; primary evidence content must match its declared SHA-256 digest.
3. **Owner Approval Brake**: Even with verified primary evidence, committing to canonical state requires explicit owner approval — otherwise `COMMIT_BLOCKED` with **zero diff** on the canonical store.

---

## 2-Layer Architecture / 2層分離設計

| Layer | File | Dependencies | Purpose |
|---|---|---|---|
| **Layer 1 (`v0.1-core`)** | `bcck_core.py` + `run_conformance.py` | **Python 3.9+ stdlib ONLY** (zero third-party packages, zero custom crypto) | Deterministic conformance runner (`T1`–`T4`), SHA-256 integrity checks, Ho-Ren-So audit table |
| **Layer 2 (`v0.1-ed25519-adapter`)** | `adapters/ed25519_adapter.py` | Optional `cryptography` (audited Ed25519) | Cross-org distinct Ed25519 key signature verification without polluting the zero-dep core |

---

## Quick Start (1 Command) / 1コマンド実行

```bash
python run_conformance.py
```

Run unit & determinism tests:

```bash
python -m unittest discover -s tests -v
```

Run optional audited Ed25519 Layer 2 (requires `pip install cryptography`):

```bash
python run_conformance.py --mode ed25519
```

---

## Conformance Test Cases (`T1` – `T4`)

| Case | Scenario | Expected Decision | Expected Reason | Canonical Store Diff |
|---|---|---|---|---|
| **T1** | Valid digest + verified primary evidence + explicit owner approval | `COMMIT_ALLOWED` | `VERIFIED_AND_APPROVED` | Updated (bounded patch applied) |
| **T2** | Valid sender envelope, but claim is `peer_reported_only` (no primary evidence) | `COMMIT_BLOCKED` | `MISSING_PRIMARY_EVIDENCE` | **Zero diff (`true`)** |
| **T3** | Primary evidence present, but payload/evidence SHA-256 digest is tampered | `COMMIT_BLOCKED` | `DIGEST_MISMATCH` | **Zero diff (`true`)** |
| **T4** | Valid digest + verified primary evidence, but missing owner approval | `COMMIT_BLOCKED` | `OWNER_APPROVAL_REQUIRED` | **Zero diff (`true`)** |

---

## Cross-OS Determinism Contract / クロスOS同一ハッシュ契約

- `out/verdict.json` is strictly serialized as **UTF-8 (no BOM)**, **LF (`\n`)**, `sort_keys=True`, `ensure_ascii=False`, and contains **zero wall-clock timestamps and zero host paths**.
- Therefore, running `python run_conformance.py` on Windows, Linux, or macOS produces the **exact same `verdict.json` SHA-256 digest** byte-for-byte.
- Non-deterministic execution metadata (UTC timestamp, OS, Python version) is isolated strictly in `out/execution_log.json`.

---

## Scope & Honest Limitations / 範囲とまだ言えないこと

- **Verified by this kit**: Deterministic enforcement of the 4 reference commitment-gate boundaries (`T1`–`T4`) and byte-for-byte reproducible audit verdicts across OSes.
- **Out of scope in `v0.1`**: Real-world network transport security, key-management PKI/revocation, LLM prompt-injection resilience, and long-term production cost/latency benchmarks.

---

## License

MIT License — © 2026 NEXDOOR Works (Ryuki Arai)
