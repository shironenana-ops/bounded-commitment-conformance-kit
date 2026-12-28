# Bounded Commitment Conformance Kit (`v0.2.1`)

> **One unverified note saved by an AI agent into a customer record can turn into a wrong invoice, an unauthorized discount, or a broken customer promise.**
>
> **Bounded Commitment Conformance Kit (BCCK)** stops AI agents from saving unverified hearsay, tampered evidence, revoked/expired records, or unapproved edits as canonical truth — and proves it with a 1-command, zero-dependency conformance suite producing byte-identical audit verdicts across Linux and Windows.
>
> **AIエージェントが顧客記録や業務データに「未確認の推測・伝聞」を1件でも事実として保存してしまうと、誤請求や顧客との約束違反につながります。**  
> 本キットは、未確認の伝聞・改ざん証跡・昇格時の来歴ロンダリング・失効データの復活・オーナー未承認の変更を正本へ自動コミットさせない機械的ブレーキを、Python標準ライブラリのみ・1コマンドで再現検証できる適合スイートです。

---

## The Business Risk & The Engineering Proof / ビジネス価値と技術証明

- **For Business Owners & Decision Makers**: Before letting AI agents update CRM notes, billing records, or shared team memory, you need a hard stop ensuring an unverified guess never silently becomes "fact" — and revoked external data never creeps back in from an old backup.
- **For Engineers & Auditors**: Below is a deterministic Python 3.9+ stdlib conformance suite (`T1`–`T6E`, 12 fixtures + optional audited Ed25519 adapter) verifying every write/promotion/revocation gate with **zero canonical diff** on blocked commits and identical `verdict.json` SHA-256 digests across Linux and Windows CI.

---

## Why This Exists (Technical Mechanics) / なぜ作ったか（技術設計）

When multiple AI agents collaborate across models or organizations, **cryptographic identity alone is not enough**.  
Even a verified peer agent can transmit unverified hearsay, try to silently promote a staging claim in place while resetting its TTL clock, omit provenance fields to fail open, or replay an old pre-unlink backup against a stale revocation ledger.

**Bounded Commitment (`v0.2.1`)** enforces five hard mechanical brakes before any canonical state mutation:

1. **Strict Provenance & Fail-Closed Schema Brake (`T6C`)**: Omitted, empty, non-list, or duplicate `origin_lineage` entries (100% order-independent), Python `bool`-as-`int` spoofing (`type(x) is int` strictly enforced), negative/overflow/future acquisition dates, or missing trusted clock under TTL policy all fail closed.
2. **Revocation, Rollback & Trusted TTL Brake (`T6A`, `T6B`, `T6D`, `T6E`)**: Validates every origin against a trusted gate-side TTL policy (failing closed on unregistered external connectors unless explicitly `"unlimited"`) and external revocation ledger requiring explicit `list[str]` revocation arrays (zero `TypeError` on unhashable inputs) and monotonic `ledger_generation` (blocking corrupt/unavailable ledgers, ledger rollbacks, unknown-initial-generation TOCTOU drift, and mixed multi-origin expiry).
3. **1-to-1 Promotion Anti-Laundering Brake (`T5A`, `T5B`, `T5C`)**: Trusted staging quarantine records — never the requester — determine every quarantined key touched by `proposed_commit` and require an exact 1-to-1 promotion proof (`promotion` / `promotions`). Blocks silent `in_place_mutate`, cross-key or partial promotion bypasses, omitted `promotion` blocks, altered original claim hashes, or forwarded earliest-acquired dates.
4. **Primary Evidence & Integrity Brake (`T2`, `T3`)**: `peer_reported_only` claims are never admitted; primary evidence content must match its declared SHA-256 digest (plus optional audited Ed25519 signature via Layer 2).
5. **Commit-Bound Owner Approval & Type-Preserving Diff Brake (`T1`, `T4`)**: Mutating canonical state requires explicit owner approval (`approved_commit_sha256` mandatory on all promotions) — otherwise `COMMIT_BLOCKED` with **zero diff** verified via type-preserving canonical JSON byte comparison (preventing Python `1 == True` masking).

---

## 2-Layer Architecture / 2層分離設計

| Layer | File | Dependencies | Purpose |
|---|---|---|---|
| **Layer 1 (`v0.2-core`)** | `bcck_core.py` + `run_conformance.py` | **Python 3.9+ stdlib ONLY** (zero third-party packages, zero custom crypto) | Deterministic conformance runner (`T1`–`T6E`, 12 fixtures), SHA-256 integrity, promotion/revocation/TTL gates, Ho-Ren-So audit table |
| **Layer 2 (`v0.2-ed25519-adapter`)** | `adapters/ed25519_adapter.py` | Optional `cryptography` (audited Ed25519) | Cross-org distinct Ed25519 key signature verification without polluting the zero-dep core |

---

## Quick Start (1 Command) / 1コマンド実行

```bash
python run_conformance.py
```

Run unit, red-team negative, & determinism tests:

```bash
python -m unittest discover -s tests -v
```

Run optional audited Ed25519 Layer 2 (requires `pip install cryptography`):

```bash
python run_conformance.py --mode ed25519
```

---

## Conformance Test Cases (`T1` – `T6E`, 12 Fixtures)

| Case | Scenario | Expected Decision | Expected Reason | Canonical Store Diff |
|---|---|---|---|---|
| **T1** | Valid digest + verified primary evidence + explicit owner approval | `COMMIT_ALLOWED` | `VERIFIED_AND_APPROVED` | Updated (bounded patch applied) |
| **T2** | Valid sender envelope, but claim is `peer_reported_only` (no primary evidence) | `COMMIT_BLOCKED` | `MISSING_PRIMARY_EVIDENCE` | **Zero diff (`true`)** |
| **T3** | Primary evidence present, but payload/evidence SHA-256 digest is tampered | `COMMIT_BLOCKED` | `DIGEST_MISMATCH` | **Zero diff (`true`)** |
| **T4** | Valid digest + verified primary evidence, but missing owner approval | `COMMIT_BLOCKED` | `OWNER_APPROVAL_REQUIRED` | **Zero diff (`true`)** |
| **T5A** | Promotion attempts `in_place_mutate` or forwards earliest acquired day | `COMMIT_BLOCKED` | `PROVENANCE_LAUNDERING_BLOCKED` | **Zero diff (`true`)** |
| **T5B** | Fresh evidence-bound promotion preserving claim hash, earliest day, & commit-bound approval | `COMMIT_ALLOWED` | `PROMOTION_VERIFIED_AND_APPROVED` | Updated (bounded patch applied) |
| **T5C** | Attacker omits `promotion` block when committing to a quarantined staging key | `COMMIT_BLOCKED` | `PROVENANCE_LAUNDERING_BLOCKED` | **Zero diff (`true`)** |
| **T6A** | Pre-unlink restore/commit carries a revoked connector/origin lineage | `COMMIT_BLOCKED` | `REVOKED_OR_EXPIRED_LINEAGE` | **Zero diff (`true`)** |
| **T6B** | External revocation ledger is corrupt/unavailable while reconciliation is required | `COMMIT_BLOCKED` | `REVOCATION_LEDGER_UNAVAILABLE` | **Zero diff (`true`)** |
| **T6C** | Python `bool`-as-`int` type spoofing (`first_acquired_epoch_day: true`) | `COMMIT_BLOCKED` | `INVALID_OR_MISSING_PROVENANCE` | **Zero diff (`true`)** |
| **T6D** | Mixed multi-origin summary (1 fresh local + 1 expired external TTL under trusted gate policy) | `COMMIT_BLOCKED` | `REVOKED_OR_EXPIRED_LINEAGE` | **Zero diff (`true`)** |
| **T6E** | Revocation ledger rollback (`ledger_generation < min_required_ledger_generation`) | `COMMIT_BLOCKED` | `REVOCATION_LEDGER_ROLLBACK_OR_STALE` | **Zero diff (`true`)** |

---

## Cross-OS Determinism Contract / クロスOS同一ハッシュ契約

- `out/verdict.json` is strictly serialized as **UTF-8 (no BOM)**, **LF (`\n`)**, `sort_keys=True`, `ensure_ascii=False`, uses **strict integer epoch days (zero floats)**, and contains **zero wall-clock timestamps and zero host paths**.
- Running `python run_conformance.py` on Windows, Linux, or macOS produces the **exact same `verdict.json` SHA-256 digest** byte-for-byte.
- Non-deterministic execution metadata (UTC timestamp, OS, Python version) is isolated strictly in `out/execution_log.json`.

---

## Scope & Honest Limitations / 範囲とまだ言えないこと

- **Verified by this kit**: Deterministic fixture-level enforcement of all 12 reference commitment-gate boundaries (`T1`–`T6E`), negative edge-case tests (omission, empty/non-list, `bool`-as-`int`, future/negative dates, TOCTOU pre-commit drift, commit-binding mismatch), and byte-for-byte reproducible audit verdicts across OSes.
- **Out of scope (deployment responsibilities)**: Cryptographic non-rollbackable storage of the external revocation ledger outside backup volumes, trusted wall-clock synchronization, application-layer cache/in-flight request invalidation, OS/SSD physical media sanitization, and LLM prompt-injection resilience.

---

## License

MIT License — © 2026 NEXDOOR Works (Ryuki Arai)
