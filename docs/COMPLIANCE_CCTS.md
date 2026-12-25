# India CCTS Statutory Compliance & Public Audit Mirror Mapping (`RFC-010`)

> **Scope:** GreyMisnomer is a **coinless ($0 L1 gas, zero tradable token)** cryptographic transparency log and public audit mirror (`RFC-001`, `RFC-004`). It does **not** issue cryptocurrencies or compete with India's statutory **Carbon Credit Trading Scheme (CCTS)** operated by the Bureau of Energy Efficiency (BEE).

## 1. Zero-Coin Indian VDA Alignment
- Per `RFC-004`, India taxes Virtual Digital Assets (VDAs) at 30% plus 1% TDS.
- Every GreyMisnomer unit represents an exact serial-numbered carbon credit slice (`[start_micro_unit, end_micro_unit)` at `1_000_000` micro-units = `1 tCO2e`, `1 gCO2e` precision) bounded by `MAX_UCO_MICRO_UNITS = 9_000_000_000_000_000`.
- There is no native currency, staking coin, or L1 transaction fee.

## 2. Two-Tier `EscrowLock` Semantics (`src/core/src/uco_engine.rs`)
- **Locking:** An owner holding an unlocked UCO may assign `locked_escrow_program: Some("CCTS-Statutory-Compliance-<YEAR>")` via `SplitTransfer`.
- **Enforcement (Hardened in Stage 6):** Both `apply_burn` **and** `apply_split_transfer` reject spending any input where `locked_escrow_program.is_some()` with `RegistryError::EscrowLocked`. Locked credits cannot be retired twice or stripped of their statutory lock via self-transfer.
- **Release (Tier-2 Boundary):** Future authorized `EscrowRelease` transitions require verified settlement receipts from the designated statutory program before returning the UCO to unlocked status.

## 3. Mapping Public CCTS Notices to RFC 9162 Audit Tiles
| Public Statutory Field (BEE / ICM Portal) | GreyMisnomer v2 Field | Mirror Artifact |
|---|---|---|
| Project ID / Obligated Entity Batch | `project_id`, `batch_id`, `vintage_year` | `tile/entries/<idx>` |
| Issued Carbon Credit Certificate (CCC) Count | `micro_units` (`CCC × 1_000_000`) | `uco_state_root` (`checkpoints/<N>.json`) |
| Serial Range Continuity | `[start_micro_unit, end_micro_unit)` | `UcoUnspentSpvProof` |
| Accredited Verification Agency Attestation | `vvb_signatures`, `mrv_data_root`, `mrv_blob_mirrors` | `>=2` mirrors (`RFC-008`) |
| Compliance Surrender / Retirement Notice | `ProofOfOffsetCommitment` (`claim_type: Compliance`) | `poo_archive_root` + `<2 KB` QR PoO bundle |
| Non-Equivocation Timestamp | C2SP `cosignature/v1` + OpenTimestamps `.ots` | `checkpoint` + `checkpoint.ots` |

## 4. Publishing a Read-Only Public Audit Mirror
1. Run `greymisnomerd --export-tiles-dir ./public_mirror --export-interval-secs 5` (`RFC-008 §11`).
2. Host `./public_mirror` statically on GitHub Pages, S3/R2, IPFS, Archive.org, or `nginx`/`caddy` (Port `443`).
3. Regulators, obligated entities, and third-party auditors verify state independently via `grey-misnomer-cli`, `docs/app.html` (`RFC-009`), or `grey-misnomer-mobile-ffi` (`RFC-010`).

## 5. Explicitly Deferred Optional Components
- **Foundry Solidity Verifier (`bridges/ccts-evm/`):** Deferred until a Tier-2 institutional pilot selects a target settlement chain and `forge` is available.
- **`no_std` zkVM Batch Guest (`src/zkvm-guest/`):** Deliberately deferred behind Merkle SPV (`RFC-007 §8.2`), activated only when transaction volume justifies proving overhead.
