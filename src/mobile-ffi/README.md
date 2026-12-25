# `grey-misnomer-mobile-ffi` (RFC-010 Stage 6)

Cross-platform Rust SDK, Mozilla `UniFFI` Interface Definition ([`src/grey_misnomer_mobile.udl`](src/grey_misnomer_mobile.udl)), `<2 KB` QR PoO certificate verifier, and zero-panic C-ABI JSON bridge sharing 100% of `grey-misnomer-core`.

## Included Today (Offline Verified)
- `verify_3root_header` — 178-byte `CheckpointHeaderV2` + strict Ed25519 sequencer signature check.
- `verify_uco_unspent_spv` — $O(\log M)$ unspentness proof against `uco_state_root`.
- `verify_poo_certificate_spv` — $O(\log R)$ retirement proof against `poo_archive_root`.
- `verify_c2sp_cosignatures` — $k$-of-$n$ C2SP `tlog-cosignature` witness quorum verification.
- `verify_ots_digest` — strict OpenTimestamps SHA-256 commitment check.
- `build_qr_poo_bundle` / `verify_qr_poo_bundle` — enforces `MAX_QR_BUNDLE_BYTES = 2048` and `MAX_QR_COSIGS = 5` (default `k = 3` of `n = 5`), `<10 ms` offline verification.
- `sign_uco_split_transfer` / `sign_uco_burn` — strict base-10 string `u64` amounts (`<= MAX_UCO_MICRO_UNITS`).
- C-ABI entrypoints: `gm_mobile_verify_qr_poo_bundle`, `gm_mobile_free_string`.

## Deferred (Requires Online Toolchains)
When `uniffi` is added from `crates.io` alongside Xcode (`aarch64-apple-ios`) and Android NDK (`aarch64-linux-android`):
1. Enable `uniffi` + `uniffi::include_scaffolding!("grey_misnomer_mobile")`.
2. Run `uniffi-bindgen generate src/mobile-ffi/src/grey_misnomer_mobile.udl --language swift --out-dir bindings/swift`
3. Run `uniffi-bindgen generate src/mobile-ffi/src/grey_misnomer_mobile.udl --language kotlin --out-dir bindings/kotlin`
