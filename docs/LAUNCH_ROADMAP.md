# GreyMisnomer — Launch & Post-Launch Execution Roadmap (Single Source of Truth)

> **Last updated:** 2026-12-27  
> **Purpose:** Keep execution strictly prioritized on shipping a clean, usable, verifiable product to real end users — **without getting diverted** into premature cryptography, external toolchains, or unprioritized refactors.  
> **Rule:** Execute items in strict priority order (**P0 → P1 → P2 → P3**). Do **not** start a lower-priority bucket while a higher-priority step is open unless explicitly directed by the maintainer.

---

## 1. Current Verified Baseline (Snapshot: 2026-12-27)

| Surface | Current State | Commit / Tag | Verification Status |
| :--- | :--- | :--- | :--- |
| **GitHub Pages (Live Remote)** | Old `v1.0` explorer (`bb255a9` + bot manifest `a1c1eaa`) | `origin/main` @ `a1c1eaa` | `pages.yml` green; `events.jsonl.ots` + `checkpoints/5.json.ots` persisted |
| **Local `main` (Unpushed, `ahead 3`)** | New Public Explorer, CORS + `.cookie` Base64/ct-eq auth fix, role-only plain-English `app.html`, topbar/mobile fixes, hash deep-link router, Marketplace E2E | `08ef414`, `577f3cb`, `275c632` | **38/38** Playwright E2E (`30.9s`), **30/30** `greymisnomerd` tests, real `.cookie` browser↔daemon check, desktop/mobile screenshots inspected |
| **Published Release Binaries** | Prebuilt CLI + Daemon for 5 targets + `SHA256SUMS.txt` | Tag `v2.0.0-alpha` @ `2108995` | All 7 CI jobs green; **does NOT yet contain the `577f3cb` `.cookie` CORS preflight fix** |
| **Core Workspace & Benchmark** | Hybrid UCO, 3-root `CheckpointHeaderV2`, RFC 9162 tiles, C2SP witnesses, `mobile-ffi` SDK, QR PoO parity | `main` (`5e530c3` baseline) | **185/185** Rust tests (`5e530c3`); `100,002` tx in `4.420s` (`22,622 tx/s`, `2.2 µs` UCO / `2.4 µs` PoO SPV) |
| **Local Preview Server** | Serving local `docs/` (unpushed changes) | `http://127.0.0.1:8100/` | Running locally for maintainer review |

*(Note: Keep `v2.0.0-alpha` frozen forever now that it is published. Ship binary fixes via a new tag such as `v2.0.1-alpha`.)*

---

## 2. Non-Negotiable Guardrails (Anti-Diversion Rules)

Every future session and contributor **must** follow these rules:

1. **Zero Paid SaaS / Coinless `$0` FOSS:** No cloud databases, no hosted relays, no native currency/gas coin, no paid signing services (preserving Indian VDA compliance per [rfc-004.md](rfc-004.md) and [COMPLIANCE_CCTS.md](COMPLIANCE_CCTS.md)).
2. **Unclaimed Ports Only:** RPC `9482`, P2P wire `9483`, dedicated P2P WebSocket `9484`. Never bind `9332`/`9333` (Litecoin).
3. **JS-Safe Integer Accounting:** Zero `f64` in consensus math; all `u64` amounts cross JSON/FFI/WASM as decimal strings bounded by `MAX_UCO_MICRO_UNITS = 9_000_000_000_000_000` (`1 tCO2e = 1_000_000` micro-units).
4. **Zero Unsafe `innerHTML` in New/Refactored UI:** Use `document.createElement` and `textContent` exclusively.
5. **Summary First, Cryptography Second (Progressive Disclosure):** End users see plain-English terms (*Credits `tCO2e`, Projects, Verification, Transfers, Retirement Certificates, People/Roles*). Hashes, Merkle paths, C2SP cosigs, `178-byte hex`, and raw JSON live inside expandable accordions (`<details>`).
6. **True Role-Only Visibility:** Hide unauthorized sidebar sections and topbar actions with `display: none` (never dimmed `opacity: 0.35`). Default landing role is read-only **`Public Viewer`** — never `Admin`. Read-only roles (`Public Viewer`, `Independent Auditor`) never see signing or queue controls.
7. **Zero-Console-Error Default Load:** Never auto-fetch `http://127.0.0.1:9482` on initial page load. Probe `:9482` strictly on explicit user click or `#wallet` navigation.
8. **Mandatory Local-First Gate Before Every Push:** For any UI or daemon-API change, run local preview → DOM/contrast/overflow audit → desktop/tablet/mobile screenshot review → full Playwright E2E + affected Rust tests → explicit maintainer approval **before** running `git push`.
9. **No Premature Complexity:** Do not touch `frost-ed25519`, `zkVM`, `Foundry`, `uniffi-bindgen`, or `EscrowRelease` while **P0** or **P1** steps are open.

---

## 3. Priority Bucket P0 — Go Live for End Users Immediately

> **Goal:** Publish the already-verified web explorer, role-only app, and CORS-fixed daemon binaries so real users can use GreyMisnomer today.

### P0.1 — Push Local Commits `08ef414..275c632` to `origin/main` & Verify Live GitHub Pages
- **Objective:** Replace the old remote `app.html` (clipping topbar, Admin default, dimmed nav, broken deep-links, `ERR_CONNECTION_REFUSED`) and update `index.html` with the locally verified versions.
- **Why first:** Zero new code required — all 3 commits are already committed and verified locally (`38/38` E2E, `30/30` daemon tests, visual screenshots).
- **Exact actions:**
  1. Ensure working tree is clean (`git status -sb`).
  2. Run full pre-push Rust verification once if desired: `cargo fmt --all --check && cargo clippy --workspace --all-targets --offline -- -D warnings && cargo test --workspace --offline`.
  3. Push: `git push origin main` (explicit maintainer approval required).
  4. Watch `.github/workflows/pages.yml` on GitHub Actions until `build-and-deploy` completes `success` (including `Blocking Gate — Strict OTS Digest & Replay Check Before Pages Deploy`).
  5. Note: `pages.yml` may push a `[skip ci]` commit refreshing `manifest.json` / `.ots` — run `git fetch origin && git merge --ff-only origin/main` afterward so local stays synced.
  6. Open `https://greymisnomer.github.io/GreyMisnomer/` and `https://greymisnomer.github.io/GreyMisnomer/app.html` (plus `#verify`, `#wallet`, `#sandbox`, `#projects`, `#does-not-exist`).
- **Done Gate:**
  - `pages.yml` run for the pushed SHA is `completed / success`.
  - Live `index.html` shows `5` verified events, `1,000 t` issued, `200 t` retired, live `.ots` status, `v2.0.0-alpha` download links, and 0 console errors.
  - Live `app.html` opens as `Public Viewer (Read-Only)` with 4 sidebar items, no clipping topbar, and 0 console errors.
- **Out of Scope:** Do **not** redesign Step 3 screens or edit `src/core/` inside this step.

### P0.2 — Cut `v2.0.1-alpha` Binary Release (Ships the `577f3cb` CORS + `.cookie` Fix)
- **Objective:** Publish prebuilt macOS/Linux/Windows binaries that include the fixed `src/daemon/src/rpc.rs` (`CorsLayer` outside `auth_middleware`, `OPTIONS` preflight bypass, RFC 4648 Base64 + constant-time `Basic` auth check).
- **Why here:** Without `v2.0.1-alpha`, anyone downloading `v2.0.0-alpha` and pasting their `.cookie` token into the live website's `Connect` drawer hits a browser CORS preflight `401` failure.
- **Exact actions:**
  1. Add `[2.0.1-alpha]` entry at the top of [`CHANGELOG.md`](../CHANGELOG.md) summarizing `08ef414`, `577f3cb`, and `275c632`.
  2. Commit changelog update (and update the 6 download URLs + version heading in [`docs/index.html`](index.html) from `v2.0.0-alpha` → `v2.0.1-alpha` **after** the release finishes uploading — or in the prep commit once the tag name is locked).
  3. Create and push annotated tag: `git tag -a v2.0.1-alpha -m "v2.0.1-alpha: browser CORS/cookie auth fix and role-only explorer/app" && git push origin v2.0.1-alpha`. *(Never move `v2.0.0-alpha`.)*
  4. Wait for `.github/workflows/release.yml` to pass all 7 jobs (`Format, Clippy, Tests & Strict OTS Suites`, 5 target builds, `Publish GitHub Release`).
  5. Confirm all 6 release assets exist and return HTTP `200`: `aarch64-apple-darwin`, `x86_64-apple-darwin`, `aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, and `SHA256SUMS.txt`.
  6. Update `docs/index.html` download links to `v2.0.1-alpha`, verify locally (`e2e/explorer.spec.js`), push, and confirm `pages.yml` green.
- **Done Gate:**
  - `https://github.com/GreyMisnomer/GreyMisnomer/releases/tag/v2.0.1-alpha` shows all 6 assets.
  - Clicking every download link on live `index.html` returns HTTP `200`.
- **Out of Scope:** Do **not** change protocol wire formats, consensus rules, or `CheckpointHeaderV2`.

---

## 4. Priority Bucket P1 — End-User Polish & Real Multi-Machine Proof

> **Goal:** Eliminate the last rough edges between "works accurately" and "feels effortless for a non-technical buyer, developer, or auditor."

### P1.1 — Human-Readable Before/After Signing Previews (`Stage 4.10 Step 3 / Tasks 4.63–4.64`)
- **Objective:** Replace raw micro-unit/hex confirmation screens with plain-English summaries before any user signs a live v2 `SplitTransfer` or `BurnPoO` (and make Proof/QR verification reachable without digging inside a cramped modal).
- **Why here:** Right now, even though `docs/app.html` hides jargon on the landing view, signing inside `#modalDaemon` still shows raw fields (`start_micro_unit`, `end_micro_unit`, `64-char hex`).
- **Exact actions:**
  1. In `#daemonTxPanel` ([`docs/app.html`](app.html), [`docs/js/app.js`](js/app.js)), render a live **Before → After Preview Card** as the user types an amount (using `BigInt` via `parseCreditsToMicroUnits` / `formatMicroUnitsToCredits` — zero floats!):
     - Transfer: *"Sending **1.500 tCO2e** from **Solar Project (2026)** to `recipient…` · Remaining in your wallet: **2.500 tCO2e**."*
     - Retire: *"Permanently retiring **1.500 tCO2e** for **Acme Corp** (`Voluntary`). These serials can never be transferred or retired again. Remaining active: **2.500 tCO2e**."*
  2. Tuck raw `OutPoint`, `op_index`, `start_micro_unit`, `end_micro_unit`, and signed JSON inside a collapsed `<details>` block (*"Show technical transaction details"*).
  3. On the `Ledger & Proofs` (`#verify`) view, add a clean one-click button (*"Verify QR Certificate / 3-Root Proof"*) opening the QR/SPV panel directly (and clearly labeling the Stage 2.7 GitHub-Issues queue vs. the live `:9482` node mempool so the two are never confused).
  4. Verify locally via DOM/contrast check + desktop/mobile screenshots + Playwright E2E covering preview calculation, fractional precision (e.g., `1.000001`), overflow rejection, and zero unsafe `innerHTML`.
- **Done Gate:**
  - Screenshots confirm plain-English previews fit cleanly at `1440×900` and `390×844` with 0 contrast/overflow issues.
  - Full Playwright E2E suite passes 100% locally before pushing.

### P1.2 — Two Small Verified Explorer Polish Fixes
- **Objective:** Close the two small gaps caught during the local `127.0.0.1:8100` audit:
  1. **Custom port text in [`docs/js/explorer.js`](js/explorer.js):** In `renderFeed()`, replace hardcoded `(:9482)` in the empty-node message with the actual connected port from `new URL(state.nodeClient.baseUrl).port || '9482'`.
  2. **Real signed `<2 KB` QR PoO bundle browser E2E test:** Add a committed, deterministic test fixture (`test/e2e/fixtures/valid_qr_poo_bundle.json` + pinned sequencer & witness public keys, **clearly marked test-only — no secret keys committed!**) and verify in [`test/e2e/explorer.spec.js`](../test/e2e/explorer.spec.js) that pasting it into `index.html`'s search bar and clicking `Verify in WASM` prints **`VERIFIED in WebAssembly`** (and rejects wrong sequencer key or tampered amount!).
- **Done Gate:** Both checks pass in `npx playwright test` locally, zero console errors, before pushing.

### P1.3 — Real Prebuilt Binary Two-Machine Drill (`v2.0.1-alpha`, Zero Rust/MinGW)
- **Objective:** Prove an ordinary macOS + Windows user can download the official release binaries, verify checksums, run `greymisnomerd`, connect the live browser explorer with `.cookie` auth, and sync via `--export-tiles-dir` or Tor `.onion` (no Pinggy 60-minute limit).
- **Exact actions:** Follow [`VERIFY.md`](VERIFY.md) + [`P2P_ALICE_BOB_GUIDE.md`](P2P_ALICE_BOB_GUIDE.md) (`Option C5` Tor / `Option C6` static tile mirror):
  1. Download `grey-misnomer-aarch64-apple-darwin.tar.gz` (Mac) and `grey-misnomer-x86_64-pc-windows-msvc.zip` (Windows) + `SHA256SUMS.txt`.
  2. Verify SHA-256 digests match `SHA256SUMS.txt`.
  3. Boot `greymisnomerd` **with default `.cookie` auth enabled** (no `--no-rpc-auth`).
  4. Connect `https://greymisnomer.github.io/GreyMisnomer/` → `Public Archive · v1 Log` → paste `.cookie` → confirm live `Active Credits`, `Connected Peers`, and search work with zero CORS error.
  5. Test `Alice --export-tiles-dir` → static HTTP mirror → `Bob --tile-mirror` catch-up (and optionally Tor `.onion` between networks).
  6. Record exact observed commands, versions, and any OS paper-cuts back into `P2P_ALICE_BOB_GUIDE.md`.
- **Done Gate:** Verified end-to-end on real prebuilt binaries with zero Rust compiler invoked.

---

## 5. Priority Bucket P2 — Parked Core & Governance (Resume ONLY After P0 + P1)

> **Explicitly parked on 2026-12-26.** Do not interrupt P0/P1 for these items.

### P2.1 — Authorized `EscrowRelease` Transition (`Stage 6 Core`, `src/core/src/uco_engine.rs`)
- **Current state:** `apply_burn` and `apply_split_transfer` both reject spending any UCO with `locked_escrow_program: Some(_)` (`RegistryError::EscrowLocked`). That prevents double-retirement and escrow-strip bypasses, **but** currently offers no transition to unlock a legally released credit.
- **Scope when resumed:**
  1. Specify the exact authorization proof (`escrow_program` authority signature + settlement receipt commitment) in an update to [`docs/rfc/rfc-010.md`](rfc/rfc-010.md) and [`docs/COMPLIANCE_CCTS.md`](COMPLIANCE_CCTS.md).
  2. Add `UcoTransaction::EscrowRelease` (or equivalent variant) in `src/core/src/uco_engine.rs` + wire validation in `mempool.rs`, `wasm/src/lib.rs`, `mobile-ffi/src/lib.rs`, and `cli`.
  3. Add negative tests: wrong authority key rejected, mismatched program name rejected, double-release rejected, replayed `op_index` rejected; valid release unlocks UCO for subsequent `SplitTransfer`/`BurnPoO`.
- **Done Gate:** `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and full `cargo test --workspace` pass green.

### P2.2 — Resolve the 5-Point Governance Gate (`RFC-011 §5` / `RFC-007 §8.3`)
- **Current state:** [`docs/rfc/rfc-011.md`](rfc/rfc-011.md) is **`Draft — Governance-Gated`**. Code for Stage 5 (`5.2–5.5`) is intentionally paused.
- **Decisions required from humans (cannot be invented by code):**
  1. **Primary public v2 sequencer operator** (and hosting/mirror policy so GitHub Pages can mirror a real **v2** public tile log instead of the 5-event v1 archive!).
  2. **Initial 3–5 independent C2SP witness operators** across distinct organizations/failure domains (`RFC-007 §8.3`).
  3. **Committee `(M, N)` threshold & fault budget** (minimum recommended `N >= 3F + 1`, `M = 2F + 1`, e.g., `3`-of-`4` or `3`-of-`5`) and `T_max` view-change timeout.
  4. **Membership onboarding/revocation charter** (who approves adding/removing an org).
  5. **DKG resharing cadence, disaster-recovery rule & audited `frost-ed25519` crate pin.**
- **Done Gate:** Maintainer records decisions in `docs/rfc/rfc-011.md` and flips status from `Draft — Governance-Gated` → `Accepted` (only then un-gate `Tasks 5.2–5.5`).

---

## 6. Priority Bucket P3 — Deferred / Optional (Do NOT Block Launch)

These are intentionally deferred until real usage, external toolchains, or governance require them:

| Item | Reason Deferred | Unblock Condition |
| :--- | :--- | :--- |
| **Online `uniffi-bindgen` `.swift`/`.kt` codegen & iOS/Android Tauri Mobile (`Tasks 6.2, 6.3, 6.8`)** | Core Rust SDK + `grey_misnomer_mobile.udl` + C-ABI + `<2 KB` QR verifier already complete; `uniffi` crate, Xcode, and Android NDK not installed offline | Online build host with `uniffi` + mobile SDKs |
| **Optional `bridges/ccts-evm/` Foundry Solidity verifier (`Task 6.6`)** | No target settlement chain selected; `forge` not installed locally | Institutional pilot names target chain |
| **Optional `no_std` zkVM guest (`src/zkvm-guest/`, `Tasks 6.5, 6.10`)** | 3-root Merkle SPV already verifies in `2.2–2.4 µs` (`scale_100k`) — zkVM adds heavy proving overhead prematurely | Production ledger scale outgrows header SPV |
| **Stage 5 `frost-ed25519` committee consensus (`Tasks 5.2–5.5`)** | Plain FROST is not BFT and adds DKG/resharing fragility; single-sequencer + C2SP witnesses already block split views | `P2.2` Governance Gate accepted |
| **Release GPG signature (`SHA256SUMS.txt.asc`)** | Optional GitHub Secret (`GPG_PRIVATE_KEY`) not configured; `SHA256SUMS.txt` is already published | Maintainer adds dedicated release GPG key |
| **Public IPFS `dweb.link` `HTTP 429` rate limit** | External public gateway rate limit outside our code; `ipfs.io` fallback, `Archive.org` (`200 OK`), and GitHub Pages work at `$0` | Optional self-hosted IPFS pinning node |

---

## 7. Quick Execution Tracker

- [ ] **P0.1** Push `08ef414..275c632` → verify live `pages.yml` & GitHub Pages
- [ ] **P0.2** Tag & publish `v2.0.1-alpha` (`.cookie` CORS fix) → update `docs/index.html` download links
- [ ] **P1.1** Human-readable Before/After signing previews & `#verify` direct QR/SPV access
- [ ] **P1.2** Dynamic port string in `explorer.js` + real signed QR PoO fixture E2E test
- [ ] **P1.3** Real Mac + Windows prebuilt `v2.0.1-alpha` drill (`VERIFY.md` + `.cookie` + static tiles/Tor)
- [ ] **P2.1** *(Parked)* Authorized `EscrowRelease` in `src/core/src/uco_engine.rs`
- [ ] **P2.2** *(Parked)* Resolve 5-point Governance Gate in `rfc-011.md §5` / `rfc-007.md §8.3`
- [ ] **P3** *(Deferred)* Online `uniffi`/mobile apps, optional Foundry/zkVM, Stage 5 FROST, optional GPG secret

---

*Related Docs:* [VERIFY.md](VERIFY.md) · [P2P_ALICE_BOB_GUIDE.md](P2P_ALICE_BOB_GUIDE.md) · [COMPLIANCE_CCTS.md](COMPLIANCE_CCTS.md) · [rfc-007.md](rfc/rfc-007.md) · [rfc-009.md](rfc/rfc-009.md) · [rfc-010.md](rfc/rfc-010.md) · [rfc-011.md](rfc/rfc-011.md)
