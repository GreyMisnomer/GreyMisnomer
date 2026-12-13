<div align="center">
  <img src="docs/GreyMisnomer_Logos/logo_400x400.png" alt="GreyMisnomer Logo" width="120">
  <h1>GreyMisnomer</h1>
  <p><strong>A zero-trust, immutably-auditable carbon credit registry running entirely in the browser.</strong></p>

  [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
  [![Status](https://img.shields.io/badge/Status-Alpha-orange)]()
  [![Rust](https://img.shields.io/badge/Rust-1.70+-orange?logo=rust)](https://www.rust-lang.org/)
  [![WASM](https://img.shields.io/badge/WebAssembly-Powered-654FF0?logo=webassembly)](https://webassembly.org/)
  [![GitHub Pages](https://img.shields.io/badge/Demo-Live-brightgreen?logo=github)](https://greymisnomer.github.io/GreyMisnomer/)
  [![CI](https://github.com/GreyMisnomer/GreyMisnomer/actions/workflows/pages.yml/badge.svg)](https://github.com/GreyMisnomer/GreyMisnomer/actions/workflows/pages.yml)
</div>

---

Like Bitcoin Core, but for carbon credits. GreyMisnomer solves the opacity and double-counting issues in voluntary carbon markets by moving the core registry logic — including Merkle proofs, invariants, and credit batching — into a cryptographically verifiable WebAssembly module.

**Not a marketplace. A settlement layer.**

---

## 🖥 Run Your Own Node

GreyMisnomer is deployed the same way Bitcoin is deployed: **there is no central backend server, no hosted database, and zero hosting costs**. Every visitor's browser or terminal acts as an independent full verification node.

### Option 1: Zero-Install In-Browser Full Node
Simply visit **[https://greymisnomer.github.io/GreyMisnomer/](https://greymisnomer.github.io/GreyMisnomer/)**.  
Your browser downloads `events.jsonl`, runs the WebAssembly state machine, and verifies all cryptographic signatures, Merkle inclusion proofs, and protocol invariants locally in milliseconds.

### Option 2: Pre-Built Binary One-Liner (No Rust or Compiler Needed)
Download the standalone native bundle (`greymisnomerd` + `grey-misnomer-cli`) and verify the ledger:

```bash
# Linux (x86_64)
curl -sL https://github.com/GreyMisnomer/GreyMisnomer/releases/latest/download/grey-misnomer-x86_64-unknown-linux-gnu.tar.gz | tar xz
./grey-misnomer-x86_64-unknown-linux-gnu/grey-misnomer-cli replay events.jsonl

# macOS (Apple Silicon M1/M2/M3/M4)
curl -sL https://github.com/GreyMisnomer/GreyMisnomer/releases/latest/download/grey-misnomer-aarch64-apple-darwin.tar.gz | tar xz
./grey-misnomer-aarch64-apple-darwin/grey-misnomer-cli replay events.jsonl

# macOS (Intel)
curl -sL https://github.com/GreyMisnomer/GreyMisnomer/releases/latest/download/grey-misnomer-x86_64-apple-darwin.tar.gz | tar xz
./grey-misnomer-x86_64-apple-darwin/grey-misnomer-cli replay events.jsonl
```
*(Windows `x86_64-pc-windows-msvc` `.zip` archives with `greymisnomerd.exe` + `grey-misnomer-cli.exe` are also attached to each GitHub Release.)*
> See **[docs/VERIFY.md](docs/VERIFY.md)** to verify release SHA-256 checksums and GPG signatures.

### Option 3: Build & Verify from Source (Terminal)
```bash
git clone https://github.com/GreyMisnomer/GreyMisnomer.git
cd GreyMisnomer
cargo run -p grey-misnomer-cli -- replay events.jsonl
```

### Option 4: Run via Docker (Zero Toolchain)
```bash
docker run -p 8080:8080 ghcr.io/greymisnomer/node:latest
# Open http://localhost:8080/app.html
```

### Option 5: Sovereign Daemon (`greymisnomerd`) & Tauri Desktop App (Stage 4.6)
```bash
# Bootstrap a fresh sovereign genesis + keys and launch the daemon on RPC 9482 / P2P 9483
cargo run -p greymisnomerd -- --init-genesis --data-dir ./alice_data
cargo run -p greymisnomerd -- --data-dir ./alice_data --genesis ./alice_data/genesis_v2.json --sequencer-keys ./alice_data/genesis_keys.json --enable-relay --no-rpc-auth

# Launch the desktop workbench sidecar
cargo run -p grey-misnomer-desktop
```
> See **[docs/P2P_ALICE_BOB_GUIDE.md](docs/P2P_ALICE_BOB_GUIDE.md)** for the full step-by-step **Alice (Genesis Host) ↔ Bob (Peer) Two-PC Live P2P Guide** (same PC, same LAN, or open Internet / Tailscale / VPS relay).

---

## 🚀 Try it Live

> **[Open the Interactive Platform →](https://greymisnomer.github.io/GreyMisnomer/)**

The entire 7-step protocol (MRV data upload → Merkle Commitment → Verification → Minting → Transfer → Retirement → Audit Export) is available to test directly in your browser. **No backend, no database, no setup required.**

---

## 📑 Table of Contents

- [Run Your Own Node](#-run-your-own-node)
- [Vision](#-vision)
- [Architecture](#-architecture)
- [Invariants Enforced](#-invariants-enforced)
- [Project Structure](#-project-structure)
- [Getting Started](#-getting-started)
- [Testing](#-testing)
- [RFCs & Specifications](#-rfcs--specifications)
- [Documentation & Links](#-documentation--links)
- [Tech Stack](#-tech-stack)
- [Contributing](#-contributing)
- [License](#-license)

---

## ⚡ Vision

Build **registry-first infrastructure** for carbon markets where:

| Principle | Description |
|-----------|-------------|
| **Registry > Market** | Separation of credit legitimacy from price discovery |
| **Proof-of-Integrity (PoI)** | Cryptographic proof must exist before minting |
| **Proof-of-Offset (PoO)** | Irreversible consumption receipt for retired credits |
| **Serialization** | Every single credit is uniquely tracked end-to-end |

---

## 🏗 Architecture

GreyMisnomer moves the state machine out of a trusted backend and into the client browser:

```mermaid
graph LR
    A["Rust Protocol Core<br/>(grey-misnomer-core)"] -->|wasm-pack| B("WebAssembly Module<br/>(grey-misnomer-wasm)")
    B -->|Loaded by| C["Web Platform<br/>(docs/app.html)"]
    C -->|Generates| D["Audit Artifacts<br/>(JSON / PDF / ZIP)"]
    C -->|Verifies| E["Merkle Proofs<br/>(BLAKE3)"]
```

| Layer | Crate / Path | Purpose |
|-------|-------------|---------|
| **Core Protocol** | `src/core/` | RFC invariants, BLAKE3 Merkle trees, supply arithmetic |
| **WASM Bindings** | `src/wasm/` | Exposes the Rust state machine to JavaScript via `wasm-bindgen` |
| **CLI** | `src/cli/` | Command-line interface for headless protocol interaction |
| **Web Platform** | `docs/` | 100% client-side SPA with role-based access control |

---

## 🔒 Invariants Enforced

The WASM core mathematically prevents:

- **Replay attacks** — A Proof-of-Integrity (PoI) can only be minted into credits exactly once.
- **Supply inflation** — Minted amounts must exactly match the length of the serial number range.
- **Double spending** — Credit transfers and retirements track precise serial slices; overlapping ranges are rejected.
- **Tampering** — All MRV sensor data is committed to a BLAKE3 Merkle tree before minting can occur.

---

## 📁 Project Structure

```
GreyMisnomer/
├── .devcontainer/              # Dev container config (Codespaces-ready)
├── .github/
│   └── workflows/
│       └── pages.yml           # CI: Build WASM + Deploy to GitHub Pages
├── architecture/               # System design documents & diagrams
│   ├── diagrams/               # High-level architecture & sequence diagrams
│   ├── design_document_v2.pdf  # Whitepaper
│   └── qna_document_v1.pdf    # Q&A document
├── docs/                       # GitHub Pages root (deployed site)
│   ├── css/                    # Stylesheets (landing + platform)
│   ├── js/                     # Platform application logic (app.js)
│   ├── pkg/                    # Compiled WASM output (auto-generated)
│   ├── rfc/                    # RFC specification documents
│   ├── GreyMisnomer_Logos/     # Branding assets (multiple sizes)
│   ├── index.html              # Landing page
│   ├── app.html                # Platform SPA
│   └── DEVELOPMENT_SETUP.md   # Developer setup guide
├── research/                   # Academic papers & references
│   └── papers/
├── src/                        # Rust source code
│   ├── core/                   # grey-misnomer-core (protocol library)
│   │   ├── src/
│   │   │   ├── lib.rs          # Library entry point
│   │   │   ├── registry.rs     # Central registry state machine
│   │   │   ├── project.rs      # Project registration
│   │   │   ├── credit.rs       # Credit batch & supply logic
│   │   │   ├── poi.rs          # Proof-of-Integrity
│   │   │   ├── poo.rs          # Proof-of-Offset (retirement)
│   │   │   ├── serial.rs       # Serial number range tracking
│   │   │   ├── error.rs        # Custom error types
│   │   │   └── mrv/            # MRV data & Merkle tree module
│   │   ├── tests/              # Integration tests
│   │   └── examples/           # Demo example (demo.rs)
│   ├── wasm/                   # grey-misnomer-wasm (JS bindings)
│   │   └── src/lib.rs          # wasm-bindgen entry point
│   └── cli/                    # grey-misnomer-cli (command-line tool)
│       └── src/main.rs
├── test/                       # E2E & automation testing
│   ├── e2e/                    # Playwright E2E test specs
│   ├── GreyMisnomer_TestCases.xlsx  # Comprehensive test matrix
│   └── playwright.config.js   # Playwright configuration
├── .gitignore
├── Cargo.toml                  # Rust workspace definition
├── Cargo.lock                  # Locked dependency versions
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── LICENSE                     # MIT License
└── README.md                   # You are here
```

---

## 🚀 Getting Started

### Prerequisites

| Tool | Install |
|------|---------|
| **Rust** (stable) | `rustup default stable` |
| **wasm32 target** | `rustup target add wasm32-unknown-unknown` |
| **wasm-pack** | `cargo install wasm-pack` or [wasm-pack.rustwasm.org](https://rustwasm.github.io/wasm-pack/installer/) |
| **Node.js** (LTS) | [nodejs.org](https://nodejs.org/) |

### 1. Clone the repository

```bash
git clone https://github.com/GreyMisnomer/GreyMisnomer.git
cd GreyMisnomer
```

### 2. Build the WASM module

```bash
cd src/wasm
wasm-pack build --target web --out-dir ../../docs/pkg --out-name grey_misnomer_wasm
```

### 3. Run the Rust tests

```bash
cd ../../
cargo test --workspace
```

### 4. Serve the web platform locally

```bash
cd docs
npx -y http-server -p 8080 --cors -c-1
```

Open [http://localhost:8080/app.html](http://localhost:8080/app.html) in your browser.

> **Tip:** You can also use the [Dev Container](.devcontainer/devcontainer.json) for a pre-configured Codespaces environment.

### 5. Verify the Public Event Log & Bitcoin Proof Locally

```bash
# Verify the entire event log using the Rust CLI replayer
cargo run -p grey-misnomer-cli -- docs/events.jsonl

# Output machine-readable JSON verification summary
cargo run -p grey-misnomer-cli -- docs/events.jsonl --json

# Verify the OpenTimestamps Bitcoin anchoring proof (requires `pip install opentimestamps-client`)
ots verify docs/events.jsonl.ots
```

Or open [http://localhost:8080/app.html](http://localhost:8080/app.html) (or the [Live Platform](https://greymisnomer.github.io/GreyMisnomer/)), navigate to the **Audit** tab, and your browser will independently replay `events.jsonl` in client-side WebAssembly, validate the BLAKE3 hash chain, check all 10 protocol and authorization invariants (1–7 & A1–A3), and inspect the Bitcoin attestation proof.

---

## 🧪 Testing

### Rust Unit & Integration Tests

```bash
cargo test --workspace
```

### E2E Browser Tests (Playwright)

```bash
cd test
npm install
npx playwright install chromium
npm run test
```

### Test Matrix

A comprehensive test matrix with 30+ test cases covering RBAC, WASM invariants, MRV, cryptography, marketplace, and edge cases is maintained in [`test/GreyMisnomer_TestCases.xlsx`](test/GreyMisnomer_TestCases.xlsx).

---

## 📜 RFCs & Specifications

All protocol behavior is specified through RFCs before implementation:

| RFC | Title | Status |
|-----|-------|--------|
| [RFC-001](docs/rfc/rfc-001.md) | Two-Proof Model (PoI / PoO) | ✅ Implemented |
| [RFC-002](docs/rfc/rfc-002.md) | Credit Serialization Format & Range Locking | ✅ Implemented |
| [RFC-003](docs/rfc/rfc-003.md) | MRV Data Commitment & Merkle Root Format | ✅ Implemented |
| [RFC-004](docs/rfc/rfc-004.md) | Canonical Event Log Schema & Hash Chain Replayer | ✅ Implemented |
| [RFC-005](docs/rfc/rfc-005.md) | Cryptographic Identity & Signed Events Specification | ✅ Implemented (Stage 1.5) |
| [RFC-006](docs/rfc/rfc-006.md) | Sovereign Distributed Ledger & Multi-Mirror Publishing | ✅ Implemented (Stage 2–3) |
| [RFC-007](docs/rfc/rfc-007.md) | **v1.3 Hardening, Hybrid UCO, RFC 9162 Tiles, C2SP Witnesses, redb Daemon & Tauri Desktop** | ✅ Implemented (Stage 4) |
| [RFC-008](docs/rfc/rfc-008.md) | **P2P Wire Protocol (Port 9483), Framed Sync, Port-443 WSS & Tor SOCKS5** | ✅ Implemented (Stage 4.5–4.7; §11 Planned Stage 4.8) |
| [RFC-009](docs/rfc/rfc-009.md) | **v2 Browser & Desktop Client, WASM UCO Signer & $O(\log N)$ 3-Root SPV Explorer** | 📋 Draft (Stage 4.9 — Option A) |
| [RFC-010](docs/rfc/rfc-010.md) | **Native `UniFFI` Mobile SPV SDK, Offline QR Verification & Tier-2 CCTS Bridge** | 📋 Draft (Stage 6 — Option C) |
| [RFC-GM-002](docs/SOVEREIGN_PROTOCOL_EVOLUTION.md) | **v2.0 Sovereign Protocol Blueprint (`greymisnomerd`, Ports `9482`/`9483`/`9484`)** | 📋 Blueprint (Stages 3.5–6) |

> New features require an accepted RFC before code is written. See the [RFC template](docs/rfc/rfc-template.md) to propose a new specification (`RFC-008+`).

---

## 📚 Documentation & Links

| Resource | Link |
|----------|------|
| **Live Platform** | [greymisnomer.github.io/GreyMisnomer](https://greymisnomer.github.io/GreyMisnomer/) |
| **v2.0 P2P Architecture Blueprint** | [RFC-GM-002: Sovereign Protocol Evolution](docs/SOVEREIGN_PROTOCOL_EVOLUTION.md) |
| **Whitepaper** | [Design Document v2](architecture/design_document_v2.pdf) |
| **Q&A Document** | [Questions & Answers](architecture/qna_document_v1.pdf) |
| **Architecture Diagrams** | [architecture/diagrams/](architecture/diagrams/) |
| **Two-Node Live P2P Guide (Alice ↔ Bob)** | [docs/P2P_ALICE_BOB_GUIDE.md](docs/P2P_ALICE_BOB_GUIDE.md) |
| **Development Setup** | [docs/DEVELOPMENT_SETUP.md](docs/DEVELOPMENT_SETUP.md) |
| **Discord** | [discord.gg/CZXXPJUNM](https://discord.gg/CZXXPJUNM) |
| **Reddit** | [r/GreyMisnomer](https://reddit.com/r/GreyMisnomer) |

---

## 🛠 Tech Stack

| Category | Technology |
|----------|-----------|
| **Core Protocol** | Rust (2021 Edition) |
| **Cryptography** | BLAKE3 (Merkle Trees) |
| **Web Runtime** | WebAssembly via `wasm-pack` + `wasm-bindgen` |
| **Client Application** | Vanilla JavaScript, HTML5, CSS3 |
| **CI/CD** | GitHub Actions → GitHub Pages |
| **E2E Testing** | Playwright |
| **Dev Environment** | VS Code Dev Containers / GitHub Codespaces |

---

## 🤝 Contributing

We welcome contributions! Please read:

1. **[CONTRIBUTING.md](CONTRIBUTING.md)** — Development workflow, PR guidelines, and philosophy.
2. **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** — Community standards.

**Contribution Philosophy:**

- **Design > Code** — No PRs without an accepted RFC.
- **Registry rules are conservative** — Changes to core invariants require immense scrutiny.
- **Backward compatibility is sacred** — We cannot invalidate existing credits.
- **Security > Performance > UX** — The registry must be bulletproof above all else.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE) — open, permissive, and production-ready.

---

<div align="center">
  <sub>Built for climate integrity 🌍</sub>
</div>