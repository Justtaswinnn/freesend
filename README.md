<div align="center">

# FreeSend

**Free, unlimited, end-to-end encrypted peer-to-peer file & text transfer.**  
*PC Desktop App (Rust + Tauri) • Mobile & Desktop Web App • Node.js CLI*

[![No 1GB Limit](https://img.shields.io/badge/File_Size_Limit-Unlimited-15803d?style=for-the-badge)](#why-there-is-no-1-gb-limit)
[![E2EE](https://img.shields.io/badge/Encryption-ECDH_P256_%2B_AES--256--GCM-1d4ed8?style=for-the-badge)](#security-architecture)
[![Node Tests](https://img.shields.io/badge/Node_>=20-Zero_Dependencies-1c1917?style=for-the-badge)](#quick-start)
[![Desktop](https://img.shields.io/badge/Desktop-Rust_%2B_Tauri_v2-b45309?style=for-the-badge)](https://github.com/Justtaswinnn/freesend/releases)

[Download PC App (Releases)](https://github.com/Justtaswinnn/freesend/releases) • [Quick Start](#quick-start) • [Security Architecture](#security-architecture) • [Deploy Your Own Relay](#deploy-for-mobile-links)

</div>

---

## Why FreeSend?

Most P2P / web transfer tools impose **1 GB – 10 GB caps** on web links or hosted relays, or crash mobile/desktop browsers by buffering whole files in RAM. **FreeSend** removes those bottlenecks completely:

| Capability | Typical Hosted Tools | FreeSend |
| :--- | :--- | :--- |
| **Max File / Folder Size** | 1 GB – 10 GB free-tier cap | **Unlimited** (0 byte limits) |
| **Cloud Storage** | Often uploaded to third-party servers | **Zero cloud storage** (streamed live) |
| **Browser RAM on >1 GB Files** | Buffers `Blob` in memory until crash | **Direct-to-disk streaming** (~2 MB RAM) |
| **Interrupted Multi-GB Transfers** | Restart from 0% | **Cross-reconnect byte-offset resume** |
| **Recipient Experience** | Both devices often need app install | **PC App / CLI ↔ Any mobile browser link or QR** |
| **Encryption & Verification** | Transport-only or unverified | **PSK-bound ECDH P-256 + AES-256-GCM + SHA-256** |

---

## How It Works

```text
┌───────────────────────────┐              ┌──────────────────────────────┐
│   Sender (PC App / Web)   │              │  Receiver (Phone Link / PC)  │
│  • Streams 128 KiB chunks │              │  • Streams straight to disk  │
│  • Computes SHA-256       │              │  • Verifies SHA-256 + offset │
└─────────────┬─────────────┘              └──────────────▲───────────────┘
              │                                           │
              ├──── Direct P2P (WebRTC / LAN TCP) ────────┤
              │                                           │
              └──── Fallback: Blind E2EE Relay (/ws) ─────┘
                    (Hashed Room IDs • Drain Backpressure)
```

1. **Sender** picks files, folders, or encrypted text and gets a **Join Code**, a **Share Link** (`#code=XXXX-XXXX`), and a **QR Code**.
2. **Receiver** scans the QR code or opens the link on any phone/PC browser (or `freesend receive <code>` in CLI).
3. Both peers hash the join code client-side (`SHA-256`) so the signaling server never sees the raw secret, complete an **ECDH P-256** key exchange bound to the join code, verify a short **Safety Code (`SAS`)**, and stream encrypted chunks directly over **WebRTC / LAN TCP** or the **unlimited E2EE blind relay**.

---

## Quick Start

### 1. Run the Server & Mobile Web App (Zero `npm install` needed)

Requires **Node.js 20+**:

```bash
git clone https://github.com/Justtaswinnn/freesend.git
cd freesend
node server/server.js
```

Open **`http://127.0.0.1:3000`** in your browser. Mobile devices on the same network (or over your deployed HTTPS URL) can open `#code=...` links directly in Chrome or Safari without installing anything.

### 2. Node.js CLI

```bash
# Send a file or folder (1-to-1 private, prints join code, web link & terminal QR)
node cli/index.js send ./archive-12gb.zip

# Broadcast to up to 25 concurrent recipients
node cli/index.js send ./release-folder --multi

# Send encrypted text only
node cli/index.js send --text "One-time secret note"

# Receive (Direct LAN TCP between CLI peers, else E2EE relay; auto-resumes .freesend-part)
node cli/index.js receive XXXX-XXXX --out ./downloads
```

### 3. Windows PC Desktop App (Rust + Tauri v2)

Download the prebuilt binary/installer from **[GitHub Releases](https://github.com/Justtaswinnn/freesend/releases)**, or build from source:

```powershell
# Prerequisites: Rust (MSVC), Visual Studio 2022 C++ Build Tools, WebView2, tauri-cli
cargo install tauri-cli --version "^2"
cd desktop
cargo tauri build
```

Standalone executable output: `desktop/src-tauri/target/release/freesend-desktop.exe`

---

## Security Architecture

- **Zero-Knowledge Signaling:** Room IDs are derived client-side (`SHA-256("freesend-unlimited-room-v1:" + CODE)`). Share links carry the code in the URL `#code=` fragment so secrets are never sent in HTTP requests or `Referer` headers.
- **MITM-Resistant E2EE:** Ephemeral `ECDH P-256` keys are combined via `HKDF-SHA256` salted with the join code, yielding a session `AES-256-GCM` key and a visual `SAS` verification code.
- **Authenticated Framing & Replay Protection:** Every `128 KiB` chunk and control message uses a 26-byte AAD-protected header with a deterministic `senderRole || seq` 96-bit IV and strict monotonic sequence validation.
- **Abuse & Input Hardening:**
  - Strict `Content-Security-Policy` (both HTTP server and Tauri WebView), `X-Frame-Options: DENY`, `nosniff`, and `Referrer-Policy: no-referrer`.
  - Per-IP connection caps, per-IP active room caps, 15-minute idle room TTL, and sliding-window `join` rate limiting (`MAX_JOINS_PER_MIN`).
  - Sender-locked room capacity (`1-to-1` rooms cannot be expanded by receivers).
  - Receivers block chunks prior to explicit acceptance, enforce sequential offsets & declared file bounds, sanitize traversal/dotfile/Windows reserved names, and verify full-file `SHA-256`.

---

## Deploy for Mobile Links

Deploy the Node.js server (`server/server.js`) so your PC Desktop App can generate shareable `https://.../#code=...` links for mobile users anywhere:

- **Render (1-Click Blueprint):** Connect this repo in Render using [render.yaml](render.yaml) (configured with `HOST=0.0.0.0`, `TRUST_PROXY=true`, `/health` check).
- **Docker:**
  ```bash
  docker build -t freesend .
  docker run -p 3000:3000 -e TRUST_PROXY=true freesend
  ```
- In the **PC Desktop App**, open **Relay Settings** and set your WebSocket URL to `wss://your-domain.com/ws`.

---

## Repository Structure

```text
freesend/
├── shared/          # Wire protocol, E2EE WebCrypto helpers, StreamingSha256, QR encoder
├── server/          # Zero-dependency HTTP + WebSocket signaling & unlimited blind E2EE relay
├── web/             # Paper UI frontend + Service Worker stream downloader + Tauri bridge
├── cli/             # Node.js CLI with parallel LAN TCP P2P & .freesend-part resume
├── desktop/         # Native Rust + Tauri v2 PC Desktop App
├── test/            # Unit, E2E transfer, resume, multi-recipient & security tests
├── Dockerfile
└── render.yaml
```

## Automated Tests

```bash
# Node.js unit, E2E transfer, resume, multi-recipient & security tests
npm test

# Rust desktop crate unit tests
cargo test --manifest-path desktop/src-tauri/Cargo.toml
```
