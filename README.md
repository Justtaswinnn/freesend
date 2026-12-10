# FreeSend

Free, open-source, end-to-end encrypted peer-to-peer (P2P) file & text transfer (**PC Desktop App + Mobile/Desktop Web App + Node.js CLI**) with **zero file size limits** (no 1 GB / 10 GB caps).

---

## Architecture & Project Layout

```text
freesend/
├── shared/
│   ├── protocol.js        # 128 KiB chunk framing, 9-byte multi-peer relay header, SHA-256 room derivation
│   ├── crypto.js          # ECDH P-256 + PSK-bound HKDF-SHA256 + AES-256-GCM (AAD + replay protection)
│   ├── sha256.js          # Zero-dependency incremental StreamingSha256 (constant O(1) RAM)
│   └── qr.js              # Zero-dependency ISO/IEC 18004 QR generator (Canvas + terminal ASCII)
├── server/
│   └── server.js          # Zero-dependency HTTP + WebSocket signaling & unlimited blind E2EE relay
├── web/
│   ├── index.html         # Web UI (shared by mobile browsers, desktop browsers, and Tauri Desktop App)
│   ├── style.css          # Responsive dark UI
│   ├── app.js             # WebRTC P2P + E2EE relay + disk streaming + Tauri Rust bridge
│   └── sw.js              # Service Worker ReadableStream downloader for Firefox/Safari >1 GB files
├── cli/
│   ├── index.js           # CLI entrypoint (serve, send, receive)
│   └── client.js          # Parallel LAN TCP P2P upgrade + E2EE relay + .freesend-part resume
├── desktop/
│   ├── prepare-dist.mjs   # Copies web/ + shared/ into desktop/dist/ for Tauri bundling
│   └── src-tauri/         # Native Rust + Tauri v2 PC Desktop App
│       ├── Cargo.toml
│       ├── tauri.conf.json
│       ├── icons/         # Generated 32x32.png, 128x128.png, icon.png, icon.ico
│       └── src/           # protocol.rs, crypto.rs, transfer.rs, lib.rs, main.rs
├── test/
│   ├── protocol-crypto.test.js
│   └── e2e-transfer.test.js
├── Dockerfile             # Production container for Render / Fly.io / Railway / VPS
└── render.yaml            # 1-click Render deployment blueprint
```

---

## Why There Is No 1 GB Limit

1. **Zero artificial server caps:** `server/server.js` imposes no file size limit (`maxFileSize: null`) and pauses fast sender sockets until slow receivers drain (`drain` backpressure), keeping relay RAM flat.
2. **Zero-RAM disk streaming:**
   - **PC Desktop App (Rust/Tauri):** Streams directly from/to SSD via `tokio::fs` + `BufWriter` in `128 KiB` chunks (`4 MiB` ACK window).
   - **Chromium Browsers:** Uses the File System Access API (`showSaveFilePicker` / `showDirectoryPicker`) to stream chunks straight to disk.
   - **Firefox / Safari / Mobile Browsers:** Uses `web/sw.js` (`ReadableStream`) to stream directly into the browser's download manager.
   - **Node.js CLI:** Uses `fs.promises.open` chunk reads and `fs.createWriteStream` with `drain` backpressure.
3. **Cross-reconnect resume & SHA-256 verification:** Interrupted transfers resume from the exact byte offset (`.freesend-part` in Desktop/CLI, or **Resume Partial File** picker in Chromium) and verify full-file `SHA-256` before finalizing.
4. **1-to-1 private by default + Multi-Recipient mode:** Rooms allow 2 peers by default, with a toggle (`--multi` / UI checkbox) for up to 25 concurrent recipients with independent ECDH session keys.

---

## Quick Start: Server, Mobile Web Link & CLI

Requires **Node.js >= 20** (zero `npm install` needed):

```powershell
cd "C:\Users\meeta\.gemini\antigravity\worktrees\fun project\recreate_altersend_free_tier\freesend"
node server/server.js
```

- Web App: `http://127.0.0.1:3000`
- Mobile users on the same Wi-Fi (or via your deployed HTTPS domain) open the share link `http://<host>:3000/#code=XXXX-XXXX` or scan the QR code — no app install required on mobile.

### CLI Examples

```powershell
# Send a file or folder (1-to-1 private, prints join code, web link, and ASCII QR)
node cli/index.js send .\my-large-video.mp4

# Send to multiple recipients concurrently
node cli/index.js send .\release-folder --multi

# Send encrypted text only
node cli/index.js send --text "Secret note"

# Receive (uses Direct LAN TCP when both peers are CLI on LAN, else E2EE relay; auto-resumes .freesend-part)
node cli/index.js receive XXXX-XXXX --out .\downloads
```

---

## PC Desktop App (Rust + Tauri v2)

### Current Status on This Machine
- **Built & verified:**
  - Standalone Windows release binary compiled at `freesend\desktop\src-tauri\target\release\freesend-desktop.exe`
  - Visual Studio 2022 C++ Build Tools (`MSVC 14.44.35207`, Windows SDK `10.0.26100.0`), WebView2 Runtime (`158.0.4370.61`), Rust `1.100.1` MSVC, and `cargo-tauri.exe` installed
  - All 494 Cargo dependencies cached locally; `cargo test --offline` (`1/1`) and `npm test` (`10/10`) pass.
- **Optional installer packaging:** Run `cargo tauri build` in your regular Windows PowerShell window (outside any proxy) to download WiX/NSIS and bundle `.msi` / `.exe` installers into `target\release\bundle\`.

### Build the Release `.exe` / Installer in PowerShell

Run this in **Windows PowerShell** (sets the MSVC + Windows SDK + Rust paths cleanly in case `PATH` isn't refreshed yet):

```powershell
cd "C:\Users\meeta\.gemini\antigravity\worktrees\fun project\recreate_altersend_free_tier"
node freesend/desktop/prepare-dist.mjs

$vc = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207"
$sdk = "C:\Program Files (x86)\Windows Kits\10"
$ver = "10.0.26100.0"
$env:PATH = "$vc\bin\Hostx64\x64;$sdk\bin\$ver\x64;$env:LOCALAPPDATA\Programs\Rust\bin;$env:USERPROFILE\.cargo\bin;$env:PATH"
$env:INCLUDE = "$vc\include;$sdk\Include\$ver\ucrt;$sdk\Include\$ver\um;$sdk\Include\$ver\shared"
$env:LIB = "$vc\lib\x64;$sdk\Lib\$ver\ucrt\x64;$sdk\Lib\$ver\um\x64"

# Build standalone release binary (offline, uses cached crates):
cargo build --release --offline --manifest-path "freesend\desktop\src-tauri\Cargo.toml"

# Or build full .exe / .msi installer bundle:
cd "freesend\desktop"
cargo tauri build
```

Output locations once built:
- Standalone binary: `freesend\desktop\src-tauri\target\release\freesend-desktop.exe`
- Installers (from `cargo tauri build`): `freesend\desktop\src-tauri\target\release\bundle\nsis\` and `msi\`

### Using PC Desktop App with Mobile Phones
1. Start `freesend/server/server.js` locally on your PC (or deploy it using `render.yaml` / `Dockerfile`).
2. In the **FreeSend PC Desktop App**, open **Relay Settings** and set the WebSocket URL to your server (e.g. `ws://192.168.1.X:3000/ws` on LAN, or `wss://your-freesend-app.onrender.com/ws` over the internet).
3. Select files or folders on PC → click **Generate Join Code & Link** → scan the QR code or send the `#code=...` link to any mobile phone.

---

## Automated Tests

### Node.js Unit & End-to-End Suite (10/10 passing)
```powershell
cd "C:\Users\meeta\.gemini\antigravity\worktrees\fun project\recreate_altersend_free_tier\freesend"
npm test
```

### Rust Desktop Unit Tests (1/1 passing with MSVC env vars set)
```powershell
cargo test --offline --manifest-path "freesend\desktop\src-tauri\Cargo.toml"
```
