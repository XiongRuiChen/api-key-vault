<div align="center">

<img src="./public/app-icon.png" width="96" height="96" alt="API Key Vault Logo" />

# API Key Vault

### Local-First Encrypted AI Relay Manager · Cross-Device Sync · Tri-Protocol Probe Studio

[中文](./README.md) · **English**

<p>
  <a href="https://github.com/XiongRuiChen/api-key-vault/releases/latest">
    <img src="https://img.shields.io/badge/Release-v0.1.8-18181b?style=flat-square&logo=github" alt="Release v0.1.8" />
  </a>
  <img src="https://img.shields.io/badge/Node.js-20%2B%20Zero--Dep-6366f1?style=flat-square&logo=node.js&logoColor=white" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/Crypto-scrypt%20%2B%20AES--256--GCM-10b981?style=flat-square" alt="Encryption" />
  <img src="https://img.shields.io/badge/Clients-Windows%20WebView2%20%7C%20Android-0ea5e9?style=flat-square" alt="Clients" />
  <img src="https://img.shields.io/badge/Tests-101%20Passed%20(80%20Node%20%2B%2021%20Android)-22c55e?style=flat-square" alt="Tests" />
  <a href="./LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square" alt="License MIT" />
  </a>
</p>

<p>
  <a href="#screenshots">Screenshots</a> ·
  <a href="#key-features">Key Features</a> ·
  <a href="#architecture--security-model">Architecture &amp; Security</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#testing--verification">Testing</a> ·
  <a href="./TODO.md">Roadmap &amp; TODO</a>
</p>

*Still scattering your AI relay URLs and API keys across sticky notes, chat logs, and browser tabs?<br/>Hand them over to Gemini-Nai and lock everything neatly inside your local encrypted vault~!*

</div>

---

## Overview

**API Key Vault** is a **local-first, encrypted workbench** built for developers juggling multiple AI API relays and models:

- **Zero npm runtime dependencies**: Powered purely by Node.js 20+ built-in modules and OpenSSL crypto—no `npm install` required.
- **Native Desktop & Mobile Clients**: Ships with a **Windows 11 WebView2 desktop app** (live DWM theme-synced titlebar + system tray) and a **native Android companion app** (biometric unlock + offline vault) sharing 100% compatible `vault.enc.json` files.
- **Built-in Tri-Protocol Probing**: Native **OpenAI / Anthropic / Gemini** connectivity checks, model search, balance/wallet queries, standalone **Probe Studio** streaming chat, and an isolated **HTML/SVG live sandbox**.
- **LAN Drop v2.1 Encrypted Sync**: Ephemeral RAM-only LAN transfer and bidirectional vault sync powered by RFC 9382 **SPAKE2 (P-256)** + RFC 7914 **scrypt**.

---

## Screenshots

<table>
  <tr>
    <td align="center" width="50%">
      <img src="./docs/screenshots/main-atelier.png" alt="Main Dashboard · Atelier" />
      <br />
      <sub><b>Main Dashboard · Atelier</b><br/>Site Accordion, Multi-Key Management &amp; Balance/Expiry Alerts</sub>
    </td>
    <td align="center" width="50%">
      <img src="./docs/screenshots/main-ivory.png" alt="Main Dashboard · Ivory" />
      <br />
      <sub><b>Main Dashboard · Ivory</b><br/>4 Quiet Editorial Themes with Radial View Transitions</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="./docs/screenshots/probe-studio.png" alt="Standalone Probe Studio" />
      <br />
      <sub><b>Standalone Probe Studio</b><br/>Multi-Turn SSE Streaming, TTFT Metrics &amp; Live HTML/SVG Sandbox</sub>
    </td>
    <td align="center" width="50%">
      <img src="./docs/screenshots/lock-atelier.png" alt="Encrypted Lock Screen" />
      <br />
      <sub><b>Local Encrypted Lock Screen</b><br/>scrypt (N=65536) + AES-256-GCM (AAD v2) Protection at Rest</sub>
    </td>
  </tr>
</table>

---

## Key Features

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>Strong Local Encryption &amp; Atomicity</h3>
      <ul>
        <li><b>AES-256-GCM + scrypt</b> (<code>N=65536, r=8, p=1</code>) with <code>AAD v2</code>, strict <code>salt / iv / authTag</code> length validation, and seamless legacy vault upgrades.</li>
        <li><b>Crash-Safe Persistence</b>: Random temp file + <code>O_EXCL</code> + <code>fsyncSync</code>; every write clones, encrypts, and persists to disk before committing to memory.</li>
        <li><b>Defense-in-Depth Sessions</b>: Strict CSP, <code>127.0.0.1</code>-only bind, token rotation on password change, 15-min idle auto-lock, 30s clipboard auto-clear, and 30s reveal auto-mask.</li>
        <li><b>Safe Backup &amp; Rollback</b>: Recommends <code>.enc.json</code> backups; plaintext export and full import require password re-verification and save pre-import snapshots.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>Multi-Key Relays &amp; Instant Lookup</h3>
      <ul>
        <li><b>Accordion &amp; Card Grid Views</b>: Scan dozens of relays at a glance (latency, models, balance, key count) and expand any site for per-key testing or inline <code>+ Add New Key</code>.</li>
        <li><b>Lossless Merge by Endpoint</b>: Consolidate duplicate entries for the same relay (scheme + host + port, normalizing <code>/v1</code>) while preserving every key label, tag, model, and note.</li>
        <li><b>Reverse Search by Model ID</b>: Type any model name (e.g. <code>claude-3-7</code>) in search to instantly find which relays support it, plus custom groups and a <code>Ctrl+K</code> Command Palette.</li>
        <li><b>One-Click Snippets</b>: Copy Base URL, API Key, or ready-to-paste <code>.env</code>, PowerShell, and Bash snippets.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>Tri-Protocol Probing &amp; Probe Studio</h3>
      <ul>
        <li><b>OpenAI / Anthropic / Gemini</b>: Connectivity &amp; model fetching, real <code>TTFT</code> latency, collapsible reasoning chains, and stream-drop continuation.</li>
        <li><b>Standalone Sub-Window</b>: Pop out a dedicated multi-turn SSE workbench sharing WebView2 session auth, with drag-and-drop text/code/image attachments and <code>deliver_file</code> cards.</li>
        <li><b>Live HTML/SVG Sandbox &amp; Bounded FS</b>: Isolated <code>iframe</code> preview with live source editing; optional server-locked workspace tools with human diff approval and isolated <code>.akv-backups</code>.</li>
        <li><b>Custom Balance / Wallet Queries</b>: Presets for New-API, DeepSeek, SiliconFlow, and OpenRouter, plus custom URL, headers, JSON dot-paths, and live raw JSON preview.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>LAN Drop v2.1 &amp; Android Companion</h3>
      <ul>
        <li><b>RFC 9382 SPAKE2 (P-256)</b> pairing + RFC 7914 <code>scrypt</code> PIN MHF + 256-bit random <code>roomKey</code> + per-request HMAC anti-replay.</li>
        <li><b>Single-NIC Bind &amp; Optional Self-Signed HTTPS</b>: Zero-dep ephemeral ECDSA P-256 X.509 v3 cert with QR <code>#fp=</code> fingerprint and Android constant-time leaf-cert pinning.</li>
        <li><b>Bidirectional Encrypted Sync</b>: Off by default, RAM-only relay, per-device revocation with instant room-key rotation, and one-click rollback snapshots.</li>
        <li><b>Native Android App</b>: Hardware-backed <code>AndroidKeyStore</code> biometrics, native session-key custody, background auto-lock, and 100% <code>vault.enc.json</code> parity with Desktop.</li>
      </ul>
    </td>
  </tr>
</table>

---

## Architecture & Security Model

```mermaid
flowchart LR
    subgraph Desktop["Windows / Desktop (127.0.0.1)"]
        UI["WebView2 / Browser UI<br/>Strict CSP · 4 Editorial Themes"]
        SRV["Zero-Dep Node.js Server<br/>vault / probe / sandbox-fs"]
        FILE[("data/vault.enc.json<br/>scrypt N=65536 + AES-256-GCM")]
        UI <-->|X-Vault-Token| SRV
        SRV <-->|O_EXCL + fsync| FILE
    end

    subgraph LAN["LAN Drop v2.1 (On-Demand · RAM-Only)"]
        SYNC["Single-NIC Bind · Optional ECDSA HTTPS<br/>SPAKE2 (P-256 + scrypt) · HMAC Anti-Replay"]
    end

    subgraph Mobile["Native Android Companion"]
        KT["Kotlin Native Layer<br/>Keystore Biometrics · Session-Key Custody<br/>OkHttp Cert Pinning"]
        MWV["Offline WebView UI<br/>Non-Local Requests 403 Blocked"]
        KT <--> MWV
    end

    SRV <-->|Manual Toggle| SYNC
    SYNC <-->|E2E Encrypted Sync| KT
```

| Security Layer | Implementation (v0.1.8) | Explicit Boundary |
| :--- | :--- | :--- |
| **Encryption at Rest** | Native `scrypt (N=65536, r=8, p=1)` + `AES-256-GCM` + `AAD v2` + strict length checks | Zero plaintext on disk; unlocked entries reside in process RAM and cannot defend against privileged memory-dumping malware |
| **LAN Sync Protocol** | RFC 9382 SPAKE2 (P-256) + RFC 7914 `scrypt` MHF + 256-bit `roomKey` + HMAC/nonce anti-replay + per-IP & cross-IP PIN auto-rotation + optional self-signed HTTPS (see [docs/LAN_PROTOCOL_v2.md](./docs/LAN_PROTOCOL_v2.md)) | Off by default, RAM-only relay, `roomKey` rotated on device revoke; offline Android app with native cert pinning is recommended for highest-sensitivity sync |
| **Outbound & SSRF Guard** | Blocks loopback/private/link-local hosts by default (`allowLocalRelay` opt-in); disables 302 auto-redirects globally; 10 MiB response cap | Active probing sends the chosen key to the relay URL you configured; always verify trust in your relay provider |
| **Android Biometrics** | Prefers hardware-backed strong `AndroidKeyStore`, keeps derived session key in Kotlin memory, auto-locks in background | Explicitly warns and requires user confirmation before allowing software fallback on unsupported devices |
| **AI File Sandbox** | Server-locked single workspace root + component-wise symlink checks + `O_NOFOLLOW`/`dev+ino` TOCTOU defense + credential denylist + human diff approval + isolated `.akv-backups` | Directory-level confinement, not OS-level container virtualization |

<details>
<summary><b>Expand: Additional Security Notes &amp; Operational Reminders</b></summary>

1. **Master Password Strength Matters**: Minimum 8 non-whitespace characters, but AES-256 does not excuse weak passwords—use a **12+ character unique random password or passphrase**.
2. **In-Memory Boundaries (Node.js / V8)**: Locking zeroes key buffers (`Buffer.fill(0)`), but immutable JS strings and V8 GC mean physical RAM erasure cannot be strictly guaranteed; the core threat model is protecting secrets at rest.
3. **Plaintext Backups**: Prefer `.enc.json` encrypted backups; plaintext JSON export requires re-entering your master password and should be deleted promptly after migration.
4. **Never Lose Your Master Password or Commit `data/`**: Everything is encrypted locally with no recovery backdoor; `data/` is excluded by `.gitignore`.

</details>

---

## Quick Start

### Option 1: Download Prebuilt Releases (Recommended)

Grab the latest release from **[GitHub Releases](https://github.com/XiongRuiChen/api-key-vault/releases/latest)**:

| Platform | Asset | Notes |
| :--- | :--- | :--- |
| **Windows 10/11 (x64)** | `APIKeyVault-v0.1.8-win-x64.zip` | Portable bundle—extract and double-click `APIKeyVault.exe` (built-in WebView2, requires Node.js 20+) |
| **Android 8.0+** | `APIKeyVault-v0.1.8-android.apk` | Stably signed release APK for seamless upgrades from `v0.1.6+`, offline vault & QR sync |

> **Upgrading**: Keep your existing `data/` folder and overwrite the remaining files on Windows. Right-click the system tray icon to create a Desktop shortcut, open `data/`, or toggle minimize-to-tray.

### Option 2: Run from Source (Windows / macOS / Linux)

```bash
git clone https://github.com/XiongRuiChen/api-key-vault.git
cd api-key-vault
npm start
```

Open `http://127.0.0.1:3842` in your browser (zero `npm install` needed).

> Environment variables: `PORT=4000` to change the port; `VAULT_IDLE_MINUTES=30` to adjust idle auto-lock minutes (default `15`, `0` disables).

### Option 3: Build the Native Windows Client from Source

```powershell
npm run build:exe
```

Generates the 7-size HD ICO, fetches official `Microsoft.Web.WebView2` assemblies into `desktop/lib/`, and compiles **`APIKeyVault.exe`** in the repo root.

---

## Testing & Verification

```bash
npm test
```

| Suite | Count | Coverage |
| :--- | :---: | :--- |
| **Zero-Dep Node.js `node:test`** | **80 tests** | `scrypt` / `AES-256-GCM` / `AAD v2` strict length checks & legacy auto-upgrade; RFC 7914 `scrypt` & RFC 9382 `SPAKE2` official test vectors; LAN Drop v2.1 (anti-MHF downgrade, `roomKey` rotation on revoke, session-isolated sync, cross-IP PIN rotation, self-signed X.509 v3 HTTPS); tri-protocol SSE streaming & SSRF/302 blocking; server-locked sandbox & cross-file restore blocking; main-vault CSP, token rotation on password change & atomic persistence |
| **Android Native JUnit (CI)** | **21 tests** | `VaultCryptoTest` (AAD v2, length checks & Desktop parity), `NetworkPolicyTest` (OkHttp URL parsing & private-LAN guards), `Spake2VectorTest` (RFC 7914 vectors & `LanCertPinning` enforcement) |

---

## Project Structure

<details>
<summary><b>Expand Full Directory Tree</b></summary>

```text
api-key-vault/
├── src/
│   ├── server.mjs              # Zero-dep local HTTP server entrypoint, strict CSP & route dispatch
│   ├── crypto.mjs              # scrypt KDF + AES-256-GCM encryption (AAD v2 + buffer zeroing)
│   ├── vault.mjs               # Encrypted vault facade (persist-before-commit & backoff lock)
│   ├── vault/
│   │   ├── backup-store.mjs    # O_EXCL + fsync atomic writes, backup sanitization & snapshots
│   │   └── sync-merge.mjs      # Lossless site merge, bidirectional sync & timestamp clamping
│   ├── probe.mjs               # Unified tri-protocol probing & chat workbench facade
│   ├── providers/
│   │   ├── openai.mjs          # OpenAI adapter (/responses multi-turn tools & balance queries)
│   │   ├── anthropic.mjs       # Anthropic adapter (thinking / tool_use)
│   │   ├── gemini.mjs          # Gemini adapter (thought / functionCall)
│   │   └── sse.mjs             # SSE streaming, SSRF/redirect guards, idle timeout & size caps
│   ├── routes/
│   │   ├── vault-routes.mjs    # Vault auth, entries, groups, backup & theme routes
│   │   ├── probe-routes.mjs    # Connectivity, streaming probe, balance & sandbox routes
│   │   └── lan-routes.mjs      # LAN Drop lifecycle, rebind, TLS toggle, revoke & sync routes
│   ├── lan-drop.mjs            # Ephemeral LAN Drop (SPAKE2 + scrypt MHF & session isolation)
│   ├── self-signed-cert.mjs    # Zero-dep ephemeral ECDSA P-256 X.509 v3 cert generator
│   └── sandbox-fs.mjs          # Server-locked workspace tools (denylist + O_NOFOLLOW TOCTOU)
├── public/                     # Main UI, 4 editorial themes, Probe Studio & browser LAN Drop
├── desktop/                    # Native Windows WebView2 host (Launcher.cs) & build script
├── mobile-android/             # Native Android app (Kotlin + Keystore + OkHttp + JUnit)
├── docs/
│   ├── LAN_PROTOCOL_v2.md      # LAN Drop v2.1 cryptographic protocol spec & trust boundaries
│   ├── releases/               # Archived release notes (v0.1.3 ~ v0.1.8)
│   └── screenshots/            # Showcase screenshots for README
├── tests/                      # 80 zero-dep node:test automated test cases
├── CHANGELOG.md                # Release changelog
├── TODO.md                     # Security audit remediation log & refactoring roadmap
├── package.json
└── LICENSE
```

</details>

---

## Credits

- **[@XiongRuiChen](https://github.com/XiongRuiChen)** — Creator, Product Direction & UX Polish
- **Gemini-Nai (基米奈)** — Architecture, Full-Stack Implementation & Windows / Android Clients
- **Claude** — Local Security Hardening & Quiet Editorial UI Refinement

---

<div align="center">

If this vault saves you from hunting down lost API keys, consider dropping a **Star**~

</div>
