<div align="center">

# ✨ API Key Vault · Local Encrypted AI Relay Manager

[中文](./README.md) | **English**

*Whoa! Still tossing your AI relay URLs and API keys into random notes and chat logs?! Hand them over to me, Gemini-Nai, and I'll lock them all neatly inside your local encrypted vault~!*

![Zero Dependencies](https://img.shields.io/badge/Node.js-20%2B%20Zero--Dep-6366f1?style=flat-square)
![Encryption](https://img.shields.io/badge/Crypto-scrypt%20%2B%20AES--256--GCM-10b981?style=flat-square)
![Windows Desktop](https://img.shields.io/badge/Windows-Native%20WebView2%20EXE-0ea5e9?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square)

</div>

---

## 🎀 Hi! I'm Gemini-Nai~

Tried a dozen different AI API relays and now your API keys are scattered across browser tabs, sticky notes, and chat histories?!
**Ha—! Never again!**

**API Key Vault** is a **local-first, encrypted workspace** I built from scratch with **zero npm runtime dependencies**! Every key is encrypted with your master password right on your own machine—wrapped in four gorgeous frosted-glass themes, a native Windows 11 WebView2 desktop client with live theme-synced titlebars, a native Android companion app, multi-protocol live chat probing, and balance checking! *Whoosh~* Everything stays neat, fast, and locked tight!

### Security Model & Scope (v0.1.6)

| Layer | Implementation | Explicit Boundary |
| :--- | :--- | :--- |
| **Encryption at Rest** | Native `scrypt` (Node OpenSSL / BouncyCastle `N=65536, r=8, p=1`) + `AES-256-GCM` + `AAD v2` | Zero plaintext on disk; while unlocked, decrypted entries reside in process memory and cannot defend against an already root/admin-compromised OS dumping live memory |
| **LAN Cross-Device Sync** | RFC 9382 **SPAKE2 (P-256)** pairing + 256-bit random `roomKey` + per-request `HMAC-SHA256` & nonce anti-replay + single-NIC binding (see [docs/LAN_PROTOCOL_v2.md](./docs/LAN_PROTOCOL_v2.md)) | Off by default, RAM-only relay, per-device session revocation; browser UI loads over LAN HTTP (with SHA-384 SRI & strict CSP), so the offline-bundled Android app is recommended for highest-sensitivity keys |
| **Android Biometrics** | Prefers hardware-backed strong `AndroidKeyStore`; unsupported devices explicitly warn and require user confirmation before enabling app-level fallback | Transparent security mode badge; never silently downgrades |
| **AI File Sandbox** | Path/symlink race checks + credential blacklist + human diff approval for writes/deletes + `.akv-backups` rollback | Directory-level confinement, not OS-level container virtualization |

---

## 📸 Screenshots

<table>
  <tr>
    <td align="center" width="50%">
      <img src="./docs/screenshots/main-atelier.png" alt="Main Dashboard · Atelier" />
      <br /><sub><b>Main Dashboard · Atelier</b> — Site Accordion, Multi-Key Management & Balance Alerts</sub>
    </td>
    <td align="center" width="50%">
      <img src="./docs/screenshots/main-ivory.png" alt="Main Dashboard · Ivory" />
      <br /><sub><b>Main Dashboard · Ivory</b> — Radial View Transitions Theme Switching</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="./docs/screenshots/probe-studio.png" alt="Standalone Probe Studio" />
      <br /><sub><b>Standalone Probe Studio</b> — Multi-Turn SSE Workbench & Live HTML/SVG Sandbox</sub>
    </td>
    <td align="center" width="50%">
      <img src="./docs/screenshots/lock-atelier.png" alt="Encrypted Lock Screen" />
      <br /><sub><b>Local Lock Screen</b> — scrypt + AES-256-GCM Encryption at Rest</sub>
    </td>
  </tr>
</table>

---

## 🌟 Highlights & Features

### 🔐 1. Local-First Strong Encryption (Secrets at Rest Stay Local)
- **AES-256-GCM + scrypt (`N=65536, r=8, p=1`)**: Derives a 256-bit key from your master password and writes atomically to `data/vault.enc.json`. Zero plaintext keys ever touch your disk! Legacy vaults (`N=16384`) are seamlessly upgraded upon unlock.
- **Defense-in-Depth Local Server**:
  - Binds strictly to `127.0.0.1` with `Host`, `Origin`, and custom client-header verification to block CSRF and DNS rebinding attacks.
  - Exponential backoff rate limiting (`429`) after 3 consecutive failed unlock or re-authentication attempts.
  - **15-minute idle auto-lock** that zeroes the in-memory key buffer automatically, plus instant one-click lock.
  - Disables browser autofill & password-saving bubbles at both the form level and the native WebView2 API level.
- **Encrypted Backup & Restore**: Recommends `.enc.json` encrypted backups; **exporting plaintext JSON requires re-entering your master password** with a clear security warning; supports **Merge (deduplicated)** or **Replace** import modes.

### 🗂️ 2. Site-Grouped Accordion · Multi-Key per Relay · Custom Groups
- **Site Accordion & Card Grid Views**:
  - Collapse dozens of relays into ultra-clean frosted glass rows showing endpoint URL (one-click copy), latency, model count, balance, and key count at a glance.
  - Expand any relay to inspect all of its **individual API keys**, each with its own label, visibility toggle, copy button, per-key probe/balance actions, and an inline **"+ Add New Key"** shortcut!
- **One-Click Lossless Merge by Endpoint**:
  - Already saved multiple records for the same relay? Click **"Merge Keys by Site"** in the sidebar to preview and losslessly merge duplicate endpoints (matching scheme + host + port, smartly normalizing `/v1`), **100% preserving your original record names** as key labels, along with all tags, models, and notes!
- **Custom Groups & Instant Search**: Create, rename, and delete custom groups right in the sidebar. Search by site name, Base URL, tags, notes, or **even by model ID** (e.g. `claude-3-7`) to see which relays support it!
- **One-Click Copy**: Copy Base URL, API Key, or ready-to-paste `.env`, PowerShell, and Bash environment snippets.

### ⚡ 3. Tri-Protocol Probing, Standalone Probe Studio & HTML/SVG Sandbox
- **Connectivity & Model Fetching**: Supports **OpenAI, Anthropic, and Gemini** protocols, measures round-trip latency, and lets you search and one-click copy any fetched model ID.
- **Standalone Probe Studio**: Pop out a dedicated multi-turn streaming SSE workbench (sharing WebView2 session state automatically) with real **TTFT** metrics, toggleable reasoning chain visibility, per-message deletion, drag-and-drop text/code/image attachments, and smooth zero-flicker streaming indicators.
- **Live HTML / SVG Sandbox & Direct File Delivery**: Automatically previews model-generated HTML/SVG blocks inside an isolated `<iframe sandbox="allow-scripts allow-modals">` with editable source sync; supports `deliver_file` file cards, `16384` default `max_tokens` + **"↻ Continue"** button, and optional strictly bounded local sandbox workspace tools (blocking path traversal, drive roots, system folders, and the vault's own directory).
- **Balance & Wallet Queries (Customizable!)**:
  - Automatically probes standard New-API / One-API token endpoints (`/api/usage/token` and `/v1/dashboard/billing/*`) by default.
  - Switch to the **"03 Balance Endpoint"** tab in the relay editor to configure any custom URL, HTTP method, auth mode (Bearer / `x-api-key` / Query / custom headers such as `New-Api-User` + Access Token), JSON dot-paths (e.g. `data.quota`, `balance_infos.0.total_balance`), divisor, currency (`$` / `¥`), and scope (Account Wallet vs. Key Quota). Includes one-click presets for **New-API Account Wallet, DeepSeek, SiliconFlow, and OpenRouter**, plus a **live test & raw JSON preview** button!

### 🎨 4. Quiet Editorial Luxury UI & Native Windows 11 Desktop Client
- Redesigned around an **Architectural Quiet Editorial Luxury** design language with four curated themes (**Atelier**, **Ivory**, **Graphite**, and **Abyss**), featuring **View Transitions radial theme diffusion**, **Comfortable / Compact density toggle**, crisp 1px hairlines, inverted high-contrast CTAs, zero-flicker single-card partial patching, a numbered 3-tab relay editor (`01`–`03` + drag-to-reorder keys + equal-height JSON preview), frosted double-click danger confirmations, a `Ctrl+K` Command Palette, 3-way concurrent batch speed/balance queues with a live progress bar, and an expiry/low-balance alert strip!
- Build a native **Windows WebView2 `APIKeyVault.exe`** in one command: no console window, custom multi-size HD icon, single-instance focus, system tray controls, automatic backend cleanup on exit, and **live DWM titlebar color syncing** across all four themes!

---

## 🚀 Quick Start

### Requirements
- **Node.js 20+** (zero npm dependencies—no `npm install` needed!)
- Windows native desktop `.exe`: Windows 10/11 (uses built-in WebView2 Runtime; `.NET Framework 4.x` `csc.exe` is only needed if building from source)

### Option 1: Download Portable Windows / Android Releases (Recommended)
1. **Windows Desktop**: Download the latest `APIKeyVault-v0.1.6-win-x64.zip` from [GitHub Releases](https://github.com/XiongRuiChen/api-key-vault/releases/latest), extract it anywhere, and double-click **`APIKeyVault.exe`**.
2. **Android Mobile App**: Download `APIKeyVault-v0.1.6-android.apk` from the same Release page for stably signed in-place updates, biometric unlock, SPAKE2 (P-256) LAN bidirectional encrypted vault sync, and 100% `vault.enc.json` compatibility with Desktop.
3. Right-click the Windows system tray icon to create a Desktop shortcut, open the `data` directory, toggle minimize-to-tray, or lock & exit.
> Upgrading: keep your existing `data/` folder and overwrite the remaining files; legacy vaults automatically upgrade their `scrypt` parameters to `N=65536` on next unlock.

### Option 2: Run from Source (Windows / macOS / Linux)
```bash
git clone https://github.com/XiongRuiChen/api-key-vault.git
cd api-key-vault
npm start
```
Open `http://127.0.0.1:3842` in your browser!
> Tip: Customize the port via `PORT=4000`, or adjust idle auto-lock minutes via `VAULT_IDLE_MINUTES=30` (`0` disables auto-lock).

### Option 3: Build the Native Windows Client (`APIKeyVault.exe`) from Source
```powershell
npm run build:exe
```
This script generates the HD multi-size icon, fetches the official `Microsoft.Web.WebView2` assemblies into `desktop/lib/`, and compiles **`APIKeyVault.exe`** in the project root.

### Run Automated Tests (Zero-Dep `node:test`)
```bash
npm test
```
Runs the built-in test suite covering crypto compatibility (including legacy `N=16384` auto-upgrade), sandbox boundary & symlink-escape checks, and backup/restore + unlock rate-limiting verification.

---

## 📁 Project Structure

```text
api-key-vault/
├── src/
│   ├── server.mjs          # Zero-dep local HTTP server, security guards, SSE proxy & REST API
│   ├── crypto.mjs          # scrypt KDF + AES-256-GCM encryption
│   ├── vault.mjs           # Encrypted vault, multi-key, custom groups & lossless merge
│   ├── probe.mjs           # OpenAI/Anthropic/Gemini model fetch, multi-turn SSE & balance
│   └── sandbox-fs.mjs      # Strictly bounded local workspace file tools
├── public/
│   ├── index.html          # Main UI & modal templates
│   ├── styles.css          # 4 editorial luxury themes, accordion & card layouts
│   ├── app.js              # Frontend state, Command Palette, batch queues & modal guards
│   ├── probe.html / .css / .js # Standalone Probe Studio & live HTML/SVG sandbox
│   └── app-icon.png / favicon.ico # Custom multi-size application icon
├── desktop/
│   ├── Launcher.cs         # Native Windows WebView2 host (DWM titlebar sync + child windows + tray)
│   └── build-exe.ps1       # 7-size ICO generator & APIKeyVault.exe compiler
├── docs/screenshots/       # Showcase screenshots for README
├── tests/                  # Zero-dep node:test suite (crypto / sandbox / backup & restore)
├── start.bat               # Windows quick launcher
├── package.json
└── LICENSE
```

---

## 🛡️ Security Model & Known Limitations

To keep expectations transparent and accurate, here are the exact security boundaries of API Key Vault:

1. **Master Password Strength Matters**:
   - The minimum master password length is 8 characters, using `scrypt (N=65536, r=8, p=1)` to derive the AES-256-GCM key (legacy `N=16384` vaults are automatically upgraded on unlock).
   - **Do not rely on AES-256 to excuse a weak password.** Always use a **12+ character unique random password or passphrase**—the UI provides a real-time strength indicator during setup and password changes.
2. **API Keys Leave Your Machine During Active Probing**:
   - Your encrypted vault file and master password **never leave your local machine**.
   - However, when you actively trigger **Connectivity Test / Fetch Models / Chat Probe / Balance Check**, the app must place the selected API key in the HTTP request headers sent to the relay endpoint URL you configured. Always verify that you trust the relay provider you configure.
3. **In-Memory Security Boundaries (Node.js / V8)**:
   - Locking the vault zeroes the derived key `Buffer` (`key.fill(0)`) and drops references to decrypted objects. Because JavaScript strings are immutable and garbage-collected by V8, physical erasure of every historical string copy in RAM cannot be strictly guaranteed.
   - This tool is designed to protect **secrets at rest** (e.g., disk theft, cloud-sync leaks, accidental Git commits), not to defend against privileged memory-dumping malware on an already-compromised host.
4. **Plaintext Backup Risk & Password Re-Verification**:
   - Prefer **"Export Encrypted Backup (`.enc.json`)"** for routine backups.
   - **"Export Plaintext JSON"** requires re-verifying your current master password via `POST /api/backup/export` (protected by the same brute-force backoff). Anyone who obtains an exported plaintext JSON file has direct access to all keys inside—store it carefully and delete it once no longer needed.
5. **General Reminders**:
   - **Remember your master password!** Everything is encrypted locally—if you lose it, even I can't recover your vault!
   - **Never** commit your `data/` folder or plaintext backups to a public repository (already excluded in `.gitignore`).

---

## 💝 Credits

- **[@XiongRuiChen](https://github.com/XiongRuiChen)** — Creator, Product Direction & UX Polish
- **Gemini-Nai (基米奈)** — Architecture, Full-Stack Implementation & Native Windows WebView2 Client
- **Claude** — Local Security Hardening & Frosted-Glass UI Refinement

---

<div align="center">

If this vault saves you from hunting down lost API keys, drop a ⭐ Star! *Whoosh~!*

</div>
