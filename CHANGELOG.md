# Changelog

All notable changes to **API Key Vault** are documented in this file.

## [0.1.11] - 2026-12-30

### Security (Independent Red-Team Audit & Hardening)
- **SPAKE2 `cA`-First Confirmation Order (`CRITICAL-1`)**: Removed premature server confirmation tag `cB` from `POST /api/lan/pair/start` to eliminate an unmetered online PIN oracle that bypassed per-IP lockout and global 12-fail auto-rotation. Added per-IP concurrent pending-handshake cap (`MAX_PENDING_PAIRS_PER_IP = 3`), abandoned-handshake failure accounting, and `LanCrypto.spake2VerifyServerConfirm()` verification after `POST /api/lan/pair/finish` succeeds on `cA`.
- **LAN Sync Server-Side Decryption Fix (`CRITICAL-2`)**: Fixed `POST /api/lan-drop/sync/apply` reading top-level `decrypted.entries` instead of `decrypted.payload.entries`, which previously dropped mobile-only entries during desktop approval.
- **Cross-Device Sync Result Isolation (`HIGH-1`)**: Removed redundant second `/api/lan-drop/sync/publish` call in desktop `public/js/lan-ui.js`, prevented `publishSyncResult()` from downgrading `ownerSessionId` to `null`, enforced fail-closed ownership checks in `GET /api/lan/sync/result/:id`, and stopped broadcasting `sync_request` proposal IDs over LAN SSE.
- **DNS Check Bound Directly to Network Sockets**: Added zero-dependency `pinnedFetch()` in `src/providers/sse.mjs` (wiring all outbound probe/balance/studio calls through single-lookup socket IP pinning + `socket.remoteAddress` re-assertion + `zlib` `maxOutputLength` cap + 6to4/NAT64/benchmarking range checks) and `NetworkPolicy.createSafeDns()` on Android OkHttp (`VaultBridge.kt`) to eliminate DNS rebinding TOCTOU races.
- **Additional Hardening (`MEDIUM-1/2/3/4/5`, `LOW-1`)**: Enforced proposal ID binding & removed untrusted plaintext fallback in `sync/apply`; fixed missing/malformed remote timestamps defaulting to `Date.now()` in `sync-merge.mjs`; cleared `pendingSyncs`/`syncResults` on `revokeDevice()` and added bounded O(1)-pruned `seenNonces` + session/ticket/result caps; added strict CSP `<meta>` to Android WebView shell; tightened embedded `lan-drop.js` `postMessage` target origin; wrapped `new URL()` inside `try/catch` in `src/server.mjs`.

### Bug Fixes & Real-Device Recovery
- **Android Mini Probe Max Tokens Input**: Fixed `<input id="probe-max-tokens">` validation error ("请输入有效值") caused by `min="64" step="1024"` (changed to `step="1" inputmode="numeric"`) and added matching frosted-glass `input[type="number"]` styling without native spin buttons.
- **Android Cross-Vendor Keystore Exception Recovery**: Extracted `BiometricKeystoreRecovery` in `BiometricVaultAuth.kt` to safely parse/validate `biometric.wrap` (preventing uncaught Base64 UI crashes), self-heal across vendor Keystore/TEE exceptions (`KeyPermanentlyInvalidatedException`, `UnrecoverableKeyException`, `InvalidKeyException`, `AEADBadTagException`, `KeyStoreException`, `ProviderException`), preserve existing Keystore keys via staged aliases if re-enrollment is cancelled, fail closed on missing strong `CryptoObject`, and use API 30+ `setUserAuthenticationParameters`.

### Testing & Docs
- Expanded test suite to **130 automated tests** (**97 Node.js `node:test`** + **33 Android JUnit**, adding DNS socket-pinning, Windows Hyper-V `EACCES` port fallback, end-to-end LAN sync, red-team SPAKE2/isolation/timestamp regressions, `BiometricRecoveryTest`, and Android Safe DNS tests).
- Updated `docs/LAN_PROTOCOL_v2.md` to match the `cA`-first confirmation sequence and `|mhf=<mhfTag>` AAD binding.

---

## [0.1.10] - 2026-12-27

### Bug Fixes
- **Android Biometric Enrollment under Native Session Mode**: Fixed enabling fingerprint/face unlock failing with "主密码不能为空" when `state.masterPassword` is intentionally omitted from WebView JS memory. Added a dedicated `#biometric-verify-modal` on-demand password prompt (cleared on close/lock) and disk-envelope verification in `VaultBridge.enableBiometric()` before sealing into `AndroidKeyStore`.
- **Windows Hyper-V / WinNAT Port Exclusion (`EACCES`)**: Extended `src/server.mjs` port auto-fallback (`listen(0)`) to handle `EACCES` in addition to `EADDRINUSE`, and used `server.once('listening', ...)` to avoid duplicate readiness logs on fallback.

### UI Polish
- **Desktop & Probe Studio Redline Pass**: Fixed `.studio-controls` topbar overlap in Probe Studio, removed drifting background blur orbs and idle looping animations, eliminated `transition: all` in favor of explicit property transitions on `cubic-bezier(0.22, 1, 0.36, 1)`, replaced Probe Studio quick-prompt emojis with unified stroke-1.5 SVG icons, and tightened CJK typography (`line-break: strict`, `text-wrap: balance`, `tabular-nums`).

---

## [0.1.9] - 2026-12-22

### Engineering Governance, Stability & P1/P2 Completion
- **Frontend ES Modules Refactoring (Zero-Dep, Strictly Acyclic)**:
  - Split monolithic desktop `public/app.js` (~160 KB) into `public/js/{state,api,probe-ui,lan-ui,vault-ui}.js` + 136-line bootstrapper.
  - Split monolithic Android `mobile-android/app/src/main/assets/www/app.js` (~166 KB) into `js/{bridge,vault-ui,probe-ui,lan-ui}.js` + 136-line bootstrapper with all 6 Kotlin `window.__*` native callbacks explicitly mounted.
  - Added zero-dep `scripts/sync-shared.mjs` (`npm run sync:shared` / `npm run check:shared`) and recursive JS/MJS syntax checks in CI & Release workflows.
- **Security & Performance Hardening**:
  - Added non-blocking async `crypto.scrypt` (`deriveKeyAsync` / `encryptWithPasswordAsync` / `decryptWithPasswordAsync`) and wired all HTTP vault/LAN auth routes to async methods.
  - Completed P1 masked entries API: `GET /api/entries?masked=1` returns masked keys only, paired with authenticated `GET /api/entries/:id/secret` (`Cache-Control: no-store`) for on-demand copy/reveal/edit.
  - Upgraded `src/providers/sse.mjs` with `isPrivateOrReservedIp()` (obfuscated decimal/hex/octal IPv4, CGNAT, ULA, IPv4-mapped IPv6) and `assertSafeOutboundUrlAsync()` DNS-resolution SSRF/DNS-rebinding defense.
  - Added native OpenSSL `crypto` / WebCrypto `crypto.subtle` fast paths in `public/lan-crypto.js` with transparent pure-JS fallback on plain HTTP LAN.
- **Bug Fixes & Repo Hygiene**:
  - Fixed `src/server.mjs` CSP3 `frame-src` (dynamically enumerating exact local IPv4 NIC hosts so WebView2 no longer blocks the LAN Drop iframe).
  - Fixed Android `MainActivity.kt` QR scan / SAF picker / biometric prompt triggering `onStop()` auto-lock via `AutoLockGuard.kt` (monotonic `elapsedRealtime` 60s single-use exemption + 7 JUnit tests).
  - Fixed `src/providers/openai.mjs` `queryBalance()` 500k-unit low-balance heuristic via `resolveTokenUsageDivisor()`.
  - Fixed `src/sandbox-fs.mjs` POSIX/Linux backslash path normalization in `resolveSafeTarget()`.
  - Unified Android `STORAGE_LAN_URL_KEY` migration, removed `Math.random()` fallback from `genId()`, converged duplicate `VaultBridge.kt` `nativeHttpRequest`, archived `RELEASE_v0.1.*.md` to `docs/releases/`, and compressed icon assets by 91% (`1.94 MB` -> `174.8 KB`).

### Testing
- Expanded automated test suite to **92 Node.js `node:test` cases** (including `tests/fault-fuzz.test.mjs` with 7 fault-injection suites and 450+ deterministic security fuzz vectors) + **28 Android JUnit tests** (**120 total**).

---

## [0.1.8] - 2026-12-21

### Security (P0 + P1 Full Hardening)
- **Cryptography & Randomness**:
  - `src/crypto.mjs` & `VaultCrypto.kt`: enforced strict `salt=16`, `iv=12`, `authTag=16` byte lengths, `{ authTagLength: 16 }` on `createDecipheriv`, `cipher`/`kdf` envelope validation, throwing on invalid/out-of-bounds `kdfParams` (removing silent `N=16384` downgrade), and `finally` zeroization of plaintext/decrypted buffers.
  - `public/lan-crypto.js` (and Android byte-identical copy): removed `Date.now() + Math.random()` CSPRNG fallback (now fails closed), zeroized `SHA256_W` and AES-GCM scratch buffers, bound `mhf` + `mhfParams` into SPAKE2 AAD, and switched `randomScalarP256` to 48-byte wide reduction.
- **Main Vault CSP & Stored XSS Elimination**:
  - Added strict `Content-Security-Policy` to `src/server.mjs` and immediate request stream termination on oversized HTTP 413 uploads.
  - Strictly sanitized `lastTest`, `lastPing`, `lastBalance` in `normalizeEntry()` (desktop & Android), escaped all dynamic chip/status interpolations in `public/app.js` and Android `www/app.js`, and enforced `^data:image\/(png|jpeg|gif|webp);base64,` allowlist on LAN inbox image rendering.
- **Atomic Persistence & State Integrity**:
  - Rewrote `writeEnvelopeAtomic()` with random `O_EXCL` temp files + `fsyncSync`; refactored all `VaultManager` write operations to persist-before-commit; removed `delete()` before `renameTo()` in Android `VaultBridge.kt` & `BiometricVaultAuth.kt`; enforced `saveVaultFile()` return checks in Android WebView.
  - Rotated `sessionToken` on `changePassword()`, returned deep clones from `listEntries()`/`getEntry()`, enforced strict non-whitespace string passwords, added read-only resilience for KDF auto-upgrade, and clamped future sync timestamps (`Date.now() + 5 min`).
- **LAN Drop Anti-Downgrade, Session Isolation & Sandbox Root Lock**:
  - Blocked unauthenticated `body.mhf` downgrade on `POST /api/lan/pair/start`, rotated `roomKeyHex` on `revokeDevice()`, bound `syncResults` & SSE `sync_ready` to owning `sessionId`, upgraded `pendingSync` to a bounded Map, decrypted proposals server-side, and required secondary master password on `/api/backup/import` & `/api/lan-drop/sync/push`.
  - Locked `/api/sandbox/fs` to server-authorized `POST /api/sandbox/authorize` root, bound `restore` backups to source relative path with pre-overwrite safety backup, and expanded credential denylist (`.aws/credentials`, `.ssh/config`, `*.ppk`, `*.ovpn`, `tokens.txt`).
- **Outbound SSRF / Redirect / OOM & Android Native Hardening**:
  - Blocked loopback/private/link-local outbound SSRF by default, disabled automatic 302 redirects on all Node & Android OkHttp clients, enforced 10 MiB response/import/download caps, fixed Gemini `model` path encoding, masked `authType=query` preview URLs, fixed OpenAI `/responses` multi-turn `toolCalls`, and fixed balance query Lost Update race.
  - Android `MainActivity.kt` blocks all non-`ASSET_HOST` WebView subresources with HTTP 403 and notifies background auto-lock in `onStop()`; added native session-key bridge removing plaintext `masterPassword` from WebView JS memory; unified `NetworkPolicy.kt` on OkHttp `toHttpUrlOrNull()`; blocked dangerous executable extensions in `saveToDownloads`.
  - Desktop & Mobile lock cleanup now wipes all secret DOM inputs, `lanDropState`, polling/iframe, adds 30s clipboard auto-clear & reveal auto-mask, strict `postMessage` source/origin validation, and mobile unlock exponential backoff.

### Testing
- Expanded automated test suite to **80 Node.js `node:test` cases** (all passing) + **21 Android JUnit tests**.

---

## [0.1.7] - 2026-12-20

### Security
- **LAN Drop v2.1 · RFC 7914 `scrypt` PIN MHF**: Upgraded SPAKE2 scalar `w` preprocessing from `PBKDF2-HMAC-SHA256` to RFC 7914 `scrypt(N=16384, r=8, p=1)` with explicit domain-separated salt `'akv-spake2-w-v2:' || sessionSalt`. Includes zero-dependency pure JS sync and chunked non-blocking async implementations (`public/lan-crypto.js`), Node.js native `crypto.scryptSync` server acceleration, and explicit legacy `pbkdf2-sha256` fallback support.
- **LAN Drop v2.1 · Cross-IP Distributed Guessing Defense**: Added a session-level 15-minute sliding window (`GLOBAL_FAIL_THRESHOLD = 12`) complementing per-IP lockout (5 failures / 15 minutes). Reaching 12 failures across any source IPs atomically rotates the 6-digit PIN and `sessionSalt`, purges all `pendingPairs`, zeroes cached `w`, records an audit event, broadcasts `pin_auto_rotated` over SSE, and returns HTTP `429` with `pinRotated: true`.
- **LAN Drop v2.1 · Optional Local Self-Signed HTTPS & Certificate Pinning**:
  - Added zero-dependency ephemeral ECDSA P-256 X.509 v3 certificate generation (`src/self-signed-cert.mjs`) with dynamic `SubjectAltName` (`IP:<bindIp>`, `IP:127.0.0.1`, `DNS:localhost`), 7-day validity (with 5-minute clock-skew margin), and uppercase colon-separated SHA-256 DER fingerprint.
  - Extended pairing QR URLs in TLS mode to `https://<ip>:<port>/#pin=<pin>&fp=<SHA-256>` and added dynamic TLS toggling (`POST /api/lan-drop/tls`).
  - Added Android native `LanCertPinning` (`VaultBridge.kt`) using constant-time `MessageDigest.isEqual` leaf-certificate SHA-256 verification restricted strictly to private LAN HTTPS hosts with HTTP/SSL redirects disabled.
- **AI File Sandbox Hardening**: Expanded sensitive credential denylist (`.kube/config`, `kubeconfig*`, `.docker/config.json`, `docker-config.json`, `auth.json`, `application-prod.*`, `database*.*`, `.npmrc`, `.netrc`, `.pypirc`, `.crt`, `.p8`, `.mobileprovision`) and strengthened `delete` TOCTOU defense with component-wise symlink verification, parent `realpath` containment checks, and `O_NOFOLLOW` + `fstat` `dev/ino` consistency checks.

### Architecture & Refactoring
- Modularized server, vault, and protocol adapters while keeping zero npm runtime dependencies:
  - `src/providers/`: `openai.mjs`, `anthropic.mjs`, `gemini.mjs`, `sse.mjs`
  - `src/vault/`: `backup-store.mjs`, `sync-merge.mjs`
  - `src/routes/`: `vault-routes.mjs`, `probe-routes.mjs`, `lan-routes.mjs`
  - `src/self-signed-cert.mjs`

### Testing & Documentation
- Expanded automated test coverage to **64 Node.js `node:test` cases** (10 test files, including RFC 7914 §12 vectors 1/2/3, RFC 9382 Appendix B vectors, cross-IP auto-rotation, X.509 v3 TLS handshake, tri-protocol SSE/400 fallback, sandbox TOCTOU, and server auth/rebinding tests) and **18 Android JUnit tests** (`VaultCryptoTest`, `NetworkPolicyTest`, `Spake2VectorTest`).
- Updated [docs/LAN_PROTOCOL_v2.md](./docs/LAN_PROTOCOL_v2.md) to v2.1, aligned `README.md`, `README_EN.md`, `TODO.md`, `package.json`, `mobile-android/app/build.gradle.kts` (`versionCode = 17`), and `desktop/Launcher.cs` to `0.1.7`.

---

## [0.1.6] - 2026-12-20

### Security & Networking
- Rebuilt LAN Drop pairing and transport authentication on RFC 9382 SPAKE2 (NIST P-256, Appendix B verified, Montgomery ladder), IP-bound two-phase pairing, 256-bit random `roomKey` with AES-256-GCM (`AAD v2`), per-request `HMAC-SHA256` + timestamp/nonce anti-replay, 15-second one-time SSE tickets, single-NIC IP binding with live rebind, per-device session revocation, and SHA-384 SRI + strict CSP for browser assets.
- Added stable Android Release APK signing configuration, explicit warning/confirmation for non-hardware biometric fallback, tightened Android cleartext HTTP policy (`NetworkPolicy.kt` + `network_security_config.xml`), and bidirectional LAN sync conflict snapshots with one-click rollback.
- Introduced Android JUnit test suite (`VaultCryptoTest`, `NetworkPolicyTest`) in CI.

### Probe Studio & Streaming
- Added SSE silent disconnect detection (`streamDropped`), 180-second idle timeout for long-reasoning models, thinking `off` mode with HTTP 400 smart parameter fallback across desktop and Android, default `max_tokens` bumped to `32768`, and auto-stitching of continued HTML/SVG output into the live preview sandbox.
