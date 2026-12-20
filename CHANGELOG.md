# Changelog

All notable changes to **API Key Vault** are documented in this file.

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
