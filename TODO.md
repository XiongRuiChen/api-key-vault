# API Key Vault 待办清单

> 状态：`v0.1.6` 全部 9 项（P0 / P1 / P2）与 `v0.1.7` 全部 3 项安全演进及架构模块化重构均已落地完成，并通过双端自动化测试套件（64 项 Node.js `node:test` + 18 项 Android JUnit）。

---

## v0.1.7 专项汇总（已完成）

### 安全演进（原 v0.1.7 候选 3 项全部落地）

- [x] **PIN 预处理升级为内存困难函数（MHF）**：参考 RFC 9382 Section 3.2，将 SPAKE2 标量 `w` 默认派生由 `PBKDF2-HMAC-SHA256` 升级为 RFC 7914 `scrypt(N=16384, r=8, p=1)` 与域分离盐 `'akv-spake2-w-v2:' || sessionSalt`（客户端纯 JS 同步/分片异步实现，服务端对接 Node.js 原生 `crypto.scryptSync`），保留显式 `pbkdf2-sha256` 兼容回退；双端回归覆盖 RFC 7914 Section 12 向量 1/2/3 与 Node 原生逐字节一致性。
- [x] **会话级跨 IP 分布式猜测防护**：在单 IP 5 次失败锁定 15 分钟基础上，新增 15 分钟跨来源全局失败滑动窗口（阈值 12 次）；触发后立即自动轮换 6 位 PIN 与 `sessionSalt`、清空全部 `pendingPairs` 并清零缓存 `w`、记录内存审计日志并广播 `pin_auto_rotated` SSE 事件。
- [x] **浏览器端本地自签 HTTPS + 二维码证书指纹核验与 Android 指纹固定**：零依赖生成临时 ECDSA P-256 X.509 v3 自签名证书（`src/self-signed-cert.mjs`，含动态 `IP:<bindIp>` / `127.0.0.1` / `localhost` SAN），二维码扩展为 `#pin=<pin>&fp=<SHA-256>`，支持动态切换 TLS（`POST /api/lan-drop/tls`）；浏览器端支持指纹核对提示，Android 端由 `LanCertPinning` 对私有局域网 HTTPS 执行恒定时间（`MessageDigest.isEqual`）叶子证书 SHA-256 指纹固定并禁用重定向。

### 架构模块化、沙箱加固与测试矩阵

- **服务端模块化重构**：拆分 `src/providers/`（`openai.mjs` / `anthropic.mjs` / `gemini.mjs` / `sse.mjs`）、`src/vault/`（`backup-store.mjs` / `sync-merge.mjs`）、`src/routes/`（`vault-routes.mjs` / `probe-routes.mjs` / `lan-routes.mjs`）与 `src/self-signed-cert.mjs`，保持零第三方依赖与对外 API 门面兼容。
- **AI 文件沙箱深化加固**：扩展敏感凭据黑名单（涵盖 `.kube/config`、`kubeconfig*`、`.docker/config.json`、`docker-config.json`、`auth.json`、`application-prod.*`、`database*.*`、`.npmrc`/`.netrc`/`.pypirc`、`.crt`/`.p8`/`.mobileprovision` 等），并强化 `delete` 操作的 `O_NOFOLLOW` + 父目录 `realpath` + `dev/ino` 一致性 TOCTOU 防护。
- **双端自动化测试扩展**：
  - Node.js 零依赖 `node:test`：**64 项测试**（10 个测试文件，新增 `scrypt-rfc7914.test.mjs`、`probe-protocols.test.mjs`、`sandbox-toctou.test.mjs`、`server-auth.test.mjs` 与 `lan-drop.test.mjs` v0.1.7 用例）。
  - Android JUnit（`testDebugUnitTest`）：**18 项测试**（`VaultCryptoTest` 7 项 + `NetworkPolicyTest` 5 项 + 新增 `Spake2VectorTest` 6 项）。

---

## v0.1.6 专项归档（已完成）

### P0 · 极高优先级（安全与发布阻塞项）

- [x] **1. 重构 LAN Drop 配对与请求认证协议（消除 6 位 PIN 离线爆破与重放）**
  - 纯 JS 零依赖实现 RFC 9382 SPAKE2 (NIST P-256) 双向认证握手，配对后下发独立 `sessionId`、设备 `authKey` 及 256-bit 随机 `roomKey`；全接口采用 `X-Lan-Session` + `X-Lan-Ts` + `X-Lan-Nonce` + `X-Lan-Sig` 防重放，SSE 采用 15 秒一次性 `ticket`。
- [x] **2. 加强浏览器端 LAN Drop 的可信代码分发边界**
  - 动态计算并注入脚本 SHA-384 SRI `integrity` 哈希，移除全部内联脚本并启用严格 CSP（`script-src 'self'`），前端展示协议徽章与 HTTP 信任边界说明。
- [x] **3. 配置 Android Release 固定签名密钥（解决覆盖安装签名不一致）**
  - 已在仓库外生成 4096 位 RSA PKCS12 正式签名证书并写入 GitHub Actions Secrets，配置 `signingConfigs.release` 与 `android-build.yml` 自动签发正式 Release APK。

### P1 · 高优先级（网络隔离与移动端安全增强）

- [x] **4. LAN Drop 支持真正的单网卡 IP 绑定**
  - 默认绑定用户选中的局域网单网卡 IP（不再监听 `0.0.0.0`），并支持运行中平滑重绑（`POST /api/lan-drop/rebind`）。
- [x] **5. Android 弱生物识别降级明确提示与可选限制**
  - 暴露 `biometricMode` / `supportsStrongKeystore`，开启生物识别遇到非硬件强认证降级时弹窗明确告知并需用户显式确认。
- [x] **6. 收紧 Android 明文 HTTP 策略并增加非 HTTPS 风险提示**
  - 移除全局 `usesCleartextTraffic="true"`，引入 `network_security_config.xml` 与 `NetworkPolicy.kt`（默认放行私网 LAN、拦截公网明文 HTTP 需二次确认），并在卡片与探针页展示 `明文 HTTP` 风险标签。
- [x] **7. 补齐 Android 原生层自动化测试**
  - 新增 `VaultCryptoTest.kt` 与 `NetworkPolicyTest.kt`（JUnit + Robolectric），并接入 `.github/workflows/android-build.yml` 每次推送自动执行 `testDebugUnitTest`。

### P2 · 中优先级（跨设备体验与审计完善）

- [x] **8. 局域网同步冲突历史与一键撤销**
  - 桌面端与移动端均在合并前自动留存同步前快照，支持查看历史并一键回滚（桌面端二次验密）。
- [x] **9. 多设备可信设备管理**
  - 桌面端实时展示已配对设备列表并支持单设备一键吊销会话。
