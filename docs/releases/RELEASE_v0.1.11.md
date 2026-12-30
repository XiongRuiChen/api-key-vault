# API Key Vault v0.1.11

**发布日期**：2026-12-30  
**版本主题**：独立红队安全审计加固、DNS 套接字强绑定、跨厂商 Keystore 自愈与移动端探针修复

---

## 核心变更

### 1. 独立红队安全审计修复（LAN Drop SPAKE2 与跨设备同步）
- **修复 `POST /api/lan/pair/start` 提前返回 `cB` 导致的无计费在线 PIN 预言机（Critical）**：
  - 改为 `cA` 先行确认顺序：`pair/start` 仅返回 `pB` 与盐值/MHF 参数，新增单 IP 并发握手上限（3）与过期握手失败计费；
  - `pair/finish` 优先验证客户端 `cA`（触发单 IP 封禁与跨 IP 全局自动轮换 PIN），通过后才返回 `cB` 与加密 `roomKey`；
  - 客户端（桌面浏览器与 Android 端）通过 `LanCrypto.spake2VerifyServerConfirm()` 恒定时间核验 `cB` 后再解包 `roomKey`，同步更新 `docs/LAN_PROTOCOL_v2.md`。
- **修复服务端解密同步提案字段解包错位（Critical）**：
  - `POST /api/lan-drop/sync/apply` 正确从 `decrypted.payload` 读取 `entries` / `groups` / `deletedIds`，避免审批合并时丢弃手机端独有条目。
- **消除跨设备同步结果会话归属覆盖与提案 ID 泄露（High）**：
  - 桌面前端 `public/js/lan-ui.js` 在后端已自动发布结果时不再二次调用 `/api/lan-drop/sync/publish`；
  - `publishSyncResult()` 禁止将已有 `ownerSessionId` 降级清空，且拒绝发布无会话归属的结果；
  - `GET /api/lan/sync/result/:id` 改为严格 fail-closed，并移除 `sync_request` 局域网 SSE 广播。
- **更多纵深防御加固**：
  - `sync/apply` 强制绑定提案 `id`，无匹配提案直接返回 `404`；
  - `sync-merge.mjs` 冲突裁决不再将缺省/畸形远端时间戳回退为 `Date.now()`，并过滤同批墓碑防复活；
  - `revokeDevice()` 轮换 `roomKeyHex` 时同步清空遗留同步提案与结果，为 `seenNonces`（摊还 O(1) 清理）、`sseTickets`、`sessions`、`syncResults` 增加容量上限；
  - 为 Android WebView 补齐严格 `<meta http-equiv="Content-Security-Policy">`，收紧 `lan-drop.js` 嵌入模式 `postMessage` 目标源，并将 `src/server.mjs` 的 `new URL()` 移入 `try/catch`。

### 2. DNS 校验与底层网络连接强绑定（双端消除 DNS 重绑定 TOCTOU）
- **桌面端**：在 `src/providers/sse.mjs` 实现零依赖 `pinnedFetch()`，单次 DNS 解析校验全部返回 IP（覆盖 6to4、本地 NAT64、废弃站点本地与压测段，并为 `zlib` 解压设置 `maxOutputLength` 上限），直接将验证通过的 IP 列表绑定至 `node:http` / `node:https` 底层套接字，禁用连接池并在建连后二次断言 `socket.remoteAddress`。全链路 `fetchWithTimeout`、`executeChatProbe`、`streamChatStudio` 均已接入。
- **Android 端**：在 `NetworkPolicy.kt` 新增 `createSafeDns()` 并挂载至 `VaultBridge.kt` OkHttp 客户端，在套接字 DNS 解析阶段直接拦截云元数据/链路本地/保留段及局域网越权解析。

### 3. 真实设备异常恢复与移动端探针修复
- **Android 探针「最大 Token」输入框修复**：修复 `min="64" step="1024"` 导致任意常规值（`32768` / `4096` / `8192`）均触发浏览器“请输入有效值”报错的问题（改为 `step="1" inputmode="numeric"`），并在 `styles.css` 补齐 `input[type="number"]` 磨砂玻璃样式与隐藏原生微调箭头。
- **Android 跨厂商 Keystore 自愈恢复**：抽离 `BiometricKeystoreRecovery`，严格校验 `biometric.wrap`（修复损坏 Base64 引发 UI 线程崩溃），覆盖各厂商 OTA/锁屏变更/TEE 异常的自动清理与中文引导，采用暂存别名机制确保取消重绑不破坏旧密钥，并在强生物识别下强制要求非空 `CryptoObject` 与 API 30+ `AUTH_BIOMETRIC_STRONG`。
- **Windows Hyper-V / WinNAT 端口保留回归**：抽离 `listenWithPortFallback()` 并补齐 `EACCES (-4092)` 与 `EADDRINUSE` 自动化回归用例。

---

## 自动化测试验证

- **Node.js `node:test`**：97 / 97 通过（含 DNS 套接字绑定、Hyper-V `EACCES` 回退、端到端 LAN 双向同步、红队 SPAKE2/会话隔离/时间戳回归测试）。
- **Android JUnit（CI）**：33 项单测（新增 `BiometricRecoveryTest` 与 `NetworkPolicyTest` Safe DNS 断言）。
- **双端共享模块校验**：`npm run check:shared` 通过（`public/lan-crypto.js` 与 Android 内置副本 SHA-256 完全一致）。

---

## 下载说明

| 平台 | 文件名 | 说明 |
| --- | --- | --- |
| Windows 10/11 (x64) | `APIKeyVault-v0.1.11-win-x64.zip` | 解压后双击 `APIKeyVault.exe` 启动（需 Node.js 20+） |
| Android 8.0+ | `APIKeyVault-v0.1.11-android.apk` | 固定正式签名，支持从 `v0.1.6+` 直接覆盖升级 |
