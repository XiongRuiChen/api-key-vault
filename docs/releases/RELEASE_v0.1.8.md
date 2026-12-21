# API Key Vault v0.1.8 — 全链路红队安全审计 P0 + P1 清零版

本版本基于全链路源码红队安全审计清单，对 **Windows 桌面端、Node.js 服务端、LAN Drop 局域网密传协议、AI Probe 代理、文件沙箱以及 Android 原生与 WebView 客户端** 完成了 P0 + P1 级安全漏洞全面清零。

---

## 一、P0 致命漏洞与防毁库全面闭环

1. **密码学核心校验与随机源加固**
   - `src/crypto.mjs` & `VaultCrypto.kt`：严格校验 `salt = 16`、`iv = 12`、`authTag = 16` 字节长度、`{ authTagLength: 16 }`、`cipher`/`kdf` 算法匹配；`resolveScryptParams` 取消静默降级，仅旧版缺省 `kdfParams` 回退 `N=16384`，非法/越界参数直接抛出异常；加解密临时明文缓冲在 `finally` 中清零。
   - `public/lan-crypto.js`（与 Android 逐字节一致）：彻底移除 `Math.random()` 弱随机源兜底，清零 `SHA256_W` 与 AES-GCM 轮密钥/临时缓冲，SPAKE2 AAD 绑定 `mhf` 算法，修正 `randomScalarP256` 48 字节宽归约。
2. **主金库严格 CSP 与双端存储型 XSS 封堵**
   - `src/server.mjs` 补全严格 `Content-Security-Policy` 响应头，并在请求体超限（HTTP 413）时暂停并销毁请求流。
   - 双端 `normalizeEntry()` 严格清洗 `lastTest`/`lastPing`/`lastBalance`；桌面端 `public/app.js` 与 Android `www/app.js` 补全全部状态/数值字段 `esc()` 转义与图片附件 `^data:image/(png|jpeg|gif|webp);base64,` 白名单校验。
3. **双端原子落盘与内存一致性（防毁库）**
   - `src/vault/backup-store.mjs` 重写 `writeEnvelopeAtomic()` 为随机临时文件名 + `O_EXCL` + `fsyncSync`；`src/vault.mjs` 所有写操作改为「克隆副本 -> 先加密写盘 -> 成功再提交内存」。
   - Android `VaultBridge.kt` & `BiometricVaultAuth.kt` 删除 `renameTo()` 前的 `delete()`，避免覆盖瞬间崩溃毁库；WebView 强制校验 `saveVaultFile()` 返回值。
4. **鉴权、会话轮换、沙箱锁根与原生会话密钥**
   - `changePassword()` 改密后立即轮换并返回新 `sessionToken`；`POST /api/backup/import` 与 `POST /api/lan-drop/sync/push` 强制二次校验主密码并留存导入前快照；`/api/sandbox/fs` 绑定服务端 `POST /api/sandbox/authorize` 授权根目录。
   - Android 端新增原生层 `unlockVaultSession` / `saveVaultSession` / `lockVaultSession`，移除常驻 WebView JS 内存的明文主密码。
5. **LAN Drop 防降级、会话隔离与 Android 锁网**
   - 堵死 `POST /api/lan/pair/start` 未认证 `mhf` 降级；`revokeDevice()` 同步轮换 `roomKeyHex`；`syncResults` 与 `sync_ready` SSE 严格按 `sessionId` 隔离；`pendingSyncs` 升级为上限 5 条的 Map，服务端直接解密提案信封。
   - Android 共享 `httpClient` 关闭自动重定向，`NetworkPolicy.kt` 统一采用 OkHttp `toHttpUrlOrNull()`，`MainActivity.kt` 对非本地子资源返回 `403` 并在 `onStop()` 触发后台上锁通知。

---

## 二、P1 纵深防御与竞态修复

- **出站 SSRF / 重定向 / OOM 防护**：默认拦截回环/内网/云元数据地址（显式 `allowLocalRelay` 才放行），禁用自动 302 重定向，统一 10 MiB 响应/导入/下载上限与 `.apk` 下载拦截。
- **敏感残留彻底清零**：桌面端 `handleLocked()` 与移动端 `lockVault()` 彻底清空所有密文/密码输入与状态；桌面端新增 30 秒自动清剪贴板与明文展开 30 秒自动遮罩；移动端 `syncProbeSiteDetails()` 改存 `k.id`、`unlockWithPassword()` 补齐指数退避锁定。
- **竞态与协议修复**：修复查余额 Lost Update 竞态、远端未来时间戳上限钳位（`+5 分钟`）、沙箱 `restore` 跨文件归属校验与扩展敏感黑名单、Gemini `model` 编码校验、OpenAI `/responses` 多轮 `toolCalls` 与 `query` 鉴权 URL 脱敏。

---

## 三、测试与验证

- **Node.js 自动化测试（`npm test`）**：**80 / 80 项全绿**（涵盖 16 项新增安全回归用例）。
- **Android JUnit 自动化测试**：**21 项全绿**（随 GitHub Actions `Android APK Build` 自动执行）。
- **版本升级**：桌面端便携包 `APIKeyVault-v0.1.8-win-x64.zip`、Android 正式签名包 `APIKeyVault-v0.1.8-android.apk`（支持从 `v0.1.6`/`v0.1.7` 无缝覆盖安装）。
