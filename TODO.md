# API Key Vault 待办清单

> 状态：`v0.1.6`、`v0.1.7` 及 **`v0.1.8+` 全部 P0 + P1 + P2 工程治理与安全审计项均已 100% 清零**（92 项 Node.js `node:test` + 28 项 Android JUnit = 120 项自动化测试）。

---

## v0.1.8+ 安全审计与工程治理清单（P0 + P1 + P2 全部完成）

### P0 · 致命安全漏洞与毁库风险（全部已完成）

#### 1. 密码学核心校验与随机源加固
- [x] **`src/crypto.mjs`**：在 `decryptWithPassword` 中强制校验 `iv.length === 12`、`authTag.length === 16`、`salt.length === 16`，创建 `decipher` 时显式传入 `{ authTagLength: 16 }`，防止 Node.js AES-GCM 截断标签攻击。
- [x] **`src/crypto.mjs` & `VaultCrypto.kt`**：修复 `resolveScryptParams` 遇到非法或越界参数时静默降级到 `N=16384` 的问题，非法参数必须直接 `throw` 拒绝；同时在 `VaultCrypto.kt` 中补全 `iv.size == 12` 校验。
- [x] **`public/lan-crypto.js`**：彻底删除 `randomBytes()` 中退化到 `Date.now() + Math.random()` 的兜底逻辑；缺少加密安全随机源（CSPRNG）时必须直接抛出异常。

#### 2. 存储型 XSS 与主金库 CSP 补全
- [x] **`src/server.mjs`**：为主金库服务的 `SECURITY_HEADERS` 补上严格的 `Content-Security-Policy`（至少包含 `default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'`）。
- [x] **`public/app.js`**：对所有拼入 `innerHTML` 的数值/状态字段统一做 `esc()` 转义，重点修复 `testChip()`（`latencyMs` / `status`）、`balanceChip()`（`currency`）、`pingChip()`（`ttftMs` / `latencyMs`）和 `renderPingResult()`（`status`）。
- [x] **`mobile-android/.../www/app.js`**：
  - 修复 `renderVaultTab()` 中 `entry.lastTest.status` 未转义直接拼入 `innerHTML` 的存储型 XSS。
  - 修复 `renderLanInbox()` 中图片附件 `src` 允许任意带 `base64,` 的外链 URL 注入，必须严格校验 `^data:image\/(png|jpeg|gif|webp);base64,` 白名单前缀。
- [x] **`src/vault/backup-store.mjs` & `mobile-android/.../www/app.js`**：在 `normalizeEntry()` 中对导入/同步的 `lastTest`、`lastPing`、`lastBalance` 做严格的白名单字段与类型清洗，禁止原样透传任意对象。

#### 3. 金库原子落盘与防毁库改造
- [x] **`src/vault/backup-store.mjs`**：重写 `writeEnvelopeAtomic()`，废弃固定文件名 `vault.enc.json.tmp`，改为随机临时文件名 + `O_EXCL` + `fsyncSync`，防止并发写入写花文件或断电变 0 字节。
- [x] **`src/vault.mjs`**：所有写操作（`createEntry` / `updateEntry` / `deleteEntry` / `renameGroup` / `importBackup` / `mergeRemoteSnapshot`）改为先基于克隆副本加密并落盘成功，最后再替换 `this.data`，杜绝落盘失败导致的内存脑裂。
- [x] **`VaultBridge.kt` & `BiometricVaultAuth.kt`**：删除 `saveVaultFile()` 和 `saveWrapFile()` 中在 `tempFile.renameTo(target)` 之前执行的 `target.delete()`，利用 Linux 原子 `rename` 直接覆盖，消除原文件已删、新文件未就位的毁库窗口。
- [x] **`mobile-android/.../www/app.js`**：`persistVault()`、`handleSetupSubmit()` 和 `handleImportVaultFile()` 必须检查 `bridge.saveVaultFile()` 的布尔返回值，写入失败时明确报错且不更新成功状态。

#### 4. 鉴权、会话轮换与高危操作边界
- [x] **`src/vault.mjs` & `src/routes/vault-routes.mjs`**：`changePassword()` 成功后必须立即轮换 `this.sessionToken` 并返回给前端刷新，使旧会话 Token 立刻失效。
- [x] **`src/routes/vault-routes.mjs` & `public/app.js`**：`POST /api/backup/import`（尤其是 `mode: 'replace'`）强制要求二次校验主密码、在导入前留存回滚快照，并在前端增加二次确认弹窗。
- [x] **`src/routes/probe-routes.mjs`**：`POST /api/sandbox/fs` 禁止由前端请求体任意指定 `rootDir`，改为在服务端绑定用户经 `POST /api/sandbox/authorize` 显式授权的单一沙箱根目录。
- [x] **`mobile-android/.../www/app.js` & `VaultBridge.kt`**：移除常驻 WebView JS 内存的明文主密码 `state.masterPassword`，改为解锁后仅在原生层内存保留派生密钥（加自动锁定清零），避免 XSS 直接窃取主密码及每次保存重复执行 64 MiB `scrypt`。

#### 5. 局域网协议防降级与会话隔离
- [x] **`src/lan-drop.mjs` & `public/lan-crypto.js`**：
  - 禁止未认证客户端在 `POST /api/lan/pair/start` 中通过 `body.mhf` 强行降级为 `pbkdf2-sha256`，MHF 算法必须由服务端配置强制决定。
  - 将 `mhf` 与 `mhfParams` 编入 SPAKE2 Transcript / AAD，使算法降级在密码学确认阶段即可被检测。
- [x] **`src/lan-drop.mjs`**：
  - `revokeDevice()` 吊销设备时必须同步轮换 `roomKeyHex`，防止被吊销设备继续用旧 `roomKeyHex` 解密后续密文。
  - 将 `syncResults` 与 `desktopPush` 绑定到发起者 `sessionId`，并在 `GET /api/lan/sync/result/:id` 与 `POST /api/lan/sync/desktop-pull` 中校验归属，防止其他已配对设备截胡同步密文。
- [x] **`mobile-android/.../www/app.js`**：`connectLan()` 遇到 `/api/lan/info` 缺失 `mhf` 时禁止静默降级为 `pbkdf2-sha256`，默认要求 `scrypt`，遇显式降级需弹窗确认。

#### 6. Android 原生网络隔离与 WebView 加固
- [x] **`VaultBridge.kt`**：共享 `httpClient` 默认关闭 `.followRedirects(false)` / `.followSslRedirects(false)`，防止 302 重定向绕过明文 HTTP 拦截与局域网边界。
- [x] **`MainActivity.kt`**：
  - 在 `shouldInterceptRequest` 中对非 `ASSET_HOST` 的外部子资源请求直接返回空 `403` 响应，锁死 WebView 绕过桥接层直接联网的通道。
  - 重写 `onStart()` / `onStop()`，切后台时触发前端自动上锁并清理敏感内存。

---

### P1 · 高中危缺陷与纵深防御补全（全部 16/16 已完成）

#### 1. SSRF 防护与出站请求安全
- [x] **`src/probe.mjs` & `src/providers/sse.mjs`**：
  - 为所有出站 `fetch()` 增加目标地址校验，默认拦截回环与内网段（`127.0.0.0/8`、`::1`、`169.254.0.0/16`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`），仅在用户显式开启“允许本地/内网中转站”时放行。
  - 所有出站 `fetch()` 显式设置 `redirect: 'manual'`，防止恶意中转站通过 302 跳转拐带 API Key 或探测内网。
- [x] **`src/providers/gemini.mjs` & `mobile-android/.../www/app.js`**：对拼入 URL 路径的 `cleanModel` 执行 `encodeURIComponent()` 并校验字符集，堵死路径穿越与查询参数注入。
- [x] **`src/providers/openai.mjs`**：`queryCustomBalance` 在 `authType === 'query'` 时，返回给前端预览的 `requestUrl` 必须对查询参数中的 `apiKey` 做脱敏遮罩。

#### 2. 内存、DOM 与剪贴板敏感残留清理
- [x] **`public/app.js`**：
  - `handleLocked()` 补全清理：重置所有包含明文 Key/密码的表单与文本域；重置 `lanDropState`（清空 `roomKeyHex` / `pin`）；停止 `stopLanDropPolling()` 并将 `#lan-drop-iframe` 置为 `about:blank`。
  - 桌面端复制 API Key / 环境变量后增加 30 秒倒计时自动清空剪贴板；展开明文 Key（`revealedIds`）增加 30 秒自动重新遮罩。
  - `password-form` 提交成功后调用 `.reset()` 清空输入值。
- [x] **`mobile-android/.../www/app.js`**：
  - `lockVault()` 补全清理：清空 `dom.probeKeySelect` 选项、`state.probeLastReply` / `state.probeLastReasoning`、探针结果 DOM、`pendingLanAttachment` 及 `dom.lanMsgInput` / `dom.lanPinInput`。
  - `syncProbeSiteDetails()` 中 `<option value>` 改为存 `k.id` 而非明文 `k.key`，避免明文密钥进入 DOM 属性与自定义选择器全局状态。
- [x] **`src/crypto.mjs` & `VaultCrypto.kt` & `public/lan-crypto.js`**：
  - `crypto.mjs` 与 `VaultCrypto.kt` 在 `finally` 中清零加解密产生的 `plaintext` / `decrypted` 缓冲。
  - `lan-crypto.js` 清零 `SHA256_W` 与 AES `roundKeys`、`h`、`eJ0` 与 `plaintext`。

#### 3. 并发竞态、同步一致性与防爆破
- [x] **`src/routes/probe-routes.mjs`**：修复 `POST /api/entries/:id/balance` 异步覆盖竞态——在 `await queryBalance()` 返回后重新读取最新 `vault.getEntry(id)` 再合并更新 `lastBalance`，避免覆写期间新增的 Key。
- [x] **`src/vault.mjs`**：`listEntries()` 与 `getEntry()` 返回深拷贝，防止外部调用方意外修改内部内存态。
- [x] **`src/vault/sync-merge.mjs`**：对远端传入的 `updatedAt` 和 `deletedIds` 时间戳增加上限钳位（拒绝超过 `Date.now() + 5 分钟` 的未来时间），防止时钟偏差或恶意未来时间戳永久霸占冲突裁决。
- [x] **`src/routes/lan-routes.mjs` & `public/app.js`**：
  - `/api/lan-drop/sync/apply` 改为由服务端直接解密 `pendingSync.envelope` 获取待合并数据，不再信任浏览器回传的明文；`/api/lan-drop/sync/push` 补上二次主密码校验。
  - 将 `pendingSync` 改为按 `id` 索引的 Map（设上限 5 条），避免多设备并发提案互相覆盖。
- [x] **`mobile-android/.../www/app.js`**：
  - 为 `unlockWithPassword()` 补上连续失败指数退避限速（与桌面端对齐）。
  - `handleImportVaultFile()` 改为先验证目标文件结构并在安全状态下解密校验，确认有效后再覆盖本地金库。
  - `acceptDesktopPushSync()` 对齐桌面端 `sync-merge.mjs` 逻辑，正确比较 `updatedAt` 并处理 `deletedIds` 墓碑。

#### 4. 沙箱、OOM 防护与接口收口
- [x] **`src/providers/sse.mjs` & `VaultBridge.kt` & `MainActivity.kt`**：为上游响应体读取（`fetchWithTimeout` / `consumeSseStream` / OkHttp `response.body`）、`saveToDownloads` Base64 解码和 SAF `importFileLauncher` 统一加上严格的字节上限（10 MiB / 2 MiB 行缓冲），防止恶意大包导致 OOM 崩溃。
- [x] **`src/sandbox-fs.mjs`**：
  - `restore` 操作增加备份文件与目标路径的绑定校验（防止拿 A 文件的备份覆写 B 文件），且恢复前先备份原目标文件。
  - 扩充敏感文件黑名单（`.aws/credentials`、`.ssh/config`、`*.ppk`、`*.ovpn`、`tokens.txt` 等）。
- [x] **`src/server.mjs` & `src/routes/vault-routes.mjs`**：
  - `readJsonBodyWithLimit` 超限时暂停并销毁连接。
  - 将 `POST /api/ui/theme` 移入鉴权保护（`POST /api/lock` 保留供原生 `Launcher.cs` 退出时锁库）。
- [x] **`src/routes/vault-routes.mjs` & `public/app.js`（P1 渐进项已完成）**：`GET /api/entries?masked=1` 全程返回脱敏掩码并新增受鉴权 `GET /api/entries/:id/secret`（`Cache-Control: no-store`），前端列表仅存脱敏态，复制/展开/环境变量/编辑按需单条取明文并保留 30 秒自动遮罩清理。
- [x] **`src/routes/probe-routes.mjs`**：`chat-stream` 响应头改为 `Cache-Control: no-store, no-transform`；移除 20 秒心跳自动 `vault.touch()`，避免长流架空闲置自动上锁。
- [x] **`NetworkPolicy.kt`**：统一使用 OkHttp `toHttpUrlOrNull()` 替代 `java.net.URI` 解析 URL，消除解析器差异。

---

### P2 · 架构治理、功能缺陷与工程卫生（全部已完成）

#### 1. 双端代码收敛与防脑裂
- [x] **双端公共脚本自动同步与 CI 漂移校验**：已新增零依赖 `scripts/sync-shared.mjs`（`npm run sync:shared` / `npm run check:shared`）并接入 `.github/workflows/ci.yml`，保证 `public/lan-crypto.js` 与 `mobile-android/app/src/main/assets/www/lan-crypto.js` 逐字节一致，杜绝手动复制漂移。
- [x] **拆分 158KB / 166KB 单文件 `app.js` 为 ES Modules**：
  - 桌面端：`public/app.js` 精简为 136 行入口，拆分为严格无环 DAG 模块 `public/js/{state,api,probe-ui,lan-ui,vault-ui}.js`。
  - 移动端：`mobile-android/.../www/app.js` 精简为 136 行入口，拆分为严格无环模块 `js/{bridge,vault-ui,probe-ui,lan-ui}.js`，显式挂载全部 6 个 Kotlin `window.__*` 原生回调，并将递归语法校验接入 CI/Release。

#### 2. 协议与功能 Bug 修复
- [x] **`MainActivity.kt`（扫码 / 文件选择器误触发后台自动上锁）**：新增 `AutoLockGuard.kt`（基于单调时钟 `SystemClock.elapsedRealtime()`，含 7 项 `AutoLockGuardTest` 单测），为扫码、SAF 导入导出与生物识别提供单次限时（上限 60s）延迟锁库豁免，回调/返前台自动清除，超时或切外部浏览器仍立即锁库。
- [x] **`src/providers/openai.mjs`（多轮工具调用）**：已补齐 `buildOpenAiResponsesRequest()` 中 `assistant.toolCalls` 转换逻辑，支持 `/responses` 端点下的多轮工具调用。
- [x] **`src/providers/openai.mjs`（余额单位启发式）**：新增 `resolveTokenUsageDivisor()` 区分 `/api/usage/token` 整数 50 万配额与浮点美元及标准 billing 美分，彻底消除低余额（如 `< $0.02`）被误算为数千美元的缺陷并补齐单测。
- [x] **`src/vault.mjs`**：
  - `setup()` 与 `changePassword()` 已严格校验 `typeof password === 'string'` 且禁止纯空白密码。
  - `unlock()` 自动升级旧库 scrypt 参数时，若磁盘只读导致回写失败，已改为降级放行解锁而非锁死金库。
- [x] **`public/app.js`**：
  - `postMessage` 接收 `akv-lan-import` 已补上 `event.source === $('lan-drop-iframe')?.contentWindow` 校验；`commitTheme()` 向 iframe 发消息已指定精确 `targetOrigin` 替代 `'*'`。
  - `btn-lan-copy-url` 已复用带降级的 `copyText()`。
- [x] **`mobile-android/.../www/app.js`**：
  - 已统一 `STORAGE_LAN_URL_KEY`（`akv_mobile_lan_url`）并自动迁移清理旧键 `akv_mobile_last_lan_url`。
  - `genId()` 已移除 `Math.random()` 弱随机回退，改用 `crypto.getRandomValues` 构造 RFC 4122 UUID v4（无 CSPRNG 时快速失败）。
- [x] **`src/providers/sse.mjs`**：已将硬编码的 `USER_AGENT` 改为从 `package.json` 动态读取版本号。

#### 3. 性能、安全细节与仓库卫生
- [x] **`src/crypto.mjs`（异步 `scrypt`）**：已新增非阻塞 `deriveKeyAsync` / `encryptWithPasswordAsync` / `decryptWithPasswordAsync` 与 `VaultManager` 异步方法，并全量接入 HTTP 路由热路径，消除 64 MiB `scrypt` 阻塞事件循环。
- [x] **`src/providers/sse.mjs` & `tests/fault-fuzz.test.mjs`（DNS 重绑定防护与故障/模糊测试）**：升级 `isPrivateOrReservedIp`（含十进制/十六进制/八进制混淆 IPv4 与 IPv4-mapped IPv6）及 `assertSafeOutboundUrlAsync`（`dns.promises.lookup({ all: true })` 解析结果全校验）；新增 7 大类故障注入与 450+ 组确定性安全模糊测试。
- [x] **`public/lan-crypto.js`（标量模偏差修复）**：已将 `randomScalarP256()` 升级为 48 字节宽归约，消除 P-256 标量模偏差。
- [x] **`public/lan-crypto.js`（原生加速路径）**：Node.js 下同步路径优先走 OpenSSL 原生 `crypto`，浏览器安全上下文新增 `sha256Async` / `encryptWithRawKeyAsync` / `decryptWithRawKeyAsync` 优先调用 `crypto.subtle`，明文 HTTP LAN 自动透明回退纯 JS 并完成三路径逐字节互通测试。
- [x] **`VaultBridge.kt`（线程池与危险下载拦截）**：已将无上限的 `Executors.newCachedThreadPool()` 替换为有界线程池（`ThreadPoolExecutor(2, 8)`），并在 `saveToDownloads` 中拦截 `.apk` 等危险可执行扩展名。
- [x] **`VaultBridge.kt`（桥接方法收敛）**：已移除重复暴露的 `@JavascriptInterface fun nativeHttpRequest`，收敛为 `httpRequest` 与 `lanHttpRequest` 两个清晰入口并共用 `executeHttpRequest()`。
- [x] **发布说明归档**：已将根目录的 `RELEASE_v0.1.3.md` ~ `RELEASE_v0.1.8.md` 全部归档至 `docs/releases/`，并在 `.github/workflows/release.yml` 中同步更新路径（便携压缩包仅保留当前版本的 `RELEASE_<tag>.md` 与 `README.md` / `README_EN.md`）。
- [x] **图标资源瘦身**：已将 `public/app-icon.png`、`desktop/app-icon.png`、`public/favicon.ico` 与 `desktop/app.ico` 合计从 1.94 MB 压缩至 174.8 KB（-91%），并更新 `desktop/build-exe.ps1` 保持多尺寸分离生成。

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
