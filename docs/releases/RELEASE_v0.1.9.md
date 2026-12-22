# API Key Vault v0.1.9 — 稳定性与工程治理专项版（P0 + P1 + P2 全面清零）

本版本围绕**长期可维护性、跨平台一致性、深层防故障能力与真实使用体验**完成了全部 P1/P2 工程债务清零，并将双端自动化测试扩展至 **120 项**（含 7 大类故障注入与 450+ 组确定性安全模糊测试）。

---

## 一、关键体验与跨平台缺陷修复

1. **修复桌面端 LAN Drop 右侧 iframe 被 CSP3 拦截**：
   - `src/server.mjs` 升级为 `buildMainCsp()` 动态按本机真实 IPv4 网卡地址生成合法的精确 CSP3 `frame-src`（消除 Chromium/WebView2 静默丢弃 `192.168.*:*` 后缀通配的问题）。
2. **修复 Android 端扫码 / SAF 文件选择误触发后台自动上锁**：
   - 新增 `AutoLockGuard.kt`（基于单调时钟 `SystemClock.elapsedRealtime()`，含 7 项 `AutoLockGuardTest` 单测），为扫码、SAF 导入导出与生物识别提供单次限时（上限 60s）延迟锁库豁免；回调或返前台自动清除，超时或跳外部浏览器仍立即锁库。
3. **修复 New-API / One-API 低余额单位误判**：
   - `src/providers/openai.mjs` 新增 `resolveTokenUsageDivisor()`，彻底解决余额低于 `$0.02` 时 50 万单位制被误算为数千美元的问题。
4. **修复 POSIX / Linux 沙箱路径反斜杠穿越差异**：
   - `src/sandbox-fs.mjs` 在 `resolveSafeTarget()` 中统一将 `\` 归一化为 `/`，保证 Windows 与 Linux 行为 100% 一致。

---

## 二、安全与性能纵深升级

- **列表脱敏与按需单条取明文（P1 收官）**：`GET /api/entries?masked=1` 全程仅返回脱敏掩码，新增受鉴权 `GET /api/entries/:id/secret`（`Cache-Control: no-store`）；前端仅在复制、展开明文（30 秒自动重遮罩）、环境变量与编辑弹窗按需拉取单条明文。
- **异步非阻塞 `crypto.scrypt`**：`src/crypto.mjs` 新增 `deriveKeyAsync` / `encryptWithPasswordAsync` / `decryptWithPasswordAsync` 并全量接入 HTTP 路由热路径，彻底消除 64 MiB `scrypt` 阻塞 Node.js 事件循环。
- **DNS 重绑定与混淆 IP SSRF 防护**：`src/providers/sse.mjs` 新增 `isPrivateOrReservedIp()`（覆盖十进制/十六进制/八进制混淆 IPv4、CGNAT、ULA 与 IPv4-mapped IPv6）与 `assertSafeOutboundUrlAsync()`（`dns.promises.lookup({ all: true })` 全解析记录校验）。
- **`lan-crypto.js` 原生加速路径**：Node.js 同步路径自动走 OpenSSL 原生 `crypto`，安全上下文新增 `sha256Async` / `encryptWithRawKeyAsync` / `decryptWithRawKeyAsync` 优先走 WebCrypto `crypto.subtle`，明文 HTTP LAN 自动透明回退纯 JS。

---

## 三、架构治理与仓库瘦身

- **双端巨型 `app.js` 拆分为零依赖 ES Modules**：
  - 桌面端：`public/app.js` 精简为 136 行入口，拆分为严格无环 DAG 模块 `public/js/{state,api,probe-ui,lan-ui,vault-ui}.js`。
  - Android 端：`mobile-android/.../www/app.js` 精简为 136 行入口，拆分为严格无环模块 `js/{bridge,vault-ui,probe-ui,lan-ui}.js`，完整显式挂载全部 6 个 Kotlin 原生回调。
- **双端共享脚本同步 + CI 漂移校验**：新增零依赖 `scripts/sync-shared.mjs`（`npm run sync:shared` / `npm run check:shared`）并接入 CI。
- **移动端卫生与桥接收敛**：统一 `STORAGE_LAN_URL_KEY` 自动迁移旧键、`genId()` 移除 `Math.random()` 改用纯 CSPRNG、`VaultBridge.kt` 移除重复暴露的 `nativeHttpRequest`。
- **文档归档与图标瘦身 -91%**：所有历史发布说明归档至 `docs/releases/`（便携压缩包仅保留最新 `RELEASE_<tag>.md` 与 `README`）；4 个图标资源合计从 `1.94 MB` 压至 `174.8 KB`。

---

## 四、测试与验证矩阵

- **Node.js 零依赖 `node:test`**：**92 / 92 全绿**（新增 `tests/fault-fuzz.test.mjs` 涵盖 7 大类故障注入与 450+ 组确定性安全模糊测试）。
- **Android 原生 JUnit**：**28 / 28 全绿**（新增 7 项 `AutoLockGuardTest`，随 GitHub Actions 自动执行）。
- **升级提示**：Windows 便携包保留原 `data/` 目录覆盖更新即可；Android 正式签名 APK 支持从 `v0.1.6+` 无缝覆盖安装。
