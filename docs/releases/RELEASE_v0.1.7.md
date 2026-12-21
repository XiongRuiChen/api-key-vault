# API Key Vault v0.1.7 — 安全终极专项 & 架构模块化重构

本版本面向社区安全审计与长期可维护性反馈，完成了 **LAN Drop v2.1 密码学与传输层加固**、**核心大文件模块化重构**、**沙箱凭据隔离强化**以及**跨端自动化测试倍增**，全仓零第三方运行依赖不变。

---

## 一、安全加固（v0.1.7 专项全部闭环）

1. **LAN Drop PIN 预处理升级为内存困难函数 `scrypt`（RFC 9382 §3.2 / RFC 7914）**
   - `public/lan-crypto.js` 与 Android 内置 `lan-crypto.js` 逐字节同步实现零依赖纯 JS `scrypt`（含同步与分片异步 `scryptAsync`，默认 `N=16384, r=8, p=1`，域分离盐 `'akv-spake2-w-v2:' || sessionSalt`），并通过 **RFC 7914 Section 12 全部 3 组官方测试向量** 及与 Node 原生 `crypto.scryptSync` / BouncyCastle `SCrypt` 逐字节校验。
   - 内置客户端防 DoS 内存与迭代上限校验（`scrypt` 客户端配对最大 64 MiB、`pbkdf2-sha256` 最大 200,000 次），同时保留显式 `pbkdf2-sha256` 旧版兼容回退。
2. **会话级跨 IP 分布式暴力猜解防护**
   - 在单 IP 5 次失败锁定 15 分钟基础上，新增 15 分钟滑动窗口全局跨 IP 失败计数阈值（默认 12 次）；触发后自动轮换 6 位配对 PIN 与 `sessionSalt`、销毁全部 `pendingPairs`、记录审计事件并推送 SSE `pin_auto_rotated`，桌面端与移动端同步告警提示。
3. **可选本地自签名 HTTPS（TLS）与 SHA-256 证书指纹锁定**
   - 新增纯 `node:crypto` 零依赖 DER X.509 v3 证书生成器 `src/self-signed-cert.mjs`（ECDSA P-256 `prime256v1`、`ecdsa-with-SHA256`、SAN 含绑定 IP / `127.0.0.1` / `localhost`）。
   - 桌面端 LAN Drop 面板支持一键热切换 HTTP / 自签 HTTPS（`POST /api/lan-drop/tls`）并展示可复制的 SHA-256 证书指纹，二维码 `#pin=...&fp=...` 片段携带指纹；
   - Android 原生 `VaultBridge.kt` 新增 `LanCertPinning`，仅对私有局域网 `https://` 主机启用基于 `MessageDigest.isEqual` 的恒定时间叶子证书 SHA-256 固定（强制关闭重定向，公网 HTTPS 永不使用自定义 TrustManager）。
4. **桌面端双向加密同步 v2 协议修复与沙箱深化**
   - 修复桌面端双向同步审批与主动推送改用 v2 256-bit `roomKey` 端到端加解密（兼容 v1 旧信封回退）。
   - 扩展 `src/sandbox-fs.mjs` 敏感凭据黑名单（新增 `.git-credentials`、`database*.yml/yaml`、`*.keystore`、`*.p8`、`*.mobileprovision`、`kubeconfig`、`.kube/config`、`docker-config.json`、`.docker/config.json`、`auth.json`），并强化 `delete` 路径的 `O_NOFOLLOW` / `dev+ino` 防 TOCTOU 复核。

---

## 二、核心模块架构拆解

| 原单文件 | 拆解前 | 拆解后（门面） | 拆分职责模块 |
| :--- | ---: | ---: | :--- |
| `src/probe.mjs` | 1,809 行 | 324 行 | `src/providers/{sse,openai,anthropic,gemini}.mjs` |
| `src/vault.mjs` | 1,464 行 | 543 行 | `src/vault/{sync-merge,backup-store}.mjs` |
| `src/server.mjs` | 690 行 | 276 行 | `src/routes/{vault,probe,lan}-routes.mjs` |

---

## 三、自动化测试覆盖与 CI

- **Node.js 自动化测试（`npm test`）**：从 34 项增至 **64 / 64 项全绿**，新增：
  - `tests/scrypt-rfc7914.test.mjs`（RFC 7914 官方向量、纯 JS / Node 逐字节互验、防 DoS 参数上限、X.509 自签证书实时 TLS 握手）
  - `tests/probe-protocols.test.mjs`（OpenAI / Anthropic / Gemini 流式、并行工具调用、HTTP 400 智能回退、静默 EOF 断流与取消）
  - `tests/server-auth.test.mjs`（401 未认证拦截、5 次错密 429 锁定、上锁作废 Token、Host/Origin 403 防护、413 大包拒绝、回滚二次验密）
  - `tests/sandbox-toctou.test.mjs`（`.akv-backups` 全操作拦截、扩展敏感黑名单、Windows junction / symlink 逃逸拦截、320 KB 大文件覆写与删除无损恢复）
- **Android JUnit 自动化测试**：新增 `Spake2VectorTest.kt`（BouncyCastle `SCrypt` RFC 7914 官方三向量 + `LanCertPinning` 证书指纹锁定与公网拒绝策略），全量 **18 项 JUnit 单测**随 GitHub Actions 自动执行。
- **CI 语法检查升级**：`.github/workflows/ci.yml` 与 `release.yml` 升级为递归检查 `src/**/*.mjs`。

---

## 四、下载与升级说明

- **Windows 便携桌面版**：下载 `APIKeyVault-v0.1.7-win-x64.zip`，解压后双击 `APIKeyVault.exe` 启动，可对照 `SHA256SUMS.txt` 校验完整性。
- **Android 正式签名版**：下载 `APIKeyVault-v0.1.7-android.apk`，沿用固定 4096 位 RSA 正式签名，可从 `v0.1.6` 直接无缝覆盖升级。
- **数据库兼容**：完全兼容旧版 `vault.enc.json`（v1 / v2 AAD），无需手工迁移。
