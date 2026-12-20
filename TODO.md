# API Key Vault 待办清单（v0.1.6 专项规划）

> 状态：全部 9 项（P0 / P1 / P2）均已在 `v0.1.6` 落地实现并接入双端自动化测试与 CI。

---

## P0 · 极高优先级（安全与发布阻塞项）

- [x] **1. 重构 LAN Drop 配对与请求认证协议（消除 6 位 PIN 离线爆破与重放）**
  - 纯 JS 零依赖实现 RFC 9382 SPAKE2 (NIST P-256) 双向认证握手，配对后下发独立 `sessionId`、设备 `authKey` 及 256-bit 随机 `roomKey`；全接口采用 `X-Lan-Session` + `X-Lan-Ts` + `X-Lan-Nonce` + `X-Lan-Sig` 防重放，SSE 采用 15 秒一次性 `ticket`。
- [x] **2. 加强浏览器端 LAN Drop 的可信代码分发边界**
  - 动态计算并注入脚本 SHA-384 SRI `integrity` 哈希，移除全部内联脚本并启用严格 CSP（`script-src 'self'`），前端展示协议徽章与 HTTP 信任边界说明。
- [x] **3. 配置 Android Release 固定签名密钥（解决覆盖安装签名不一致）**
  - 已在仓库外生成 4096 位 RSA PKCS12 正式签名证书并写入 GitHub Actions Secrets，配置 `signingConfigs.release` 与 `android-build.yml` 自动签发正式 Release APK。

---

## P1 · 高优先级（网络隔离与移动端安全增强）

- [x] **4. LAN Drop 支持真正的单网卡 IP 绑定**
  - 默认绑定用户选中的局域网单网卡 IP（不再监听 `0.0.0.0`），并支持运行中平滑重绑（`POST /api/lan-drop/rebind`）。
- [x] **5. Android 弱生物识别降级明确提示与可选限制**
  - 暴露 `biometricMode` / `supportsStrongKeystore`，开启生物识别遇到非硬件强认证降级时弹窗明确告知并需用户显式确认。
- [x] **6. 收紧 Android 明文 HTTP 策略并增加非 HTTPS 风险提示**
  - 移除全局 `usesCleartextTraffic="true"`，引入 `network_security_config.xml` 与 `NetworkPolicy.kt`（默认放行私网 LAN、拦截公网明文 HTTP 需二次确认），并在卡片与探针页展示 `明文 HTTP` 风险标签。
- [x] **7. 补齐 Android 原生层自动化测试**
  - 新增 `VaultCryptoTest.kt` 与 `NetworkPolicyTest.kt`（JUnit + Robolectric），并接入 `.github/workflows/android-build.yml` 每次推送自动执行 `testDebugUnitTest`。

---

## P2 · 中优先级（跨设备体验与审计完善）

- [x] **8. 局域网同步冲突历史与一键撤销**
  - 桌面端与移动端均在合并前自动留存同步前快照，支持查看历史并一键回滚（桌面端二次验密）。
- [x] **9. 多设备可信设备管理**
  - 桌面端实时展示已配对设备列表并支持单设备一键吊销会话。

---

## 后续安全演进规划（v0.1.7 候选）

- [ ] **PIN 预处理升级为内存困难函数（MHF）**：参考 RFC 9382 Section 3.2，评估将 `w` 派生由 `PBKDF2-HMAC-SHA256` 升级为 `scrypt` 或 `Argon2id`。
- [ ] **会话级跨 IP 分布式猜测防护**：在现有每 IP 5 次失败锁定 15 分钟基础上，增加全局会话级失败阈值保护（连续超限自动轮换 PIN 与 `sessionSalt`）。
- [ ] **浏览器端本地自签 HTTPS + 二维码证书指纹核验**：进一步收紧浏览器 LAN Drop 首屏加载的主动中间人信任边界。
