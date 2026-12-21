# API Key Vault v0.1.6 更新日志

> 本版本为 **跨设备局域网认证安全与移动端工程可靠度专项版本**，全面响应社区安全审查建议，落地 RFC 9382 SPAKE2 配对协议、单网卡绑定、Android 正式固定签名、明文 HTTP 边界收敛、同步快照回滚与双端自动化单元测试。

## 核心安全升级（P0）

1. **LAN Drop v2 协议重构：RFC 9382 SPAKE2 (P-256) + 每请求防重放 + 256-bit 随机房间密钥**
   - 彻底移除静态 `SHA256(salt + 6位PIN)` 的 `X-Lan-Auth` 认证机制，杜绝 6 位 PIN 被离线暴力破解的风险。
   - 在 `lan-crypto.js` 中零依赖纯 JS 实现 NIST P-256 椭圆曲线与 RFC 9382 SPAKE2 双向密钥确认握手（`/api/lan/pair/start` -> `/api/lan/pair/finish`），配对错误按 IP 限流（5 次失败锁定 15 分钟）。
   - 严格对齐 RFC 9382 Appendix B 官方 3 组测试向量逐比特回归校验，标量乘法采用固定 256 轮 Montgomery Ladder，`pair/start` -> `pair/finish` 强制校验客户端 IP 一致性，并新增完整协议规范文档 [`docs/LAN_PROTOCOL_v2.md`](./docs/LAN_PROTOCOL_v2.md)。
   - 配对成功后由服务端下发独立 `sessionId`、每设备 `authKey` 及经 `wrapKey` 加密封装的 256-bit 随机 `roomKey`（不再由 6 位 PIN 派生消息加密密钥）。
   - 所有受保护局域网接口强制携带 `X-Lan-Session` + `X-Lan-Ts`（±60s 时间窗）+ `X-Lan-Nonce`（120s 滑动去重缓存防重放）+ `X-Lan-Sig`（HMAC-SHA256 请求签名）；SSE 改为签名换取 15 秒一次性 `ticket`。

2. **浏览器端可信代码分发加固**
   - 局域网服务启动时动态计算 `lan-crypto.js` / `lan-drop.js` / `qrcode-lite.js` 的 SHA-384 SRI 哈希并注入 `integrity` 属性，配合严格 CSP（`script-src 'self'`，零内联脚本）。
   - 浏览器快传页清晰展示协议徽章与 HTTP 信任边界说明，提示高敏密钥优先使用内置离线资源的 Android 原生客户端。

3. **Android Release 固定签名配置**
   - 在 `mobile-android/app/build.gradle.kts` 与 `.github/workflows/android-build.yml` 接入固定 Release Keystore 签名流程（通过 GitHub Actions Secrets 注入）。
   - 从 `v0.1.6` 起，后续官方发布的 Android APK 将保持一致签名，可直接覆盖升级而无需卸载重装。

## 网络隔离、移动端安全与自动化测试（P1）

4. **LAN Drop 单网卡真实 IP 绑定**
   - 临时服务默认绑定用户选中的局域网单网卡 IP（不再监听 `0.0.0.0`），并在桌面端支持切换网卡即时平滑重绑（`POST /api/lan-drop/rebind`），避免暴露至 Tailscale / Docker / VPN 等无关虚拟接口。

5. **Android 弱生物识别降级透明提示**
   - 原生桥接新增 `biometricMode`（`strong_keystore` / `app_fallback` / `none`）与 `supportsStrongKeystore` 状态上报。
   - 当设备不支持硬件级强认证 Keystore 时，开启生物识别前会弹出明确风险说明，仅在用户显式确认后才允许以降级模式启用。

6. **Android 明文 HTTP 策略收敛与风险标识**
   - 移除全局 `android:usesCleartextTraffic="true"`，引入 `network_security_config.xml` 与 `NetworkPolicy.kt`：默认仅放行 RFC 1918 私网 / 回环地址的局域网 HTTP，公网明文 HTTP 默认拦截并需用户二次确认放行，同时在站点卡片与探针页展示 `明文 HTTP` 风险标签。

7. **补齐双端自动化测试**
   - Node.js 测试套件扩充至 **25 项全通过**（新增 SPAKE2 P-256 握手、防重放、设备吊销、单网卡绑定、同步快照历史与一键回滚测试）。
   - Android 原生层新增 `VaultCryptoTest` 与 `NetworkPolicyTest` JUnit 单元测试，并接入 GitHub Actions CI 自动执行。

## 跨设备协作与审计增强（P2）

8. **局域网同步快照历史与一键回滚**
   - 桌面端与手机端在执行双向加密同步合并前自动留存同步前快照；桌面端支持在 LAN 弹窗内查看同步历史并验密一键回滚（`POST /api/lan-drop/sync/rollback`），手机端支持一键撤销上次同步。

9. **多设备可信会话管理与即时吊销**
   - 桌面端 LAN 弹窗实时展示已配对设备列表（设备名、IP、连接时间、状态），支持一键吊销单台设备会话（立即断开其 SSE 并使凭据失效）。

## 数据兼容性说明
- 加密保险库格式继续沿用 **AES-256-GCM + scrypt + AAD v2**，与 `v0.1.4` / `v0.1.5` 100% 兼容，无需迁移。
- 注意：`v0.1.6` 局域网配对协议已升级至 SPAKE2 v2，桌面端与 Android 客户端需同时更新至 `v0.1.6` 以进行局域网密传与双向同步。
