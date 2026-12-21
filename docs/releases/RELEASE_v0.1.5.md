# API Key Vault v0.1.5 更新日志

**发布日期**：2026-12-19  
**下载产物**：
- Windows 桌面端绿色版：`APIKeyVault-v0.1.5-win-x64.zip`（附 `SHA256SUMS.txt`）
- Android 原生移动版：`APIKeyVault-v0.1.5-android.apk`（附 `SHA256SUMS-android.txt`）

---

## 一、原生 Android 移动客户端上线（`mobile-android/`）

- **100% 桌面端加密互通**：内置 BouncyCastle `scrypt + AES-256-GCM (v2 AAD)`，与桌面端 `vault.enc.json` 逐字节兼容，支持 SAF 系统文件选择器双向导入/导出加密保险库。
- **硬件级安全防护**：
  - 支持 Android `BiometricPrompt` + 硬件 Keystore 指纹/面容解锁；
  - 设置页内置**更改保险库主密码**（双重验证旧密码 + 强度评估 + 重新加密落盘 + 生物识别联动更新）；
  - 复制 API Key 自动标记 Android 13+ `EXTRA_IS_SENSITIVE` 防系统剪贴板预览，支持 15s / 30s / 60s 自动清空倒计时；
  - 5 分钟无操作自动锁定保险库。
- **静奢磨砂移动 UI**：完整对齐桌面端 4 套主题（曜石工坊 / 象牙釉瓷 / 石墨极简 / 极光深渊）、自定义磨砂底部选择抽屉与带实时搜索栏的模型/分组选择器、站点卡片一键外链跳转中转站控制台、迷你多协议探针（支持实时拉取模型列表与真实毫秒级延迟统计）。

## 二、局域网端到端加密密传（LAN Drop）与双向保险库同步

- **默认关闭、零端口常驻、纯内存不落盘**：在桌面端按需启停独立临时端口服务，保险库上锁或退出自动停服并清零内存密文。
- **纯 JS PBKDF2-SHA256 + AES-256-GCM 端到端加密**：突破局域网 HTTP 非安全上下文限制，无需配置证书即可实现手机与电脑间 API Key、文本、图片及 5 MB 内文件的端到端加密传输（支持阅后即焚、有效期自动销毁与手机端一键保存到 `Download/APIKEYVAULT/`）。
- **零依赖 SVG 二维码配对 + 双向加密同步**：
  - 手机扫码或自动补全局域网地址直连配对；
  - 支持**手机端发起双向同步**（含增/改/删墓碑同步，电脑端审批时强制二次校验**电脑端主密码**防未授权写入）与**电脑端主动加密推送同步快照**（手机端一键接收无损合并）。

## 三、Probe Studio 长思考链模型稳定性加固

- 取消 180 秒固定请求硬超时，改为 **90 秒流式空闲超时 + 25 秒 SSE 保活心跳**（服务端 `requestTimeout = 0`），彻底解决 DeepSeek R1 / GLM / Claude / Gemini 长思考链中途被截断的问题。
- 新增 `reasoning_effort`（低 / 中 / 高）调节、`max_tokens` 上限提升至 `131072`，并在响应头部清晰展示 `finishReason` 与截断提示。

## 四、测试与发布工程化

- 新增 `tests/lan-drop.test.mjs` 自动化测试套件，覆盖纯 JS 加密与 Node 原生 `crypto` 逐比特互通、二维码生成、白名单隔离、阅后即焚、双向加密同步、删除墓碑与电脑端二次验密。
- 全仓 20 项自动化测试全部通过；新增 GitHub Actions Android APK 自动构建与 Tag 联动发布流水线。

---

## 升级与数据迁移说明

- **Windows 桌面端**：保留原有 `data/` 目录，覆盖其余程序文件即可无感升级。
- **Android 移动端**：直接安装 `APIKeyVault-v0.1.5-android.apk`，可通过局域网扫码双向同步或导入桌面端 `vault.enc.json` 快速迁移数据。
