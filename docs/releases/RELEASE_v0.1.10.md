# API Key Vault v0.1.10 — 端到端实机修复与前端精修版

本版本聚焦 Windows 与 Android 真机实测中暴露的 3 项关键体验问题，并在不降低既有安全边界的前提下完成闭环修复与界面红线精修。

---

## 一、核心修复

1. **Android 原生会话模式下开启生物识别解锁失败（“主密码不能为空”）**
   - 原生会话模式刻意不在 WebView JS 内存中常驻明文主密码；此前设置页开关直接读取已置空的 `state.masterPassword` 导致无法开启指纹/面容解锁。
   - 新增开启前二次验密弹窗（`#biometric-verify-modal`），按需验证一次当前主密码后封装至 `AndroidKeyStore`，并在关闭弹窗、完成封装或锁库时立即清零输入；同时在 `VaultBridge.enableBiometric()` 原生侧校验磁盘 `vault.enc.json` 主密码并立即擦除临时派生密钥/盐，防止误封装错误密码。
2. **Windows Hyper-V / WinNAT 动态端口保留导致默认 `3842` 端口 `EACCES` 启动失败**
   - `src/server.mjs` 将 `EACCES` 纳入与 `EADDRINUSE` 相同的空闲端口自动回退（`listen(0)`），并用 `server.once('listening', ...)` 消除回退时重复输出就绪地址的问题。

---

## 二、前端界面红线精修（桌面端 & Probe Studio）

- **修复 Probe Studio 顶栏挤压重叠**：`.studio-controls` 开启自适应折行并收紧下拉/输入框宽度，彻底消除中等窗口宽度下 `max_tokens` 与「沙箱与设定」重叠。
- **表面降噪与动效克制**：移除背景 3 颗无限漂移模糊光斑与非实时预警点呼吸循环动画；清零 `transition: all` 并统一为 `cubic-bezier(0.22, 1, 0.36, 1)` 显式属性过渡；移除 `.toast` 彩色发光阴影。
- **统一图标与 CJK 排版**：将 Probe Studio 快捷按钮中的 3 枚 emoji 替换为统一 `stroke-width: 1.5` 线性 SVG 图标；全局补充 `line-height: 1.55`、`line-break: strict`、`text-wrap: balance` 与 `tabular-nums`；取消过度宽字距大写标签，精简搜索与命令面板占位文案。

---

## 三、测试与升级说明

- **Node.js 零依赖 `node:test`**：**92 / 92 全绿**。
- **Android 原生 JUnit**：**28 / 28 全绿**（随 GitHub Actions 自动执行并产出正式签名 APK）。
- **升级提示**：Windows 便携包保留原 `data/` 目录覆盖更新即可；Android 正式签名 APK 支持从 `v0.1.6+` 无缝覆盖安装。
