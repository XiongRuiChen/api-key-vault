# API Key Vault v0.1.4 更新日志（安全与可靠性专项）

> 发布日期：2026-12-15

本次版本为**安全与可靠性专项升级**，全面加固了 AI 文件沙箱授权与回滚机制、敏感凭据文件拦截、HTML / SVG 预览断网 CSP、`scrypt` 内存预算与 AEAD 元数据认证、零依赖自动化测试与 CI，并统一对齐了全仓库版本号。

---

## 核心更新

### 1. AI 文件工具逐次人工授权、差异预览与一键回滚
- **人工审批弹窗（Human-in-the-Loop）**：Probe Studio 中模型请求 `write_file`（新建/覆盖）或 `delete_file` 时不再静默执行，必须弹出磨砂审批确认框，展示操作类型、目标路径、当前活跃中转站提醒以及**行级 Diff 差异预览（`+` 新增 / `-` 删除）**，经用户手动点击「批准执行」后才落盘；手动点击沙箱文件列表删除按钮同样需要二次确认。
- **修改/删除前自动备份 & 一键撤销**：覆盖已有文件或删除文件前，后端自动将原文件备份至沙箱根目录下的 `.akv-backups/`（列表自动隐藏），并在对话的审计卡片上提供 **「↺ 撤销恢复」** 按钮，通过受控 `action: 'restore'` 一键原子回滚。
- **默认屏蔽敏感凭据文件**：沙箱默认隐藏并拒绝读写/删除/恢复常见敏感凭据与密钥文件（`.env`、`.env.*`、`*.pem`、`*.key`、`*.p12`、`*.pfx`、`*.jks`、`*.kdbx`、`*.crt`、`id_rsa*`、`id_ed25519*`、`credentials*.json`、`*secret*.{json,yml,yaml}`、`application-prod.*`、`vault.enc.json`、`.npmrc`、`.netrc`、`.pypirc` 等）。

### 2. 文件沙箱句柄级抗 TOCTOU 加固
- **杜绝悬空符号链接绕过**：`src/sandbox-fs.mjs` 全面改用 `lstatSync`（`tryLstatSync`）替代 `existsSync` 逐段校验路径分量，防止悬空符号链接或损坏的 NTFS Junction 绕过校验。
- **文件句柄级安全读取与原子写入**：读取使用 `O_RDONLY | O_NOFOLLOW` 获取 `fd` 并通过 `{ bigint: true }` 比对 64 位 NTFS `(dev, ino)` 一致性；写入从沙箱根目录逐段校验建目录，通过 `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` 独占临时文件句柄 `fsync` 后原子替换，同时拦截 Windows 备用数据流（`:`）与空字节路径。

### 3. HTML / SVG 实时预览默认断网 CSP
- 预览沙箱（`<iframe sandbox="allow-scripts allow-modals">`）默认向 HTML 与 SVG 预览文档注入严格断网 **Content-Security-Policy**（`default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; frame-src 'none';`），默认禁止预览页面发起任何外部网络请求。
- 预览工具栏新增显式 **「联网预览」** 开关（默认关闭），仅在用户主动信任并开启时放行外部资源。

### 4. 加密模块资源预算与 AEAD 元数据认证
- **严格 `scrypt` 内存预算**：`resolveScryptParams` 将参数范围收紧至 `N ∈ [16384, 131072]`、`r ∈ [1, 16]`、`p ∈ [1, 4]` 且总估算内存 `128 * N * r ≤ 256 MiB`，彻底消除恶意修改密文信封导致的 8 GiB 同步 OOM/DoS 风险。
- **KDF 参数纳入 AES-256-GCM AAD（`aadVersion: 2`）**：新加密信封将 `kdfParams` 绑定进 GCM 附加认证数据，任何篡改 `kdfParams` 或移除 `aadVersion` 的行为都会导致解密校验失败；同时 100% 向后兼容旧版无 `aadVersion` 信封。
- **密钥内存清零与统一限速**：移除 `server.mjs` 多余的重复冷却，统一由 `vault.mjs` 执行**连续输错 3 次触发指数退避（HTTP `429`）**；补齐 `importBackup()` 临时密钥及异常路径的 `Buffer.fill(0)` 清零；为 SSE 响应与静态错误响应补齐安全响应头。

### 5. 零依赖自动化测试体系、CI 与版本号统一
- 新增 `npm test`（`node --test tests/*.test.mjs`），保持 **0 npm 运行时依赖**，内置 3 组共 **15 个**核心回归测试（加密兼容与 AAD 防篡改 / 沙箱越权、敏感文件屏蔽与备份回滚 / 备份恢复、旧库升级与 3 次指数退避）。
- 新增 `.github/workflows/ci.yml`：自动在 Windows + Ubuntu × Node.js 20/22 矩阵执行语法检查与 `npm test`。
- 全仓库统一对齐版本号为 **`v0.1.4`**（覆盖 `package.json`、`desktop/Launcher.cs`、锁屏界面、`User-Agent`、`README.md` / `README_EN.md` 及 Git Tag）。

---

## 数据格式与兼容迁移说明

- **向后兼容**：`v0.1.4` 新加密信封引入了 `aadVersion: 2`（将 `kdfParams` 绑定至 AES-256-GCM 附加认证数据）。旧版本（`v0.1.0` ~ `v0.1.3`）创建的无 `aadVersion` 加密库及早期 `N=16384` 参数库均可**直接解锁、无缝兼容**；解锁旧参数库时会自动无感升级至 `scrypt (N=65536, r=8, p=1)` 并原子回写。
- **沙箱内部备份目录**：新版本会在开启文件工具的工作区根目录下按需创建 `.akv-backups/` 用于存储覆盖/删除前的自动备份，该目录受内部隔离保护，禁止模型直接访问。

---

## 升级与安装包校验（SHA-256）

- **升级方式（Windows 绿色便携版）**：解压 `APIKeyVault-v0.1.4-win-x64.zip` 并覆盖原有程序文件即可，**请务必保留原有的 `data/` 目录**（加密库 `data/vault.enc.json` 位于其中）。
- **便携包校验值**：
  - 文件名：`APIKeyVault-v0.1.4-win-x64.zip`
  - 大小：`2,871,833` 字节（约 2.74 MB，隐私扫描 0 敏感文件泄露）
  - SHA-256：`8F327DC3E57EB353E87CB6F61E1CD1D2246B747E3CE8C1762E918721FC39D2D6`
  - Windows PowerShell 校验命令：
    ```powershell
    Get-FileHash .\APIKeyVault-v0.1.4-win-x64.zip -Algorithm SHA256
    ```

