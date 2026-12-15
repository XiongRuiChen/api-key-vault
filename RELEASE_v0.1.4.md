# API Key Vault v0.1.4 更新日志

> 发布日期：2026-12-15

本次更新聚焦于**文件沙箱句柄级抗 TOCTOU 加固**、**零依赖自动化测试体系建设**、**文档与源码一致性修正**以及**全仓库版本号统一对齐**。

---

## 核心更新

### 1. 文件沙箱句柄级安全加固（抗 TOCTOU 并发竞态）
- **杜绝悬空符号链接绕过**：[src/sandbox-fs.mjs](./src/sandbox-fs.mjs) 全面改用 `lstatSync`（`tryLstatSync`）替代 `existsSync` 逐段检查路径分量，防止悬空符号链接或损坏的 NTFS Junction 绕过校验。
- **文件句柄级安全读取**：读取文件改用 `fs.openSync(absPath, O_RDONLY | O_NOFOLLOW)` 获取文件句柄 `fd`，使用 `{ bigint: true }` 比对 `fstat` 与 `lstat` 的 64 位 NTFS `(dev, ino)` 一致性，并直接从 `fd` 读取内容，不再二次按路径访问。
- **安全逐段建目录与原子写入**：写入前从沙箱根目录逐段 `lstatSync` 校验并创建子目录（不再提前递归 `mkdir`），通过 `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` 独占临时文件句柄 `fsync` 后原子替换，出错时先关闭句柄再清理临时文件，防止 Windows 残留临时文件。
- **Windows 边缘路径防护**：拦截包含空字节或冒号 `:` 的相对路径（防止 Windows Alternate Data Streams 备用数据流写入）。

### 2. 零依赖自动化测试体系（`npm test`）
- 在 `package.json` 新增 `"test": "node --test tests/*.test.mjs"`，继续保持 **0 npm 运行时依赖**。
- 新增 3 组自动化回归测试套件（共 12 个用例）：
  - `tests/crypto.test.mjs`：`scrypt (N=65536)` 加解密往返、旧版 `N=16384` 信封向后兼容、篡改密文/AuthTag 拒绝、非法 `kdfParams` 防 DoS 回退。
  - `tests/sandbox-fs.test.mjs`：沙箱正常读写删列、`../` 路径穿越拦截、危险根目录（盘符根/系统目录/本程序自身目录）拦截、符号链接/Junction 逃逸与 Windows ADS 拦截。
  - `tests/vault-backup.test.mjs`：初始化/上锁/连续输错 3 次指数退避 `429`、旧库 `N=16384 → N=65536` 无感升级、加密备份导出、明文二次验密导出、合并去重与全量覆盖恢复、同站无损合并 Key。

### 3. 本地服务与密钥内存细节加固
- 移除 `src/server.mjs` 中多余的重复解锁冷却逻辑，统一由 `src/vault.mjs` 执行**连续输错 3 次触发指数退避（HTTP `429`）**，解锁与二次验密行为完全一致。
- 为 SSE 流式响应与静态错误响应（`403` / `404` / `405`）补齐 `X-Content-Type-Options`、`X-Frame-Options`、`Referrer-Policy` 安全响应头。
- 补齐 `importBackup()` 临时解密密钥及重复 `unlock()` / KDF 升级异常路径上的 `Buffer.fill(0)` 密钥清零。

### 4. 文档同步与全仓库版本号统一
- 全仓库统一对齐版本号为 **`v0.1.4`**（覆盖 `package.json`、`desktop/Launcher.cs` 程序集版本、锁屏界面标识、探测请求 `User-Agent`、`README.md` / `README_EN.md` 下载包名及 Git Tag）。
- 更新 `README.md` / `README_EN.md`：修正自定义余额接口位置为「03 余额接口」Tab，并补充 `npm test` 与 `tests/` 目录说明。

---

## 升级说明

- 下载 `APIKeyVault-v0.1.4-win-x64.zip` 解压覆盖原有程序文件即可，**请务必保留原有的 `data/` 目录**。
