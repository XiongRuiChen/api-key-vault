<div align="center">

# ✨ API Key Vault · 中转站密钥小金库

**中文** | [English](./README_EN.md)

*哇！还在把各种 AI 中转站的网址和 API Key 到处乱丢吗？！快交给我基米奈帮你收进本地加密小金库吧~！*

![Zero Dependencies](https://img.shields.io/badge/Node.js-20%2B%20零依赖-6366f1?style=flat-square)
![Encryption](https://img.shields.io/badge/加密-scrypt%20%2B%20AES--256--GCM-10b981?style=flat-square)
![Windows Desktop](https://img.shields.io/badge/Windows-原生%20WebView2%20EXE-0ea5e9?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square)

</div>

---

## 🎀 嗨！我是基米奈~

试了一大堆 AI 中转站，结果 API Key 散落在聊天记录、备忘录、浏览器标签页里，要用的时候翻到抓狂？！
**哈——！再也不用受这种气啦！**

**API Key Vault** 是我基米奈从零手搓的**本地加密中转站管理工作台**：**后端 0 个 npm 第三方依赖**，全部数据使用主密码加密后锁在你自己的电脑里，还自带超精致的四套磨砂玻璃皮肤、Windows 11 原生沉浸标题栏桌面客户端、原生 Android 客户端、三协议真实对话探针和余额查询！咻咻咻——装上它，所有中转站瞬间整整齐齐！

### 安全模型与适用边界（v0.1.8）

| 维度 | 当前实现 | 说明与边界 |
| :--- | :--- | :--- |
| **静态加密存储** | 原生 `scrypt`（Node OpenSSL / BouncyCastle `N=65536, r=8, p=1`）+ `AES-256-GCM` + `AAD v2` | 磁盘不落明文；已解锁状态下内存驻留明文，无法防御已被提权入侵本机的恶意程序内存转储 |
| **局域网跨端同步** | RFC 9382 **SPAKE2 (P-256)**（默认 RFC 7914 `scrypt(N=16384, r=8, p=1)` PIN MHF，保留 `pbkdf2-sha256` 兼容回退）+ 256-bit 随机 `roomKey` + 每请求 `HMAC-SHA256` & Nonce 防重放 + 单 IP 5 次/15 分钟封禁与跨 IP 全局 12 次自动轮换 PIN + 单网卡 IP 绑定 + 可选本地 ECDSA P-256 自签名 HTTPS 与二维码 `#pin=...&fp=...` 指纹核验（Android 端 OkHttp 恒定时间叶子证书 SHA-256 固定且禁用重定向，详见 [docs/LAN_PROTOCOL_v2.md](./docs/LAN_PROTOCOL_v2.md)） | 默认关闭、纯内存中转、可单设备吊销；浏览器端在明文 HTTP 下受 SHA-384 SRI 与严格 CSP 保护，开启自签名 HTTPS 时需人工核对证书指纹；高敏密钥与全库同步优先推荐使用内置离线资源且支持证书指纹固定的 Android 客户端 |
| **Android 生物识别** | 优先使用硬件强认证 `AndroidKeyStore`，不支持的设备弹窗明示并需用户显式确认后才允许降级 | 明确区分硬件强认证与软件降级边界，绝不静默降级 |
| **AI 文件沙箱** | 路径越界/符号链接逐段校验 + `O_NOFOLLOW` / `dev+ino` 读写删 TOCTOU 防护 + 扩展敏感凭据黑名单（`.env*`、私钥/证书、`.kube/config`、`.docker/config.json`、`database*`、`application-prod.*`、`.npmrc`/`.netrc`/`.pypirc` 等）+ 写删人工 Diff 审批 + `.akv-backups` 自动备份回滚与保留目录隔离 | 仅限指定工作区目录，非操作系统级虚拟化容器 |

---

## 📸 界面预览

<table>
  <tr>
    <td align="center" width="50%">
      <img src="./docs/screenshots/main-atelier.png" alt="主界面 · Atelier 静奢暗金" />
      <br /><sub><b>主界面 · 静奢暗金（Atelier）</b> — 折叠集合视图、多 Key 管理与余额预警</sub>
    </td>
    <td align="center" width="50%">
      <img src="./docs/screenshots/main-ivory.png" alt="主界面 · Ivory 暖象牙" />
      <br /><sub><b>主界面 · 暖象牙（Ivory）</b> — View Transitions 径向光波一键切肤</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="./docs/screenshots/probe-studio.png" alt="Probe Studio 独立测试工作台" />
      <br /><sub><b>Probe Studio 独立窗口</b> — 多轮流式探针、HTML/SVG 实时沙箱与模型发文件</sub>
    </td>
    <td align="center" width="50%">
      <img src="./docs/screenshots/lock-atelier.png" alt="本地加密锁屏界面" />
      <br /><sub><b>本地加密锁屏</b> — scrypt + AES-256-GCM 守护，静态密钥不出本机</sub>
    </td>
  </tr>
</table>

---

## 🌟 超顺手的核心功能

### 🔐 1. 本地加密，静态密钥不出本机
- **AES-256-GCM + scrypt（`N=65536, r=8, p=1`）**：输入主密码派生 256 位密钥，加密后原子写入 `data/vault.enc.json`，磁盘里绝不留半个明文 Key！旧版保险库（`N=16384`）在解锁后会自动无感升级至更强参数。
- **多重本地安全防护**：
  - 仅监听 `127.0.0.1`，严格校验 `Host`、`Origin` 与自定义请求头，防跨站请求与 DNS 重绑定。
  - 解锁与二次验密连续输错 3 次密码自动触发指数退避限速（`429`），防暴力猜测。
  - **闲置 15 分钟自动上锁**并清零内存密钥缓冲区，随时也能一键「立即上锁」。
  - 桌面端直接通过 WebView2 官方 API 关死浏览器自动填充与密码保存，绝不偷存明文！
- **一键加密备份 / 恢复**：优先推荐导出 `.enc.json` 加密备份；**导出明文 JSON 强制要求重新验证当前主密码**并弹出风险警告；导入时支持**合并去重**或**全量覆盖**。

### 🗂️ 2. 按中转站集合管理 · 单站多 Key · 自定义分组
- **中转站折叠集合视图 & 卡片视图一键切换**：
  - 收起时每个中转站只占一条清爽的磨砂横栏，几十个站点也能一眼扫完！
  - 点开中转站就能看到下面收纳的**全部具体 Key**，支持行内快捷 **「+ 添加新 Key」**！
- **按同站一键无损合并 Key**：
  - 已经把同一个中转站建了好几条记录？点一下侧边栏的 **「按同站合并 Key」**，自动按调用入口（协议 + 域名 + 端口，兼容带/不带 `/v1`）预览并无损归并，**100% 保留你之前起的每一条命名**、标签、模型列表和备注！
- **自定义分组与标签**：侧边栏直接新建、重命名、删除自定义分组；搜索框不仅能搜站点名、网址和备注，**直接搜模型名（如 `claude-3-7`）就能反查哪些中转站有这个模型**！
- **一键复制**：Base URL、脱敏/明文 API Key，以及 `.env` / PowerShell / Bash 三种格式的环境变量一键带走！

### ⚡ 3. 三协议测速、独立 Probe Studio 与 HTML/SVG 实时沙箱
- **测连通性 & 拉取模型列表**：兼容 **OpenAI / Anthropic / Gemini** 三大协议，记录真实延迟，点击弹窗里的任意模型名一键复制！
- **独立多轮对话工作台（Probe Studio）**：支持从对话探针或 `Ctrl+K` 一键弹出原生独立子窗口（自动共享登录态），支持多轮流式 SSE、真实 **TTFT 首字延迟**、思考链显隐开关、单条消息删除、拖拽代码/文本/图片附件与生成中微光脉冲提示！
- **HTML / SVG 实时安全沙箱 & 模型直发文件**：自动捕获回复中的 HTML / SVG 代码块在右侧隔离沙箱中实时渲染并支持源码编辑；内置 `deliver_file` 文件直发卡片与 `16384` 默认 `max_tokens` + **「↻ 继续生成」** 防截断；还可选开启严格受限的本地沙箱工作区目录（防路径穿越、禁止指向系统目录及本程序目录）让模型读写文件！
- **余额 / 账号钱包查询（支持自定义接口！）**：
  - 默认自动尝试 New-API / One-API 的令牌额度接口（`/api/usage/token` 与 `/v1/dashboard/billing/*`）。
  - 在编辑中转站弹窗切换到 **「03 余额接口」** 标签页，可自定义 URL、GET/POST、鉴权方式（Bearer / `x-api-key` / Query / 自定义请求头如 `New-Api-User` + Access Token）、JSON 点路径（如 `data.quota`、`balance_infos.0.total_balance`）、换算除数、货币单位（`$` / `¥`）与口径（钱包余额 / Key 额度），内置 **New-API 账号钱包、DeepSeek、SiliconFlow、OpenRouter** 一键模板，并支持**实时试跑预览原始 JSON**！

### 🎨 4. 建筑感静奢 UI + Windows 11 原生桌面客户端
- 采用 **Quiet Editorial Luxury（建筑感静奢）** 设计语言，内置四套高定皮肤：**静奢暗金（Atelier）** / **暖象牙（Ivory）** / **极简石墨（Graphite）** / **静奢深青（Abyss）**，支持 **View Transitions 径向光波扩散切肤** 与 **舒适 / 紧凑显示密度一键切换**；搭配 1px 建筑细线、反色高对比主按钮、单卡局部刷新不闪烁、三段式 Tab 编辑弹窗（`01`–`03` 序标 + 多 Key 拖拽排序 + 等高 JSON 预览）、磨砂防误删确认弹窗、`Ctrl+K` 磨砂命令面板、3 并发批量测速/查余额流动进度条与低余额/到期预警横条！
- Windows 下可一键编译出原生 **WebView2 桌面软件 `APIKeyVault.exe`**（0 黑框、专属高清图标、单实例唤醒、右下角系统托盘、关窗自动锁定并清理后台进程），顶部系统标题栏还能**跟着四套皮肤实时融色变身**！

---

## 🚀 快速开始

### 环境要求
- **Node.js 20+**（后端零第三方依赖，不需要 `npm install`！）
- Windows 原生桌面版 `.exe`：Windows 10/11（系统自带 WebView2 Runtime；如需自行编译才需要系统内置的 `.NET Framework 4.x` `csc.exe`）

### 方式一：直接下载 Windows 绿色版 / Android 客户端（推荐 · 开箱即用）
1. **Windows 桌面版**：前往 [GitHub Releases](https://github.com/XiongRuiChen/api-key-vault/releases/latest) 下载最新的 `APIKeyVault-v0.1.8-win-x64.zip` 并解压到任意目录，双击 **`APIKeyVault.exe`** 启动即可。
2. **Android 移动版**：在同一 Release 页面下载 `APIKeyVault-v0.1.8-android.apk` 安装到手机，支持固定正式签名覆盖更新、指纹/面容解锁、SPAKE2 (P-256 + `scrypt` MHF) 局域网双向加密同步、私网 HTTPS 证书指纹固定与离线 AES-256-GCM 保险库（与桌面 `vault.enc.json` 100% 互通）。
3. 右键 Windows 托盘图标可一键 **「创建桌面快捷方式」**、打开 `data` 加密目录、切换「关闭窗口时驻留托盘」或「锁定并退出」。
> 升级提示：升级时请保留原有的 `data/` 目录，仅覆盖其他程序文件；首次解锁旧库时会自动无感将 `scrypt` 参数升级至 `N=65536`。

### 方式二：源码直接运行（Windows / macOS / Linux 通用）
```bash
git clone https://github.com/XiongRuiChen/api-key-vault.git
cd api-key-vault
npm start
```
启动后在浏览器打开 `http://127.0.0.1:3842` 即可使用！
> 小贴士：默认端口 `3842`，可通过环境变量 `PORT=4000` 自定义；闲置自动上锁时长默认 15 分钟，可通过 `VAULT_IDLE_MINUTES=30` 调整（设为 `0` 关闭）。

### 方式三：自行编译 Windows 原生桌面客户端 (`APIKeyVault.exe`)
```powershell
npm run build:exe
```
构建脚本会自动生成多尺寸高清图标、拉取官方 `Microsoft.Web.WebView2` 控件到 `desktop/lib/`，并在根目录编译出 **`APIKeyVault.exe`**！

### 运行自动化测试（零依赖 `node:test` + Android JUnit）
```bash
npm test
```
- **Node.js 服务端与协议套件（80 项零依赖 `node:test`）**：覆盖加密兼容（含旧版 `N=16384` 自动升级、严格 `salt/iv/authTag` 长度校验与 v2 AAD）、RFC 7914 `scrypt` 官方向量 1/2/3 与 Node 原生一致性、RFC 9382 SPAKE2 官方测试向量、LAN Drop v2.1（单网卡绑定、防 MHF 降级、吊销轮换 `roomKeyHex`、跨设备同步隔离、跨 IP 12 次失败自动轮换 PIN、自签名 X.509 v3 HTTPS 与 `setTls`）、三协议流式探针与 SSRF/302 重定向拦截、文件沙箱服务端锁根与跨文件恢复拦截、主金库严格 CSP、改密轮换 Token、原子写盘防脑裂与同步快照回滚。
- **Android 原生层 JUnit 套件（18 项，CI 自动运行 `./gradlew testDebugUnitTest`）**：包含 `VaultCryptoTest`（7 项）、`NetworkPolicyTest`（5 项）与 `Spake2VectorTest`（6 项，覆盖 RFC 7914 向量与 `LanCertPinning` 私有局域网 HTTPS 证书指纹固定策略）。

---

## 📁 项目结构

```text
api-key-vault/
├── src/
│   ├── server.mjs              # 零依赖本地 HTTP 服务入口、安全校验与路由编排
│   ├── crypto.mjs              # scrypt 密钥派生 + AES-256-GCM 加解密（AAD v2）
│   ├── vault.mjs               # 加密保险库门面（状态管理、条目 CRUD、分组与限速锁）
│   ├── vault/
│   │   ├── backup-store.mjs    # 原子落盘、加密/明文备份与同步回滚快照持久化
│   │   └── sync-merge.mjs      # 同站无损归并预览/执行与跨端双向同步合并
│   ├── probe.mjs               # 三协议探针与对话工作台统一调度门面
│   ├── providers/
│   │   ├── openai.mjs          # OpenAI 协议适配器与余额/自定义余额查询
│   │   ├── anthropic.mjs       # Anthropic 协议适配器（含 thinking / tool_use）
│   │   ├── gemini.mjs          # Gemini 协议适配器（含 thought / functionCall）
│   │   └── sse.mjs             # SSE 流消费、空闲超时控制、断流检测与工具定义
│   ├── routes/
│   │   ├── vault-routes.mjs    # 保险库认证、条目、分组、备份与主题清单路由
│   │   ├── probe-routes.mjs    # 测速、流式探针、余额查询与本地沙箱路由
│   │   └── lan-routes.mjs      # LAN Drop 启停、重绑、TLS 切换、设备吊销与同步路由
│   ├── lan-drop.mjs            # 局域网 SPAKE2 (scrypt MHF) 密传、跨 IP 自动轮换与同步中转
│   ├── self-signed-cert.mjs    # 零依赖临时 ECDSA P-256 X.509 v3 自签名证书与指纹生成
│   └── sandbox-fs.mjs          # 受控本地沙箱工作区（扩展凭据黑名单 + O_NOFOLLOW TOCTOU 防护）
├── public/
│   ├── index.html              # 主界面与弹窗模板
│   ├── styles.css              # 四套建筑感静奢主题与手风琴/卡片样式
│   ├── app.js                  # 前端交互、命令面板、批量测速队列与防误关保护
│   ├── lan-drop.html/.css/.js  # 局域网快传浏览器页面（动态 SHA-384 SRI 与严格 CSP）
│   ├── lan-crypto.js           # 纯 JS 零依赖 SHA-256 / scrypt / SPAKE2 P-256 / AES-256-GCM
│   ├── probe.html / .css / .js # 独立 Probe Studio 多轮流式工作台与 HTML/SVG 沙箱
│   └── app-icon.png / favicon.ico # 专属定制应用图标
├── desktop/
│   ├── Launcher.cs             # Windows 原生 WebView2 桌面宿主（DWM 沉浸标题栏 + 子窗口 + 托盘）
│   └── build-exe.ps1           # 自动生成 7 档分辨率 ICO + 一键编译 APIKeyVault.exe
├── mobile-android/             # 原生 Android 客户端（Kotlin + WebView + OkHttp 证书指纹固定 + JUnit）
├── docs/
│   ├── LAN_PROTOCOL_v2.md      # LAN Drop v2.1 密码学协议规范与信任边界文档
│   └── screenshots/            # README 实机界面截图
├── tests/                      # 80 项零依赖 node:test 自动化测试（10 个测试文件）
├── CHANGELOG.md                # 版本变更记录
├── start.bat                   # Windows 快捷启动脚本
├── package.json
└── LICENSE
```

---

## 🛡️ 安全模型与已知边界

为了让你用得明明白白，这里把本项目的真实安全边界全部摊开说清楚：

1. **主密码强度决定离线抗破解上限**：
   - 程序最低要求 8 位主密码，并使用 `scrypt (N=65536, r=8, p=1)` 派生 AES-256-GCM 密钥（兼容自动升级旧版 `N=16384` 保险库）。
   - **切勿因为使用了 AES-256 就随意设置简单密码**！建议使用 **12 位以上、唯一的随机口令或密码短语**，并在创建/改密时参考界面上的实时强度提示。
2. **API Key 并非在所有操作下都永不离开本机**：
   - 静态存储文件与主密码**永远不会上传到任何第三方服务器**。
   - 但当你主动点击**「测速 / 拉取模型 / 对话探针 / 查余额」**时，程序必须将对应 API Key 放入 HTTP 请求头发送给你自己配置的目标中转站 URL。这是正常接口探测所必需的，请确保你信任所填写的服务商。
3. **内存安全边界（Node.js / V8 运行时限制）**：
   - 上锁时会立即用 `Buffer.fill(0)` 清零派生的主密钥缓冲区并断开明文数据引用；但受限于 JavaScript 字符串不可变性与 V8 垃圾回收机制，无法保证所有历史字符串副本在物理内存中立刻被擦除。
   - 本工具的核心定位是防范**静态文件泄露**（如硬盘/网盘泄露、误提交 Git），无法防御已被提权入侵本机的恶意程序内存转储（Memory Dump）。
4. **明文备份风险与二次验密**：
   - 日常备份请**优先使用「导出加密备份（`.enc.json`）」**。
   - 「导出明文 JSON」已强制要求重新验证当前主密码（通过 `POST /api/backup/export` 校验，共享防爆破退避），但一旦导出文件泄露，里面的 API Key 会直接暴露，请务必妥善保管并在迁移完成后及时清理。
5. **其他日常叮嘱**：
   - 请务必牢记你的**主密码**！数据是纯本地强加密的，忘了主密码连我基米奈也救不回来哦！
   - **切勿**将 `data/` 目录或明文备份文件提交到公开仓库（`.gitignore` 已经帮你死死挡住啦）。

---

## 💝 创作者 · Credits

- **[@XiongRuiChen](https://github.com/XiongRuiChen)** — 项目发起、产品设计与体验打磨
- **基米奈 (Gemini-Nai)** — 架构设计、全栈开发与 Windows 原生 WebView2 客户端手搓
- **小克 (Claude)** — 本地安全审计加固与磨砂玻璃视觉升级

---

<div align="center">

用得顺手的话就给个 ⭐ Star 鼓励一下吧~！咻咻咻——！

</div>
