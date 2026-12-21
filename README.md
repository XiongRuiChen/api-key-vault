<div align="center">

<img src="./public/app-icon.png" width="96" height="96" alt="API Key Vault Logo" />

# API Key Vault

### 本地加密 · 跨端同步 · 三协议探针的 AI 中转站密钥小金库

**中文** · [English](./README_EN.md)

<p>
  <a href="https://github.com/XiongRuiChen/api-key-vault/releases/latest">
    <img src="https://img.shields.io/badge/Release-v0.1.8-18181b?style=flat-square&logo=github" alt="Release v0.1.8" />
  </a>
  <img src="https://img.shields.io/badge/Node.js-20%2B%20零依赖-6366f1?style=flat-square&logo=node.js&logoColor=white" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/Crypto-scrypt%20%2B%20AES--256--GCM-10b981?style=flat-square" alt="Encryption" />
  <img src="https://img.shields.io/badge/Clients-Windows%20WebView2%20%7C%20Android-0ea5e9?style=flat-square" alt="Clients" />
  <img src="https://img.shields.io/badge/Tests-101%20Passed%20(80%20Node%20%2B%2021%20Android)-22c55e?style=flat-square" alt="Tests" />
  <a href="./LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square" alt="License MIT" />
  </a>
</p>

<p>
  <a href="#界面预览">界面预览</a> ·
  <a href="#核心能力">核心能力</a> ·
  <a href="#架构与安全模型">架构与安全模型</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#测试与验证">测试与验证</a> ·
  <a href="./TODO.md">路线图与 TODO</a>
</p>

*还在把各种 AI 中转站的网址和 API Key 散落在备忘录、聊天记录和浏览器标签页里吗？<br/>快交给我基米奈，帮你稳稳收进本地加密小金库吧~！*

</div>

---

## 简介

**API Key Vault** 是一款为多中转站、多模型开发者打造的 **Local-First（本地优先）** 加密工作台：

- **零 npm 运行时依赖**：服务端完全基于 Node.js 20+ 原生 API 与密码学模块构建，无需 `npm install`。
- **双端原生体验**：内置 **Windows 11 原生 WebView2 客户端**（DWM 融色沉浸标题栏 + 系统托盘）与 **Android 原生客户端**（生物识别解锁 + 离线加密库），共享同一套 `vault.enc.json` 格式。
- **开箱即用的调测闭环**：原生兼容 **OpenAI / Anthropic / Gemini** 三大协议，集成连通性测速、模型检索、余额查询、独立 **Probe Studio** 流式对话与 **HTML/SVG 安全沙箱**。
- **局域网端到端密传（LAN Drop v2.1）**：基于 RFC 9382 **SPAKE2 (P-256)** + RFC 7914 **scrypt** 的纯内存中转与跨端双向加密同步。

---

## 界面预览

<table>
  <tr>
    <td align="center" width="50%">
      <img src="./docs/screenshots/main-atelier.png" alt="主界面 · Atelier 静奢暗金" />
      <br />
      <sub><b>主界面 · 静奢暗金（Atelier）</b><br/>中转站折叠集合视图、单站多 Key 管理与余额/到期预警</sub>
    </td>
    <td align="center" width="50%">
      <img src="./docs/screenshots/main-ivory.png" alt="主界面 · Ivory 暖象牙" />
      <br />
      <sub><b>主界面 · 暖象牙（Ivory）</b><br/>四套静奢皮肤 + View Transitions 径向光波一键切肤</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="./docs/screenshots/probe-studio.png" alt="Probe Studio 独立测试工作台" />
      <br />
      <sub><b>Probe Studio 独立工作台</b><br/>三协议流式对话、TTFT 首字延迟、HTML/SVG 实时沙箱与文件直发</sub>
    </td>
    <td align="center" width="50%">
      <img src="./docs/screenshots/lock-atelier.png" alt="本地加密锁屏界面" />
      <br />
      <sub><b>本地加密锁屏</b><br/>scrypt (N=65536) + AES-256-GCM (AAD v2) 守护，静态密钥不出本机</sub>
    </td>
  </tr>
</table>

---

## 核心能力

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>本地强加密与防毁库</h3>
      <ul>
        <li><b>AES-256-GCM + scrypt</b>（<code>N=65536, r=8, p=1</code>）配合 <code>AAD v2</code>，严格校验 <code>salt / iv / authTag</code> 长度并自动无感升级旧版金库。</li>
        <li><b>原子落盘防脑裂</b>：采用随机临时文件 + <code>O_EXCL</code> + <code>fsyncSync</code>，所有修改遵循「先克隆加密落盘，成功再提交内存」。</li>
        <li><b>纵深会话防护</b>：严格 CSP、仅监听 <code>127.0.0.1</code>、改密立即轮换 Token、15 分钟闲置自动上锁、复制 30 秒自动清剪贴板与明文 30 秒自动重遮罩。</li>
        <li><b>备份与回滚</b>：推荐 <code>.enc.json</code> 加密备份；明文导出与全量导入强制二次验密并自动留存回滚快照。</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>多站多 Key 与极速检索</h3>
      <ul>
        <li><b>折叠集合 &amp; 卡片双视图</b>：收起时一行一览延迟、模型数、余额与 Key 数量；展开后支持单 Key 独立测速、改名与行内 <code>+ 添加新 Key</code>。</li>
        <li><b>按同站一键无损归并</b>：自动按入口（协议 + 域名 + 端口，兼容 <code>/v1</code>）归并重复条目，100% 保留原命名、标签、模型与备注。</li>
        <li><b>按模型名反查站点</b>：搜索框直接输入模型 ID（如 <code>claude-3-7</code>），瞬间定位所有可用中转站；支持自定义分组与 <code>Ctrl+K</code> 命令面板。</li>
        <li><b>一键导出环境片段</b>：Base URL、脱敏/明文 Key 及 <code>.env</code> / PowerShell / Bash 片段一键复制。</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>三协议探针与 Probe Studio</h3>
      <ul>
        <li><b>OpenAI / Anthropic / Gemini 原生适配</b>：连通性测速、模型拉取、<code>TTFT</code> 首字延迟、长思考链折叠与断流带思路续写。</li>
        <li><b>独立子窗口工作台</b>：从主界面一键弹出原生独立窗口（共享会话），支持拖拽文本/代码/图片附件与 <code>deliver_file</code> 文件卡片。</li>
        <li><b>HTML / SVG 实时沙箱 &amp; 受控文件工具</b>：隔离 <code>iframe</code> 实时预览与源码联动；可选服务端锁根的本地沙箱工作区，写删需人工 Diff 审批并自动备份至隔离的 <code>.akv-backups</code>。</li>
        <li><b>自定义余额 / 钱包查询</b>：内置 New-API、DeepSeek、SiliconFlow、OpenRouter 模板，支持自定义 URL、请求头、JSON 点路径与实时试跑预览。</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>LAN Drop v2.1 与 Android 客户端</h3>
      <ul>
        <li><b>RFC 9382 SPAKE2 (P-256)</b> 配对握手 + RFC 7914 <code>scrypt</code> PIN 预处理 + 256-bit 随机 <code>roomKey</code> + 每请求 HMAC 防重放。</li>
        <li><b>单网卡绑定 &amp; 可选本地自签 HTTPS</b>：零依赖生成临时 ECDSA P-256 X.509 v3 证书，二维码附带 <code>#fp=</code> 指纹，Android 端执行恒定时间叶子证书指纹固定。</li>
        <li><b>双向加密同步 &amp; 冲突回滚</b>：默认关闭、纯内存中转、支持单设备吊销并即时轮换房间密钥，合并前自动留存可一键撤销的快照。</li>
        <li><b>原生 Android 客户端</b>：优先硬件强认证 <code>AndroidKeyStore</code> 生物识别，原生层托管派生会话密钥，切后台自动上锁，与桌面金库 100% 互通。</li>
      </ul>
    </td>
  </tr>
</table>

---

## 架构与安全模型

```mermaid
flowchart LR
    subgraph Desktop["Windows / 桌面端 (127.0.0.1)"]
        UI["WebView2 / 浏览器 UI<br/>Strict CSP · 4 套静奢皮肤"]
        SRV["Node.js 零依赖服务端<br/>vault / probe / sandbox-fs"]
        FILE[("data/vault.enc.json<br/>scrypt N=65536 + AES-256-GCM")]
        UI <-->|X-Vault-Token| SRV
        SRV <-->|O_EXCL + fsync| FILE
    end

    subgraph LAN["LAN Drop v2.1 (按需开启 · 纯内存)"]
        SYNC["单网卡绑定 · 可选 ECDSA 自签 HTTPS<br/>SPAKE2 (P-256 + scrypt) · HMAC 防重放"]
    end

    subgraph Mobile["Android 原生客户端"]
        KT["Kotlin 原生层<br/>Keystore 生物识别 · 会话密钥托管<br/>OkHttp 证书指纹固定"]
        MWV["离线 WebView UI<br/>非本地子资源 403 锁网"]
        KT <--> MWV
    end

    SRV <-->|手动启停| SYNC
    SYNC <-->|端到端加密同步| KT
```

| 安全维度 | 当前实现（v0.1.8） | 明确边界与说明 |
| :--- | :--- | :--- |
| **静态加密存储** | 原生 `scrypt (N=65536, r=8, p=1)` + `AES-256-GCM` + `AAD v2` + 严格长度校验 | 磁盘零明文；已解锁时内存驻留明文，不防御已被提权入侵本机的恶意程序内存转储 |
| **局域网同步协议** | RFC 9382 SPAKE2 (P-256) + RFC 7914 `scrypt` MHF + 256-bit `roomKey` + HMAC/Nonce 防重放 + 单 IP/跨 IP 自动轮换 PIN + 可选本地自签 HTTPS（详见 [docs/LAN_PROTOCOL_v2.md](./docs/LAN_PROTOCOL_v2.md)） | 默认关闭、纯内存中转、吊销设备同步轮换 `roomKey`；高敏同步优先推荐带证书指纹固定的 Android 客户端 |
| **出站探测与 SSRF** | 默认拦截回环/内网/云元数据地址（需显式开启 `allowLocalRelay` 才放行）；全局禁用 302 自动重定向；10 MiB 响应上限 | 主动点击测速/对话/查余额时，会将对应 Key 发送至你配置的中转站 URL，请确认信任该服务商 |
| **Android 生物识别** | 优先硬件强认证 `AndroidKeyStore`，原生层托管会话派生密钥，切后台自动上锁 | 不支持硬件强认证的设备会弹窗明示并需用户确认，绝不静默降级 |
| **AI 文件沙箱** | 服务端单根目录授权锁死 + 逐段路径/符号链接校验 + `O_NOFOLLOW`/`dev+ino` TOCTOU 防护 + 敏感凭据黑名单 + 写删人工 Diff 审批 + 隔离 `.akv-backups` | 属于目录级安全边界，不等同于操作系统级虚拟化容器 |

<details>
<summary><b>展开查看：日常使用与安全边界补充说明</b></summary>

1. **主密码强度决定离线抗破解上限**：程序最低要求 8 位非空白密码，但切勿因为使用 AES-256 就设置弱口令，建议使用 **12 位以上唯一随机口令或密码短语**。
2. **内存安全边界（Node.js / V8）**：上锁与加解密结束时会主动清零 `Buffer`，但受限于 JS 字符串不可变性与 V8 GC，无法保证所有历史字符串副本在物理内存中瞬时擦除；核心防护目标是静态文件泄露。
3. **明文备份风险**：日常备份优先使用 `.enc.json` 加密格式；明文 JSON 导出强制二次验证主密码，迁移完成后请及时清理。
4. **切勿丢失主密码或上传 `data/`**：所有数据均在本地强加密，遗忘主密码无法找回；`.gitignore` 已默认排除 `data/` 目录。

</details>

---

## 快速开始

### 方式一：直接下载发布包（推荐 · 开箱即用）

前往 **[GitHub Releases](https://github.com/XiongRuiChen/api-key-vault/releases/latest)** 下载最新版本：

| 平台 | 发布包 | 说明 |
| :--- | :--- | :--- |
| **Windows 10/11 (x64)** | `APIKeyVault-v0.1.8-win-x64.zip` | 绿色便携包，解压后双击 `APIKeyVault.exe` 启动（系统自带 WebView2，需 Node.js 20+） |
| **Android 8.0+** | `APIKeyVault-v0.1.8-android.apk` | 固定正式签名，支持从 `v0.1.6+` 无缝覆盖安装，内置离线加密库与扫码同步 |

> **升级提示**：Windows 便携版升级时保留原有的 `data/` 目录、覆盖其余文件即可；右键系统托盘图标可一键创建桌面快捷方式、打开加密数据目录或切换关闭驻留托盘。

### 方式二：源码直接运行（Windows / macOS / Linux）

```bash
git clone https://github.com/XiongRuiChen/api-key-vault.git
cd api-key-vault
npm start
```

启动后访问 `http://127.0.0.1:3842` 即可使用（无需 `npm install`）。

> 可选环境变量：`PORT=4000` 自定义端口；`VAULT_IDLE_MINUTES=30` 调整闲置自动上锁时长（默认 `15`，设为 `0` 关闭）。

### 方式三：自行编译 Windows 原生客户端

```powershell
npm run build:exe
```

自动生成 7 档分辨率高清 ICO、拉取官方 `Microsoft.Web.WebView2` 控件至 `desktop/lib/`，并在根目录输出 **`APIKeyVault.exe`**。

---

## 测试与验证

```bash
npm test
```

| 测试套件 | 数量 | 覆盖范围 |
| :--- | :---: | :--- |
| **Node.js 零依赖 `node:test`** | **80 项** | `scrypt` / `AES-256-GCM` / `AAD v2` 严格长度校验与旧库自动升级；RFC 7914 `scrypt` 与 RFC 9382 `SPAKE2` 官方测试向量逐比特对齐；LAN Drop v2.1（防 MHF 降级、吊销轮换 `roomKey`、同步隔离、跨 IP 轮换 PIN、自签 X.509 v3 HTTPS）；三协议 SSE 流与 SSRF/302 拦截；文件沙箱锁根与跨文件恢复拦截；主金库 CSP、改密轮换 Token 与原子落盘 |
| **Android 原生 JUnit（CI 自动执行）** | **21 项** | `VaultCryptoTest`（AAD v2 / 长度校验 / 与桌面互通）、`NetworkPolicyTest`（OkHttp URL 策略与私网边界）、`Spake2VectorTest`（RFC 7914 向量与 `LanCertPinning` 证书指纹固定） |

---

## 项目结构

<details>
<summary><b>展开查看完整目录树</b></summary>

```text
api-key-vault/
├── src/
│   ├── server.mjs              # 零依赖本地 HTTP 服务入口、严格 CSP 与路由编排
│   ├── crypto.mjs              # scrypt KDF + AES-256-GCM 加解密（AAD v2 + 缓冲清零）
│   ├── vault.mjs               # 加密保险库门面（状态管理、先落盘后提交、限速锁）
│   ├── vault/
│   │   ├── backup-store.mjs    # O_EXCL + fsync 原子落盘、备份清洗与同步回滚快照
│   │   └── sync-merge.mjs      # 同站无损归并、跨端双向同步与未来时间戳钳位
│   ├── probe.mjs               # 三协议探针与对话工作台统一调度门面
│   ├── providers/
│   │   ├── openai.mjs          # OpenAI 协议适配器（含 /responses 多轮工具与余额查询）
│   │   ├── anthropic.mjs       # Anthropic 协议适配器（thinking / tool_use）
│   │   ├── gemini.mjs          # Gemini 协议适配器（thought / functionCall）
│   │   └── sse.mjs             # SSE 流消费、SSRF/重定向防护、空闲超时与字节上限
│   ├── routes/
│   │   ├── vault-routes.mjs    # 保险库认证、条目、分组、备份与主题路由
│   │   ├── probe-routes.mjs    # 测速、流式探针、余额查询与沙箱授权路由
│   │   └── lan-routes.mjs      # LAN Drop 启停、重绑、TLS 切换、设备吊销与同步路由
│   ├── lan-drop.mjs            # 局域网 SPAKE2 (scrypt MHF) 密传、会话隔离与同步中转
│   ├── self-signed-cert.mjs    # 零依赖临时 ECDSA P-256 X.509 v3 自签名证书生成器
│   └── sandbox-fs.mjs          # 服务端锁根沙箱（扩展凭据黑名单 + O_NOFOLLOW TOCTOU）
├── public/                     # 主界面、四套静奢皮肤、Probe Studio 与浏览器端 LAN Drop
├── desktop/                    # Windows 原生 WebView2 宿主 (Launcher.cs) 与编译脚本
├── mobile-android/             # 原生 Android 客户端（Kotlin + Keystore + OkHttp + JUnit）
├── docs/
│   ├── LAN_PROTOCOL_v2.md      # LAN Drop v2.1 密码学协议规范与信任边界
│   ├── releases/               # 历史版本发布说明归档（v0.1.3 ~ v0.1.8）
│   └── screenshots/            # README 实机界面截图
├── tests/                      # 80 项零依赖 node:test 自动化测试套件
├── CHANGELOG.md                # 版本变更记录
├── TODO.md                     # 安全审计闭环记录与后续重构路线图
├── package.json
└── LICENSE
```

</details>

---

## 创作者 · Credits

- **[@XiongRuiChen](https://github.com/XiongRuiChen)** — 项目发起、产品设计与体验打磨
- **基米奈 (Gemini-Nai)** — 架构设计、全栈开发与 Windows / Android 双端实现
- **小克 (Claude)** — 本地安全审计加固与静奢视觉升级

---

<div align="center">

如果这个小金库帮你彻底告别了满世界找 Key 的烦恼，欢迎点个 **Star** 鼓励一下~！

</div>
