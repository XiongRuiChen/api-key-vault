# LAN Drop v2 密码学协议规范

> 文档版本：v2.0（对应 API Key Vault `v0.1.6`）  
> 适用范围：桌面端与移动浏览器 / Android 原生客户端之间的局域网加密快传与双向加密同步协议。

---

## 1. 协议定位与威胁模型

### 1.1 设计目标与保护对象

LAN Drop v2 面向家庭或办公局域网内的临时跨设备密文传输与保险库双向同步场景，核心防御以下威胁：

| 威胁类别 | 攻击面描述 | LAN Drop v2 防御机制 |
| :--- | :--- | :--- |
| **局域网被动监听** | 同网段主机嗅探明文 HTTP 流量，窃取握手消息、API Key 或同步密文 | 基于 RFC 9382 SPAKE2 (P-256) 协商会话密钥，业务数据采用 256-bit 随机 `roomKey` + AES-256-GCM 端到端加密 |
| **6 位 PIN 离线穷举** | 攻击者截获一次握手或认证报文，离线枚举 `000000`–`999999` 全部组合 | SPAKE2 协议保证单次窃听无法离线验证 PIN 猜测；每次猜测必须在线交互并受每 IP 严格限流约束（5 次失败锁定 15 分钟） |
| **请求重放与篡改** | 攻击者重放已截获的合法 API 请求（如消息投递、同步提案）或篡改路径/载荷 | 每请求强制校验 `X-Lan-Session`、`X-Lan-Ts`（±60s）、`X-Lan-Nonce`（120s 去重）与覆盖完整请求要素的 `X-Lan-Sig`（HMAC-SHA256） |
| **跨客户端握手竞争 / 劫持** | 攻击者嗅探或猜测 `pairId` 并在 `pair/finish` 阶段抢先提交，或跨来源 IP 接管未完成握手 | `pair/start` 绑定来源客户端 IP 与 30s TTL，`pair/finish` 强制校验 IP 一致性且单次消费即销毁状态 |
| **未授权多网卡暴露** | 服务监听 `0.0.0.0` 导致接口意外暴露至 Tailscale、Docker、WSL、VPN 等虚拟网段 | 默认按物理私网优先级选择并仅绑定单一局域网网卡 IP，支持桌面端显式切换与平滑重绑 |

### 1.2 明确安全边界（不保护的范围）

1. **浏览器端 HTTP 首屏主动中间人（Active MitM）**：局域网未部署受信任 CA 证书，浏览器快传页经明文 HTTP 加载。若攻击者具备主动劫持并重写首屏 HTML 响应的能力，可在客户端脚本执行前篡改页面逻辑。相比之下，**Android 原生客户端内置离线静态资源与加密模块**，不依赖局域网 HTTP 下发代码，可规避首屏脚本注入面。
2. **终端宿主机失陷**：本协议保护传输链路与局域网未授权接入，**非操作系统级容器或安全飞地**。已解锁状态下的桌面端或移动端若被提权恶意程序入侵并转储进程内存，不在本协议防御范围内。
3. **非持久化中转定位**：局域网服务默认关闭，所有消息密文、会话密钥、Nonce 缓存与同步提案仅驻留内存，关闭服务或进程退出后立即清空，不提供跨重启持久化承诺。

---

## 2. 密码学原语与 RFC 9382 对齐

### 2.1 椭圆曲线与固定点参数

- **曲线**：NIST P-256（`secp256r1`，素域阶 `p`，基点 `G` 阶 `n`，余因子 `h = 1`）。
- **点编码格式**：严格采用 SEC1 未压缩 65 字节编码 `0x04 || X(32B) || Y(32B)` 参与传输与 Transcript 计算（解码侧同时校验坐标范围与曲线方程 `y^2 = x^3 - 3x + b (mod p)`，拒绝无穷远点与曲线外非法点）。
- **RFC 9382 Table 1 官方固定点 `M` 与 `N`**：
  - `M`（压缩表示）：`02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f`
  - `N`（压缩表示）：`03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49`
  - 模块加载时将 `M`、`N` 解码为仿射坐标并执行曲线方程自检，参与 Transcript 时统一编码为 65 字节未压缩形式。
- **标量乘法实现与侧信道说明**：
  - 标量乘法采用**固定 256 轮 Montgomery Ladder**，消除按秘密比特值跳过加法分支的经典双倍-加（double-and-add）控制流差异。
  - **诚实边界说明**：JavaScript 运行时中的 `BigInt` 底层算术仍非汇编级恒定时间实现（存在引擎优化、内存分配与微架构时序差异）。在局域网配对模型中，该风险通过高随机性临时标量 `x` / `y`（单次握手一次性使用）与严格在线限流共同缓解。
  - **测试向量回归**：CI 自动化测试套件包含 **RFC 9382 Appendix B 官方全部 3 组测试向量**，对 `pA`、`pB`、`TT`、`Ke`、`Ka`、`KcA`、`KcB`、`cA`、`cB` 执行逐比特（byte-exact）回归校验。

### 2.2 密码预处理（PIN -> 标量 `w`）

服务端每次启动 LAN Drop 时生成 6 位密码学随机数字 `pin`（`crypto.randomInt(0, 1000000)` 零填充）与 16 字节随机十六进制 `sessionSalt`。配对双方按如下方式派生标量 `w`：

```text
w_bytes = PBKDF2-HMAC-SHA256(
    password   = UTF8(pin),
    salt       = UTF8(sessionSalt),
    iterations = 20000,
    dkLen      = 32
)
w = OS2IP(w_bytes) mod n
```

若极端情况下 `w == 0`，则回退置为 `1`。

由于 6 位 PIN 仅有 `10^6` 熵空间，PBKDF2 仅用于增加单次派生开销；真正防止暴力猜测的核心防线是 **SPAKE2 零离线验证特性 + 服务端每 IP 限流（15 分钟窗口内累计 5 次失败即锁定 15 分钟，返回 HTTP 429 与 `Retry-After`）**。

### 2.3 RFC 9382 Transcript `TT` 与密钥调度

客户端（Prover，A）随机选取临时标量 `x in [1, n-1]`，计算盲化公钥：

```text
pA = x * G + w * M
```

服务端（Verifier，B）校验 `pA` 在曲线上后，随机选取临时标量 `y in [1, n-1]`，计算盲化公钥与共享点 `K`（本实现中亦可记为 `Z`）：

```text
pB = y * G + w * N
K  = y * (pA - w * M)       # 客户端对称计算：K = x * (pB - w * N)
```

按照 RFC 9382 Section 3.3 定义，使用 8 字节小端无符号整数长度前缀 `len64le(X)` 拼接完整转录 `TT`（不含额外 `Context` 字段，也不额外拼入固定点 `M` / `N`；在 LAN Drop v2 中，`A = UTF8("akv-lan-client")`，`B = UTF8("akv-lan-desktop")`）：

```text
TT = len64le(A)  || A
  || len64le(B)  || B
  || len64le(pA) || pA          # 65 字节 SEC1 未压缩点 04 || X || Y
  || len64le(pB) || pB          # 65 字节 SEC1 未压缩点 04 || X || Y
  || len64le(K)  || K           # 65 字节 SEC1 未压缩点 04 || X || Y
  || len64le(w)  || w           # 32 字节大端标量
```

随后按 RFC 9382 Section 4 密钥调度规则派生加密根密钥 `Ke`、认证根密钥 `Ka` 与双向确认密钥 `KcA` / `KcB`（其中 `sessionSalt` 作为密钥确认阶段的关联数据 `AAD` 传入）：

```text
Ke || Ka   = SHA-256(TT)                                              # Ke = 前 16 字节，Ka = 后 16 字节
KcA || KcB = HKDF-SHA256(IKM = Ka, salt = nil, info = "ConfirmationKeys" || UTF8(sessionSalt), L = 32)
                                                                      # KcA = 前 16 字节，KcB = 后 16 字节
cA         = HMAC-SHA256(KcA, TT)                                     # 客户端密钥确认标签（与 RFC 9382 Appendix B 一致）
cB         = HMAC-SHA256(KcB, TT)                                     # 服务端密钥确认标签（与 RFC 9382 Appendix B 一致）
```

其中 `HKDF-SHA256(IKM, salt, info, L)` 严格遵循 RFC 5869（`PRK = HKDF-Extract(salt, IKM)`，`OKM = HKDF-Expand(PRK, info, L)`；`salt = nil` 时按 RFC 5869 使用 32 字节全零盐）。`Ka`、`KcA`、`KcB` 仅用于本次握手密钥确认，不用于任何后续业务数据加密。

### 2.4 应用会话密钥派生（RFC 9382 密钥调度之后）

在双方完成 RFC 9382 密钥调度与 `cA` / `cB` 双向确认后，应用层再使用输出共享密钥 `Ke` 结合 `sessionSalt` 通过独立域分离标签派生两个互不复用的 256-bit 会话密钥：

```text
authKey = HKDF-SHA256(IKM = Ke, salt = sessionSalt, info = "akv-lan-drop-v2-auth", L = 32)
wrapKey = HKDF-SHA256(IKM = Ke, salt = sessionSalt, info = "akv-lan-drop-v2-wrap", L = 32)
```

- `authKey`：绑定至单个已配对设备会话（`sessionId`），专用于后续 HTTP API 的逐请求防重放 HMAC-SHA256 签名。
- `wrapKey`：一次性用于配对完成阶段以 AES-256-GCM 封装下发 256-bit 随机 `roomKey`，配对结束后不再使用。

---

## 3. 两阶段 IP 绑定配对握手

完整配对流程包含 1 次只读元信息发现与 2 次状态机交互：

```text
Client (Prover A)                                     Desktop LAN Server (Verifier B)
   |                                                              |
   |  1. GET /api/lan/info                                        |
   |------------------------------------------------------------->|
   |  200 { protocolVersion: 2, authScheme: "spake2-p256",        |
   |        sessionSalt, deviceName, serverTime, ... }            |
   |<-------------------------------------------------------------|
   |                                                              |
   |  [派生 w, 生成随机 x, 计算 pA = x*G + w*M]                   |
   |                                                              |
   |  2. POST /api/lan/pair/start  { pA, deviceName }             |
   |------------------------------------------------------------->|
   |  [检查 IP 限流 & pending 上限]                               |
   |  [校验 pA 在曲线上, 生成 y, 计算 pB, K, cB, expectedCA,      |
   |   authKey, wrapKey]                                          |
   |  [写入 pendingPairs[pairId] = { ip: clientIp, expiresAt:     |
   |   now + 30s, expectedCA, authKey, wrapKey, deviceName }]     |
   |  200 { ok: true, pairId, pB, cB, sessionSalt }               |
   |<-------------------------------------------------------------|
   |                                                              |
   |  [校验 pB 在曲线上, 计算 K, 常数时间校验 cB]                 |
   |  [若 cB 不匹配立即中止，不发送 cA]                           |
   |                                                              |
   |  3. POST /api/lan/pair/finish  { pairId, cA }                |
   |------------------------------------------------------------->|
   |  [检查 IP 限流; 读取并立即删除 pendingPairs[pairId]]         |
   |  [强制校验: pending 存在 && 未超 30s TTL                     |
   |             && pending.ip === clientIp                       |
   |             && constantTimeEqual(cA, pending.expectedCA)]    |
   |  [成功: 清除该 IP 失败计数, 签发 256-bit sessionId,          |
   |         用 wrapKey 以 AES-256-GCM 封装 256-bit roomKey]      |
   |  200 { ok: true, sessionId, deviceName, wrappedRoomKey }     |
   |<-------------------------------------------------------------|
   |                                                              |
   |  [用 wrapKey 解封 wrappedRoomKey 得到 roomKey]               |
```

### 关键安全约束

1. **元信息零泄露**：`GET /api/lan/info` 仅返回协议版本、认证方案、`sessionSalt` 与服务端时钟，绝不返回 `pin`、`pin` 哈希或 `roomKey`。
2. **pending 生命周期与上限**：每个 `pairId` 为 16 字节密码学随机十六进制串，TTL 固定 **30 秒**，内存中最多同时保留 `32` 个未完成握手，防止内存耗尽攻击。
3. **单次消费与 IP 绑定**：`POST /api/lan/pair/finish` 读取 `pendingPairs[pairId]` 后**无论校验成败均立即删除**，防止对同一 `pairId` 重复试探；同时严格比对请求来源 IP 与 `pair/start` 阶段记录的 `clientIp`，阻止跨主机劫持或竞争。
4. **失败惩罚一致性**：`pair/start` 提交非法点或 `pair/finish` 校验失败（包括 `pairId` 不存在、过期、IP 不一致或 `cA` 不匹配），均计入该来源 IP 的失败计数；15 分钟内累计达到 5 次即锁定 15 分钟。

---

## 4. 每请求防重放认证与单次 SSE 票据

### 4.1 受保护 HTTP 接口签名规范

除静态资源白名单、`/api/lan/info`、`/api/lan/pair/start`、`/api/lan/pair/finish` 与 `/api/lan/events` 外，所有 `/api/lan/*` 受保护接口（消息投递、列表、消费、删除、同步提案与结果拉取、SSE 票据申请）均强制携带以下 4 个请求头：

| 请求头 | 格式与约束 | 作用 |
| :--- | :--- | :--- |
| `X-Lan-Session` | 64 字符小写十六进制（32 字节 `sessionId`） | 定位设备会话与对应的 `authKey`，检查是否已吊销 |
| `X-Lan-Ts` | 毫秒级 Unix 时间戳字符串 | 服务端校验 `|now - ts| <= 60000 ms`（±60 秒时间窗） |
| `X-Lan-Nonce` | 每次请求独立生成的随机串（长度 `<= 128`） | 服务端以 `${sessionId}:${nonce}` 为键维护 **120 秒** 滑动去重缓存，拦截窗口内任何重放 |
| `X-Lan-Sig` | 64 字符小写十六进制 | `HMAC-SHA256(authKey, canonical)` 签名值，服务端常数时间比对 |

规范化签名原文 `canonical` 按换行符 `\n` 严格拼接 5 个字段：

```text
canonical = UPPERCASE(HTTP_METHOD) + "\n"
          + PATH_WITH_QUERY        + "\n"
          + X_LAN_TS               + "\n"
          + X_LAN_NONCE            + "\n"
          + LOWER_HEX(SHA-256(RAW_REQUEST_BODY))
```

- 空请求体（如 `GET` / `DELETE`）对应的 `RAW_REQUEST_BODY` 为空字符串 `""`，其 SHA-256 为固定空串摘要 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`。
- `PATH_WITH_QUERY` 包含路径及原始查询串（例如 `/api/lan/messages`），确保查询参数同样受完整性保护。
- 仅在签名、时间窗与 Nonce 去重全部通过后，服务端才将 `${sessionId}:${nonce}` 写入缓存并更新会话 `lastSeenAt`。

### 4.2 单次 SSE 票据机制

浏览器原生 `EventSource` API 无法附加自定义认证请求头。为避免将长期会话凭据暴露在 URL Query 中（防止残留在浏览器历史、调试日志或中间代理中），LAN Drop v2 采用两步一次性票据换取机制：

1. 客户端先通过受保护签名接口调用 `POST /api/lan/sse-ticket`（携带完整 `X-Lan-*` 签名头）。
2. 服务端签发 24 字节密码学随机十六进制 `ticket`，绑定至当前 `sessionId`，有效期 **15 秒**。
3. 客户端立即请求 `GET /api/lan/events?ticket=<ticket>` 建立 SSE 长连接。
4. 服务端收到请求后**立即从 `sseTickets` 中删除该 `ticket`（一次性消费）**，并核验未过期且对应 `sessionId` 未被吊销，随后推送初始 `snapshot` 事件并维持 25 秒心跳保活。

---

## 5. 端到端数据加密、单网卡绑定与设备吊销

### 5.1 256-bit 随机 `roomKey` 与 AES-256-GCM 密文信封

- 每次启动 LAN Drop 服务时，服务端独立生成 32 字节（256-bit）密码学随机 `roomKey`（**不再由 6 位 PIN 派生消息加密密钥**）。
- `roomKey` 仅在 SPAKE2 双向确认成功后，通过 `wrapKey` 加密封装为 `wrappedRoomKey` 下发给已认证设备。
- 所有快传文本、附件及双向同步载荷均在客户端本地使用 `roomKey` 加密后再上传，服务端仅作为内存密文中转站，无法在协议层绕过客户端解密或篡改密文。

v2 加密信封 JSON 结构：

```json
{
  "v": 2,
  "alg": "AES-256-GCM",
  "kdf": "RAW-256",
  "iv": "<Base64 编码的 12 字节随机 Nonce>",
  "tag": "<Base64 编码的 16 字节 GCM 认证标签>",
  "ct": "<Base64 编码的密文字节>"
}
```

- **加密算法**：AES-256-GCM（12 字节随机 IV、16 字节 Auth Tag）。
- **关联认证数据（AAD）**：固定 UTF-8 字节串 `akv-lan-drop-v2`，与保险库本地存储及 v1 协议形成显式域隔离。
- **内存生命周期**：消息默认 TTL 为 600 秒（允许范围 60–3600 秒），最多暂存 50 条，单请求体上限 8 MB（明文附件上限 5 MB）；支持 `burnAfterRead`（阅后即焚，单次 `consume` 后立即从内存移除并广播 `deleted` 事件）。

### 5.2 单网卡 IP 绑定与平滑重绑

- **接口筛选与优先级**：启动时扫描本机非回环 IPv4 地址，优先推荐物理局域网私网段（`192.168.0.0/16` > `10.0.0.0/8` > `172.16.0.0/12`），并对虚拟/隧道接口（Tailscale、ZeroTier、Docker、WSL、Hyper-V、VMware、VirtualBox、WireGuard、Clash/Mihomo 等）施加高额降权惩罚。
- **显式单地址监听**：HTTP 服务仅绑定选定的单一局域网 IPv4 地址（`server.listen(port, selectedIp)`），**绝不监听 `0.0.0.0`**，从监听层杜绝跨虚拟网段或未授权网卡的意外暴露。
- **平滑重绑**：桌面端支持通过本地管理接口 `POST /api/lan-drop/rebind` 切换绑定网卡 IP，重建监听句柄并更新二维码连接地址，同时保留当前隔离边界。

### 5.3 设备会话管理与即时吊销

- 桌面端维护内存态 `sessions` 映射表，记录每台已配对设备的 `sessionId`、`deviceName`、来源 `ip`、`connectedAt`、`lastSeenAt` 与 `revoked` 状态，并在桌面端 LAN 面板实时展示。
- 管理员在桌面端点击吊销单台设备时，服务端执行原子化清理：
  1. 将目标会话置为 `revoked = true`；
  2. 立即向该 `sessionId` 关联的所有活跃 SSE 连接发送 `revoked` 事件并强制关闭底层 Socket；
  3. 后续携带该 `sessionId` 的所有 API 请求及未消费的 SSE 票据均返回 HTTP `401`。

---

## 6. 浏览器端 SRI/CSP 与信任边界说明

### 6.1 浏览器端静态资源加固措施

为收敛局域网 HTTP 页面的代码注入与资源越界风险，服务端对静态响应实施以下纵深约束：

1. **严格静态白名单**：局域网端口仅允许访问 `lan-drop.html`、`lan-drop.css`、`lan-drop.js`、`lan-crypto.js` 与 `qrcode-lite.js`，任何其他路径均返回 `404`，物理隔离主保险库页面与 API。
2. **动态 SHA-384 SRI 注入**：服务启动时读取 `lan-crypto.js`、`lan-drop.js`、`qrcode-lite.js` 字节内容并计算 SHA-384 摘要，响应 `lan-drop.html` 时自动为 `<script>` 标签注入 `integrity="sha384-..."` 属性。
3. **严格安全响应头与 CSP**：
   - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'self' http://127.0.0.1:* http://localhost:*; base-uri 'none'; form-action 'none'`（零内联脚本）
   - `X-Content-Type-Options: nosniff`
   - `Referrer-Policy: no-referrer`
   - `Cache-Control: no-store`

### 6.2 诚实的信任边界与客户端选型建议

必须明确指出：**在明文 HTTP 传输层上，SRI 与 CSP 并不能防御具备篡改初始 HTML 响应能力的主动中间人（Active MitM）**。原因在于，能够拦截并改写首屏 `GET /` 响应的局域网主动攻击者，可以同步剥离或重写 `<script>` 标签中的 `integrity` 属性以及 HTTP 响应头中的 `Content-Security-Policy`。SRI + CSP 在此场景下的真实价值是：

- 防止缓存污染、代理异常或仅针对静态 JS 资源的静默替换；
- 在零内联脚本约束下收敛浏览器端 XSS 攻击面。

**实践建议**：
- 日常受信任家庭/个人局域网临时互传低敏片段：可使用移动端浏览器快传页（受 SPAKE2 防离线穷举与 AES-256-GCM 端到端加密保护）。
- **涉及高敏生产 API Key 或完整保险库双向同步**：**优先使用内置离线静态资源与原生加密层的 Android 客户端**。由于客户端代码随已签名 APK 本地固化分发，不经局域网 HTTP 拉取脚本，即便面对局域网主动中间人，攻击者亦无法注入恶意代码窃取 PIN、明文或 `roomKey`（主动中间人尝试冒充服务端亦会因不知晓 PIN 而在 SPAKE2 双向确认阶段失败）。
