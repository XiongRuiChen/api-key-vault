import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import '../public/lan-crypto.js';
import { generateSelfSignedCert } from './self-signed-cert.mjs';

const LanCrypto = globalThis.LanCrypto;

// SPAKE2 PIN 内存困难函数默认配置（RFC 7914 scrypt，同时保留 legacy pbkdf2-sha256 回退）
const DEFAULT_SPAKE2_MHF = 'scrypt';
const DEFAULT_SCRYPT_PARAMS = Object.freeze({ N: 16384, r: 8, p: 1 });
const LEGACY_PBKDF2_PARAMS = Object.freeze({ iterations: 20000 });

// 常量配置
const MAX_BODY_BYTES = 8 * 1024 * 1024; // 8 MB，容纳加密后的 5 MB 附件
const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MB 单附件明文上限
const MAX_MESSAGES = 50;
const DEFAULT_TTL_SECONDS = 600;
const MIN_TTL_SECONDS = 60;
const MAX_TTL_SECONDS = 3600;
const CLEANUP_INTERVAL_MS = 15 * 1000;
const SYNC_RESULT_TTL_MS = 5 * 60 * 1000; // 双向同步结果在内存中的最长保留时长（5 分钟）
const MAX_PENDING_SYNCS = 5; // 最多同时保留 5 条待桌面端确认的同步提案
const SSE_KEEPALIVE_MS = 25 * 1000;

// PAKE 配对限流与防重放常量
const PAIR_RATE_LIMIT_MAX_FAILS = 5;
const GLOBAL_FAIL_THRESHOLD = 12; // 跨来源 IP 全局 15 分钟滑动窗口失败阈值，达到即自动轮换 PIN 与会话盐
const PAIR_RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000; // 15 分钟窗口
const PAIR_RATE_LIMIT_LOCK_MS = 15 * 60 * 1000; // 触发后封禁 15 分钟
const MAX_AUDIT_EVENTS = 100;
const PENDING_PAIR_TTL_MS = 30 * 1000; // 握手 pending 最长保留 30 秒
const MAX_PENDING_PAIRS = 32;
const MAX_PENDING_PAIRS_PER_IP = 3; // 单 IP 并发未完成握手上限，防占位 DoS 与未计费探测
const MAX_SEEN_NONCES = 10000; // Nonce 防重放缓存上限，防止 O(N^2) / 内存膨胀 DoS
const MAX_SSE_TICKETS = 128;
const MAX_SESSIONS = 32;
const MAX_SYNC_RESULTS = 16;
const REQUEST_TS_TOLERANCE_MS = 60 * 1000; // 请求时间戳允许 ±60 秒偏差
const NONCE_CACHE_TTL_MS = 120 * 1000; // Nonce 滑动窗口 120 秒
const SSE_TICKET_TTL_MS = 15 * 1000; // SSE 一次性票据 15 秒有效

// 需要计算 SHA-384 SRI 摘要的静态脚本清单
const SRI_SCRIPT_FILES = ['lan-crypto.js', 'lan-drop.js', 'qrcode-lite.js'];

// 严格白名单：局域网端口只允许提供快传页面相关静态资源，绝不暴露主保险库文件
const STATIC_WHITELIST = new Map([
  ['/', { file: 'lan-drop.html', contentType: 'text/html; charset=utf-8' }],
  ['/lan-drop.html', { file: 'lan-drop.html', contentType: 'text/html; charset=utf-8' }],
  ['/lan-drop.css', { file: 'lan-drop.css', contentType: 'text/css; charset=utf-8' }],
  ['/lan-drop.js', { file: 'lan-drop.js', contentType: 'application/javascript; charset=utf-8' }],
  ['/lan-crypto.js', { file: 'lan-crypto.js', contentType: 'application/javascript; charset=utf-8' }],
  ['/qrcode-lite.js', { file: 'qrcode-lite.js', contentType: 'application/javascript; charset=utf-8' }],
]);

const STRICT_LAN_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'self' http://127.0.0.1:* http://localhost:* https://127.0.0.1:* https://localhost:*; base-uri 'none'; form-action 'none'";

const LAN_SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Content-Security-Policy': STRICT_LAN_CSP,
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
};

// 常见虚拟网卡 / 隧道接口特征（排序时降权）
const VIRTUAL_IFACE_PATTERN =
  /wsl|hyper-v|vethernet|vmware|vmnet|virtualbox|vbox|tailscale|zerotier|docker|loopback|default switch|utun|tun\d*|tap\d*|br-|virbr|npcap|clash|mihomo|wireguard|wg\d*|hamachi/i;

// 常见物理局域网网卡特征（排序时加权）
const PHYSICAL_IFACE_PATTERN = /wi-?fi|wlan|ethernet|以太网|无线|en\d+|eth\d+/i;

/**
 * 构造带 HTTP 状态码的错误对象
 */
function httpError(message, statusCode) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}

/**
 * 常量时间字符串比对
 */
function timingSafeStringEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * 生成 6 位密码学随机数字 PIN
 */
function generatePin() {
  return crypto.randomInt(0, 1000000).toString().padStart(6, '0');
}

/**
 * 生成 16 字节随机十六进制盐值
 */
function generateSessionSalt() {
  return crypto.randomBytes(16).toString('hex');
}

/**
 * 生成 32 字节（256-bit）高熵房间加密密钥
 */
function generateRoomKeyHex() {
  return crypto.randomBytes(32).toString('hex');
}

/**
 * 判断 IPv4 所属网段优先级分数（越小越优先）
 */
function getIpv4RangeRank(ip) {
  const parts = String(ip).split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return 99;
  }
  const [a, b] = parts;
  if (a === 192 && b === 168) return 1;
  if (a === 10) return 2;
  if (a === 172 && b >= 16 && b <= 31) return 3;
  // 链路本地 169.254.x.x 或 CGNAT 100.64.x.x（常见于 Tailscale）靠后
  if (a === 100 && b >= 64 && b <= 127) return 8;
  if (a === 169 && b === 254) return 9;
  return 5;
}

/**
 * 扫描本机可用局域网 IPv4 地址并按推荐顺序排序
 */
function scanLanIps() {
  const interfaces = os.networkInterfaces();
  const candidates = [];
  const seenIps = new Set();

  for (const [name, list] of Object.entries(interfaces)) {
    if (!Array.isArray(list)) continue;
    for (const info of list) {
      if (!info || info.internal) continue;
      const isIpv4 = info.family === 'IPv4' || info.family === 4;
      if (!isIpv4 || !info.address || seenIps.has(info.address)) continue;
      seenIps.add(info.address);

      const isVirtual = VIRTUAL_IFACE_PATTERN.test(name);
      const isPhysical = !isVirtual && PHYSICAL_IFACE_PATTERN.test(name);
      const rangeRank = getIpv4RangeRank(info.address);

      // 综合排序权重：非虚拟私有网段最优先，物理网卡次之，虚拟网卡垫底
      const virtualPenalty = isVirtual ? 100 : 0;
      const physicalBonus = isPhysical ? -0.5 : 0;
      const score = virtualPenalty + rangeRank + physicalBonus;

      candidates.push({
        ip: info.address,
        name,
        preferred: false,
        _score: score,
      });
    }
  }

  candidates.sort((a, b) => {
    if (a._score !== b._score) return a._score - b._score;
    return a.name.localeCompare(b.name);
  });

  return candidates.map((item, idx) => ({
    ip: item.ip,
    name: item.name,
    preferred: idx === 0,
  }));
}

/**
 * 发送 JSON 响应（带严格安全响应头）
 */
function sendJson(res, statusCode, payload, extraHeaders = {}) {
  if (res.writableEnded) return;
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    ...LAN_SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    ...extraHeaders,
  });
  res.end(body);
}

/**
 * 读取限制大小的原始请求体字符串（最大 8 MB）
 */
function readRawBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;

    req.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > maxBytes) {
        settled = true;
        reject(httpError('请求体超过 8 MB 限制', 413));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString('utf8'));
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

/**
 * 将原始请求体解析为 JSON 对象
 */
function parseJsonBody(rawStr) {
  const trimmed = String(rawStr || '').trim();
  if (!trimmed) return {};
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw httpError('请求体不是合法 JSON', 400);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw httpError('请求体必须为 JSON 对象', 400);
  }
  return parsed;
}

/**
 * 校验加密信封结构（支持 v2 RAW-256 与 v1 PBKDF2 密文信封）
 */
function validateEnvelope(envelope) {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    return false;
  }
  for (const field of ['ct', 'iv', 'tag']) {
    if (typeof envelope[field] !== 'string' || envelope[field].length === 0) {
      return false;
    }
  }
  if (envelope.v === 1 && (typeof envelope.salt !== 'string' || envelope.salt.length === 0)) {
    return false;
  }
  return true;
}

/**
 * 计算静态脚本的 SHA-384 SRI 哈希映射表
 */
function computeSriMap(resolvedPublicDir) {
  const sriMap = new Map();
  for (const file of SRI_SCRIPT_FILES) {
    const filePath = path.resolve(resolvedPublicDir, file);
    if (fs.existsSync(filePath)) {
      const buf = fs.readFileSync(filePath);
      const digest = crypto.createHash('sha384').update(buf).digest('base64');
      sriMap.set(`/${file}`, `sha384-${digest}`);
    }
  }
  return sriMap;
}

/**
 * 为 lan-drop.html 中匹配白名单脚本的 <script src="/..."> 标签注入 integrity 属性
 */
function injectSriIntoHtml(html, sriMap) {
  return html.replace(/<script\b([^>]*?)\bsrc=(["'])(\/[^"']+)\2([^>]*)>/gi, (match, before, quote, src, after) => {
    const integrity = sriMap.get(src);
    if (!integrity) return match;
    if (/\bintegrity\s*=/i.test(before) || /\bintegrity\s*=/i.test(after)) {
      return match;
    }
    return `<script${before}src=${quote}${src}${quote} integrity="${integrity}"${after}>`;
  });
}

/**
 * Node.js 原生 scrypt 适配器（与纯 JS RFC 7914 scrypt 逐字节一致，兼顾服务端性能）
 */
function nativeScryptFn(passBytes, saltBytes, N, r, p, dkLen) {
  const maxmem = Math.max(32 * 1024 * 1024, 128 * N * r * 2);
  const passBuf = Buffer.from(passBytes.buffer, passBytes.byteOffset, passBytes.byteLength);
  const saltBuf = Buffer.from(saltBytes.buffer, saltBytes.byteOffset, saltBytes.byteLength);
  return new Uint8Array(crypto.scryptSync(passBuf, saltBuf, dkLen, { N, r, p, maxmem }));
}

/**
 * 规范化 SPAKE2 MHF 配置
 */
function normalizeMhfConfig(mhf, mhfParams) {
  const name = mhf ? String(mhf).trim() : DEFAULT_SPAKE2_MHF;
  if (name === 'pbkdf2-sha256') {
    const iterations = Number(mhfParams?.iterations) || LEGACY_PBKDF2_PARAMS.iterations;
    return { mhf: 'pbkdf2-sha256', mhfParams: { iterations } };
  }
  if (name === 'scrypt') {
    const N = Number(mhfParams?.N) || DEFAULT_SCRYPT_PARAMS.N;
    const r = Number(mhfParams?.r) || DEFAULT_SCRYPT_PARAMS.r;
    const p = Number(mhfParams?.p) || DEFAULT_SCRYPT_PARAMS.p;
    return { mhf: 'scrypt', mhfParams: { N, r, p } };
  }
  throw httpError(`不支持的 SPAKE2 MHF 算法：${name}`, 400);
}

/**
 * 创建内存态局域网临时快传管理器
 * @param {{ publicDir: string, globalFailThreshold?: number, pairRateLimitMaxFails?: number, resolveClientIp?: (req: any) => string, onAudit?: (event: any) => void, mhf?: string, mhfParams?: object }} options
 */
export function createLanDropManager({
  publicDir,
  globalFailThreshold,
  pairRateLimitMaxFails,
  resolveClientIp,
  onAudit,
  mhf: defaultMhfOpt,
  mhfParams: defaultMhfParamsOpt,
}) {
  const resolvedPublicDir = path.resolve(publicDir);
  const effectiveGlobalFailThreshold =
    Number.isInteger(globalFailThreshold) && globalFailThreshold >= 1
      ? globalFailThreshold
      : GLOBAL_FAIL_THRESHOLD;
  const effectivePairRateLimitMaxFails =
    Number.isInteger(pairRateLimitMaxFails) && pairRateLimitMaxFails >= 1
      ? pairRateLimitMaxFails
      : PAIR_RATE_LIMIT_MAX_FAILS;
  const clientIpResolver =
    typeof resolveClientIp === 'function'
      ? resolveClientIp
      : (req) => String(req.socket?.remoteAddress || 'unknown');
  const auditHook = typeof onAudit === 'function' ? onAudit : null;

  const initialMhfCfg = normalizeMhfConfig(defaultMhfOpt, defaultMhfParamsOpt);
  let activeMhf = initialMhfCfg.mhf;
  let activeMhfParams = { ...initialMhfCfg.mhfParams };

  let lanServer = null;
  let running = false;
  let port = null;
  let bindIp = null;
  let selectedIp = null;
  let pin = null;
  let sessionSalt = null;
  let roomKeyHex = null;
  let startedAt = null;
  let cleanupTimer = null;
  let sriMap = new Map();

  // 可选本地自签名 HTTPS 状态
  let tlsEnabled = false;
  let certFingerprint = null;
  let activeCert = null;

  // 跨 IP 全局配对失败保护与自动轮换统计
  let globalPairFails = [];
  let pinAutoRotatedCount = 0;
  let lastAutoRotateAt = null;
  let lastAutoRotateReason = null;
  const auditEvents = [];

  // 服务端当前会话 SPAKE2 标量 w 缓存（PIN 或会话盐变化时立即擦除）
  let cachedWKey = null;
  let cachedWBytes = null;

  // 内存暂存消息 Map<id, { meta, envelope }>
  const messages = new Map();
  // 在线 SSE 客户端集合 Set<{ res, keepAliveTimer, sessionId }>
  const sseClients = new Set();
  // 按来源 IP 统计的配对失败限流表 Map<ip, { fails: number[], blockedUntil: number }>
  const pairRateLimits = new Map();
  // 进行中的 SPAKE2 握手 Map<pairId, { pairId, ip, deviceName, expectedCAHex, authKeyHex, wrapKeyHex, createdAt, expiresAt }>
  const pendingPairs = new Map();
  // 已配对设备会话 Map<sessionId, { sessionId, deviceName, ip, connectedAt, lastSeenAt, authKeyHex, revoked }>
  const sessions = new Map();
  // 防重放 Nonce 滑动窗口缓存 Map<sessionId:nonce, seenAt>
  const seenNonces = new Map();
  // 一次性 SSE 票据 Map<ticket, { sessionId, expiresAt }>
  const sseTickets = new Map();

  // 待桌面端确认的双向同步提案队列 Map<id, { id, sessionId, deviceName, summary, envelope, createdAt }>
  const pendingSyncs = new Map();
  // 桌面端主动推送的加密同步快照 { id, envelope, entryCount, targetSessionId, deliveredSessionIds, createdAt, expiresAt } | null
  let desktopPush = null;
  // 已发布待移动端一次性拉取的同步结果 Map<id, { id, sessionId, envelope, createdAt, expiresAt }>
  const syncResults = new Map();

  /**
   * 向所有 SSE 客户端广播事件
   */
  function broadcastSse(event, data) {
    if (sseClients.size === 0) return;
    const frame = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const client of Array.from(sseClients)) {
      if (client.res.writableEnded || client.res.destroyed) {
        cleanupSseClient(client);
        continue;
      }
      try {
        client.res.write(frame);
      } catch {
        cleanupSseClient(client);
      }
    }
  }

  /**
   * 仅向指定会话的 SSE 客户端定向发送事件（防止跨设备泄露同步通知）
   */
  function sendSseToSession(sessionId, event, data) {
    if (!sessionId || sseClients.size === 0) return;
    const frame = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const client of Array.from(sseClients)) {
      if (client.sessionId !== sessionId) continue;
      if (client.res.writableEnded || client.res.destroyed) {
        cleanupSseClient(client);
        continue;
      }
      try {
        client.res.write(frame);
      } catch {
        cleanupSseClient(client);
      }
    }
  }

  /**
   * 清理单个 SSE 客户端引用与保活定时器
   */
  function cleanupSseClient(client) {
    if (!sseClients.has(client)) return;
    sseClients.delete(client);
    if (client.keepAliveTimer) {
      clearInterval(client.keepAliveTimer);
      client.keepAliveTimer = null;
    }
  }

  /**
   * 断开并清理指定会话的 SSE 客户端
   */
  function disconnectSessionSseClients(sessionId, reason = 'revoked') {
    const frame = `event: ${reason}\ndata: ${JSON.stringify({ reason })}\n\n`;
    for (const client of Array.from(sseClients)) {
      if (client.sessionId !== sessionId) continue;
      cleanupSseClient(client);
      try {
        if (!client.res.writableEnded) {
          client.res.write(frame);
          client.res.end();
        }
        client.res.destroy();
      } catch {}
    }
  }

  /**
   * 断开并清理所有 SSE 客户端
   */
  function disconnectAllSseClients(reason) {
    broadcastSse('shutdown', { reason });
    for (const client of Array.from(sseClients)) {
      cleanupSseClient(client);
      try {
        if (!client.res.writableEnded) {
          client.res.end();
        }
        client.res.destroy();
      } catch {}
    }
  }

  /**
   * 清理所有过期消息、握手、Nonce、SSE 票据与限流记录
   */
  function purgeExpired() {
    const now = Date.now();
    for (const [id, record] of messages.entries()) {
      if (record.meta.expiresAt <= now) {
        messages.delete(id);
        broadcastSse('deleted', { id, reason: 'expired' });
      }
    }
    for (const [id, record] of syncResults.entries()) {
      if (record.expiresAt <= now) {
        syncResults.delete(id);
      }
    }
    if (desktopPush && desktopPush.expiresAt <= now) {
      desktopPush = null;
    }
    const expiredPendingIps = [];
    for (const [pairId, entry] of pendingPairs.entries()) {
      if (entry.expiresAt <= now) {
        pendingPairs.delete(pairId);
        if (entry.ip) expiredPendingIps.push(entry.ip);
      }
    }
    for (const expiredIp of expiredPendingIps) {
      recordPairFailureSilent(expiredIp, now);
    }
    // Map 按插入顺序保存，从头部顺序清理过期 Nonce，达到摊还 O(1)
    for (const [nonceKey, seenAt] of seenNonces.entries()) {
      if (now - seenAt > NONCE_CACHE_TTL_MS) {
        seenNonces.delete(nonceKey);
      } else {
        break;
      }
    }
    for (const [ticket, entry] of sseTickets.entries()) {
      if (entry.expiresAt <= now) {
        sseTickets.delete(ticket);
      }
    }
    for (const [ipKey, entry] of pairRateLimits.entries()) {
      if (entry.blockedUntil <= now) {
        entry.fails = entry.fails.filter((ts) => now - ts < PAIR_RATE_LIMIT_WINDOW_MS);
        if (entry.fails.length === 0) {
          pairRateLimits.delete(ipKey);
        }
      }
    }
    if (globalPairFails.length > 0) {
      globalPairFails = globalPairFails.filter((ts) => now - ts < PAIR_RATE_LIMIT_WINDOW_MS);
    }
  }

  /**
   * 擦除服务端缓存的 SPAKE2 标量 w
   */
  function clearCachedW() {
    if (cachedWBytes instanceof Uint8Array) {
      cachedWBytes.fill(0);
    }
    cachedWBytes = null;
    cachedWKey = null;
  }

  /**
   * 派生（并按当前会话参数缓存）服务端 SPAKE2 标量 w（scrypt 走原生 crypto.scryptSync）
   */
  function deriveServerSpake2W(mhfName, mhfParamsObj) {
    const cacheKey = `${pin}|${sessionSalt}|${mhfName}|${JSON.stringify(mhfParamsObj)}`;
    if (cachedWKey === cacheKey && cachedWBytes instanceof Uint8Array) {
      return cachedWBytes;
    }
    const wBytes = LanCrypto.spake2DeriveW(pin, sessionSalt, {
      mhf: mhfName,
      mhfParams: mhfParamsObj,
      scryptFn: nativeScryptFn,
    });
    clearCachedW();
    cachedWKey = cacheKey;
    cachedWBytes = wBytes;
    return wBytes;
  }

  /**
   * 记录安全审计事件并触发外部回调（若有）
   */
  function recordAuditEvent(event) {
    const record = { at: Date.now(), ...event };
    auditEvents.push(record);
    if (auditEvents.length > MAX_AUDIT_EVENTS) {
      auditEvents.splice(0, auditEvents.length - MAX_AUDIT_EVENTS);
    }
    if (auditHook) {
      try {
        auditHook(record);
      } catch {}
    }
    return record;
  }

  /**
   * 获取审计事件历史快照
   */
  function getAuditEvents() {
    return auditEvents.map((e) => ({ ...e }));
  }

  /**
   * 跨 IP 分布式暴力猜解防护：达到全局阈值时立即自动轮换 PIN 与会话盐
   */
  function autoRotatePinOnGlobalThreshold(triggerIp, now) {
    const previousPin = pin;
    let nextPin = generatePin();
    if (nextPin === previousPin) {
      nextPin = generatePin();
    }
    pin = nextPin;
    sessionSalt = generateSessionSalt();
    pendingPairs.clear();
    clearCachedW();
    globalPairFails = [];

    pinAutoRotatedCount += 1;
    lastAutoRotateAt = now;
    lastAutoRotateReason = 'global_pair_fail_threshold';

    recordAuditEvent({
      type: 'pin_auto_rotated',
      reason: lastAutoRotateReason,
      threshold: effectiveGlobalFailThreshold,
      triggerIp,
      pinAutoRotatedCount,
      at: now,
    });
    broadcastSse('pin_auto_rotated', {
      reason: lastAutoRotateReason,
      at: now,
      pinAutoRotatedCount,
    });
  }

  /**
   * 获取未过期的消息元数据列表（不含密文 envelope）
   */
  function listMessageMetas() {
    purgeExpired();
    const list = [];
    for (const record of messages.values()) {
      list.push(record.meta);
    }
    return list;
  }

  /**
   * 提取客户端 IP（用于限流与设备记录）
   */
  function getClientIp(req) {
    return String(clientIpResolver(req) || 'unknown');
  }

  /**
   * 检查 IP 是否处于配对限流封禁期
   */
  function checkPairRateLimit(clientIp, res) {
    const now = Date.now();
    const entry = pairRateLimits.get(clientIp);
    if (entry && entry.blockedUntil > now) {
      const retryAfter = Math.max(1, Math.ceil((entry.blockedUntil - now) / 1000));
      sendJson(
        res,
        429,
        { ok: false, error: '配对失败次数过多，请稍后再试', retryAfterSeconds: retryAfter },
        { 'Retry-After': String(retryAfter) },
      );
      return false;
    }
    return true;
  }

  /**
   * 静默记录一次配对失败（用于过期未完成的 pendingPair 计费，防止反复 pair/start 绕过限流）
   */
  function recordPairFailureSilent(clientIp, now = Date.now()) {
    let entry = pairRateLimits.get(clientIp);
    if (!entry) {
      entry = { fails: [], blockedUntil: 0 };
      pairRateLimits.set(clientIp, entry);
    }
    entry.fails = entry.fails.filter((ts) => now - ts < PAIR_RATE_LIMIT_WINDOW_MS);
    entry.fails.push(now);

    let perIpBlocked = false;
    if (entry.fails.length >= effectivePairRateLimitMaxFails) {
      entry.blockedUntil = now + PAIR_RATE_LIMIT_LOCK_MS;
      entry.fails = [];
      perIpBlocked = true;
    }

    globalPairFails = globalPairFails.filter((ts) => now - ts < PAIR_RATE_LIMIT_WINDOW_MS);
    globalPairFails.push(now);

    let pinRotated = false;
    if (globalPairFails.length >= effectiveGlobalFailThreshold) {
      autoRotatePinOnGlobalThreshold(clientIp, now);
      pinRotated = true;
    }
    return { perIpBlocked, pinRotated };
  }

  /**
   * 记录一次配对失败：同时执行单 IP 15 分钟封禁与跨 IP 全局滑动窗口自动轮换 PIN 防护
   * @returns {boolean} 若触发 429 限流/轮换并已发送响应返回 true，否则返回 false
   */
  function recordPairFailure(clientIp, res) {
    const now = Date.now();
    const { perIpBlocked, pinRotated } = recordPairFailureSilent(clientIp, now);

    if (pinRotated) {
      const retryAfter = Math.ceil(PAIR_RATE_LIMIT_LOCK_MS / 1000);
      sendJson(
        res,
        429,
        {
          ok: false,
          error: '检测到跨来源多次配对失败，已自动轮换 6 位配对码与会话盐，请核对新配对码后重试',
          pinRotated: true,
          pinAutoRotatedCount,
          retryAfterSeconds: retryAfter,
        },
        { 'Retry-After': String(retryAfter) },
      );
      return true;
    }

    if (perIpBlocked) {
      const retryAfter = Math.ceil(PAIR_RATE_LIMIT_LOCK_MS / 1000);
      sendJson(
        res,
        429,
        { ok: false, error: '配对失败次数过多，已限制 15 分钟', retryAfterSeconds: retryAfter },
        { 'Retry-After': String(retryAfter) },
      );
      return true;
    }
    return false;
  }

  /**
   * 校验逐请求防重放 HMAC 签名（X-Lan-Session / X-Lan-Ts / X-Lan-Nonce / X-Lan-Sig）
   * @returns {object|null} 验证通过返回 session 对象，失败已写响应返回 null
   */
  function verifySignedRequest(req, res, pathWithQuery, rawBodyStr) {
    const sessionId = typeof req.headers['x-lan-session'] === 'string' ? req.headers['x-lan-session'].trim() : '';
    const tsHeader = typeof req.headers['x-lan-ts'] === 'string' ? req.headers['x-lan-ts'].trim() : '';
    const nonce = typeof req.headers['x-lan-nonce'] === 'string' ? req.headers['x-lan-nonce'].trim() : '';
    const sig = typeof req.headers['x-lan-sig'] === 'string' ? req.headers['x-lan-sig'].trim().toLowerCase() : '';

    if (!sessionId || !tsHeader || !nonce || !sig) {
      sendJson(res, 401, { ok: false, error: '缺少请求鉴权头（需要 SPAKE2 配对会话签名）' });
      return null;
    }

    const session = sessions.get(sessionId);
    if (!session || session.revoked) {
      sendJson(res, 401, { ok: false, error: '设备会话无效或已被吊销' });
      return null;
    }

    const ts = Number(tsHeader);
    const now = Date.now();
    if (!Number.isFinite(ts) || Math.abs(now - ts) > REQUEST_TS_TOLERANCE_MS) {
      sendJson(res, 401, { ok: false, error: '请求时间戳已过期或偏差过大' });
      return null;
    }

    if (nonce.length > 128) {
      sendJson(res, 401, { ok: false, error: 'Nonce 格式无效' });
      return null;
    }

    // 按插入序从头部摊还 O(1) 清理过期 Nonce 并检测重放
    for (const [k, seenAt] of seenNonces.entries()) {
      if (now - seenAt > NONCE_CACHE_TTL_MS) {
        seenNonces.delete(k);
      } else {
        break;
      }
    }
    const nonceKey = `${sessionId}:${nonce}`;
    if (seenNonces.has(nonceKey)) {
      sendJson(res, 401, { ok: false, error: '重放请求已拦截' });
      return null;
    }

    const expectedSig = LanCrypto.signLanRequest(
      session.authKeyHex,
      req.method || 'GET',
      pathWithQuery,
      tsHeader,
      nonce,
      rawBodyStr || '',
    );

    if (!timingSafeStringEqual(sig, expectedSig)) {
      sendJson(res, 401, { ok: false, error: '请求签名校验失败' });
      return null;
    }

    if (seenNonces.size >= MAX_SEEN_NONCES) {
      sendJson(res, 429, { ok: false, error: '请求频率过高，请稍后重试' });
      return null;
    }
    seenNonces.set(nonceKey, now);
    session.lastSeenAt = now;
    return session;
  }

  /**
   * 仅服务白名单内的静态文件（HTML 动态注入 SRI 与严格 CSP）
   */
  function serveWhitelistedStatic(pathname, res) {
    const entry = STATIC_WHITELIST.get(pathname);
    if (!entry) {
      res.writeHead(404, { ...LAN_SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }

    const filePath = path.resolve(resolvedPublicDir, entry.file);
    const rel = path.relative(resolvedPublicDir, filePath);
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel) || !fs.existsSync(filePath)) {
      res.writeHead(404, { ...LAN_SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }

    if (entry.file === 'lan-drop.html') {
      const rawHtml = fs.readFileSync(filePath, 'utf8');
      const hardenedHtml = injectSriIntoHtml(rawHtml, sriMap);
      res.writeHead(200, {
        ...LAN_SECURITY_HEADERS,
        'Content-Type': entry.contentType,
      });
      res.end(hardenedHtml);
      return;
    }

    res.writeHead(200, {
      ...LAN_SECURITY_HEADERS,
      'Content-Type': entry.contentType,
    });
    fs.createReadStream(filePath).pipe(res);
  }

  /**
   * 局域网独立 HTTP 服务器请求分发
   */
  async function handleLanRequest(req, res) {
    const method = req.method || 'GET';
    let urlObj;
    try {
      urlObj = new URL(req.url || '/', tlsEnabled ? 'https://localhost' : 'http://localhost');
    } catch {
      return sendJson(res, 400, { ok: false, error: '非法请求路径' });
    }
    const pathname = urlObj.pathname;
    const pathWithQuery = `${urlObj.pathname}${urlObj.search}`;

    try {
      // 1. 静态资源（严格白名单）
      if (!pathname.startsWith('/api/')) {
        if (method !== 'GET' && method !== 'HEAD') {
          res.writeHead(405, LAN_SECURITY_HEADERS);
          res.end('Method Not Allowed');
          return;
        }
        serveWhitelistedStatic(pathname, res);
        return;
      }

      // 2. 公开元信息接口（绝不暴露 PIN、PIN 哈希或房间密钥）
      if (pathname === '/api/lan/info' && method === 'GET') {
        purgeExpired();
        return sendJson(res, 200, {
          ok: true,
          running,
          protocolVersion: 2,
          authScheme: 'spake2-p256',
          mhf: activeMhf,
          mhfParams: { ...activeMhfParams },
          tlsEnabled,
          certFingerprint,
          sessionSalt,
          deviceName: os.hostname(),
          maxFileBytes: MAX_FILE_BYTES,
          ttlSeconds: DEFAULT_TTL_SECONDS,
          messageCount: messages.size,
          serverTime: Date.now(),
        });
      }

      // 3. SPAKE2 配对第一阶段：POST /api/lan/pair/start
      if (pathname === '/api/lan/pair/start' && method === 'POST') {
        const clientIp = getClientIp(req);
        if (!checkPairRateLimit(clientIp, res)) return;

        const rawBody = await readRawBody(req, 64 * 1024);
        const body = parseJsonBody(rawBody);
        const pA = typeof body.pA === 'string' ? body.pA.trim() : '';
        if (!pA) {
          return sendJson(res, 400, { ok: false, error: '缺少客户端 SPAKE2 盲化公钥 pA' });
        }

        // 强制锁定服务端配置的 MHF 算法，拒绝任何未认证的客户端算法降级或切换请求
        if (body.mhf !== undefined && body.mhf !== null && String(body.mhf).trim() !== '') {
          const requestedMhf = String(body.mhf).trim();
          if (requestedMhf !== activeMhf) {
            return sendJson(res, 400, { ok: false, error: '服务端已强制锁定配对算法，拒绝降级请求' });
          }
        }

        purgeExpired();
        if (!checkPairRateLimit(clientIp, res)) return;

        let sameIpPending = 0;
        for (const item of pendingPairs.values()) {
          if (item.ip === clientIp) sameIpPending += 1;
        }
        if (sameIpPending >= MAX_PENDING_PAIRS_PER_IP || pendingPairs.size >= MAX_PENDING_PAIRS) {
          return sendJson(res, 429, { ok: false, error: '当前配对请求过多，请稍后重试' });
        }

        const mhfTag = activeMhf === 'pbkdf2-sha256'
          ? `pbkdf2-sha256:${activeMhfParams.iterations}`
          : `scrypt:${activeMhfParams.N}:${activeMhfParams.r}:${activeMhfParams.p}`;

        let reply;
        try {
          const wBytes = deriveServerSpake2W(activeMhf, activeMhfParams);
          reply = LanCrypto.spake2ServerReply(pin, sessionSalt, pA, {
            wBytes,
            mhf: activeMhf,
            mhfParams: activeMhfParams,
            mhfTag,
          });
        } catch {
          if (recordPairFailure(clientIp, res)) return;
          return sendJson(res, 400, { ok: false, error: '无效的 SPAKE2 公钥点 pA' });
        }

        const pairId = crypto.randomBytes(16).toString('hex');
        const deviceName = String(body.deviceName || '').trim().slice(0, 64) || '未命名设备';
        const now = Date.now();
        pendingPairs.set(pairId, {
          pairId,
          ip: clientIp,
          deviceName,
          expectedCAHex: reply.expectedCAHex,
          cBHex: reply.cBHex,
          authKeyHex: reply.authKeyHex,
          wrapKeyHex: reply.wrapKeyHex,
          createdAt: now,
          expiresAt: now + PENDING_PAIR_TTL_MS,
        });

        // cA 先行确认顺序：pair/start 绝不提前暴露 cB，杜绝不触发限流的在线 PIN 预言机
        return sendJson(res, 200, {
          ok: true,
          pairId,
          pB: reply.pBHex,
          sessionSalt,
          mhf: activeMhf,
          mhfParams: { ...activeMhfParams },
        });
      }

      // 4. SPAKE2 配对第二阶段：POST /api/lan/pair/finish
      if (pathname === '/api/lan/pair/finish' && method === 'POST') {
        const clientIp = getClientIp(req);
        if (!checkPairRateLimit(clientIp, res)) return;

        const rawBody = await readRawBody(req, 64 * 1024);
        const body = parseJsonBody(rawBody);
        const pairId = typeof body.pairId === 'string' ? body.pairId.trim() : '';
        const cA = typeof body.cA === 'string' ? body.cA.trim().toLowerCase() : '';

        const now = Date.now();
        const pending = pairId ? pendingPairs.get(pairId) : null;
        if (pairId) {
          pendingPairs.delete(pairId);
        }

        if (pending && pending.ip !== clientIp) {
          if (recordPairFailure(clientIp, res)) return;
          return sendJson(res, 403, { ok: false, error: '配对完成请求来源 IP 与发起端不一致，已拒绝' });
        }

        const matched = Boolean(
          pending &&
          pending.expiresAt > now &&
          timingSafeStringEqual(cA, pending.expectedCAHex),
        );

        if (!matched) {
          if (recordPairFailure(clientIp, res)) return;
          return sendJson(res, 401, { ok: false, error: 'PIN 校验失败或配对已过期' });
        }

        // 配对成功：清除该 IP 的失败计数，按上限回收旧吊销会话后签发设备会话、cB 与包裹后的 256-bit roomKey
        pairRateLimits.delete(clientIp);
        if (sessions.size >= MAX_SESSIONS) {
          for (const [oldId, oldSess] of sessions.entries()) {
            if (oldSess.revoked) {
              sessions.delete(oldId);
              if (sessions.size < MAX_SESSIONS) break;
            }
          }
          if (sessions.size >= MAX_SESSIONS) {
            const oldestKey = sessions.keys().next().value;
            if (oldestKey) {
              disconnectSessionSseClients(oldestKey, 'evicted');
              sessions.delete(oldestKey);
            }
          }
        }
        const sessionId = crypto.randomBytes(32).toString('hex');
        const sessionRecord = {
          sessionId,
          deviceName: pending.deviceName,
          ip: clientIp,
          connectedAt: now,
          lastSeenAt: now,
          authKeyHex: pending.authKeyHex,
          revoked: false,
        };
        sessions.set(sessionId, sessionRecord);

        const wrappedRoomKey = LanCrypto.encryptWithRawKey(pending.wrapKeyHex, { roomKeyHex });

        return sendJson(res, 200, {
          ok: true,
          sessionId,
          deviceName: sessionRecord.deviceName,
          cB: pending.cBHex,
          wrappedRoomKey,
        });
      }

      // 5. SSE 实时事件流（仅接受一次性 15 秒 ticket，不在 URL 暴露长期凭据）
      if (pathname === '/api/lan/events' && method === 'GET') {
        const ticket = urlObj.searchParams.get('ticket') || '';
        const ticketEntry = ticket ? sseTickets.get(ticket) : null;
        if (ticket) {
          sseTickets.delete(ticket);
        }
        const now = Date.now();
        const session = ticketEntry && ticketEntry.expiresAt > now ? sessions.get(ticketEntry.sessionId) : null;
        if (!session || session.revoked) {
          return sendJson(res, 401, { ok: false, error: 'SSE 票据无效、已使用或会话已吊销' });
        }

        session.lastSeenAt = now;
        req.setTimeout(0);
        res.setTimeout(0);

        res.writeHead(200, {
          ...LAN_SECURITY_HEADERS,
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-store, no-transform',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no',
        });

        const client = { res, keepAliveTimer: null, sessionId: session.sessionId };
        sseClients.add(client);

        // 建立连接后立即推送当前元数据快照
        const snapshotPayload = {
          messages: listMessageMetas(),
          serverTime: Date.now(),
        };
        res.write(`event: snapshot\ndata: ${JSON.stringify(snapshotPayload)}\n\n`);

        client.keepAliveTimer = setInterval(() => {
          if (res.writableEnded || res.destroyed) {
            cleanupSseClient(client);
            return;
          }
          try {
            res.write(': keepalive\n\n');
          } catch {
            cleanupSseClient(client);
          }
        }, SSE_KEEPALIVE_MS);
        client.keepAliveTimer.unref();

        const onClose = () => cleanupSseClient(client);
        req.on('close', onClose);
        res.on('close', onClose);
        return;
      }

      // 6. 以下所有受保护接口均需先读取原始请求体并校验逐请求 HMAC+TS+Nonce 签名
      const rawBody = await readRawBody(req, MAX_BODY_BYTES);
      const session = verifySignedRequest(req, res, pathWithQuery, rawBody);
      if (!session) return;

      // 6a. 签发一次性 15 秒 SSE 票据
      if (pathname === '/api/lan/sse-ticket' && method === 'POST') {
        purgeExpired();
        if (sseTickets.size >= MAX_SSE_TICKETS) {
          const oldestTicket = sseTickets.keys().next().value;
          if (oldestTicket) sseTickets.delete(oldestTicket);
        }
        const ticket = crypto.randomBytes(24).toString('hex');
        sseTickets.set(ticket, {
          sessionId: session.sessionId,
          expiresAt: Date.now() + SSE_TICKET_TTL_MS,
        });
        return sendJson(res, 200, {
          ok: true,
          ticket,
          expiresInMs: SSE_TICKET_TTL_MS,
        });
      }

      // 6b. 列出暂存消息元数据
      if (pathname === '/api/lan/messages' && method === 'GET') {
        const msgs = listMessageMetas();
        const visibleDesktopPush =
          desktopPush &&
          (!desktopPush.targetSessionId || desktopPush.targetSessionId === session.sessionId) &&
          !desktopPush.deliveredSessionIds.has(session.sessionId)
            ? { id: desktopPush.id, entryCount: desktopPush.entryCount, createdAt: desktopPush.createdAt }
            : null;
        return sendJson(res, 200, {
          ok: true,
          messages: msgs,
          desktopPush: visibleDesktopPush,
        });
      }

      // 6c. 投递加密消息
      if (pathname === '/api/lan/messages' && method === 'POST') {
        const body = parseJsonBody(rawBody);
        if (!validateEnvelope(body.envelope)) {
          return sendJson(res, 400, {
            ok: false,
            error: '无效的加密信封（必须包含非空字符串字段 ct、iv、tag）',
          });
        }

        purgeExpired();
        if (messages.size >= MAX_MESSAGES) {
          return sendJson(res, 429, {
            ok: false,
            error: `暂存消息已达上限（${MAX_MESSAGES} 条），请先清理或等待过期`,
          });
        }

        const rawTtl = Number(body.ttlSeconds);
        const ttlSeconds = Number.isFinite(rawTtl)
          ? Math.min(MAX_TTL_SECONDS, Math.max(MIN_TTL_SECONDS, Math.round(rawTtl)))
          : DEFAULT_TTL_SECONDS;

        const sender = String(body.sender || session.deviceName || '').trim().slice(0, 48) || '匿名设备';
        const burnAfterRead = Boolean(body.burnAfterRead);
        const hasAttachment = Boolean(body.hasAttachment);
        const now = Date.now();
        const id = crypto.randomBytes(12).toString('hex');
        const sizeBytes = Buffer.byteLength(JSON.stringify(body.envelope), 'utf8');

        const meta = {
          id,
          sender,
          createdAt: now,
          expiresAt: now + ttlSeconds * 1000,
          burnAfterRead,
          hasAttachment,
          sizeBytes,
        };

        messages.set(id, { meta, envelope: body.envelope });
        broadcastSse('new_message', { message: meta });

        return sendJson(res, 201, { ok: true, message: meta });
      }

      // 6d. 提取并按需焚毁消息密文
      const consumeMatch = pathname.match(/^\/api\/lan\/messages\/([^/]+)\/consume$/);
      if (consumeMatch && method === 'POST') {
        const id = decodeURIComponent(consumeMatch[1]);
        purgeExpired();

        const record = messages.get(id);
        if (!record) {
          return sendJson(res, 404, { ok: false, error: '消息不存在或已过期销毁' });
        }

        if (record.meta.burnAfterRead) {
          messages.delete(id);
          broadcastSse('deleted', { id, reason: 'burned' });
        }

        return sendJson(res, 200, {
          ok: true,
          message: record.meta,
          envelope: record.envelope,
        });
      }

      // 6e. 手动删除单条消息
      const deleteMatch = pathname.match(/^\/api\/lan\/messages\/([^/]+)$/);
      if (deleteMatch && method === 'DELETE') {
        const id = decodeURIComponent(deleteMatch[1]);
        const existed = messages.delete(id);
        if (existed) {
          broadcastSse('deleted', { id, reason: 'deleted' });
        }
        return sendJson(res, 200, { ok: true, id, deleted: existed });
      }

      // 6f. 移动端发起加密双向同步提案（最多保留 5 条，不覆盖其他设备提案）
      if (pathname === '/api/lan/sync/propose' && method === 'POST') {
        const body = parseJsonBody(rawBody);
        if (!validateEnvelope(body.envelope)) {
          return sendJson(res, 400, {
            ok: false,
            error: '无效的加密信封（必须包含非空字符串字段 ct、iv、tag）',
          });
        }

        purgeExpired();
        if (pendingSyncs.size >= MAX_PENDING_SYNCS) {
          return sendJson(res, 409, {
            ok: false,
            error: `待确认的同步提案已达上限（${MAX_PENDING_SYNCS} 条），请先在桌面端处理`,
          });
        }

        const id = crypto.randomBytes(12).toString('hex');
        const deviceName = String(body.deviceName || session.deviceName || '').trim().slice(0, 64) || '移动设备';
        const summary = body.summary && typeof body.summary === 'object'
          ? {
              entryCount: Number(body.summary.entryCount) || 0,
              groupCount: Number(body.summary.groupCount) || 0,
            }
          : null;
        const createdAt = Date.now();

        pendingSyncs.set(id, {
          id,
          sessionId: session.sessionId,
          deviceName,
          summary,
          envelope: body.envelope,
          createdAt,
        });

        // 禁止将同步提案 ID 广播给其他局域网已配对设备（桌面端通过本机 /api/lan-drop/status 轮询感知）
        return sendJson(res, 201, { ok: true, id, createdAt });
      }

      // 6g. 移动端轮询并一次性取回合并后的加密同步结果（严格绑定发起会话、默认拒绝无归属记录、阅后即焚）
      const syncResultMatch = pathname.match(/^\/api\/lan\/sync\/result\/([^/]+)$/);
      if (syncResultMatch && method === 'GET') {
        const id = decodeURIComponent(syncResultMatch[1]);
        purgeExpired();

        const record = syncResults.get(id);
        if (record) {
          if (!record.sessionId || record.sessionId !== session.sessionId) {
            return sendJson(res, 403, { ok: false, error: '无权获取其他设备的同步结果' });
          }
          syncResults.delete(id);
          return sendJson(res, 200, {
            ok: true,
            id: record.id,
            envelope: record.envelope,
          });
        }

        const pending = pendingSyncs.get(id);
        if (pending) {
          if (!pending.sessionId || pending.sessionId !== session.sessionId) {
            return sendJson(res, 403, { ok: false, error: '无权获取其他设备的同步结果' });
          }
          return sendJson(res, 202, { ok: true, pending: true });
        }

        return sendJson(res, 404, { ok: false, error: '同步结果不存在、已取走或已被拒绝' });
      }

      // 6h. 移动端拉取电脑端主动发起的加密同步推送（按会话隔离投递状态）
      if (pathname === '/api/lan/sync/desktop-pull' && method === 'POST') {
        purgeExpired();
        if (!desktopPush) {
          return sendJson(res, 404, { ok: false, error: '暂无电脑端同步推送或已过期' });
        }
        if (desktopPush.targetSessionId && desktopPush.targetSessionId !== session.sessionId) {
          return sendJson(res, 403, { ok: false, error: '无权拉取定向给其他设备的同步推送' });
        }
        if (desktopPush.deliveredSessionIds.has(session.sessionId)) {
          return sendJson(res, 404, { ok: false, error: '当前设备已拉取过该次同步推送' });
        }

        const pulled = desktopPush;
        pulled.deliveredSessionIds.add(session.sessionId);

        // 定向推送在目标设备拉取后即清除；广播推送在所有在线活跃会话均已拉取后清除
        if (pulled.targetSessionId === session.sessionId) {
          desktopPush = null;
        } else {
          let hasUndeliveredActiveSession = false;
          for (const s of sessions.values()) {
            if (!s.revoked && !pulled.deliveredSessionIds.has(s.sessionId)) {
              hasUndeliveredActiveSession = true;
              break;
            }
          }
          if (!hasUndeliveredActiveSession) {
            desktopPush = null;
          }
        }

        return sendJson(res, 200, {
          ok: true,
          id: pulled.id,
          entryCount: pulled.entryCount,
          envelope: pulled.envelope,
        });
      }

      return sendJson(res, 404, { ok: false, error: '接口不存在' });
    } catch (err) {
      return sendJson(res, err?.statusCode || 400, {
        ok: false,
        error: err?.message || '请求处理失败',
      });
    }
  }

  /**
   * 监听指定单网卡 IPv4 地址（支持可选本地自签名 HTTPS 模式）
   */
  async function listenOnIp(targetIp, useTls = false) {
    let certBundle = null;
    let srv;
    if (useTls) {
      certBundle = generateSelfSignedCert(targetIp);
      srv = https.createServer(
        { key: certBundle.keyPem, cert: certBundle.certPem },
        (req, res) => {
          handleLanRequest(req, res);
        },
      );
    } else {
      srv = http.createServer((req, res) => {
        handleLanRequest(req, res);
      });
    }
    srv.requestTimeout = 0;

    // WHATWG Fetch / 浏览器禁用端口黑名单，避免随机分配到如 6000 / 6666 / 10080 导致浏览器报 ERR_UNSAFE_PORT
    const BROWSER_BAD_PORTS = new Set([
      1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061,
      6000, 6566, 6665, 6666, 6667, 6668, 6669, 6697, 10080,
    ]);

    for (let attempt = 0; attempt < 6; attempt++) {
      await new Promise((resolve, reject) => {
        const onError = (err) => {
          srv.off('listening', onListening);
          reject(err);
        };
        const onListening = () => {
          srv.off('error', onError);
          resolve();
        };
        srv.once('error', onError);
        srv.once('listening', onListening);
        srv.listen(0, targetIp);
      });
      const assignedPort = srv.address()?.port;
      if (!BROWSER_BAD_PORTS.has(assignedPort) || attempt === 5) {
        break;
      }
      await closeServerInstance(srv);
    }

    return { srv, certBundle };
  }

  /**
   * 优雅关闭 HTTP 服务器实例
   */
  async function closeServerInstance(srv) {
    if (!srv) return;
    await new Promise((resolve) => {
      try {
        if (typeof srv.closeAllConnections === 'function') {
          srv.closeAllConnections();
        }
        srv.close(() => resolve());
      } catch {
        resolve();
      }
    });
  }

  /**
   * 列出可用局域网 IPv4 地址
   */
  function listLanIps() {
    return scanLanIps();
  }

  /**
   * 列出已配对设备会话列表（不含 authKeyHex）
   */
  function listDevices() {
    const list = [];
    for (const s of sessions.values()) {
      list.push({
        sessionId: s.sessionId,
        deviceName: s.deviceName,
        ip: s.ip,
        connectedAt: s.connectedAt,
        lastSeenAt: s.lastSeenAt,
        revoked: Boolean(s.revoked),
      });
    }
    return list;
  }

  /**
   * 吊销指定设备会话：断开其 SSE、吊销票据，并立即轮换 roomKeyHex 清空旧密文以阻断前向/后向窃听
   */
  function revokeDevice(sessionId) {
    const id = String(sessionId || '').trim();
    const session = sessions.get(id);
    if (!session) return false;
    const wasActive = !session.revoked;
    session.revoked = true;
    disconnectSessionSseClients(id, 'revoked');
    for (const [ticket, entry] of sseTickets.entries()) {
      if (entry.sessionId === id) {
        sseTickets.delete(ticket);
      }
    }
    if (wasActive && running) {
      roomKeyHex = generateRoomKeyHex();
      messages.clear();
      pendingSyncs.clear();
      syncResults.clear();
      desktopPush = null;
      const rotatedAt = Date.now();
      recordAuditEvent({
        type: 'room_key_rotated',
        reason: 'device_revoked',
        revokedSessionId: id,
        at: rotatedAt,
      });
      broadcastSse('room_key_rotated', {
        reason: 'device_revoked',
        revokedSessionId: id,
        at: rotatedAt,
      });
    }
    return true;
  }

  /**
   * 使用当前会话 256-bit roomKey 加密负载（桌面端内部调用）
   */
  function encryptWithRoomKey(payloadObj) {
    if (!running || !roomKeyHex) {
      throw httpError('局域网快传服务未启动', 400);
    }
    return LanCrypto.encryptWithRawKey(roomKeyHex, payloadObj);
  }

  /**
   * 使用当前会话 256-bit roomKey 解密密文信封（桌面端内部调用）
   */
  function decryptWithRoomKey(envelope) {
    if (!running || !roomKeyHex) {
      throw httpError('局域网快传服务未启动', 400);
    }
    return LanCrypto.decryptWithRawKey(roomKeyHex, envelope);
  }

  /**
   * 返回底层 HTTP 服务器监听地址信息（用于校验单网卡绑定）
   */
  function getServerAddress() {
    return lanServer ? lanServer.address() : null;
  }

  /**
   * 返回当前服务状态快照（仅限本地桌面端主服务访问）
   */
  function getStatus() {
    const ips = scanLanIps();
    if (!running) {
      return {
        running: false,
        protocolVersion: 2,
        authScheme: 'spake2-p256',
        mhf: activeMhf,
        mhfParams: { ...activeMhfParams },
        tlsEnabled: false,
        certFingerprint: null,
        port: null,
        ip: selectedIp || ips[0]?.ip || null,
        bindIp: null,
        ips,
        url: null,
        urlWithPin: null,
        pin: null,
        sessionSalt: null,
        roomKeyHex: null,
        messageCount: 0,
        startedAt: null,
        connectedClients: 0,
        devices: [],
        pendingSync: null,
        pendingSyncs: [],
        pinAutoRotatedCount,
        lastAutoRotateAt,
        lastAutoRotateReason,
        globalFailCount: 0,
        globalFailThreshold: effectiveGlobalFailThreshold,
      };
    }

    purgeExpired();
    const activeIp = bindIp || selectedIp || ips[0]?.ip || '127.0.0.1';
    const scheme = tlsEnabled ? 'https' : 'http';
    const url = `${scheme}://${activeIp}:${port}`;
    const urlWithPin =
      tlsEnabled && certFingerprint
        ? `${url}/#pin=${encodeURIComponent(pin)}&fp=${encodeURIComponent(certFingerprint)}`
        : `${url}/#pin=${encodeURIComponent(pin)}`;

    const latestPendingSync = getPendingSync();
    return {
      running: true,
      protocolVersion: 2,
      authScheme: 'spake2-p256',
      mhf: activeMhf,
      mhfParams: { ...activeMhfParams },
      tlsEnabled,
      certFingerprint,
      port,
      ip: activeIp,
      bindIp: activeIp,
      ips,
      url,
      urlWithPin,
      pin,
      sessionSalt,
      roomKeyHex,
      messageCount: messages.size,
      startedAt,
      connectedClients: sseClients.size,
      devices: listDevices(),
      pendingSync: latestPendingSync
        ? {
            id: latestPendingSync.id,
            deviceName: latestPendingSync.deviceName,
            summary: latestPendingSync.summary || null,
            createdAt: latestPendingSync.createdAt,
          }
        : null,
      pendingSyncs: listPendingSyncs(),
      pinAutoRotatedCount,
      lastAutoRotateAt,
      lastAutoRotateReason,
      globalFailCount: globalPairFails.length,
      globalFailThreshold: effectiveGlobalFailThreshold,
    };
  }

  /**
   * 启动独立局域网快传 HTTP / 可选 HTTPS 服务（严格单网卡绑定）
   */
  async function start({
    ip,
    bindIp: explicitBindIp,
    pin: customPin,
    tls,
    mhf: startMhf,
    mhfParams: startMhfParams,
  } = {}) {
    const requestedIp =
      (typeof explicitBindIp === 'string' && explicitBindIp.trim()) ||
      (typeof ip === 'string' && ip.trim()) ||
      null;

    if (running) {
      const targetIp = requestedIp || bindIp;
      const targetTls = typeof tls === 'boolean' ? tls : tlsEnabled;
      if (targetIp !== bindIp || targetTls !== tlsEnabled) {
        return rebind(targetIp, { tls: targetTls });
      }
      return getStatus();
    }

    if (startMhf !== undefined || startMhfParams !== undefined) {
      const nextMhfCfg = normalizeMhfConfig(startMhf, startMhfParams);
      activeMhf = nextMhfCfg.mhf;
      activeMhfParams = { ...nextMhfCfg.mhfParams };
    }

    const useTls = Boolean(tls);
    const trimmedPin = typeof customPin === 'string' ? customPin.trim() : '';
    const nextPin = trimmedPin.length >= 4 && trimmedPin.length <= 16 ? trimmedPin : generatePin();
    const nextSalt = generateSessionSalt();
    const nextRoomKey = generateRoomKeyHex();

    const ips = scanLanIps();
    const targetBindIp = requestedIp || ips[0]?.ip || '127.0.0.1';

    sriMap = computeSriMap(resolvedPublicDir);
    const { srv, certBundle } = await listenOnIp(targetBindIp, useTls);

    const addr = srv.address();
    lanServer = srv;
    port = typeof addr === 'object' && addr ? addr.port : null;
    bindIp = targetBindIp;
    selectedIp = targetBindIp;
    tlsEnabled = useTls;
    activeCert = certBundle;
    certFingerprint = certBundle ? certBundle.fingerprintSha256 : null;
    pin = nextPin;
    sessionSalt = nextSalt;
    roomKeyHex = nextRoomKey;
    clearCachedW();
    globalPairFails = [];
    pinAutoRotatedCount = 0;
    lastAutoRotateAt = null;
    lastAutoRotateReason = null;
    running = true;
    startedAt = Date.now();

    cleanupTimer = setInterval(() => {
      purgeExpired();
    }, CLEANUP_INTERVAL_MS);
    cleanupTimer.unref();

    return getStatus();
  }

  /**
   * 重新绑定监听到新的单网卡 IPv4 地址和/或切换 TLS 模式（保留现有消息与会话）
   */
  async function rebind(newIp, opts = {}) {
    if (!running) {
      throw httpError('局域网快传服务未启动', 400);
    }
    const targetIp = typeof newIp === 'string' ? newIp.trim() : '';
    if (!targetIp) {
      throw httpError('无效的绑定 IP 地址', 400);
    }
    const targetTls = typeof opts?.tls === 'boolean' ? opts.tls : tlsEnabled;
    if (targetIp === bindIp && targetTls === tlsEnabled && lanServer) {
      return getStatus();
    }

    const { srv: newSrv, certBundle } = await listenOnIp(targetIp, targetTls);
    const oldSrv = lanServer;
    const newAddr = newSrv.address();

    disconnectAllSseClients('rebind');
    lanServer = newSrv;
    port = typeof newAddr === 'object' && newAddr ? newAddr.port : null;
    bindIp = targetIp;
    selectedIp = targetIp;
    tlsEnabled = targetTls;
    activeCert = certBundle;
    certFingerprint = certBundle ? certBundle.fingerprintSha256 : null;

    await closeServerInstance(oldSrv);
    return getStatus();
  }

  /**
   * 动态切换本地自签名 HTTPS 模式（在当前 bindIp 上无缝重建监听）
   */
  async function setTls(enabled) {
    if (!running) {
      throw httpError('局域网快传服务未启动', 400);
    }
    return rebind(bindIp, { tls: Boolean(enabled) });
  }

  /**
   * 轮换 PIN、会话盐与 256-bit roomKey：清空现有消息、吊销所有旧会话并断开 SSE
   */
  function rotatePin() {
    if (!running) {
      throw httpError('局域网快传服务未启动', 400);
    }

    disconnectAllSseClients('pin_rotated');
    messages.clear();
    pairRateLimits.clear();
    globalPairFails = [];
    pendingPairs.clear();
    sessions.clear();
    seenNonces.clear();
    sseTickets.clear();
    pendingSyncs.clear();
    desktopPush = null;
    syncResults.clear();
    clearCachedW();

    pin = generatePin();
    sessionSalt = generateSessionSalt();
    roomKeyHex = generateRoomKeyHex();

    return getStatus();
  }

  /**
   * 清空全部暂存消息并通知在线客户端
   */
  function clearMessages() {
    messages.clear();
    pendingSyncs.clear();
    desktopPush = null;
    syncResults.clear();
    broadcastSse('cleared', { clearedAt: Date.now() });
    return { ok: true };
  }

  /**
   * 列出当前所有待处理的移动端同步提案元数据（不含密文信封）
   */
  function listPendingSyncs() {
    const list = [];
    for (const item of pendingSyncs.values()) {
      list.push({
        id: item.id,
        sessionId: item.sessionId,
        deviceName: item.deviceName,
        summary: item.summary || null,
        createdAt: item.createdAt,
      });
    }
    return list;
  }

  /**
   * 获取指定 ID 或最新一条待处理的移动端同步提案（含加密信封）
   */
  function getPendingSync(id) {
    if (id !== undefined && id !== null && String(id).trim() !== '') {
      return pendingSyncs.get(String(id).trim()) || null;
    }
    let latest = null;
    for (const item of pendingSyncs.values()) {
      latest = item;
    }
    return latest;
  }

  /**
   * 使用当前 roomKeyHex 直接在服务端解密指定待处理同步提案的密文信封
   */
  function decryptPendingSync(id) {
    if (!running || !roomKeyHex) {
      throw httpError('局域网快传服务未启动', 400);
    }
    const pending = getPendingSync(id);
    if (!pending) {
      throw httpError('待处理的同步提案不存在或已过期', 404);
    }
    return {
      id: pending.id,
      sessionId: pending.sessionId,
      deviceName: pending.deviceName,
      summary: pending.summary || null,
      createdAt: pending.createdAt,
      payload: LanCrypto.decryptWithRawKey(roomKeyHex, pending.envelope),
    };
  }

  /**
   * 桌面端发布合并后的加密同步结果（支持传入密文信封或明文对象自动用 roomKey 加密，并仅向发起会话定向通知）
   */
  function publishSyncResult(id, envelopeOrPayload) {
    const syncId = String(id || '').trim();
    if (!syncId) {
      throw httpError('缺少同步任务 ID', 400);
    }
    let envelope = envelopeOrPayload;
    if (!validateEnvelope(envelope)) {
      if (running && roomKeyHex && envelopeOrPayload && typeof envelopeOrPayload === 'object') {
        envelope = LanCrypto.encryptWithRawKey(roomKeyHex, envelopeOrPayload);
      } else {
        throw httpError('无效的加密信封（必须包含非空字符串字段 ct、iv、tag）', 400);
      }
    }

    const pending = pendingSyncs.get(syncId) || null;
    const existingResult = syncResults.get(syncId) || null;
    const ownerSessionId = pending?.sessionId || existingResult?.sessionId || null;
    if (!ownerSessionId) {
      throw httpError('同步提案不存在或缺少发起设备会话绑定，拒绝发布无归属同步结果', 404);
    }
    if (pending) {
      pendingSyncs.delete(syncId);
    }

    if (!syncResults.has(syncId) && syncResults.size >= MAX_SYNC_RESULTS) {
      const oldestSyncId = syncResults.keys().next().value;
      if (oldestSyncId) syncResults.delete(oldestSyncId);
    }

    const now = Date.now();
    syncResults.set(syncId, {
      id: syncId,
      sessionId: ownerSessionId,
      envelope,
      createdAt: now,
      expiresAt: now + SYNC_RESULT_TTL_MS,
    });

    sendSseToSession(ownerSessionId, 'sync_ready', { id: syncId });
    return { ok: true, id: syncId };
  }

  /**
   * 桌面端拒绝待处理的同步提案并定向通知发起移动端
   */
  function rejectPendingSync(id) {
    const target = getPendingSync(id);
    const syncId = String(id || target?.id || '').trim() || null;
    const ownerSessionId = target ? target.sessionId : null;
    if (syncId) {
      pendingSyncs.delete(syncId);
    }
    if (ownerSessionId) {
      sendSseToSession(ownerSessionId, 'sync_rejected', { id: syncId });
    }
    return { ok: true };
  }

  /**
   * 桌面端主动发布加密同步推送（支持传入 envelope 或明文 payload 自动用 roomKey 加密，支持可选定向 targetSessionId）
   */
  function publishDesktopPush({ envelope, payload, entryCount = 0, sessionId: targetSessionOpt = null } = {}) {
    if (!running) {
      throw httpError('局域网密传服务未启动', 400);
    }
    let finalEnvelope = envelope;
    if (!validateEnvelope(finalEnvelope)) {
      if (payload !== undefined && roomKeyHex) {
        finalEnvelope = LanCrypto.encryptWithRawKey(roomKeyHex, payload);
      } else {
        throw httpError('无效的加密信封（必须包含非空字符串字段 ct、iv、tag）', 400);
      }
    }
    const targetSessionId = typeof targetSessionOpt === 'string' && targetSessionOpt.trim()
      ? targetSessionOpt.trim()
      : null;
    const now = Date.now();
    desktopPush = {
      id: crypto.randomBytes(12).toString('hex'),
      envelope: finalEnvelope,
      entryCount: Number(entryCount) || 0,
      targetSessionId,
      deliveredSessionIds: new Set(),
      createdAt: now,
      expiresAt: now + SYNC_RESULT_TTL_MS,
    };
    const ssePayload = {
      id: desktopPush.id,
      entryCount: desktopPush.entryCount,
      createdAt: desktopPush.createdAt,
    };
    if (targetSessionId) {
      sendSseToSession(targetSessionId, 'desktop_sync_push', ssePayload);
    } else {
      broadcastSse('desktop_sync_push', ssePayload);
    }
    return { ok: true, id: desktopPush.id, entryCount: desktopPush.entryCount, createdAt: desktopPush.createdAt };
  }

  /**
   * 停止服务并彻底擦除内存中的消息、会话与密钥材料
   */
  async function stop() {
    if (cleanupTimer) {
      clearInterval(cleanupTimer);
      cleanupTimer = null;
    }

    disconnectAllSseClients('stopped');
    messages.clear();
    pairRateLimits.clear();
    globalPairFails = [];
    pendingPairs.clear();
    sessions.clear();
    seenNonces.clear();
    sseTickets.clear();
    pendingSyncs.clear();
    desktopPush = null;
    syncResults.clear();
    clearCachedW();

    pin = null;
    sessionSalt = null;
    roomKeyHex = null;
    bindIp = null;
    tlsEnabled = false;
    certFingerprint = null;
    activeCert = null;
    pinAutoRotatedCount = 0;
    lastAutoRotateAt = null;
    lastAutoRotateReason = null;
    startedAt = null;
    port = null;
    running = false;

    const srv = lanServer;
    lanServer = null;
    await closeServerInstance(srv);

    return { ok: true };
  }

  return {
    listLanIps,
    getStatus,
    getServerAddress,
    getAuditEvents,
    start,
    rebind,
    setTls,
    rotatePin,
    refreshPin: rotatePin,
    clearMessages,
    listDevices,
    revokeDevice,
    encryptWithRoomKey,
    decryptWithRoomKey,
    decryptMessage: decryptWithRoomKey,
    getPendingSync,
    listPendingSyncs,
    decryptPendingSync,
    publishSyncResult,
    setSyncResult: publishSyncResult,
    publishDesktopPush,
    rejectPendingSync,
    stop,
  };
}
