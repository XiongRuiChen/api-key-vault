/**
 * 通用 HTTP / SSE 流式传输解析、超时控制、出站 SSRF 防护与断流检测工具集
 */
import dns from 'node:dns';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/** 从 package.json 动态读取应用版本号 */
function loadAppVersion() {
  try {
    const pkgPath = path.resolve(__dirname, '../../package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    if (pkg?.version) return String(pkg.version).trim();
  } catch {
    // 读取失败时回退默认版本
  }
  return '0.0.0';
}

export const USER_AGENT = `api-key-vault/${loadAppVersion()}`;
export const DEFAULT_TIMEOUT_MS = 15000;
export const DEFAULT_CHAT_TIMEOUT_MS = 30000;
export const DEFAULT_PROMPT = '请只回复 "OK" 两个字母，不要输出其他内容。';

export const MAX_RESPONSE_BYTES = 10 * 1024 * 1024;
export const MAX_SSE_LINE_BYTES = 2 * 1024 * 1024;
export const MAX_RAW_TEXT_BYTES = 2 * 1024 * 1024;
export const REDIRECT_BLOCKED_ERROR = '上游返回重定向，已按安全策略拦截（防止密钥泄露或 SSRF）';
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/**
 * 解析标准及混淆形态的 IPv4 字面量（支持十进制整数 2130706433、十六进制 0x7f000001 / 0x7f.0.0.1、八进制 0177.0.0.1、短形式 127.1）
 * @param {string} rawHost
 * @returns {string|null} 规范化后的点分十进制 IPv4，非 IPv4 字面量返回 null
 */
function parseObfuscatedIpv4(rawHost) {
  const clean = String(rawHost || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!clean || clean.includes(':') || /\s/.test(clean)) return null;
  const parts = clean.split('.');
  if (parts.length < 1 || parts.length > 4) return null;

  const nums = [];
  for (const part of parts) {
    if (!part) return null;
    let val;
    if (/^0x[0-9a-f]+$/.test(part)) {
      val = Number.parseInt(part.slice(2), 16);
    } else if (/^0[0-7]+$/.test(part)) {
      val = Number.parseInt(part, 8);
    } else if (/^(?:0|[1-9][0-9]*)$/.test(part)) {
      val = Number.parseInt(part, 10);
    } else {
      return null;
    }
    if (!Number.isSafeInteger(val) || val < 0) return null;
    nums.push(val);
  }

  let octets;
  if (nums.length === 1) {
    if (nums[0] > 0xffffffff) return null;
    const n = nums[0];
    octets = [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
  } else if (nums.length === 2) {
    if (nums[0] > 0xff || nums[1] > 0xffffff) return null;
    const b = nums[1];
    octets = [nums[0], (b >>> 16) & 0xff, (b >>> 8) & 0xff, b & 0xff];
  } else if (nums.length === 3) {
    if (nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xffff) return null;
    const c = nums[2];
    octets = [nums[0], nums[1], (c >>> 8) & 0xff, c & 0xff];
  } else {
    if (nums.some((n) => n > 0xff)) return null;
    octets = nums;
  }

  return `${octets[0]}.${octets[1]}.${octets[2]}.${octets[3]}`;
}

/**
 * 展开 IPv6 地址为 8 组 16 位无符号整数（兼容 :: 压缩、Zone ID 与末尾嵌入 IPv4）
 * @param {string} rawIp
 * @returns {number[]|null}
 */
function expandIpv6(rawIp) {
  let clean = String(rawIp || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx !== -1) clean = clean.slice(0, zoneIdx);
  if (!clean || !clean.includes(':')) return null;

  if (clean.includes('.')) {
    const lastColon = clean.lastIndexOf(':');
    if (lastColon === -1) return null;
    const v4Norm = parseObfuscatedIpv4(clean.slice(lastColon + 1));
    if (!v4Norm) return null;
    const [a, b, c, d] = v4Norm.split('.').map(Number);
    const hi = ((a << 8) | b).toString(16);
    const lo = ((c << 8) | d).toString(16);
    clean = `${clean.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = clean.split('::');
  if (halves.length > 2) return null;

  let parts;
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    parts = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    parts = clean.split(':');
    if (parts.length !== 8) return null;
  }

  const groups = [];
  for (const p of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
    groups.push(Number.parseInt(p, 16));
  }
  return groups;
}

/**
 * 分类 IPv4 地址类型（回环 / 未指定 / 私网 / 链路本地 / CGNAT / 组播 / 保留 / 公网）
 * @param {string} ip
 * @returns {'link-local'|'loopback'|'unspecified'|'private'|'cgnat'|'multicast'|'reserved'|'public'|null}
 */
function classifyIpv4(ip) {
  const normalized = parseObfuscatedIpv4(ip);
  if (!normalized) return null;
  const [a, b] = normalized.split('.').map(Number);
  if (a === 169 && b === 254) return 'link-local';
  if (a === 127) return 'loopback';
  if (a === 0) return 'unspecified';
  if (a === 10) return 'private';
  if (a === 172 && b >= 16 && b <= 31) return 'private';
  if (a === 192 && b === 168) return 'private';
  if (a === 100 && b >= 64 && b <= 127) return 'cgnat';
  if (a === 198 && (b === 18 || b === 19)) return 'reserved'; // RFC 2544 benchmarking 198.18.0.0/15
  if (a >= 224 && a <= 239) return 'multicast';
  if (a >= 240) return 'reserved';
  return 'public';
}

/**
 * 分类任意 IPv4 / IPv6（含 IPv4-mapped IPv6 与混淆 IPv4）地址
 * @param {string} rawIp
 * @returns {'link-local'|'loopback'|'unspecified'|'private'|'cgnat'|'multicast'|'reserved'|'public'|null}
 */
function classifyIp(rawIp) {
  const clean = String(rawIp || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!clean) return null;

  if (clean.includes(':')) {
    const groups = expandIpv6(clean);
    if (!groups) return null;
    if (groups.every((g) => g === 0)) return 'unspecified';
    if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return 'loopback';

    // IPv4-mapped IPv6 (::ffff:0:0/96)
    if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
      const v4 = `${(groups[6] >>> 8) & 0xff}.${groups[6] & 0xff}.${(groups[7] >>> 8) & 0xff}.${groups[7] & 0xff}`;
      return classifyIpv4(v4);
    }
    // IPv4-compatible IPv6 (::/96，排除已处理的 :: 与 ::1)
    if (groups.slice(0, 6).every((g) => g === 0)) {
      const v4 = `${(groups[6] >>> 8) & 0xff}.${groups[6] & 0xff}.${(groups[7] >>> 8) & 0xff}.${groups[7] & 0xff}`;
      return classifyIpv4(v4);
    }
    // IPv4-translated SIIT (::ffff:0:0:0/96)
    if (groups.slice(0, 4).every((g) => g === 0) && groups[4] === 0xffff && groups[5] === 0) {
      const v4 = `${(groups[6] >>> 8) & 0xff}.${groups[6] & 0xff}.${(groups[7] >>> 8) & 0xff}.${groups[7] & 0xff}`;
      return classifyIpv4(v4);
    }
    // NAT64 知名段 (64:ff9b::/96) 与 RFC 8215 本地使用段 (64:ff9b:1::/48)
    if (groups[0] === 0x0064 && groups[1] === 0xff9b) {
      if (groups[2] === 0x0001) return 'private';
      if (groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0) {
        const v4 = `${(groups[6] >>> 8) & 0xff}.${groups[6] & 0xff}.${(groups[7] >>> 8) & 0xff}.${groups[7] & 0xff}`;
        return classifyIpv4(v4);
      }
    }
    // 6to4 过渡地址 (2002::/16)：解出嵌入的 IPv4 地址按同规则分类
    if (groups[0] === 0x2002) {
      const v4 = `${(groups[1] >>> 8) & 0xff}.${groups[1] & 0xff}.${(groups[2] >>> 8) & 0xff}.${groups[2] & 0xff}`;
      const embeddedCls = classifyIpv4(v4);
      if (embeddedCls && embeddedCls !== 'public') return embeddedCls;
    }

    if ((groups[0] & 0xfe00) === 0xfc00) return 'private'; // ULA fc00::/7
    if ((groups[0] & 0xffc0) === 0xfe80) return 'link-local'; // fe80::/10
    if ((groups[0] & 0xffc0) === 0xfec0) return 'private'; // 废弃站点本地 fec0::/10
    if ((groups[0] & 0xff00) === 0xff00) return 'multicast'; // ff00::/8
    return 'public';
  }

  return classifyIpv4(clean);
}

/**
 * 判断 IP（含 IPv4 / IPv6 / IPv4-mapped IPv6 / 混淆 IPv4 字面量）是否属于内网、回环、链路本地、CGNAT 或保留地址
 * @param {string} ip
 * @returns {boolean}
 */
export function isPrivateOrReservedIp(ip) {
  const cls = classifyIp(ip);
  return cls !== null && cls !== 'public';
}

/**
 * 从原始 URL 字符串中提取未经 WHATWG URL 规范化的主机名（用于解析前双重校验混淆 IP）
 * @param {string} rawUrl
 * @returns {string}
 */
function extractRawUrlHost(rawUrl) {
  const m = String(rawUrl || '').trim().match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/(?:[^@/?#]*@)?(\[[^\]]+\]|[^:/?#]+)/);
  if (!m) return '';
  return m[1].toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
}

/**
 * 按 SSRF 安全策略校验单个主机名（同时处理 IP 分类与 localhost 别名）
 * @param {string} host
 * @param {boolean} allowLocal
 */
function assertSafeHost(host, allowLocal) {
  if (!host) throw new Error('无效的请求主机名');

  if ((host === 'localhost' || host.endsWith('.localhost')) && !allowLocal) {
    throw new Error(`安全限制：默认禁止向本机地址（${host}）发起出站请求`);
  }

  const cls = classifyIp(host);
  if (cls === 'link-local') {
    throw new Error('安全限制：禁止向链路本地/云元数据地址（169.254.0.0/16 或 fe80::/10）发起出站请求');
  }
  if (cls === 'multicast' || cls === 'reserved') {
    throw new Error(`安全限制：禁止向组播或保留地址（${host}）发起出站请求`);
  }
  if ((cls === 'loopback' || cls === 'unspecified' || cls === 'private' || cls === 'cgnat') && !allowLocal) {
    throw new Error(`安全限制：默认禁止向本机或内网地址（${host}）发起出站请求`);
  }
}

/**
 * 校验出站探测/余额/对话请求 URL 的安全性（防止 SSRF 访问本机/内网/云元数据服务，支持混淆 IP 双重校验）
 * @param {string} rawUrl
 * @param {{ allowLocalRelay?: boolean }} [options]
 * @returns {URL}
 */
export function assertSafeOutboundUrl(rawUrl, { allowLocalRelay = false } = {}) {
  const trimmed = String(rawUrl || '').trim();
  const rawHost = extractRawUrlHost(trimmed);

  let u;
  try {
    u = new URL(trimmed);
  } catch {
    throw new Error('无效的请求地址');
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error('安全限制：仅允许 http:// 或 https:// 出站请求');
  }

  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!host) throw new Error('无效的请求主机名');

  const allowLocal = Boolean(allowLocalRelay) || process.env.AKV_ALLOW_LOCAL_PROBE === '1';

  // 解析前（原始混淆主机名）与解析后（URL 规范化主机名）双重把关
  if (rawHost && rawHost !== host) {
    assertSafeHost(rawHost, allowLocal);
  }
  assertSafeHost(host, allowLocal);

  return u;
}

/**
 * 校验单个解析出的 IP 地址是否违反出站安全策略
 * @param {string} host
 * @param {string} addr
 * @param {boolean} allowLocal
 */
function assertSafeResolvedIp(host, addr, allowLocal) {
  const cls = classifyIp(addr);
  if (cls === 'link-local') {
    throw new Error(`安全限制：域名 ${host} 解析到链路本地/云元数据地址（${addr}），已拦截 DNS 重绑定风险`);
  }
  if (cls === 'multicast' || cls === 'reserved') {
    throw new Error(`安全限制：域名 ${host} 解析到组播或保留地址（${addr}），已拦截 DNS 重绑定风险`);
  }
  if (!allowLocal && isPrivateOrReservedIp(addr)) {
    throw new Error(`安全限制：域名 ${host} 解析到内网/回环/保留地址（${addr}），已拦截 DNS 重绑定风险`);
  }
}

/**
 * 异步校验并固定出站目标的 DNS 解析结果（一次解析同时用于安全校验与底层 TCP/TLS 连接，消除 DNS 重绑定 TOCTOU 竞态）
 * @param {string} rawUrl
 * @param {{ allowLocalRelay?: boolean, lookupFn?: Function }} [options]
 * @returns {Promise<{ url: URL, host: string, allowLocal: boolean, pinnedRecords: Array<{ address: string, family: 4 | 6 }> }>}
 */
export async function resolveSafeOutboundTarget(rawUrl, { allowLocalRelay = false, lookupFn = null } = {}) {
  const u = assertSafeOutboundUrl(rawUrl, { allowLocalRelay });
  const allowLocal = Boolean(allowLocalRelay) || process.env.AKV_ALLOW_LOCAL_PROBE === '1';
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  const isIpLiteral = net.isIP(host) !== 0 || classifyIp(host) !== null;

  if (isIpLiteral) {
    const normalizedV4 = parseObfuscatedIpv4(host);
    const addr = normalizedV4 || host;
    const family = net.isIP(addr) === 6 || addr.includes(':') ? 6 : 4;
    return { url: u, host, allowLocal, pinnedRecords: [{ address: addr, family }] };
  }

  const resolver = typeof lookupFn === 'function' ? lookupFn : dns.promises.lookup;
  const records = await resolver(host, { all: true, verbatim: true });
  const list = Array.isArray(records) ? records : (records ? [records] : []);
  const pinnedRecords = [];

  for (const rec of list) {
    const addr = typeof rec === 'string' ? rec.trim() : String(rec?.address || '').trim();
    if (!addr) continue;
    assertSafeResolvedIp(host, addr, allowLocal);
    const rawFamily = typeof rec === 'object' && rec ? Number(rec.family) : 0;
    const family = rawFamily === 6 || (rawFamily !== 4 && (net.isIP(addr) === 6 || addr.includes(':'))) ? 6 : 4;
    pinnedRecords.push({ address: addr, family });
  }

  if (pinnedRecords.length === 0) {
    throw new Error(`DNS 解析未返回域名 ${host} 的可用 IP 地址`);
  }

  return { url: u, host, allowLocal, pinnedRecords };
}

/**
 * 异步校验出站 URL 安全性（在静态校验基础上增加 DNS 解析校验，防御 DNS 重绑定攻击）
 * @param {string} rawUrl
 * @param {{ allowLocalRelay?: boolean, lookupFn?: Function }} [options]
 * @returns {Promise<URL>}
 */
export async function assertSafeOutboundUrlAsync(rawUrl, { allowLocalRelay = false, lookupFn = null } = {}) {
  const { url } = await resolveSafeOutboundTarget(rawUrl, { allowLocalRelay, lookupFn });
  return url;
}

function createAbortError(message = 'The operation was aborted') {
  const err = new Error(message);
  err.name = 'AbortError';
  err.code = 'ABORT_ERR';
  return err;
}

/**
 * 构造绑定固定 IP 列表的 Node net.lookup 回调，禁止底层发起二次 DNS 查询
 * @param {Array<{ address: string, family: 4 | 6 }>} pinnedRecords
 */
function createPinnedLookup(pinnedRecords) {
  return function pinnedLookup(_hostname, opts, callback) {
    let options = opts;
    let cb = callback;
    if (typeof options === 'function') {
      cb = options;
      options = {};
    }
    const reqFamily = options?.family === 4 || options?.family === 6 ? options.family : 0;
    const matched = reqFamily ? pinnedRecords.filter((r) => r.family === reqFamily) : pinnedRecords;
    if (matched.length === 0) {
      const err = new Error(`固定 DNS 记录中不包含 IPv${reqFamily} 地址`);
      err.code = 'ENOTFOUND';
      process.nextTick(() => cb(err));
      return;
    }
    if (options?.all) {
      process.nextTick(() => cb(null, matched.map((r) => ({ address: r.address, family: r.family }))));
      return;
    }
    process.nextTick(() => cb(null, matched[0].address, matched[0].family));
  };
}

/**
 * 将入参 headers（Headers / 普通对象 / 键值对数组）规范化为 Node http.request 头对象
 * @param {HeadersInit|undefined} rawHeaders
 * @returns {Record<string, string>}
 */
function normalizeOutgoingHeaders(rawHeaders) {
  const out = {};
  if (!rawHeaders) return out;
  if (typeof rawHeaders.forEach === 'function') {
    rawHeaders.forEach((v, k) => { out[k] = String(v); });
    return out;
  }
  if (Array.isArray(rawHeaders)) {
    for (const pair of rawHeaders) {
      if (Array.isArray(pair) && pair.length >= 2) out[String(pair[0])] = String(pair[1]);
    }
    return out;
  }
  for (const [k, v] of Object.entries(rawHeaders)) {
    if (v !== undefined && v !== null) out[k] = String(v);
  }
  return out;
}

/**
 * DNS 校验与底层 TCP/TLS Socket 强绑定的出站请求实现（零第三方依赖）
 * - 先执行一次 DNS 解析并逐条校验所有返回 IP
 * - 通过自定义 lookup 将校验通过的 IP 列表直接固定到 node:http / node:https 底层连接，杜绝二次 DNS 解析导致的重绑定竞态
 * - 保留原始域名用于 Host 头与 TLS SNI / X.509 证书校验
 * - 连接建立后二次断言 socket.remoteAddress，且关闭连接池复用防止跨请求套接字串用
 * - 自动解压 gzip / deflate / br，并返回兼容 Fetch API 的响应对象（含流式 ReadableStream body）
 * @param {string} rawUrl
 * @param {RequestInit & { allowLocalRelay?: boolean, lookupFn?: Function }} [options]
 */
export async function pinnedFetch(rawUrl, options = {}) {
  const {
    allowLocalRelay = false,
    lookupFn = null,
    method = 'GET',
    headers: rawHeaders,
    body = null,
    signal = null,
  } = options || {};

  if (signal?.aborted) {
    throw createAbortError();
  }

  const { url, host, allowLocal, pinnedRecords } = await resolveSafeOutboundTarget(rawUrl, {
    allowLocalRelay,
    lookupFn,
  });

  if (signal?.aborted) {
    throw createAbortError();
  }

  const outHeaders = normalizeOutgoingHeaders(rawHeaders);
  const hasHeader = (name) => Object.keys(outHeaders).some((k) => k.toLowerCase() === name);

  let bodyBuf = null;
  if (body !== null && body !== undefined) {
    if (Buffer.isBuffer(body)) {
      bodyBuf = body;
    } else if (body instanceof Uint8Array) {
      bodyBuf = Buffer.from(body.buffer, body.byteOffset, body.byteLength);
    } else {
      bodyBuf = Buffer.from(String(body), 'utf8');
    }
    if (!hasHeader('content-length') && !hasHeader('transfer-encoding')) {
      outHeaders['Content-Length'] = String(bodyBuf.byteLength);
    }
  }
  if (!hasHeader('accept-encoding')) {
    outHeaders['Accept-Encoding'] = 'gzip, deflate, br';
  }

  const isHttps = url.protocol === 'https:';
  const transport = isHttps ? https : http;
  const reqOpts = {
    method: String(method || 'GET').toUpperCase(),
    headers: outHeaders,
    lookup: createPinnedLookup(pinnedRecords),
    agent: false,
    ...(isHttps && net.isIP(host) === 0 ? { servername: host } : {}),
  };

  return new Promise((resolve, reject) => {
    let settled = false;
    let activeStream = null;
    let connectedRemoteIp = null;

    const cleanupSignal = () => {
      if (signal) signal.removeEventListener('abort', onAbort);
    };

    const failBeforeResponse = (err) => {
      if (settled) return;
      settled = true;
      cleanupSignal();
      reject(err);
    };

    const onAbort = () => {
      const abortErr = createAbortError();
      try { req.destroy(abortErr); } catch {}
      if (activeStream && !activeStream.destroyed) {
        try { activeStream.destroy(abortErr); } catch {}
      }
      failBeforeResponse(abortErr);
    };

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    const req = transport.request(url, reqOpts, (res) => {
      if (settled) {
        res.destroy();
        return;
      }

      const remoteIp = res.socket?.remoteAddress || connectedRemoteIp;
      if (remoteIp) {
        try {
          assertSafeResolvedIp(host, remoteIp, allowLocal);
        } catch (secErr) {
          res.destroy();
          req.destroy();
          return failBeforeResponse(secErr);
        }
      }

      const webHeaders = new Headers();
      for (const [k, v] of Object.entries(res.headers || {})) {
        if (v === undefined) continue;
        if (Array.isArray(v)) {
          for (const item of v) webHeaders.append(k, String(item));
        } else {
          webHeaders.set(k, String(v));
        }
      }

      const status = res.statusCode || 0;
      const upperMethod = reqOpts.method;
      const noBodyStatus = status === 204 || status === 304 || upperMethod === 'HEAD';
      let nodeStream = res;

      if (!noBodyStatus) {
        const enc = String(res.headers['content-encoding'] || '').trim().toLowerCase();
        const zlibOpts = { maxOutputLength: MAX_RESPONSE_BYTES + 1 };
        let decoder = null;
        if (enc === 'gzip' || enc === 'x-gzip') {
          decoder = zlib.createGunzip(zlibOpts);
        } else if (enc === 'deflate') {
          decoder = zlib.createInflate(zlibOpts);
        } else if (enc === 'br') {
          decoder = zlib.createBrotliDecompress(zlibOpts);
        }
        if (decoder) {
          res.on('error', (err) => {
            if (!decoder.destroyed) decoder.destroy(err);
          });
          decoder.on('close', () => {
            if (!res.destroyed) res.destroy();
          });
          nodeStream = res.pipe(decoder);
        }
      }

      activeStream = nodeStream;
      nodeStream.once('end', cleanupSignal);
      nodeStream.once('close', cleanupSignal);
      nodeStream.once('error', cleanupSignal);

      const webBody = noBodyStatus ? null : Readable.toWeb(nodeStream);
      if (noBodyStatus) {
        res.resume();
        cleanupSignal();
      }

      settled = true;
      resolve({
        ok: status >= 200 && status < 300,
        status,
        statusText: res.statusMessage || '',
        headers: webHeaders,
        body: webBody,
        pinnedAddress: remoteIp || pinnedRecords[0]?.address || null,
        async text() {
          if (!webBody) return '';
          return readResponseTextWithLimit({ body: webBody }, MAX_RESPONSE_BYTES);
        },
      });
    });

    req.on('socket', (socket) => {
      const checkSocketIp = () => {
        const addr = socket.remoteAddress;
        if (!addr) return;
        connectedRemoteIp = addr;
        try {
          assertSafeResolvedIp(host, addr, allowLocal);
        } catch (secErr) {
          req.destroy(secErr);
        }
      };
      if (socket.remoteAddress) {
        checkSocketIp();
      } else {
        socket.once('connect', checkSocketIp);
      }
    });

    req.on('error', (err) => {
      const finalErr = signal?.aborted ? createAbortError() : err;
      if (!settled) {
        failBeforeResponse(finalErr);
      } else if (activeStream && !activeStream.destroyed) {
        activeStream.destroy(finalErr);
      }
    });

    if (bodyBuf && bodyBuf.byteLength > 0) {
      req.end(bodyBuf);
    } else {
      req.end();
    }
  });
}

/**
 * 拦截 301/302/303/307/308 重定向响应（防止自动跟随重定向导致 API Key 泄露或 SSRF 绕过）
 * @param {Response} res
 */
export function assertNoRedirect(res) {
  if (res && REDIRECT_STATUSES.has(res.status)) {
    try { res.body?.cancel?.(); } catch {}
    const err = new Error(REDIRECT_BLOCKED_ERROR);
    err.statusCode = res.status;
    throw err;
  }
}

/**
 * 按字节上限安全读取 HTTP 响应文本，防止超大响应体导致内存溢出 (OOM)
 * @param {Response} res
 * @param {number} [maxBytes]
 * @returns {Promise<string>}
 */
export async function readResponseTextWithLimit(res, maxBytes = MAX_RESPONSE_BYTES) {
  if (!res?.body || typeof res.body.getReader !== 'function') {
    const text = await res.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new Error(`上游响应体超过 ${Math.round(maxBytes / (1024 * 1024))} MB 安全上限，已中止读取`);
    }
    return text;
  }

  const reader = res.body.getReader();
  const chunks = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        try { await reader.cancel(); } catch {}
        throw new Error(`上游响应体超过 ${Math.round(maxBytes / (1024 * 1024))} MB 安全上限，已中止读取`);
      }
      chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  return Buffer.concat(chunks, totalBytes).toString('utf8');
}

export const DIAG_HEADER_KEYS = new Set([
  'server',
  'content-type',
  'x-request-id',
  'request-id',
  'openai-processing-ms',
  'openai-version',
  'anthropic-organization-id',
  'x-ratelimit-limit-requests',
  'x-ratelimit-remaining-requests',
  'x-ratelimit-remaining-tokens',
  'cf-ray',
  'via',
]);

export const DELIVER_FILE_TOOL_DEF = {
  name: 'deliver_file',
  description: '直接向用户发送一个完整文件（如 .svg、.html、.md、.json、.js、.py、.css 等），界面会生成可预览与一键下载的文件卡片。',
  parameters: {
    type: 'object',
    properties: {
      filename: { type: 'string', description: '文件名（含扩展名），例如 starry-cat.svg 或 demo.html' },
      content: { type: 'string', description: '完整的文件文本内容' },
      description: { type: 'string', description: '简短文件说明（可选）' },
    },
    required: ['filename', 'content'],
  },
};

export const SANDBOX_TOOL_DEFS = [
  {
    name: 'list_files',
    description: '列出当前本地沙箱工作目录（或子目录）下的文件与文件夹。',
    parameters: {
      type: 'object',
      properties: {
        path: { type: 'string', description: '相对子目录路径，留空表示沙箱根目录' },
      },
    },
  },
  {
    name: 'read_file',
    description: '读取沙箱目录内指定文本文件的内容（UTF-8，最大 256KB）。',
    parameters: {
      type: 'object',
      properties: {
        path: { type: 'string', description: '相对文件路径，例如 index.html 或 src/app.js' },
      },
      required: ['path'],
    },
  },
  {
    name: 'write_file',
    description: '在沙箱目录内创建或覆盖写入文本文件（如 HTML、SVG、代码或笔记）。',
    parameters: {
      type: 'object',
      properties: {
        path: { type: 'string', description: '相对文件路径，例如 demo.html' },
        content: { type: 'string', description: '完整文件内容' },
      },
      required: ['path', 'content'],
    },
  },
  {
    name: 'delete_file',
    description: '删除沙箱目录内的单个文件。',
    parameters: {
      type: 'object',
      properties: {
        path: { type: 'string', description: '要删除的相对文件路径' },
      },
      required: ['path'],
    },
  },
];

/**
 * 按工作台选项拼装当前启用的工具定义列表
 * @param {{ enableTools?: boolean, enableDeliverFile?: boolean }} [options]
 */
export function getActiveToolDefs(options = {}) {
  return [
    ...(options?.enableDeliverFile ? [DELIVER_FILE_TOOL_DEF] : []),
    ...(options?.enableTools ? SANDBOX_TOOL_DEFS : []),
  ];
}

/**
 * 规范化基础地址
 * @param {string} rawBaseUrl
 */
export function parseBaseUrl(rawBaseUrl) {
  let clean = String(rawBaseUrl || '').trim().replace(/\/+$/, '');
  if (!/^https?:\/\//i.test(clean)) {
    clean = `https://${clean}`;
  }
  const urlObj = new URL(clean);
  return {
    clean,
    origin: urlObj.origin,
    pathname: urlObj.pathname.replace(/\/+$/, ''),
  };
}

/**
 * 提取诊断用响应头
 * @param {Headers} headers
 */
export function extractDiagHeaders(headers) {
  const out = {};
  if (!headers) return out;
  for (const [k, v] of headers.entries()) {
    const lk = k.toLowerCase();
    if (DIAG_HEADER_KEYS.has(lk) || lk.startsWith('x-ratelimit')) {
      out[lk] = v;
    }
  }
  return out;
}

/**
 * HTTP 错误中文诊断提示
 * @param {number} status
 * @param {string} body
 */
export function diagnoseHttpError(status, body = '') {
  const hints = {
    400: '请求参数不被服务端接受（常见：模型名拼写错误、max_tokens 字段不兼容或参数格式不匹配）。',
    401: '鉴权失败：API Key 无效、已过期，或鉴权请求头格式不符合该服务商要求。',
    403: '拒绝访问：Key 权限不足、IP/地区受限，或被 Cloudflare / WAF 拦截。',
    404: '路径或模型不存在：请检查端点是否漏填/多填了 /v1，或该账号无权访问此模型名。',
    429: '触发限流或余额不足：请检查账户额度、并发限制或 RPM 配额。',
    500: '上游服务端内部错误。',
    502: '网关错误：中转站或反向代理无法连接到上游模型服务。',
    503: '服务暂时不可用或上游过载。',
    504: '网关超时：模型响应过慢或中转链路超时。',
  };
  const base = hints[status] || `服务端返回异常状态码 HTTP ${status}。`;
  if (/insufficient_quota|quota/i.test(body)) {
    return `${base}（响应体提示额度不足）`;
  }
  return base;
}

/**
 * 从上游错误响应体中提取可读错误摘要
 * @param {string} raw
 */
export function extractUpstreamError(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  try {
    const obj = JSON.parse(s);
    const msg =
      obj?.error?.message ||
      obj?.message ||
      obj?.detail ||
      (typeof obj?.error === 'string' ? obj.error : '');
    if (msg) return String(msg).trim().slice(0, 500);
  } catch {
    // 非 JSON 错误体直接截断返回
  }
  return s.slice(0, 500);
}

/**
 * 带超时控制、SSRF 校验、禁止重定向与响应体大小上限的 fetch 封装
 * @param {string} url
 * @param {RequestInit & { allowLocalRelay?: boolean, maxBytes?: number }} options
 * @param {number} timeoutMs
 */
export async function fetchWithTimeout(url, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  const { allowLocalRelay = false, maxBytes = MAX_RESPONSE_BYTES, lookupFn = null, ...fetchOptions } = options || {};

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const startedAt = performance.now();
  try {
    const res = await pinnedFetch(url, {
      ...fetchOptions,
      allowLocalRelay,
      lookupFn,
      redirect: 'manual',
      signal: controller.signal,
    });
    assertNoRedirect(res);
    const latencyMs = Math.round(performance.now() - startedAt);
    const text = await readResponseTextWithLimit(res, maxBytes);
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    return {
      ok: res.ok,
      status: res.status,
      latencyMs,
      headers: extractDiagHeaders(res.headers),
      text,
      json,
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * 创建支持空闲续期与外部取消信号联动的 AbortController 管理器
 * @param {number} idleTimeoutMs
 * @param {AbortSignal} [externalSignal]
 */
export function createIdleAbortController(idleTimeoutMs, externalSignal) {
  const controller = new AbortController();
  let abortReason = '';
  let timer = null;

  const resetIdleTimer = () => {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      abortReason = 'timeout';
      controller.abort();
    }, idleTimeoutMs);
  };

  const onExternalAbort = () => {
    abortReason = 'user';
    controller.abort();
  };

  resetIdleTimer();
  if (externalSignal) {
    if (externalSignal.aborted) {
      abortReason = 'user';
      controller.abort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  return {
    controller,
    signal: controller.signal,
    resetIdleTimer,
    getAbortReason: () => abortReason,
    cleanup() {
      if (timer) clearTimeout(timer);
      if (externalSignal) externalSignal.removeEventListener('abort', onExternalAbort);
    },
  };
}

/**
 * 创建流式工具调用分片拼装器
 */
export function createToolCallCollector() {
  const map = new Map();
  return {
    record(idx, patch) {
      const key = String(idx);
      const cur = map.get(key) || { id: '', name: '', arguments: '' };
      if (patch.id) cur.id = patch.id;
      if (patch.name) cur.name = patch.name;
      if (patch.argumentsDelta) cur.arguments += patch.argumentsDelta;
      if (patch.argumentsFull !== undefined) cur.arguments = patch.argumentsFull;
      map.set(key, cur);
    },
    getCalls() {
      return Array.from(map.values()).filter((c) => c.name);
    },
    get size() {
      return map.size;
    },
  };
}

/**
 * 创建统一流式事件汇总器（收集 TTFT、正文/思考字数、usage、finishReason 与工具调用）
 * @param {(event: string, data: object) => void} emit
 * @param {number} startTime
 */
export function createStreamSink(emit, startTime) {
  let ttftMs = null;
  let usage = null;
  let finishReason = null;
  let sawDoneMarker = false;
  let reasoningChars = 0;
  let contentChars = 0;
  const toolCalls = createToolCallCollector();

  const markTtft = () => {
    if (ttftMs === null) {
      ttftMs = Math.round(performance.now() - startTime);
      emit('ttft', { ttftMs });
    }
  };

  const sink = {
    markTtft,
    onReasoning(delta) {
      if (!delta) return;
      markTtft();
      reasoningChars += delta.length;
      emit('reasoning', { delta });
    },
    onContent(delta) {
      if (!delta) return;
      markTtft();
      contentChars += delta.length;
      emit('content', { delta });
    },
    onToolCall(idx, patch) {
      markTtft();
      toolCalls.record(idx, patch);
    },
    appendToolCallDelta(idx, patch) {
      toolCalls.record(idx, patch);
    },
    getToolCallCount: () => toolCalls.size,
    setUsage(next, merge = false) {
      if (next) usage = merge ? { ...(usage || {}), ...next } : next;
    },
    setFinishReason(reason) {
      if (reason) finishReason = reason;
    },
    markDone() {
      sawDoneMarker = true;
    },
  };

  return {
    sink,
    getState: () => ({
      ttftMs,
      usage,
      finishReason,
      sawDoneMarker,
      reasoningChars,
      contentChars,
      calls: toolCalls.getCalls(),
    }),
  };
}

/**
 * 将 JSON 值安全解析为有限数字（兼容 "12.34" 与千分位逗号字符串）
 * @param {unknown} val
 * @returns {number|null}
 */
export function toFiniteNumber(val) {
  if (typeof val === 'number' && Number.isFinite(val)) return val;
  if (typeof val === 'string') {
    const cleaned = val.trim().replace(/,/g, '');
    if (cleaned && /^[+-]?(\d+\.?\d*|\.\d+)$/.test(cleaned)) {
      const num = Number(cleaned);
      if (Number.isFinite(num)) return num;
    }
  }
  return null;
}

/**
 * 按点路径读取对象属性（支持 data.quota、balance_infos[0].total_balance，防御原型链污染）
 * @param {any} obj
 * @param {string} pathStr
 */
export function readDotPath(obj, pathStr) {
  const clean = String(pathStr || '').trim();
  if (!clean || !obj || typeof obj !== 'object') return undefined;
  let cur = obj;
  for (const seg of clean.replace(/\[(\d+)\]/g, '.$1').split('.').map((s) => s.trim()).filter(Boolean)) {
    if (seg === '__proto__' || seg === 'constructor' || seg === 'prototype') return undefined;
    if (cur == null || typeof cur !== 'object') return undefined;
    cur = cur[seg];
  }
  return cur;
}

/**
 * 解析多行或 JSON 格式自定义请求头（支持 {{key}} 占位符）
 * @param {string} rawText
 * @param {string} apiKey
 */
export function parseCustomHeaders(rawText, apiKey) {
  const result = {};
  const text = String(rawText || '').trim();
  if (!text) return result;
  const replaceVars = (v) => String(v ?? '').replace(/\{\{\s*key\s*\}\}/gi, apiKey || '');
  if (text.startsWith('{')) {
    try {
      const obj = JSON.parse(text);
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
        for (const [k, v] of Object.entries(obj)) {
          const name = String(k || '').trim();
          if (name && !/[\r\n:]/.test(name)) result[name] = replaceVars(v).replace(/[\r\n]/g, '');
        }
        return result;
      }
    } catch {
      // 回退逐行解析
    }
  }
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const idx = trimmed.indexOf(':');
    if (idx <= 0) continue;
    const name = trimmed.slice(0, idx).trim();
    if (name && !/[\r\n]/.test(name)) {
      result[name] = replaceVars(trimmed.slice(idx + 1).trim()).replace(/[\r\n]/g, '');
    }
  }
  return result;
}

/**
 * 解析 SSE ReadableStream：UTF-8 流式解码、逐行拆帧、尾缓冲 flush、内存上限保护与 [DONE] 检测
 * @param {ReadableStream<Uint8Array>} body
 * @param {{ onJson?: (evt: any) => void, onDone?: () => void, onActivity?: () => void, collectRaw?: boolean, maxTotalBytes?: number, maxLineBytes?: number, maxRawTextBytes?: number }} [handlers]
 */
export async function consumeSseStream(body, handlers = {}) {
  const {
    onJson,
    onDone,
    onActivity,
    collectRaw = false,
    maxTotalBytes = MAX_RESPONSE_BYTES,
    maxLineBytes = MAX_SSE_LINE_BYTES,
    maxRawTextBytes = MAX_RAW_TEXT_BYTES,
  } = handlers;
  const reader = body.getReader();
  const decoder = new TextDecoder('utf-8');
  let buffer = '';
  let rawText = '';
  let totalBytes = 0;
  let sawDoneMarker = false;

  const appendRawText = (str) => {
    if (!collectRaw || !str) return;
    const remaining = maxRawTextBytes - rawText.length;
    if (remaining > 0) {
      rawText += str.length > remaining ? str.slice(0, remaining) : str;
    }
  };

  const processLine = (rawLine) => {
    const line = rawLine.trim();
    if (!line.startsWith('data:')) return;
    const payloadStr = line.slice(5).trim();
    if (!payloadStr) return;
    if (payloadStr === '[DONE]') {
      sawDoneMarker = true;
      if (onDone) onDone();
      return;
    }
    try {
      const evt = JSON.parse(payloadStr);
      if (onJson) onJson(evt);
    } catch {
      // 忽略非 JSON SSE 行
    }
  };

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxTotalBytes) {
          try { await reader.cancel(); } catch {}
          throw new Error(`上游流式响应体超过 ${Math.round(maxTotalBytes / (1024 * 1024))} MB 安全上限，已中止读取`);
        }
      }
      if (onActivity) onActivity();
      const chunk = decoder.decode(value, { stream: true });
      appendRawText(chunk);
      buffer += chunk;

      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() || '';
      if (Buffer.byteLength(buffer, 'utf8') > maxLineBytes) {
        try { await reader.cancel(); } catch {}
        throw new Error(`上游 SSE 单行数据超过 ${Math.round(maxLineBytes / (1024 * 1024))} MB 安全上限，已中止读取`);
      }
      for (const rawLine of lines) processLine(rawLine);
    }

    // 刷新 UTF-8 解码器残余字节与缺少末尾换行的尾行缓冲
    const tail = decoder.decode();
    if (tail) {
      appendRawText(tail);
      buffer += tail;
    }
    if (buffer.trim()) {
      for (const rawLine of buffer.split(/\r?\n/)) processLine(rawLine);
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }

  return { sawDoneMarker, rawText };
}

/**
 * 评估流式结束状态：检测上游静默断流与 max_tokens 截断
 * @param {{ isSseStream: boolean, sawDoneMarker: boolean, finishReason: string|null, hasToolCalls: boolean, reasoningChars: number, contentChars: number }} state
 */
export function evaluateStreamCompletion(state) {
  const streamDropped =
    Boolean(state.isSseStream) &&
    !state.sawDoneMarker &&
    !state.finishReason &&
    !state.hasToolCalls &&
    (state.reasoningChars > 0 || state.contentChars > 0);
  const effectiveFinishReason = state.finishReason || (streamDropped ? 'stream_dropped' : null);
  const truncated =
    streamDropped ||
    ['length', 'max_tokens', 'MAX_TOKENS'].includes(String(effectiveFinishReason || ''));
  return { streamDropped, effectiveFinishReason, truncated };
}

/**
 * 构造流式异常/取消/空闲超时时的统一 done 事件载荷
 */
export function buildStreamErrorDone(err, ctx) {
  const aborted = err?.name === 'AbortError';
  const isIdleTimeout = aborted && ctx.abortReason === 'timeout';
  const hasPartial = ctx.reasoningChars > 0 || ctx.contentChars > 0;
  const streamDropped = !aborted || isIdleTimeout ? hasPartial : false;
  const idleSec = Math.round(ctx.idleTimeoutMs / 1000);
  return {
    ok: false,
    aborted,
    latencyMs: Math.round(performance.now() - ctx.startTime),
    ttftMs: ctx.ttftMs,
    finishReason:
      ctx.finishReason || (isIdleTimeout ? 'idle_timeout' : (streamDropped ? 'stream_dropped' : null)),
    truncated: streamDropped,
    streamDropped,
    error: isIdleTimeout
      ? `上游连续 ${idleSec} 秒无响应，已自动断开`
      : (aborted ? '已手动停止生成' : (err?.message || '流式对话失败')),
    hint: isIdleTimeout
      ? '上游长时间未吐出任何新内容，可能是中转站超时或断流；可点击「带着已有思路继续生成」续写'
      : (aborted
        ? '用户取消生成'
        : (streamDropped
          ? '上游在流式输出途中意外断开连接，可点击「带着已有思路继续生成」续写'
          : '请检查 Base URL、网络或模型名称')),
  };
}
