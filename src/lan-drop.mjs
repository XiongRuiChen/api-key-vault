import http from 'node:http';
import crypto from 'node:crypto';
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';

// 常量配置
const MAX_BODY_BYTES = 8 * 1024 * 1024; // 8 MB，容纳加密后的 5 MB 附件
const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MB 单附件明文上限
const MAX_MESSAGES = 50;
const DEFAULT_TTL_SECONDS = 600;
const MIN_TTL_SECONDS = 60;
const MAX_TTL_SECONDS = 3600;
const CLEANUP_INTERVAL_MS = 15 * 1000;
const SYNC_RESULT_TTL_MS = 5 * 60 * 1000; // 双向同步结果在内存中的最长保留时长（5 分钟）
const SSE_KEEPALIVE_MS = 25 * 1000;
const RATE_LIMIT_MAX_FAILS = 10;
const RATE_LIMIT_WINDOW_MS = 60 * 1000;
const RATE_LIMIT_LOCK_MS = 60 * 1000;

// 严格白名单：局域网端口只允许提供快传页面相关静态资源，绝不暴露主保险库文件
const STATIC_WHITELIST = new Map([
  ['/', { file: 'lan-drop.html', contentType: 'text/html; charset=utf-8' }],
  ['/lan-drop.html', { file: 'lan-drop.html', contentType: 'text/html; charset=utf-8' }],
  ['/lan-drop.css', { file: 'lan-drop.css', contentType: 'text/css; charset=utf-8' }],
  ['/lan-drop.js', { file: 'lan-drop.js', contentType: 'application/javascript; charset=utf-8' }],
  ['/lan-crypto.js', { file: 'lan-crypto.js', contentType: 'application/javascript; charset=utf-8' }],
  ['/qrcode-lite.js', { file: 'qrcode-lite.js', contentType: 'application/javascript; charset=utf-8' }],
]);

const LAN_SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Content-Security-Policy': "frame-ancestors 'self' http://127.0.0.1:* http://localhost:*",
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
 * 计算 SHA-256 十六进制摘要
 */
function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input), 'utf8').digest('hex');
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
 * 计算 PIN 鉴权摘要
 */
function computePinAuthHash(sessionSalt, pin) {
  return sha256Hex(`akv-lan-pin:${sessionSalt}:${pin}`);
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
 * 读取限制大小的 JSON 请求体（最大 8 MB）
 */
function readJsonBody(req, maxBytes = MAX_BODY_BYTES) {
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
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return reject(httpError('请求体必须为 JSON 对象', 400));
        }
        resolve(parsed);
      } catch {
        reject(httpError('请求体不是合法 JSON', 400));
      }
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

/**
 * 校验加密信封结构（必须为包含 ct / iv / tag / salt 字符串字段的对象）
 */
function validateEnvelope(envelope) {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    return false;
  }
  for (const field of ['ct', 'iv', 'tag', 'salt']) {
    if (typeof envelope[field] !== 'string' || envelope[field].length === 0) {
      return false;
    }
  }
  return true;
}

/**
 * 创建内存态局域网临时快传管理器
 * @param {{ publicDir: string }} options
 */
export function createLanDropManager({ publicDir }) {
  const resolvedPublicDir = path.resolve(publicDir);

  let lanServer = null;
  let running = false;
  let port = null;
  let selectedIp = null;
  let pin = null;
  let sessionSalt = null;
  let pinAuthHash = null;
  let startedAt = null;
  let cleanupTimer = null;

  // 内存暂存消息 Map<id, { meta, envelope }>
  const messages = new Map();
  // 在线 SSE 客户端集合 Set<{ res, keepAliveTimer }>
  const sseClients = new Set();
  // 按来源 IP 统计的认证失败限流表 Map<ip, { fails: number[], blockedUntil: number }>
  const authRateLimits = new Map();
  // 待桌面端确认的双向同步提案 { id, deviceName, summary, envelope, createdAt } | null
  let pendingSync = null;
  // 桌面端主动推送的加密同步快照 { id, envelope, entryCount, createdAt, expiresAt } | null
  let desktopPush = null;
  // 已发布待移动端一次性拉取的同步结果 Map<id, { id, envelope, createdAt, expiresAt }>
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
   * 清理所有过期消息并广播 deleted 事件，同时清理过期的限流记录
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
    for (const [ipKey, entry] of authRateLimits.entries()) {
      if (entry.blockedUntil <= now) {
        entry.fails = entry.fails.filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
        if (entry.fails.length === 0) {
          authRateLimits.delete(ipKey);
        }
      }
    }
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
   * 提取客户端 IP（用于限流键）
   */
  function getClientIp(req) {
    return String(req.socket?.remoteAddress || 'unknown');
  }

  /**
   * 校验 LAN PIN 鉴权摘要（含每 IP 失败限流与 timingSafeEqual 常量时间比对）
   * @returns {boolean} 通过返回 true，失败已写响应返回 false
   */
  function verifyLanAuth(req, res, candidateRaw) {
    const clientIp = getClientIp(req);
    const now = Date.now();
    let limitEntry = authRateLimits.get(clientIp);

    if (limitEntry && limitEntry.blockedUntil > now) {
      const retryAfter = Math.max(1, Math.ceil((limitEntry.blockedUntil - now) / 1000));
      sendJson(
        res,
        429,
        { ok: false, error: 'PIN 验证失败次数过多，请稍后再试', retryAfterSeconds: retryAfter },
        { 'Retry-After': String(retryAfter) },
      );
      return false;
    }

    const candidate = typeof candidateRaw === 'string' ? candidateRaw.trim().toLowerCase() : '';
    let matched = false;
    if (pinAuthHash && candidate.length > 0) {
      const expectedBuf = Buffer.from(pinAuthHash, 'utf8');
      const actualBuf = Buffer.from(candidate, 'utf8');
      if (expectedBuf.length === actualBuf.length) {
        matched = crypto.timingSafeEqual(expectedBuf, actualBuf);
      }
    }

    if (matched) {
      if (limitEntry) {
        authRateLimits.delete(clientIp);
      }
      return true;
    }

    // 记录失败并触发 60 秒窗口内 10 次失败 -> 封禁 60 秒
    if (!limitEntry) {
      limitEntry = { fails: [], blockedUntil: 0 };
      authRateLimits.set(clientIp, limitEntry);
    }
    limitEntry.fails = limitEntry.fails.filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
    limitEntry.fails.push(now);

    if (limitEntry.fails.length >= RATE_LIMIT_MAX_FAILS) {
      limitEntry.blockedUntil = now + RATE_LIMIT_LOCK_MS;
      limitEntry.fails = [];
      sendJson(
        res,
        429,
        { ok: false, error: 'PIN 验证失败次数过多，已限制 60 秒', retryAfterSeconds: 60 },
        { 'Retry-After': '60' },
      );
      return false;
    }

    sendJson(res, 401, { ok: false, error: 'PIN 校验失败' });
    return false;
  }

  /**
   * 仅服务白名单内的静态文件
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
      urlObj = new URL(req.url || '/', 'http://localhost');
    } catch {
      return sendJson(res, 400, { ok: false, error: '非法请求路径' });
    }
    const pathname = urlObj.pathname;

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

      // 2. 公开元信息接口（绝不暴露 pin 或 pinAuthHash）
      if (pathname === '/api/lan/info' && method === 'GET') {
        purgeExpired();
        return sendJson(res, 200, {
          ok: true,
          sessionSalt,
          maxFileBytes: MAX_FILE_BYTES,
          messageCount: messages.size,
        });
      }

      // 3. SSE 实时事件流（支持 ?auth=<pinHash> 或 X-Lan-Auth 请求头）
      if (pathname === '/api/lan/events' && method === 'GET') {
        const authCandidate = urlObj.searchParams.get('auth') || req.headers['x-lan-auth'];
        if (!verifyLanAuth(req, res, authCandidate)) return;

        req.setTimeout(0);
        res.setTimeout(0);

        res.writeHead(200, {
          ...LAN_SECURITY_HEADERS,
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-store, no-transform',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no',
        });

        const client = { res, keepAliveTimer: null };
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

      // 4. 以下接口均要求携带 X-Lan-Auth 请求头
      if (pathname === '/api/lan/messages' && method === 'GET') {
        if (!verifyLanAuth(req, res, req.headers['x-lan-auth'])) return;
        const msgs = listMessageMetas();
        return sendJson(res, 200, {
          ok: true,
          messages: msgs,
          desktopPush: desktopPush
            ? { id: desktopPush.id, entryCount: desktopPush.entryCount, createdAt: desktopPush.createdAt }
            : null,
        });
      }

      if (pathname === '/api/lan/messages' && method === 'POST') {
        if (!verifyLanAuth(req, res, req.headers['x-lan-auth'])) return;

        const body = await readJsonBody(req, MAX_BODY_BYTES);
        if (!validateEnvelope(body.envelope)) {
          return sendJson(res, 400, {
            ok: false,
            error: '无效的加密信封（必须包含非空字符串字段 ct、iv、tag、salt）',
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

        const sender = String(body.sender || '').trim().slice(0, 48) || '匿名设备';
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

      // 5. 提取并按需焚毁消息密文
      const consumeMatch = pathname.match(/^\/api\/lan\/messages\/([^/]+)\/consume$/);
      if (consumeMatch && method === 'POST') {
        if (!verifyLanAuth(req, res, req.headers['x-lan-auth'])) return;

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

      // 6. 手动删除单条消息
      const deleteMatch = pathname.match(/^\/api\/lan\/messages\/([^/]+)$/);
      if (deleteMatch && method === 'DELETE') {
        if (!verifyLanAuth(req, res, req.headers['x-lan-auth'])) return;

        const id = decodeURIComponent(deleteMatch[1]);
        const existed = messages.delete(id);
        if (existed) {
          broadcastSse('deleted', { id, reason: 'deleted' });
        }
        return sendJson(res, 200, { ok: true, id, deleted: existed });
      }

      // 7. 移动端发起加密双向同步提案
      if (pathname === '/api/lan/sync/propose' && method === 'POST') {
        if (!verifyLanAuth(req, res, req.headers['x-lan-auth'])) return;

        const body = await readJsonBody(req, MAX_BODY_BYTES);
        if (!validateEnvelope(body.envelope)) {
          return sendJson(res, 400, {
            ok: false,
            error: '无效的加密信封（必须包含非空字符串字段 ct、iv、tag、salt）',
          });
        }

        const id = crypto.randomBytes(12).toString('hex');
        const deviceName = String(body.deviceName || '').trim().slice(0, 64) || '移动设备';
        const summary = body.summary && typeof body.summary === 'object'
          ? {
              entryCount: Number(body.summary.entryCount) || 0,
              groupCount: Number(body.summary.groupCount) || 0,
            }
          : null;
        const createdAt = Date.now();

        pendingSync = {
          id,
          deviceName,
          summary,
          envelope: body.envelope,
          createdAt,
        };

        broadcastSse('sync_request', { id, deviceName, summary, createdAt });
        return sendJson(res, 201, { ok: true, id, createdAt });
      }

      // 8. 移动端轮询并一次性取回合并后的加密同步结果（阅后即焚）
      const syncResultMatch = pathname.match(/^\/api\/lan\/sync\/result\/([^/]+)$/);
      if (syncResultMatch && method === 'GET') {
        if (!verifyLanAuth(req, res, req.headers['x-lan-auth'])) return;

        const id = decodeURIComponent(syncResultMatch[1]);
        purgeExpired();

        const record = syncResults.get(id);
        if (record) {
          syncResults.delete(id);
          return sendJson(res, 200, {
            ok: true,
            id: record.id,
            envelope: record.envelope,
          });
        }

        if (pendingSync && pendingSync.id === id) {
          return sendJson(res, 202, { ok: true, pending: true });
        }

        return sendJson(res, 404, { ok: false, error: '同步结果不存在、已取走或已被拒绝' });
      }

      // 9. 移动端拉取电脑端主动发起的加密同步推送（阅后即焚）
      if (pathname === '/api/lan/sync/desktop-pull' && method === 'POST') {
        if (!verifyLanAuth(req, res, req.headers['x-lan-auth'])) return;
        purgeExpired();
        if (!desktopPush) {
          return sendJson(res, 404, { ok: false, error: '暂无电脑端同步推送或已过期' });
        }
        const pulled = desktopPush;
        desktopPush = null;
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
   * 列出可用局域网 IPv4 地址
   */
  function listLanIps() {
    return scanLanIps();
  }

  /**
   * 返回当前服务状态快照
   */
  function getStatus() {
    const ips = scanLanIps();
    if (!running) {
      return {
        running: false,
        port: null,
        ip: selectedIp || ips[0]?.ip || null,
        ips,
        url: null,
        urlWithPin: null,
        pin: null,
        sessionSalt: null,
        messageCount: 0,
        startedAt: null,
        connectedClients: 0,
        pendingSync: null,
      };
    }

    purgeExpired();
    const activeIp = selectedIp || ips[0]?.ip || '127.0.0.1';
    const url = `http://${activeIp}:${port}`;
    const urlWithPin = `${url}/#pin=${encodeURIComponent(pin)}`;

    return {
      running: true,
      port,
      ip: activeIp,
      ips,
      url,
      urlWithPin,
      pin,
      sessionSalt,
      messageCount: messages.size,
      startedAt,
      connectedClients: sseClients.size,
      pendingSync: pendingSync
        ? {
            id: pendingSync.id,
            deviceName: pendingSync.deviceName,
            summary: pendingSync.summary || null,
            createdAt: pendingSync.createdAt,
          }
        : null,
    };
  }

  /**
   * 启动独立局域网快传 HTTP 服务
   */
  async function start({ ip, pin: customPin } = {}) {
    const normalizedIp = typeof ip === 'string' && ip.trim() ? ip.trim() : null;

    if (running) {
      if (normalizedIp) {
        selectedIp = normalizedIp;
      }
      return getStatus();
    }

    const trimmedPin = typeof customPin === 'string' ? customPin.trim() : '';
    const nextPin = trimmedPin.length >= 4 && trimmedPin.length <= 16 ? trimmedPin : generatePin();
    const nextSalt = generateSessionSalt();
    const nextAuthHash = computePinAuthHash(nextSalt, nextPin);

    const ips = scanLanIps();
    selectedIp = normalizedIp || ips[0]?.ip || '127.0.0.1';
    pin = nextPin;
    sessionSalt = nextSalt;
    pinAuthHash = nextAuthHash;

    const srv = http.createServer((req, res) => {
      handleLanRequest(req, res);
    });
    srv.requestTimeout = 0;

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
      srv.listen(0, '0.0.0.0');
    });

    const addr = srv.address();
    lanServer = srv;
    port = typeof addr === 'object' && addr ? addr.port : null;
    running = true;
    startedAt = Date.now();

    cleanupTimer = setInterval(() => {
      purgeExpired();
    }, CLEANUP_INTERVAL_MS);
    cleanupTimer.unref();

    return getStatus();
  }

  /**
   * 轮换 PIN 与会话盐：清空现有消息并断开所有已连接 SSE 客户端
   */
  function rotatePin() {
    if (!running) {
      throw httpError('局域网快传服务未启动', 400);
    }

    disconnectAllSseClients('pin_rotated');
    messages.clear();
    authRateLimits.clear();
    pendingSync = null;
    desktopPush = null;
    syncResults.clear();

    pin = generatePin();
    sessionSalt = generateSessionSalt();
    pinAuthHash = computePinAuthHash(sessionSalt, pin);

    return getStatus();
  }

  /**
   * 清空全部暂存消息并通知在线客户端
   */
  function clearMessages() {
    messages.clear();
    pendingSync = null;
    desktopPush = null;
    syncResults.clear();
    broadcastSse('cleared', { clearedAt: Date.now() });
    return { ok: true };
  }

  /**
   * 获取当前待处理的移动端同步提案（含加密信封）
   */
  function getPendingSync() {
    return pendingSync;
  }

  /**
   * 桌面端发布合并后的加密同步结果（内存保留 5 分钟，移动端取走即焚）
   */
  function publishSyncResult(id, envelope) {
    const syncId = String(id || '').trim();
    if (!syncId) {
      throw httpError('缺少同步任务 ID', 400);
    }
    if (!validateEnvelope(envelope)) {
      throw httpError('无效的加密信封（必须包含非空字符串字段 ct、iv、tag、salt）', 400);
    }

    if (pendingSync && pendingSync.id === syncId) {
      pendingSync = null;
    }

    const now = Date.now();
    syncResults.set(syncId, {
      id: syncId,
      envelope,
      createdAt: now,
      expiresAt: now + SYNC_RESULT_TTL_MS,
    });

    broadcastSse('sync_ready', { id: syncId });
    return { ok: true, id: syncId };
  }

  /**
   * 桌面端拒绝待处理的同步提案并通知移动端
   */
  function rejectPendingSync(id) {
    const syncId = String(id || pendingSync?.id || '').trim() || null;
    pendingSync = null;
    broadcastSse('sync_rejected', { id: syncId });
    return { ok: true };
  }

  /**
   * 桌面端主动发布加密同步推送（内存保留 5 分钟，移动端取走即焚）
   */
  function publishDesktopPush({ envelope, entryCount = 0 } = {}) {
    if (!running) {
      throw httpError('局域网密传服务未启动', 400);
    }
    if (!validateEnvelope(envelope)) {
      throw httpError('无效的加密信封（必须包含非空字符串字段 ct、iv、tag、salt）', 400);
    }
    const now = Date.now();
    desktopPush = {
      id: crypto.randomBytes(12).toString('hex'),
      envelope,
      entryCount: Number(entryCount) || 0,
      createdAt: now,
      expiresAt: now + SYNC_RESULT_TTL_MS,
    };
    broadcastSse('desktop_sync_push', {
      id: desktopPush.id,
      entryCount: desktopPush.entryCount,
      createdAt: desktopPush.createdAt,
    });
    return { ok: true, id: desktopPush.id, entryCount: desktopPush.entryCount, createdAt: desktopPush.createdAt };
  }

  /**
   * 停止服务并彻底擦除内存中的消息与密钥材料
   */
  async function stop() {
    if (cleanupTimer) {
      clearInterval(cleanupTimer);
      cleanupTimer = null;
    }

    disconnectAllSseClients('stopped');
    messages.clear();
    authRateLimits.clear();
    pendingSync = null;
    desktopPush = null;
    syncResults.clear();

    pin = null;
    sessionSalt = null;
    pinAuthHash = null;
    startedAt = null;
    port = null;
    running = false;

    const srv = lanServer;
    lanServer = null;

    if (srv) {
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

    return { ok: true };
  }

  return {
    listLanIps,
    getStatus,
    start,
    rotatePin,
    clearMessages,
    getPendingSync,
    publishSyncResult,
    publishDesktopPush,
    rejectPendingSync,
    stop,
  };
}
