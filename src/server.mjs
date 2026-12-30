import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { VaultManager } from './vault.mjs';
import { createLanDropManager } from './lan-drop.mjs';
import { buildWebManifest, handleProtectedVaultRoutes, handlePublicVaultRoutes } from './routes/vault-routes.mjs';
import { handleProbeRoutes } from './routes/probe-routes.mjs';
import { handleLanRoutes } from './routes/lan-routes.mjs';

const __filename = fileURLToPath(import.meta.url);
const ROOT_DIR = path.resolve(path.dirname(__filename), '..');
const DEFAULT_PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const DEFAULT_DATA_DIR = path.join(ROOT_DIR, 'data');

const DEFAULT_HOST = '127.0.0.1';
const DEFAULT_PORT = Number(process.env.PORT) || 3842;
const DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

const BASE_SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
};

/**
 * 动态生成符合 CSP3 语法的严格 Content-Security-Policy。
 * 注意：CSP3 禁止主机后缀通配（如 192.168.*:* 会被 Chromium/WebView2 静默丢弃），
 * 因此按本机实际 IPv4 网卡地址显式枚举精确 IP + 端口通配，仅放行本机 LAN Drop iframe。
 */
function buildMainCsp() {
  const hosts = new Set(['127.0.0.1', 'localhost']);
  try {
    const ifaces = os.networkInterfaces();
    for (const list of Object.values(ifaces)) {
      if (!Array.isArray(list)) continue;
      for (const info of list) {
        if (info && info.family === 'IPv4' && info.address && /^\d{1,3}(\.\d{1,3}){3}$/.test(info.address)) {
          hosts.add(info.address);
        }
      }
    }
  } catch {
    // 网卡枚举失败时保留回环白名单
  }
  const frameSources = ["'self'"];
  for (const host of hosts) {
    frameSources.push(`http://${host}:*`, `https://${host}:*`);
  }
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    `frame-src ${frameSources.join(' ')}`,
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; ');
}

function getSecurityHeaders() {
  return {
    ...BASE_SECURITY_HEADERS,
    'Content-Security-Policy': buildMainCsp(),
  };
}

const SECURITY_HEADERS = getSecurityHeaders();

/** 发送 JSON 响应 */
function sendJson(res, statusCode, payload, extraHeaders = null) {
  if (res.writableEnded) return;
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...(extraHeaders || {}),
  });
  res.end(JSON.stringify(payload));
}

/** 静态资源服务（防目录穿越） */
function serveStatic(publicDir, reqPath, res) {
  const resolved = path.resolve(publicDir, `.${reqPath === '/' ? '/index.html' : reqPath}`);
  const rel = path.relative(publicDir, resolved);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    res.writeHead(403, SECURITY_HEADERS);
    return res.end('Forbidden');
  }
  if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    res.writeHead(404, SECURITY_HEADERS);
    return res.end('Not Found');
  }
  const contentType = MIME_TYPES[path.extname(resolved).toLowerCase()] || 'application/octet-stream';
  const headers = contentType.startsWith('text/html') ? getSecurityHeaders() : SECURITY_HEADERS;
  res.writeHead(200, { ...headers, 'Content-Type': contentType, 'Cache-Control': 'no-cache' });
  fs.createReadStream(resolved).pipe(res);
}

/** 本地访问防护：校验 Host 防 DNS 重绑定、校验 Origin 防跨站、写接口要求自定义头 */
function checkLocalAccess(req, activePort, pathname, method) {
  const allowedHosts = new Set([`127.0.0.1:${activePort}`, `localhost:${activePort}`]);
  if (!allowedHosts.has(String(req.headers.host || '').toLowerCase())) return '非法 Host';
  const origin = req.headers.origin;
  if (origin === 'null') return '拒绝跨站请求';
  if (origin && !new Set([...allowedHosts].map((h) => `http://${h}`)).has(String(origin).toLowerCase())) {
    return '拒绝跨站请求';
  }
  if (pathname.startsWith('/api/') && method !== 'GET' && method !== 'HEAD' && req.headers['x-vault-client'] !== '1') {
    return '缺少客户端标识';
  }
  return null;
}

/** 读取 JSON 请求体，超出大小限制时以 413 拒绝并释放缓冲 */
function readJsonBodyWithLimit(req, limitBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > limitBytes) {
        settled = true;
        chunks.length = 0;
        req.pause();
        const err = new Error('请求体过大');
        err.statusCode = 413;
        return reject(err);
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        const err = new Error('请求体不是合法 JSON');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', (err) => {
      if (!settled) { settled = true; reject(err); }
    });
  });
}

/**
 * 创建隔离的 API Key Vault HTTP 应用实例（供 CLI 与自动化测试复用）
 * @param {object} [options]
 */
export function createAppServer(options = {}) {
  const dataDir = options.dataDir || DEFAULT_DATA_DIR;
  const publicDir = options.publicDir || DEFAULT_PUBLIC_DIR;
  const host = options.host || DEFAULT_HOST;
  const port = options.port !== undefined ? options.port : DEFAULT_PORT;
  const maxBodyBytes = Number.isFinite(options.maxBodyBytes) && options.maxBodyBytes > 0
    ? options.maxBodyBytes
    : DEFAULT_MAX_BODY_BYTES;
  const idleCheckIntervalMs = Number.isFinite(options.idleCheckIntervalMs) && options.idleCheckIntervalMs > 0
    ? options.idleCheckIntervalMs
    : 30 * 1000;

  const vault = options.vault || new VaultManager(dataDir);
  const lanDrop = options.lanDrop || createLanDropManager({ publicDir });
  let currentUiTheme = 'obsidian';
  // 服务端绑定的沙箱根目录（与当前解锁会话强绑定，上锁或会话失效后自动清空）
  let authorizedSandboxRoot = '';
  let authorizedSandboxSession = null;

  function getAuthorizedSandboxRoot() {
    if (!vault.isUnlocked() || !authorizedSandboxRoot || authorizedSandboxSession !== vault.sessionToken) {
      authorizedSandboxRoot = '';
      authorizedSandboxSession = null;
      return '';
    }
    return authorizedSandboxRoot;
  }

  function setAuthorizedSandboxRoot(dir) {
    authorizedSandboxRoot = dir || '';
    authorizedSandboxSession = authorizedSandboxRoot && vault.isUnlocked() ? vault.sessionToken : null;
  }

  function clearAuthorizedSandboxRoot() {
    authorizedSandboxRoot = '';
    authorizedSandboxSession = null;
  }

  const readJsonBody = (req, limitBytes = maxBodyBytes) => readJsonBodyWithLimit(req, limitBytes);

  function requireAuth(req, res) {
    if (!vault.verifyToken(req.headers['x-vault-token'])) {
      sendJson(res, 401, { ok: false, error: '保险库未解锁或会话已失效，请重新输入主密码' });
      return false;
    }
    vault.touch();
    return true;
  }

  const server = http.createServer(async (req, res) => {
    const addr = server.address();
    const activePort = typeof addr === 'object' && addr ? addr.port : port;
    const method = req.method || 'GET';

    try {
      let urlObj;
      try {
        urlObj = new URL(req.url || '/', `http://${host}:${activePort}`);
      } catch {
        return sendJson(res, 400, { ok: false, error: '非法请求路径' });
      }
      const pathname = urlObj.pathname;

      const denied = checkLocalAccess(req, activePort, pathname, method);
      if (denied) return sendJson(res, 403, { ok: false, error: denied });
      if (pathname === '/manifest.json' && method === 'GET') {
        return sendJson(res, 200, buildWebManifest(currentUiTheme));
      }
      if (!pathname.startsWith('/api/')) {
        if (method !== 'GET' && method !== 'HEAD') {
          res.writeHead(405, SECURITY_HEADERS);
          return res.end('Method Not Allowed');
        }
        return serveStatic(publicDir, pathname, res);
      }

      const ctx = {
        req, res, urlObj, pathname, method, vault, lanDrop,
        sendJson, readJsonBody, requireAuth,
        securityHeaders: SECURITY_HEADERS,
        setUiTheme: (theme) => { currentUiTheme = theme; },
        getAuthorizedSandboxRoot,
        setAuthorizedSandboxRoot,
        clearAuthorizedSandboxRoot,
      };

      if (await handlePublicVaultRoutes(ctx)) return;
      if (!requireAuth(req, res)) return;
      if (await handleProtectedVaultRoutes(ctx)) return;
      if (await handleProbeRoutes(ctx)) return;
      if (await handleLanRoutes(ctx)) return;
      sendJson(res, 404, { ok: false, error: '接口不存在' });
    } catch (err) {
      const status = err?.statusCode || 400;
      const payload = { ok: false, error: err?.message || '服务器处理失败' };
      const extraHeaders = {};
      if (err?.retryAfter !== undefined) {
        payload.retryAfter = err.retryAfter;
        extraHeaders['Retry-After'] = String(err.retryAfter);
      }
      if (status === 413) {
        extraHeaders.Connection = 'close';
        sendJson(res, status, payload, extraHeaders);
        // 413 响应发送完毕后立即销毁请求流，防止超大上传继续占用连接
        res.once('finish', () => {
          try { req.destroy(); } catch {}
        });
        return;
      }
      sendJson(res, status, payload, extraHeaders);
    }
  });

  // 禁用全局 5 分钟请求硬超时，避免长思考 SSE 流被 Node 默认 requestTimeout 切断
  server.requestTimeout = 0;

  // 定时检查闲置超时，到期即清空内存密钥与沙箱授权
  const idleTimer = setInterval(() => {
    if (vault.checkIdle()) {
      clearAuthorizedSandboxRoot();
      lanDrop.stop().catch(() => {});
      console.log('闲置超时，保险库已自动上锁');
    }
  }, idleCheckIntervalMs);
  idleTimer.unref();

  const getPort = () => {
    const addr = server.address();
    return typeof addr === 'object' && addr ? addr.port : port;
  };

  function start(listenPort = port, listenHost = host) {
    return new Promise((resolve, reject) => {
      const onError = (err) => { server.off('listening', onListen); reject(err); };
      const onListen = () => {
        server.off('error', onError);
        const actualPort = getPort();
        resolve({ port: actualPort, url: `http://${listenHost}:${actualPort}` });
      };
      server.once('error', onError);
      server.once('listening', onListen);
      server.listen(listenPort, listenHost);
    });
  }

  async function close() {
    clearInterval(idleTimer);
    clearAuthorizedSandboxRoot();
    try { vault.lock(); } catch {}
    await lanDrop.stop().catch(() => {});
    if (server.listening) await new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, vault, lanDrop, start, close, getPort, dataDir };
}

/**
 * 监听指定端口并在遭遇 EADDRINUSE / EACCES（常见于 Windows Hyper-V / WinNAT 保留端口段）时自动回退至空闲端口
 * @param {import('node:http').Server} server
 * @param {{ host?: string, port?: number, allowAutoPort?: boolean, explicitPort?: boolean, onFallback?: (info: { code: string, port: number, reason: string }) => void }} [options]
 * @returns {Promise<{ port: number, host: string, fellBack: boolean, fallbackReason: string | null }>}
 */
export function listenWithPortFallback(server, options = {}) {
  const listenHost = options.host || DEFAULT_HOST;
  const listenPort = options.port !== undefined ? options.port : DEFAULT_PORT;
  const allowAutoPort = Boolean(options.allowAutoPort);
  const explicitPort = Boolean(options.explicitPort);
  const onFallback = typeof options.onFallback === 'function' ? options.onFallback : null;

  return new Promise((resolve, reject) => {
    let fallbackTried = false;
    let fallbackReason = null;

    const cleanup = () => {
      server.off('error', onError);
      server.off('listening', onListening);
    };

    const onListening = () => {
      cleanup();
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : listenPort;
      resolve({
        port: actualPort,
        host: listenHost,
        fellBack: fallbackTried,
        fallbackReason,
      });
    };

    const onError = (err) => {
      const code = err?.code;
      const isPortBlocked = code === 'EADDRINUSE' || code === 'EACCES';
      const canFallback = allowAutoPort || (!explicitPort && code === 'EACCES');
      if (isPortBlocked && canFallback && !fallbackTried) {
        fallbackTried = true;
        fallbackReason = code === 'EACCES'
          ? '被系统保留或无权限绑定（常见于 Windows Hyper-V / WinNAT 动态端口保留）'
          : '已被占用';
        if (onFallback) onFallback({ code, port: listenPort, reason: fallbackReason });
        server.listen(0, listenHost);
        return;
      }
      cleanup();
      reject(err);
    };

    server.on('error', onError);
    server.once('listening', onListening);
    server.listen(listenPort, listenHost);
  });
}

function isMainModule() {
  if (!process.argv[1]) return false;
  const entryPath = path.resolve(process.argv[1]);
  const selfPath = path.resolve(__filename);
  return process.platform === 'win32'
    ? entryPath.toLowerCase() === selfPath.toLowerCase()
    : entryPath === selfPath;
}

if (isMainModule()) {
  const app = createAppServer({
    dataDir: DEFAULT_DATA_DIR, publicDir: DEFAULT_PUBLIC_DIR, host: DEFAULT_HOST, port: DEFAULT_PORT,
  });
  listenWithPortFallback(app.server, {
    host: DEFAULT_HOST,
    port: DEFAULT_PORT,
    allowAutoPort: process.env.VAULT_AUTO_PORT === '1',
    explicitPort: Boolean(process.env.PORT),
    onFallback: ({ port: blockedPort, reason }) => {
      console.warn(`端口 ${blockedPort} ${reason}，正在自动分配空闲端口...`);
    },
  }).then(({ port: actualPort }) => {
    const url = `http://${DEFAULT_HOST}:${actualPort}`;
    console.log(`API Key Vault 已启动: ${url}`);
    console.log(`加密数据目录: ${app.dataDir}`);
    console.log(`VAULT_READY_URL=${url}`);
  }).catch((err) => {
    console.error('服务启动失败:', err);
    process.exit(1);
  });

  // 桌面启动器父进程存活看门狗：当父进程关闭或崩溃导致 stdin 管道断开时，自动上锁并退出
  if (process.env.VAULT_WATCH_STDIN === '1') {
    process.stdin.resume();
    const shutdownFromParent = () => {
      app.close().finally(() => process.exit(0));
      setTimeout(() => process.exit(0), 500).unref();
    };
    process.stdin.on('end', shutdownFromParent);
    process.stdin.on('close', shutdownFromParent);
  }
}
