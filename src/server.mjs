import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { MIN_PASSWORD_LENGTH, VaultManager, normalizeBalanceConfig } from './vault.mjs';
import { executeChatProbe, queryBalance, queryCustomBalance, streamChatStudio, testConnectivityAndModels } from './probe.mjs';
import { executeSandboxFs } from './sandbox-fs.mjs';
import { createLanDropManager } from './lan-drop.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const DATA_DIR = path.join(ROOT_DIR, 'data');

const HOST = '127.0.0.1';
const PORT = Number(process.env.PORT) || 3842;

const vault = new VaultManager(DATA_DIR);
const lanDrop = createLanDropManager({ publicDir: PUBLIC_DIR });

const THEME_META = {
  obsidian: { themeColor: '#140e0c', bgColor: '#140e0c' },
  porcelain: { themeColor: '#f5f1ea', bgColor: '#f5f1ea' },
  gpt: { themeColor: '#141414', bgColor: '#141414' },
  aurora: { themeColor: '#071318', bgColor: '#071318' },
};
let currentUiTheme = 'obsidian';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
};

/**
 * 发送 JSON 响应
 */
function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

/**
 * 读取 JSON 请求体（最大 10MB）
 */
function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 10 * 1024 * 1024) {
        reject(new Error('请求体过大'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('请求体不是合法 JSON'));
      }
    });
    req.on('error', reject);
  });
}

/**
 * 校验请求是否已解锁且 Token 有效
 */
function requireAuth(req, res) {
  const token = req.headers['x-vault-token'];
  if (!vault.verifyToken(token)) {
    sendJson(res, 401, { ok: false, error: '保险库未解锁或会话已失效，请重新输入主密码' });
    return false;
  }
  vault.touch();
  return true;
}

/**
 * 根据可选 keyId 解析目标 Key，并构造用于探测的条目快照
 */
function resolveTargetKey(entry, keyId) {
  const targetKeyObj = (keyId && entry.keys?.find((k) => k.id === keyId)) || entry.keys?.[0] || null;
  const probeEntry = {
    ...entry,
    apiKey: targetKeyObj ? targetKeyObj.key : entry.apiKey,
  };
  return { targetKeyObj, probeEntry };
}

/**
 * 当前实际监听端口（自动回退端口时与 PORT 不同）
 */
function currentPort() {
  const addr = server.address();
  return typeof addr === 'object' && addr ? addr.port : PORT;
}

/**
 * 本地访问防护：
 * 1. 校验 Host，防止 DNS 重绑定让外部网页读取接口
 * 2. 校验 Origin，拒绝跨站请求
 * 3. 写操作必须携带自定义请求头，强制浏览器跨站时触发预检（本服务不响应 CORS，预检必然失败）
 * @returns {string|null} 拒绝原因，null 表示放行
 */
function checkLocalAccess(req, pathname, method) {
  const port = currentPort();
  const allowedHosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`]);
  const host = String(req.headers.host || '').toLowerCase();
  if (!allowedHosts.has(host)) {
    return '非法 Host';
  }

  const origin = req.headers.origin;
  if (origin && origin !== 'null') {
    const allowedOrigins = new Set([...allowedHosts].map((h) => `http://${h}`));
    if (!allowedOrigins.has(String(origin).toLowerCase())) {
      return '拒绝跨站请求';
    }
  } else if (origin === 'null') {
    return '拒绝跨站请求';
  }

  if (pathname.startsWith('/api/') && method !== 'GET' && method !== 'HEAD') {
    if (req.headers['x-vault-client'] !== '1') {
      return '缺少客户端标识';
    }
  }
  return null;
}

/**
 * 静态资源服务
 */
function serveStatic(reqPath, res) {
  const safePath = reqPath === '/' ? '/index.html' : reqPath;
  const resolved = path.resolve(PUBLIC_DIR, `.${safePath}`);
  const rel = path.relative(PUBLIC_DIR, resolved);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    res.writeHead(403, SECURITY_HEADERS);
    res.end('Forbidden');
    return;
  }

  if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    res.writeHead(404, SECURITY_HEADERS);
    res.end('Not Found');
    return;
  }

  const ext = path.extname(resolved).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': contentType, 'Cache-Control': 'no-cache' });
  fs.createReadStream(resolved).pipe(res);
}

/**
 * HTTP 主路由
 */
const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url || '/', `http://${HOST}:${PORT}`);
  const pathname = urlObj.pathname;
  const method = req.method || 'GET';

  try {
    const denied = checkLocalAccess(req, pathname, method);
    if (denied) {
      return sendJson(res, 403, { ok: false, error: denied });
    }

    // 动态 Web App Manifest，让 Edge --app 模式标题栏正确读取主题色
    if (pathname === '/manifest.json' && method === 'GET') {
      const t = THEME_META[currentUiTheme] || THEME_META.obsidian;
      return sendJson(res, 200, {
        name: 'API Key Vault',
        short_name: 'Key Vault',
        start_url: '/',
        display: 'standalone',
        theme_color: t.themeColor,
        background_color: t.bgColor,
        icons: [
          { src: '/favicon.svg', sizes: 'any', type: 'image/svg+xml' },
          { src: '/favicon.ico', sizes: '256x256', type: 'image/x-icon' },
        ],
      });
    }

    // 静态资源
    if (!pathname.startsWith('/api/')) {
      if (method !== 'GET' && method !== 'HEAD') {
        res.writeHead(405, SECURITY_HEADERS);
        res.end('Method Not Allowed');
        return;
      }
      serveStatic(pathname, res);
      return;
    }

    // 1. 保险库状态与认证接口
    if (pathname === '/api/status' && method === 'GET') {
      const token = req.headers['x-vault-token'];
      return sendJson(res, 200, {
        ok: true,
        app: 'api-key-vault',
        initialized: vault.isInitialized(),
        unlocked: vault.verifyToken(token),
        idleMinutes: vault.idleMinutes,
        minPasswordLength: MIN_PASSWORD_LENGTH,
      });
    }

    if (pathname === '/api/setup' && method === 'POST') {
      const body = await readJsonBody(req);
      const token = vault.setup(body.password);
      return sendJson(res, 200, { ok: true, token });
    }

    if (pathname === '/api/unlock' && method === 'POST') {
      const body = await readJsonBody(req);
      const token = vault.unlock(body.password);
      return sendJson(res, 200, { ok: true, token });
    }

    if (pathname === '/api/lock' && method === 'POST') {
      vault.lock();
      lanDrop.stop().catch(() => {});
      return sendJson(res, 200, { ok: true });
    }

    // 通知桌面启动器同步原生标题栏主题色
    if (pathname === '/api/ui/theme' && method === 'POST') {
      const body = await readJsonBody(req);
      const allowed = new Set(['obsidian', 'porcelain', 'gpt', 'aurora']);
      const theme = allowed.has(body.theme) ? body.theme : 'obsidian';
      currentUiTheme = theme;
      console.log(`VAULT_THEME=${theme}`);
      return sendJson(res, 200, { ok: true, theme });
    }

    if (pathname === '/api/password' && method === 'POST') {
      if (!requireAuth(req, res)) return;
      const body = await readJsonBody(req);
      vault.changePassword(body.currentPassword, body.newPassword);
      return sendJson(res, 200, { ok: true });
    }

    // 以下接口均需认证
    if (!requireAuth(req, res)) return;

    // 前端有交互时续期会话（requireAuth 已刷新活动时间）
    if (pathname === '/api/session/touch' && method === 'POST') {
      return sendJson(res, 200, { ok: true });
    }

    // 2. 分组管理 & 条目 CRUD
    if (pathname === '/api/groups' && method === 'GET') {
      return sendJson(res, 200, { ok: true, groups: vault.listGroups() });
    }

    if (pathname === '/api/groups' && method === 'POST') {
      const body = await readJsonBody(req);
      return sendJson(res, 200, { ok: true, groups: vault.addGroup(body.name) });
    }

    const groupNameMatch = pathname.match(/^\/api\/groups\/([^/]+)$/);
    if (groupNameMatch) {
      const name = decodeURIComponent(groupNameMatch[1]);
      if (method === 'PUT') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, { ok: true, ...vault.renameGroup(name, body.name) });
      }
      if (method === 'DELETE') {
        return sendJson(res, 200, { ok: true, ...vault.deleteGroup(name) });
      }
    }

    if (pathname === '/api/entries' && method === 'GET') {
      return sendJson(res, 200, { ok: true, entries: vault.listEntries(), groups: vault.listGroups() });
    }

    if (pathname === '/api/entries' && method === 'POST') {
      const body = await readJsonBody(req);
      const entry = vault.createEntry(body);
      return sendJson(res, 201, { ok: true, entry });
    }

    if (pathname === '/api/entries/merge-preview' && method === 'POST') {
      return sendJson(res, 200, { ok: true, ...vault.previewMergeBySite() });
    }

    if (pathname === '/api/entries/merge-by-site' && method === 'POST') {
      return sendJson(res, 200, { ok: true, ...vault.mergeBySite() });
    }

    const entryIdMatch = pathname.match(/^\/api\/entries\/([^/]+)$/);
    if (entryIdMatch) {
      const id = decodeURIComponent(entryIdMatch[1]);
      if (method === 'PUT' || method === 'PATCH') {
        const body = await readJsonBody(req);
        const entry = vault.updateEntry(id, body);
        return sendJson(res, 200, { ok: true, entry });
      }
      if (method === 'DELETE') {
        const removed = vault.deleteEntry(id);
        return sendJson(res, 200, { ok: true, removed });
      }
    }

    const addKeyMatch = pathname.match(/^\/api\/entries\/([^/]+)\/keys$/);
    if (addKeyMatch && method === 'POST') {
      const id = decodeURIComponent(addKeyMatch[1]);
      const body = await readJsonBody(req);
      const entry = vault.addKeyToEntry(id, {
        label: body.label,
        key: body.key,
        note: body.note,
      });
      return sendJson(res, 200, { ok: true, entry });
    }

    // 3. 连通性测试 & 模型列表拉取
    const testMatch = pathname.match(/^\/api\/entries\/([^/]+)\/test$/);
    if (testMatch && method === 'POST') {
      const id = decodeURIComponent(testMatch[1]);
      const entry = vault.getEntry(id);
      if (!entry) return sendJson(res, 404, { ok: false, error: '未找到对应记录' });

      const body = await readJsonBody(req);
      const { probeEntry } = resolveTargetKey(entry, body.keyId);
      const result = await testConnectivityAndModels(probeEntry);
      const patch = { lastTest: result.lastTest };
      if (Array.isArray(result.models)) {
        patch.models = result.models;
      }
      const updated = vault.updateEntry(id, patch);
      return sendJson(res, 200, { ok: true, entry: updated, result });
    }

    // 4. 真实对话探针（测 TTFT 与回复）
    const pingMatch = pathname.match(/^\/api\/entries\/([^/]+)\/ping$/);
    if (pingMatch && method === 'POST') {
      const id = decodeURIComponent(pingMatch[1]);
      const entry = vault.getEntry(id);
      if (!entry) return sendJson(res, 404, { ok: false, error: '未找到对应记录' });

      const body = await readJsonBody(req);
      const { probeEntry } = resolveTargetKey(entry, body.keyId);
      const pingResult = await executeChatProbe(probeEntry, {
        model: body.model,
        prompt: body.prompt,
        stream: body.stream,
        maxTokens: body.maxTokens,
        protocol: body.protocol,
      });

      const updated = vault.updateEntry(id, { lastPing: pingResult });
      return sendJson(res, 200, { ok: true, entry: updated, result: pingResult });
    }

    // 4b. 独立探针工作台：多轮流式 SSE 对话
    const chatStreamMatch = pathname.match(/^\/api\/entries\/([^/]+)\/chat-stream$/);
    if (chatStreamMatch && method === 'POST') {
      const id = decodeURIComponent(chatStreamMatch[1]);
      const entry = vault.getEntry(id);
      if (!entry) return sendJson(res, 404, { ok: false, error: '未找到对应记录' });

      const body = await readJsonBody(req);
      const { probeEntry } = resolveTargetKey(entry, body.keyId);

      // 长思考流式对话禁用 Node 默认请求超时，并定期发送 SSE 注释心跳保活
      req.setTimeout(0);
      res.setTimeout(0);

      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });
      if (typeof res.flushHeaders === 'function') res.flushHeaders();

      const abortController = new AbortController();
      // 注意：POST 请求体读完后 req 会立即触发 close，必须监听 res.close 且判断 !res.writableEnded 才是真正的客户端断开
      res.on('close', () => {
        if (!res.writableEnded) abortController.abort();
      });

      const keepAliveTimer = setInterval(() => {
        vault.touch();
        if (!res.writableEnded) {
          res.write(': keepalive\n\n');
        }
      }, 20000);

      const emit = (event, data) => {
        if (res.writableEnded) return;
        res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
      };

      try {
        await streamChatStudio(probeEntry, body, emit, abortController.signal);
      } finally {
        clearInterval(keepAliveTimer);
        if (!res.writableEnded) res.end();
      }
      return;
    }

    // 4c. 独立探针工作台：受控本地沙箱目录文件操作（严格限制在用户指定目录内）
    if (pathname === '/api/sandbox/fs' && method === 'POST') {
      const body = await readJsonBody(req);
      const result = executeSandboxFs(body);
      return sendJson(res, 200, result);
    }

    // 5. 余额 / 额度查询（支持站点自定义余额接口与实时预览）
    if (pathname === '/api/balance/preview' && method === 'POST') {
      const body = await readJsonBody(req);
      const balanceConfig = normalizeBalanceConfig(body.balanceConfig);
      if (!balanceConfig) {
        return sendJson(res, 400, { ok: false, error: '请填写有效的自定义余额接口地址（/相对路径 或 http(s)://）' });
      }
      const result = await queryCustomBalance(
        {
          baseUrl: String(body.baseUrl || '').trim(),
          apiKey: String(body.apiKey || '').trim(),
          balanceConfig,
        },
        { includeRaw: true },
      );
      return sendJson(res, 200, { ok: true, result });
    }

    const balanceMatch = pathname.match(/^\/api\/entries\/([^/]+)\/balance$/);
    if (balanceMatch && method === 'POST') {
      const id = decodeURIComponent(balanceMatch[1]);
      const entry = vault.getEntry(id);
      if (!entry) return sendJson(res, 404, { ok: false, error: '未找到对应记录' });

      const body = await readJsonBody(req);
      const { targetKeyObj, probeEntry } = resolveTargetKey(entry, body.keyId);
      const balance = await queryBalance(probeEntry);

      const patch = {};
      if (Array.isArray(entry.keys) && targetKeyObj) {
        patch.keys = entry.keys.map((k) =>
          k.id === targetKeyObj.id ? { ...k, lastBalance: balance } : k,
        );
      }
      const isPrimaryKey = !targetKeyObj || !body.keyId || entry.keys?.[0]?.id === targetKeyObj.id;
      if (isPrimaryKey || balance.scope === 'wallet') {
        patch.lastBalance = balance;
      }
      if (balance.ok && balance.expiresAt && !entry.expiresAt) {
        patch.expiresAt = balance.expiresAt;
      }
      const updated = vault.updateEntry(id, patch, { touch: false });
      return sendJson(res, 200, { ok: true, entry: updated, balance });
    }

    // 6. 备份导入导出（GET 仅允许加密备份；明文备份必须走 POST 并通过主密码校验）
    if (pathname === '/api/backup/export' && method === 'GET') {
      const requestedMode = urlObj.searchParams.get('mode');
      if (requestedMode === 'plain') {
        return sendJson(res, 400, { ok: false, error: '导出明文备份必须通过 POST /api/backup/export 并验证主密码' });
      }
      const data = vault.exportBackup('encrypted');
      return sendJson(res, 200, { ok: true, mode: 'encrypted', data });
    }

    if (pathname === '/api/backup/export' && method === 'POST') {
      const body = await readJsonBody(req);
      const mode = body.mode === 'plain' ? 'plain' : 'encrypted';
      const data = vault.exportBackup(mode, body.password);
      return sendJson(res, 200, { ok: true, mode, data });
    }

    if (pathname === '/api/backup/import' && method === 'POST') {
      const body = await readJsonBody(req);
      const summary = vault.importBackup(body.data, {
        mode: body.mode,
        backupPassword: body.backupPassword,
      });
      return sendJson(res, 200, { ok: true, summary, entries: vault.listEntries(), groups: vault.listGroups() });
    }

    // 7. 局域网快传（Ephemeral LAN Drop）控制接口
    if (pathname === '/api/lan-drop/status' && method === 'GET') {
      return sendJson(res, 200, { ok: true, ...lanDrop.getStatus() });
    }

    if (pathname === '/api/lan-drop/start' && method === 'POST') {
      const body = await readJsonBody(req);
      const targetIp = body.ip || body.bindIp;
      const status = await lanDrop.start({
        ...body,
        ...(targetIp ? { ip: targetIp, bindIp: targetIp } : {}),
      });
      return sendJson(res, 200, { ok: true, ...status });
    }

    if (pathname === '/api/lan-drop/rebind' && method === 'POST') {
      const body = await readJsonBody(req);
      const targetIp = body.ip || body.bindIp;
      if (!targetIp) {
        return sendJson(res, 400, { ok: false, error: '请提供要切换绑定的局域网 IP 地址' });
      }
      if (typeof lanDrop.rebind !== 'function') {
        return sendJson(res, 501, { ok: false, error: '当前局域网服务不支持动态切换网卡' });
      }
      await lanDrop.rebind(targetIp);
      return sendJson(res, 200, { ok: true, ...lanDrop.getStatus() });
    }

    if (pathname === '/api/lan-drop/devices' && method === 'GET') {
      return sendJson(res, 200, {
        ok: true,
        devices: typeof lanDrop.listDevices === 'function' ? lanDrop.listDevices() : [],
      });
    }

    if (pathname === '/api/lan-drop/devices/revoke' && method === 'POST') {
      const body = await readJsonBody(req);
      const sessionId = String(body.sessionId || '').trim();
      if (!sessionId) {
        return sendJson(res, 400, { ok: false, error: '缺少设备会话 ID' });
      }
      if (typeof lanDrop.revokeDevice !== 'function') {
        return sendJson(res, 501, { ok: false, error: '当前局域网服务不支持撤销设备会话' });
      }
      const revoked = Boolean(lanDrop.revokeDevice(sessionId));
      const devices = typeof lanDrop.listDevices === 'function' ? lanDrop.listDevices() : [];
      return sendJson(res, 200, { ok: true, revoked, devices });
    }

    if (pathname === '/api/lan-drop/stop' && method === 'POST') {
      await lanDrop.stop();
      return sendJson(res, 200, { ok: true, ...lanDrop.getStatus() });
    }

    if (pathname === '/api/lan-drop/rotate-pin' && method === 'POST') {
      const status = lanDrop.rotatePin();
      return sendJson(res, 200, { ok: true, ...status });
    }

    if (pathname === '/api/lan-drop/clear' && method === 'POST') {
      lanDrop.clearMessages();
      return sendJson(res, 200, { ok: true, ...lanDrop.getStatus() });
    }

    // 7b. 局域网端到端加密双向同步控制接口
    if (pathname === '/api/lan-drop/sync/pending' && method === 'GET') {
      return sendJson(res, 200, { ok: true, pendingSync: lanDrop.getPendingSync() });
    }

    if (pathname === '/api/lan-drop/sync/apply' && method === 'POST') {
      const body = await readJsonBody(req);
      if (!body.password) {
        return sendJson(res, 400, { ok: false, error: '手机同步写入电脑端保险库必须验证电脑端主密码' });
      }
      vault.verifyMasterPassword(String(body.password));
      const pending = lanDrop.getPendingSync();
      const source = pending?.deviceName || body.deviceName || 'LAN 手机端';
      const result = vault.mergeRemoteSnapshot(body.entries, body.groups, body.deletedIds, { source });
      return sendJson(res, 200, {
        ok: true,
        ...result,
        snapshotId: result.snapshotId,
        entriesList: vault.listEntries(),
        groups: vault.listGroups(),
        history: vault.listSyncHistory(),
      });
    }

    if (pathname === '/api/lan-drop/sync/history' && method === 'GET') {
      return sendJson(res, 200, { ok: true, history: vault.listSyncHistory() });
    }

    if (pathname === '/api/lan-drop/sync/rollback' && method === 'POST') {
      const body = await readJsonBody(req);
      if (!body.password) {
        return sendJson(res, 400, { ok: false, error: '回滚同步快照必须验证电脑端主密码' });
      }
      vault.verifyMasterPassword(String(body.password));
      const result = vault.rollbackSyncSnapshot(body.snapshotId);
      return sendJson(res, 200, {
        ok: true,
        ...result,
        entries: vault.listEntries(),
        groups: vault.listGroups(),
        history: vault.listSyncHistory(),
      });
    }

    if (pathname === '/api/lan-drop/sync/publish' && method === 'POST') {
      const body = await readJsonBody(req);
      const published = lanDrop.publishSyncResult(body.id, body.envelope);
      return sendJson(res, 200, { ok: true, id: published.id });
    }

    if (pathname === '/api/lan-drop/sync/push' && method === 'POST') {
      const body = await readJsonBody(req);
      const pushed = lanDrop.publishDesktopPush({
        envelope: body.envelope,
        entryCount: body.entryCount,
      });
      return sendJson(res, 200, pushed);
    }

    if (pathname === '/api/lan-drop/sync/reject' && method === 'POST') {
      const body = await readJsonBody(req);
      lanDrop.rejectPendingSync(body.id);
      return sendJson(res, 200, { ok: true });
    }

    sendJson(res, 404, { ok: false, error: '接口不存在' });
  } catch (err) {
    sendJson(res, err?.statusCode || 400, { ok: false, error: err?.message || '服务器处理失败' });
  }
});

// 禁用全局 5 分钟请求硬超时，避免长思考 SSE 流被 Node 默认 requestTimeout 切断（由流式空闲超时控制）
server.requestTimeout = 0;

// 定时检查闲置超时，到期即清空内存密钥
setInterval(() => {
  if (vault.checkIdle()) {
    lanDrop.stop().catch(() => {});
    console.log('闲置超时，保险库已自动上锁');
  }
}, 30 * 1000).unref();

function onListening() {
  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : PORT;
  const url = `http://${HOST}:${actualPort}`;
  console.log(`API Key Vault 已启动: ${url}`);
  console.log(`加密数据目录: ${DATA_DIR}`);
  console.log(`VAULT_READY_URL=${url}`);
}

server.on('error', (err) => {
  if (err && err.code === 'EADDRINUSE' && process.env.VAULT_AUTO_PORT === '1') {
    console.warn(`端口 ${PORT} 已被占用，正在自动分配空闲端口...`);
    server.listen(0, HOST, onListening);
    return;
  }
  console.error('服务启动失败:', err);
  process.exit(1);
});

server.listen(PORT, HOST, onListening);

// 桌面启动器父进程存活看门狗：当父进程关闭或崩溃导致 stdin 管道断开时，自动上锁并退出
if (process.env.VAULT_WATCH_STDIN === '1') {
  process.stdin.resume();
  const shutdownFromParent = () => {
    try {
      vault.lock();
    } catch {}
    lanDrop.stop().catch(() => {});
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 500).unref();
  };
  process.stdin.on('end', shutdownFromParent);
  process.stdin.on('close', shutdownFromParent);
}
