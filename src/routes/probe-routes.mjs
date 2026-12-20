import { normalizeBalanceConfig } from '../vault.mjs';
import {
  executeChatProbe,
  queryBalance,
  queryCustomBalance,
  streamChatStudio,
  testConnectivityAndModels,
} from '../probe.mjs';
import { executeSandboxFs } from '../sandbox-fs.mjs';

/**
 * 根据可选 keyId 解析目标 Key，并构造用于探测的条目快照
 * @param {object} entry
 * @param {string} [keyId]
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
 * 处理模型探测、对话流式工作台、余额查询与本地沙箱文件操作路由
 * @param {object} ctx 请求上下文
 * @returns {Promise<boolean>} 是否已匹配并处理
 */
export async function handleProbeRoutes(ctx) {
  const { req, res, pathname, method, vault, sendJson, readJsonBody, securityHeaders } = ctx;

  // 连通性测试 & 模型列表拉取
  const testMatch = pathname.match(/^\/api\/entries\/([^/]+)\/test$/);
  if (testMatch && method === 'POST') {
    const id = decodeURIComponent(testMatch[1]);
    const entry = vault.getEntry(id);
    if (!entry) {
      sendJson(res, 404, { ok: false, error: '未找到对应记录' });
      return true;
    }

    const body = await readJsonBody(req);
    const { probeEntry } = resolveTargetKey(entry, body.keyId);
    const result = await testConnectivityAndModels(probeEntry);
    const patch = { lastTest: result.lastTest };
    if (Array.isArray(result.models)) {
      patch.models = result.models;
    }
    const updated = vault.updateEntry(id, patch);
    sendJson(res, 200, { ok: true, entry: updated, result });
    return true;
  }

  // 真实对话探针（测 TTFT 与回复）
  const pingMatch = pathname.match(/^\/api\/entries\/([^/]+)\/ping$/);
  if (pingMatch && method === 'POST') {
    const id = decodeURIComponent(pingMatch[1]);
    const entry = vault.getEntry(id);
    if (!entry) {
      sendJson(res, 404, { ok: false, error: '未找到对应记录' });
      return true;
    }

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
    sendJson(res, 200, { ok: true, entry: updated, result: pingResult });
    return true;
  }

  // 独立探针工作台：多轮流式 SSE 对话
  const chatStreamMatch = pathname.match(/^\/api\/entries\/([^/]+)\/chat-stream$/);
  if (chatStreamMatch && method === 'POST') {
    const id = decodeURIComponent(chatStreamMatch[1]);
    const entry = vault.getEntry(id);
    if (!entry) {
      sendJson(res, 404, { ok: false, error: '未找到对应记录' });
      return true;
    }

    const body = await readJsonBody(req);
    const { probeEntry } = resolveTargetKey(entry, body.keyId);

    // 长思考流式对话禁用 Node 默认请求超时，并定期发送 SSE 注释心跳保活
    req.setTimeout(0);
    res.setTimeout(0);

    res.writeHead(200, {
      ...securityHeaders,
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
    return true;
  }

  // 独立探针工作台：受控本地沙箱目录文件操作（严格限制在用户指定目录内）
  if (pathname === '/api/sandbox/fs' && method === 'POST') {
    const body = await readJsonBody(req);
    const result = executeSandboxFs(body);
    sendJson(res, 200, result);
    return true;
  }

  // 余额 / 额度查询（支持站点自定义余额接口与实时预览）
  if (pathname === '/api/balance/preview' && method === 'POST') {
    const body = await readJsonBody(req);
    const balanceConfig = normalizeBalanceConfig(body.balanceConfig);
    if (!balanceConfig) {
      sendJson(res, 400, { ok: false, error: '请填写有效的自定义余额接口地址（/相对路径 或 http(s)://）' });
      return true;
    }
    const result = await queryCustomBalance(
      {
        baseUrl: String(body.baseUrl || '').trim(),
        apiKey: String(body.apiKey || '').trim(),
        balanceConfig,
      },
      { includeRaw: true },
    );
    sendJson(res, 200, { ok: true, result });
    return true;
  }

  const balanceMatch = pathname.match(/^\/api\/entries\/([^/]+)\/balance$/);
  if (balanceMatch && method === 'POST') {
    const id = decodeURIComponent(balanceMatch[1]);
    const entry = vault.getEntry(id);
    if (!entry) {
      sendJson(res, 404, { ok: false, error: '未找到对应记录' });
      return true;
    }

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
    sendJson(res, 200, { ok: true, entry: updated, balance });
    return true;
  }

  return false;
}
