/**
 * OpenAI 兼容协议适配器（Chat Completions 与 Responses API 请求构造、流式解析、400 智能兼容回退）
 */
import {
  USER_AGENT,
  fetchWithTimeout,
  parseBaseUrl,
  parseCustomHeaders,
  readDotPath,
  toFiniteNumber,
} from './sse.mjs';

/**
 * 拼装 OpenAI 兼容协议的 chat、responses 与 models 地址
 * @param {string} baseUrl
 */
export function normalizeOpenAiUrls(baseUrl) {
  const { clean, pathname } = parseBaseUrl(baseUrl);
  if (pathname.endsWith('/chat/completions')) {
    const prefix = clean.slice(0, -'/chat/completions'.length);
    return {
      chatUrl: clean,
      responsesUrl: `${prefix}/responses`,
      modelsUrl: `${prefix}/models`,
    };
  }
  if (pathname.endsWith('/responses')) {
    const prefix = clean.slice(0, -'/responses'.length);
    return {
      chatUrl: clean,
      responsesUrl: clean,
      modelsUrl: `${prefix}/models`,
    };
  }
  if (!pathname) {
    return {
      chatUrl: `${clean}/v1/chat/completions`,
      responsesUrl: `${clean}/v1/responses`,
      modelsUrl: `${clean}/v1/models`,
    };
  }
  return {
    chatUrl: `${clean}/chat/completions`,
    responsesUrl: `${clean}/responses`,
    modelsUrl: `${clean}/models`,
  };
}

/**
 * 构造 OpenAI 模型列表探测请求
 */
export function buildOpenAiModelsRequest(entry) {
  const headers = {
    Accept: 'application/json',
    'User-Agent': USER_AGENT,
  };
  if (entry.apiKey) headers.Authorization = `Bearer ${entry.apiKey}`;
  return {
    url: normalizeOpenAiUrls(entry.baseUrl).modelsUrl,
    headers,
  };
}

/**
 * 构造 OpenAI 单次对话探针请求
 */
export function buildOpenAiProbeRequest(entry, { model, prompt, stream, maxTokens }) {
  const headers = {
    'Content-Type': 'application/json',
    'User-Agent': USER_AGENT,
  };
  if (entry.apiKey) headers.Authorization = `Bearer ${entry.apiKey}`;
  return {
    url: normalizeOpenAiUrls(entry.baseUrl).chatUrl,
    headers,
    payload: {
      model,
      messages: [{ role: 'user', content: prompt }],
      stream,
      max_tokens: maxTokens,
    },
  };
}

/**
 * 将通用消息数组转换为 OpenAI Chat Completions 消息格式
 */
export function buildOpenAiMessages(messages, systemPrompt) {
  const out = [];
  if (systemPrompt) {
    out.push({ role: 'system', content: systemPrompt });
  }
  for (const m of messages || []) {
    if (!m || !m.role) continue;
    if (m.role === 'tool') {
      out.push({
        role: 'tool',
        tool_call_id: m.toolCallId || 'call_0',
        content: typeof m.content === 'string' ? m.content : JSON.stringify(m.content ?? ''),
      });
      continue;
    }
    if (m.role === 'assistant' && Array.isArray(m.toolCalls) && m.toolCalls.length > 0) {
      out.push({
        role: 'assistant',
        content: m.content || null,
        tool_calls: m.toolCalls.map((tc, i) => ({
          id: tc.id || `call_${i}`,
          type: 'function',
          function: {
            name: tc.name,
            arguments: typeof tc.arguments === 'string' ? tc.arguments : JSON.stringify(tc.arguments || {}),
          },
        })),
      });
      continue;
    }
    if (m.role === 'user' && Array.isArray(m.images) && m.images.length > 0) {
      const parts = [];
      if (m.content) parts.push({ type: 'text', text: String(m.content) });
      for (const img of m.images) {
        if (img?.dataUrl) {
          parts.push({ type: 'image_url', image_url: { url: img.dataUrl } });
        }
      }
      out.push({ role: 'user', content: parts });
      continue;
    }
    out.push({ role: m.role, content: String(m.content ?? '') });
  }
  return out;
}

/**
 * 构造 OpenAI Responses API 请求载荷（兼容 /responses 端点）
 */
export function buildOpenAiResponsesRequest(entry, options, activeToolDefs = []) {
  const { model, stream, maxTokens, reasoningEffort, systemPrompt, messages } = options;
  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${entry.apiKey}`,
  };
  const input = [];
  for (const m of messages || []) {
    if (!m || !m.role || m.role === 'system') continue;
    if (m.role === 'tool') {
      input.push({
        type: 'function_call_output',
        call_id: m.toolCallId || 'call_0',
        output: typeof m.content === 'string' ? m.content : JSON.stringify(m.content ?? ''),
      });
      continue;
    }
    if (m.role === 'assistant' && Array.isArray(m.toolCalls) && m.toolCalls.length > 0) {
      if (m.content) {
        input.push({ role: 'assistant', content: String(m.content) });
      }
      for (let i = 0; i < m.toolCalls.length; i += 1) {
        const tc = m.toolCalls[i];
        input.push({
          type: 'function_call',
          call_id: tc.id || `call_${i}`,
          name: tc.name,
          arguments: typeof tc.arguments === 'string' ? tc.arguments : JSON.stringify(tc.arguments || {}),
        });
      }
      continue;
    }
    if (m.role === 'user' && Array.isArray(m.images) && m.images.length > 0) {
      const content = [];
      if (m.content) content.push({ type: 'input_text', text: String(m.content) });
      for (const img of m.images) {
        if (img?.dataUrl) content.push({ type: 'input_image', image_url: img.dataUrl });
      }
      input.push({ role: 'user', content });
      continue;
    }
    input.push({ role: m.role === 'assistant' ? 'assistant' : 'user', content: String(m.content ?? '') });
  }

  const payload = {
    model,
    input,
    max_output_tokens: maxTokens,
    stream,
  };
  if (systemPrompt) payload.instructions = systemPrompt;
  if (reasoningEffort && reasoningEffort !== 'off') {
    payload.reasoning = { effort: reasoningEffort };
  }
  if (activeToolDefs.length > 0) {
    payload.tools = activeToolDefs.map((t) => ({
      type: 'function',
      name: t.name,
      description: t.description,
      parameters: t.parameters,
    }));
  }
  return {
    url: normalizeOpenAiUrls(entry.baseUrl).responsesUrl,
    headers,
    payload,
  };
}

/**
 * 构造 OpenAI 工作台多轮对话请求（若 baseUrl 显式指向 /responses 则自动切 Responses API）
 */
export function buildOpenAiStudioRequest(entry, options, activeToolDefs = []) {
  const urls = normalizeOpenAiUrls(entry.baseUrl);
  if (urls.chatUrl.endsWith('/responses')) {
    return buildOpenAiResponsesRequest(entry, options, activeToolDefs);
  }
  const { model, stream, maxTokens, reasoningEffort, systemPrompt, messages } = options;
  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${entry.apiKey}`,
  };
  const payload = {
    model,
    max_tokens: maxTokens,
    stream,
    messages: buildOpenAiMessages(messages, systemPrompt),
  };
  if (stream) {
    payload.stream_options = { include_usage: true };
  }
  if (reasoningEffort === 'off') {
    // 兼顾智谱 GLM (thinking.type=disabled) 与 Qwen3/vLLM/SiliconFlow (enable_thinking=false)，遇不兼容中转由 400 自适应降级
    payload.thinking = { type: 'disabled' };
    payload.enable_thinking = false;
  } else if (reasoningEffort) {
    payload.reasoning_effort = reasoningEffort;
  }
  if (activeToolDefs.length > 0) {
    payload.tools = activeToolDefs.map((t) => ({
      type: 'function',
      function: {
        name: t.name,
        description: t.description,
        parameters: t.parameters,
      },
    }));
  }
  return { url: urls.chatUrl, headers, payload };
}

/**
 * 提取 OpenAI 流式单块的正文、思考内容与用量（用于轻量对话探针）
 */
export function extractOpenAiStreamParts(obj) {
  const usage = obj?.usage && typeof obj.usage === 'object' ? obj.usage : null;
  const delta = obj?.choices?.[0]?.delta || {};
  return {
    content: String(delta.content || ''),
    reasoning: String(delta.reasoning_content || delta.reasoning || delta.thinking || ''),
    usage,
  };
}

/**
 * 提取 OpenAI 非流式响应的正文、思考内容与用量（用于轻量对话探针）
 */
export function extractOpenAiNonStreamParts(data) {
  const msg = data?.choices?.[0]?.message || {};
  return {
    reply: String(msg.content || '').trim(),
    reasoning: String(msg.reasoning_content || msg.reasoning || msg.thinking || '').trim(),
    usage: data?.usage || null,
  };
}

/**
 * 解析 OpenAI 非流式工作台响应并写入 sink
 */
export function parseOpenAiNonStream(data, sink) {
  sink.setUsage(data.usage || null);
  if (data.choices?.[0]?.finish_reason) {
    sink.setFinishReason(data.choices[0].finish_reason);
  }
  const msg = data.choices?.[0]?.message || {};
  const msgReasoning = msg.reasoning_content || msg.reasoning || msg.thinking || '';
  if (msgReasoning) sink.onReasoning(msgReasoning);
  if (msg.content) sink.onContent(msg.content);
  if (Array.isArray(msg.tool_calls)) {
    sink.markTtft();
    msg.tool_calls.forEach((tc, i) => {
      sink.onToolCall(i, {
        id: tc.id || `call_${i}`,
        name: tc.function?.name || '',
        argumentsFull: tc.function?.arguments || '{}',
      });
    });
  }
}

/**
 * 创建 OpenAI 流式 SSE 事件解析器（兼容 Chat Completions 与 Responses API）
 */
export function createOpenAiStreamParser(sink) {
  return (evt) => {
    // 兼容 OpenAI Responses API 流式事件
    if (typeof evt.type === 'string' && evt.type.startsWith('response.')) {
      if ((evt.type === 'response.reasoning_summary_text.delta' || evt.type === 'response.reasoning_text.delta') && evt.delta) {
        sink.onReasoning(evt.delta);
      } else if (evt.type === 'response.output_text.delta' && evt.delta) {
        sink.onContent(evt.delta);
      } else if (evt.type === 'response.function_call_arguments.delta' && evt.delta) {
        sink.appendToolCallDelta(evt.output_index ?? 0, {
          id: evt.item_id || undefined,
          argumentsDelta: evt.delta,
        });
      } else if (evt.type === 'response.output_item.added' && evt.item?.type === 'function_call') {
        sink.onToolCall(evt.output_index ?? 0, {
          id: evt.item.call_id || evt.item.id || `call_${evt.output_index ?? 0}`,
          name: evt.item.name || '',
        });
      } else if (evt.type === 'response.completed') {
        if (evt.response?.usage) sink.setUsage(evt.response.usage);
        sink.setFinishReason(evt.response?.status === 'incomplete' ? 'length' : 'stop');
        sink.markDone();
      }
      return;
    }

    if (evt.usage) sink.setUsage(evt.usage);
    if (evt.choices?.[0]?.finish_reason) {
      sink.setFinishReason(evt.choices[0].finish_reason);
    }
    const delta = evt.choices?.[0]?.delta || {};
    const reasoningDelta = delta.reasoning_content || delta.reasoning || delta.thinking || '';
    if (reasoningDelta) sink.onReasoning(reasoningDelta);
    if (delta.content) sink.onContent(delta.content);
    if (Array.isArray(delta.tool_calls)) {
      sink.markTtft();
      for (const tc of delta.tool_calls) {
        const idx = tc.index ?? 0;
        sink.onToolCall(idx, {
          id: tc.id || undefined,
          name: tc.function?.name || undefined,
          argumentsDelta: tc.function?.arguments || '',
        });
      }
    }
  };
}

/**
 * 针对 OpenAI 兼容中转站的 HTTP 400 参数差异执行智能降级修补
 * @param {object} payload
 * @param {string} firstRaw
 * @param {{ reasoningEffort?: string }} [ctx]
 */
export function patchOpenAiRetryPayload(payload, firstRaw, ctx = {}) {
  const lower = String(firstRaw || '').toLowerCase();
  const retryPayload = JSON.parse(JSON.stringify(payload));
  let patched = false;

  if (retryPayload.stream_options && (lower.includes('stream_options') || lower.includes('include_usage'))) {
    delete retryPayload.stream_options;
    patched = true;
  }
  if (retryPayload.reasoning_effort && lower.includes('reasoning_effort')) {
    delete retryPayload.reasoning_effort;
    patched = true;
  }
  const hasThinkingErr =
    /(?:^|[^a-z0-9_])thinking(?:[^a-z0-9_]|$)/.test(lower) ||
    lower.includes('思考') ||
    lower.includes('always think') ||
    lower.includes('cannot disable') ||
    lower.includes('not support');
  if (
    retryPayload.thinking &&
    (hasThinkingErr ||
      lower.includes('extra_forbidden') ||
      lower.includes('unrecognized') ||
      lower.includes('unknown field'))
  ) {
    delete retryPayload.thinking;
    patched = true;
  }
  if (
    Object.prototype.hasOwnProperty.call(retryPayload, 'enable_thinking') &&
    (lower.includes('enable_thinking') ||
      lower.includes('思考') ||
      lower.includes('always think') ||
      lower.includes('cannot disable') ||
      lower.includes('extra_forbidden') ||
      lower.includes('unrecognized') ||
      lower.includes('unknown field'))
  ) {
    delete retryPayload.enable_thinking;
    patched = true;
  }

  // 若上游明确提示“始终思考，不支持关闭思考，请使用 low...”，自动平滑降级为 low 档继续发送
  if (
    ctx.reasoningEffort === 'off' &&
    patched &&
    (lower.includes('始终思考') || lower.includes('不支持关闭思考') || lower.includes('always think')) &&
    lower.includes('low')
  ) {
    retryPayload.reasoning_effort = 'low';
  }

  if (retryPayload.max_tokens && lower.includes('max_completion_tokens')) {
    retryPayload.max_completion_tokens = retryPayload.max_tokens;
    delete retryPayload.max_tokens;
    patched = true;
  } else if (
    retryPayload.max_tokens > 4096 &&
    (lower.includes('max_tokens') ||
      lower.includes('token') ||
      lower.includes('range') ||
      lower.includes('exceed') ||
      lower.includes('maximum'))
  ) {
    const capMatch = String(firstRaw || '').match(
      /(?:<=|max(?:imum)?\s*(?:is|of|:)?|limit\s*(?:is|of|:)?|\[1,\s*)\s*(\d{3,6})/i
    );
    const fallbackCap =
      retryPayload.max_tokens > 16384 ? 16384 : (retryPayload.max_tokens > 8192 ? 8192 : 4096);
    const targetCap = capMatch
      ? Math.max(256, Math.min(retryPayload.max_tokens - 1, Number(capMatch[1])))
      : fallbackCap;
    if (targetCap < retryPayload.max_tokens) {
      retryPayload.max_tokens = targetCap;
      patched = true;
    }
  }

  return { patched, payload: retryPayload };
}

export const openaiProvider = {
  protocol: 'openai',
  normalizeUrls: normalizeOpenAiUrls,
  buildModelsRequest: buildOpenAiModelsRequest,
  buildProbeRequest: buildOpenAiProbeRequest,
  buildStudioRequest: buildOpenAiStudioRequest,
  extractStreamParts: extractOpenAiStreamParts,
  extractNonStreamParts: extractOpenAiNonStreamParts,
  parseNonStream: parseOpenAiNonStream,
  createStreamParser: createOpenAiStreamParser,
  patchRetryPayload: patchOpenAiRetryPayload,
};

const roundUsd = (n) => Math.round(n * 10000) / 10000;
const formatDate = (date) => date.toISOString().slice(0, 10);
const NEW_API_QUOTA_DIVISOR = 500000;

/**
 * 判定 /api/usage/token 响应的金额换算除数
 * - /api/usage/token 是 New-API / One-API 专用令牌额度接口，底层以整型配额存储（500,000 = $1）
 * - 若响应中任一额度字段包含小数（浮点美元），则判定为直接美元单位（divisor = 1）
 * - 其余整数配额（包含低余额如 5000 = $0.01，或带有 object==='token_usage' / unlimited_quota 等特征）统一按 500,000 换算
 * @param {Record<string, unknown>} d
 * @returns {number}
 */
export function resolveTokenUsageDivisor(d) {
  const nums = [d.total_granted, d.total_available, d.total_used]
    .filter((v) => typeof v === 'number' && Number.isFinite(v));

  if (nums.some((v) => !Number.isInteger(v))) {
    return 1;
  }

  const hasNewApiSignature =
    d.object === 'token_usage' ||
    typeof d.unlimited_quota === 'boolean' ||
    typeof d.model_limits_enabled === 'boolean' ||
    d.expires_at !== undefined;
  if (hasNewApiSignature) {
    return NEW_API_QUOTA_DIVISOR;
  }

  return NEW_API_QUOTA_DIVISOR;
}

const BALANCE_CANDIDATES = [
  'data.quota', 'data.totalBalance', 'data.balance', 'data.remaining', 'data.total_available',
  'balance_infos.0.total_balance', 'total_available', 'remaining', 'balance', 'quota', 'credit', 'data.credit',
];

function guessBalanceNumber(json) {
  for (const p of BALANCE_CANDIDATES) {
    const num = toFiniteNumber(readDotPath(json, p));
    if (num !== null) return { num, matchedPath: p };
  }
  return { num: null, matchedPath: '' };
}

const balanceFail = (currency, scope, source, checkedAt, error, extra = {}) => ({
  ok: false, unlimited: false, totalUsd: null, usedUsd: null, remainingUsd: null,
  currency, scope, source, checkedAt, error, ...extra,
});

/**
 * 执行自定义余额查询接口
 * @param {{ baseUrl?: string, apiKey?: string, balanceConfig?: object }} entry
 * @param {{ includeRaw?: boolean }} [options]
 */
export async function queryCustomBalance(entry, options = {}) {
  const checkedAt = new Date().toISOString();
  const cfg = entry?.balanceConfig;
  const includeRaw = Boolean(options.includeRaw);
  const allowLocalRelay = Boolean(options.allowLocalRelay ?? entry?.allowLocalRelay);
  const currency = String(cfg?.currency || '$').trim() || '$';
  const scope = cfg?.scope === 'token' ? 'token' : 'wallet';
  const divisor = Number(cfg?.divisor) > 0 ? Number(cfg.divisor) : 1;

  if (!cfg || !cfg.url) return balanceFail(currency, scope, 'custom', checkedAt, '请填写自定义余额接口地址');

  let requestUrl = '';
  let safeRequestUrl = '';
  try {
    const rawUrl = String(cfg.url).trim();
    if (rawUrl.startsWith('/')) {
      requestUrl = `${parseBaseUrl(entry.baseUrl).origin}${rawUrl}`;
    } else {
      const u = new URL(rawUrl);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('自定义余额地址仅支持 http:// 或 https://');
      requestUrl = u.href;
    }
    safeRequestUrl = requestUrl;

    const method = String(cfg.method || 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET';
    const authType = String(cfg.authType || 'bearer');
    const headers = { Accept: 'application/json', 'User-Agent': USER_AGENT, ...parseCustomHeaders(cfg.headers || '', entry.apiKey || '') };
    const hasHeader = (target) => Object.keys(headers).some((k) => k.toLowerCase() === target);
    if (authType === 'bearer' && entry.apiKey && !hasHeader('authorization')) headers.Authorization = `Bearer ${entry.apiKey}`;
    else if (authType === 'x-api-key' && entry.apiKey && !hasHeader('x-api-key')) headers['x-api-key'] = entry.apiKey;
    else if (authType === 'query' && entry.apiKey) {
      const paramName = cfg.queryParam || 'key';
      const u = new URL(requestUrl);
      u.searchParams.set(paramName, entry.apiKey);
      requestUrl = u.href;
      // 脱敏对外返回的 requestUrl，防止 API Key 明文泄露到诊断日志或响应体
      const masked = new URL(requestUrl);
      masked.searchParams.set(paramName, '***');
      safeRequestUrl = masked.href;
    }

    const res = await fetchWithTimeout(requestUrl, { method, headers, allowLocalRelay }, 10000);
    const rawPreview = res.json !== null ? JSON.stringify(res.json, null, 2).slice(0, 6000) : String(res.text || '').slice(0, 2000);
    const rawExtra = includeRaw ? { rawJson: rawPreview, requestUrl: safeRequestUrl, status: res.status } : {};

    if (!res.ok) {
      const errMsg = res.json?.error?.message || res.json?.message || `HTTP ${res.status}`;
      return balanceFail(currency, scope, cfg.url, checkedAt, `接口返回异常（${errMsg}）`, rawExtra);
    }
    if (!res.json || typeof res.json !== 'object') {
      return balanceFail(currency, scope, cfg.url, checkedAt, '接口未返回有效的 JSON 数据', rawExtra);
    }

    let remRaw = cfg.remainingPath ? toFiniteNumber(readDotPath(res.json, cfg.remainingPath)) : null;
    const usedRaw = cfg.usedPath ? toFiniteNumber(readDotPath(res.json, cfg.usedPath)) : null;
    const totalRaw = cfg.totalPath ? toFiniteNumber(readDotPath(res.json, cfg.totalPath)) : null;
    let matchedPath = cfg.remainingPath || '';

    if (remRaw === null && totalRaw !== null && usedRaw !== null) {
      remRaw = Math.max(0, totalRaw - usedRaw);
      matchedPath = `${cfg.totalPath} - ${cfg.usedPath}`;
    } else if (remRaw === null && !cfg.remainingPath) {
      ({ num: remRaw, matchedPath } = guessBalanceNumber(res.json));
    }

    if (remRaw === null && totalRaw === null) {
      const err = cfg.remainingPath ? `未在 JSON 中找到数值字段「${cfg.remainingPath}」，请对照预览 JSON 调整路径` : '未能自动识别余额字段，请填写「余额字段路径」';
      return balanceFail(currency, scope, cfg.url, checkedAt, err, rawExtra);
    }

    const totalVal = totalRaw !== null ? roundUsd(totalRaw / divisor) : null;
    const usedVal = usedRaw !== null ? roundUsd(usedRaw / divisor) : null;
    return {
      ok: true, unlimited: false, totalUsd: totalVal, usedUsd: usedVal,
      remainingUsd: remRaw !== null ? roundUsd(remRaw / divisor) : totalVal,
      currency, scope, matchedPath, source: cfg.url, checkedAt, error: null, ...rawExtra,
    };
  } catch (err) {
    const message = err?.name === 'AbortError' ? '自定义余额接口超时（10秒）' : (err?.message || '自定义余额查询失败');
    return balanceFail(currency, scope, cfg.url, checkedAt, message, includeRaw ? { rawJson: '', requestUrl: safeRequestUrl, status: 0 } : {});
  }
}

/**
 * 查询中转站余额/额度（优先执行自定义余额配置，未配置时自动兼容 One-API / New-API 等常见协议）
 * @param {{ baseUrl: string, apiKey: string, balanceConfig?: object|null, allowLocalRelay?: boolean }} entry
 * @param {{ allowLocalRelay?: boolean }} [options]
 */
export async function queryBalance(entry, options = {}) {
  const allowLocalRelay = Boolean(options?.allowLocalRelay ?? entry?.allowLocalRelay);
  if (entry?.balanceConfig && entry.balanceConfig.url) {
    return queryCustomBalance(entry, { includeRaw: false, allowLocalRelay });
  }
  const checkedAt = new Date().toISOString();
  try {
    const { clean, origin, pathname } = parseBaseUrl(entry.baseUrl);
    const headers = { Authorization: `Bearer ${entry.apiKey}`, Accept: 'application/json', 'User-Agent': USER_AGENT };

    // 1. 优先尝试 New-API / One-API 令牌余额接口 (/api/usage/token)
    try {
      const tokenRes = await fetchWithTimeout(`${origin}/api/usage/token`, { method: 'GET', headers, allowLocalRelay }, 8000);
      const d = tokenRes.ok && tokenRes.json ? (tokenRes.json.data || tokenRes.json) : null;
      const hasFields = d && (typeof d.total_granted === 'number' || typeof d.total_available === 'number' || typeof d.total_used === 'number' || typeof d.unlimited_quota === 'boolean');
      if (hasFields) {
        const divisor = resolveTokenUsageDivisor(d);
        const unlimited = Boolean(d.unlimited_quota);
        const totalRaw = Number(d.total_granted || 0);
        const usedRaw = Number(d.total_used || 0);
        const totalUsd = unlimited ? null : roundUsd(totalRaw / divisor);
        const usedUsd = roundUsd(usedRaw / divisor);
        const remainingUsd = unlimited
          ? null
          : (d.total_available !== undefined
            ? roundUsd(Number(d.total_available) / divisor)
            : roundUsd(Math.max(0, totalRaw - usedRaw) / divisor));
        return {
          ok: true, unlimited, totalUsd, usedUsd, remainingUsd, currency: '$', scope: 'token',
          expiresAt: d.expires_at && Number(d.expires_at) > 0 ? new Date(Number(d.expires_at) * 1000).toISOString().slice(0, 10) : null,
          source: '/api/usage/token', checkedAt, error: null,
        };
      }
    } catch (err) {
      // 安全拦截错误（SSRF / 重定向）直接向上抛出，不静默回退
      if (/安全限制|安全策略拦截/.test(String(err?.message || ''))) throw err;
      // 其他网络错误回退到 OpenAI 兼容账单接口
    }

    // 2. 回退尝试 OpenAI / One-API 标准账单接口 (/v1/dashboard/billing/subscription & usage)
    const apiBase = /\/v\d+$/i.test(pathname) ? clean : `${origin}/v1`;
    const subRes = await fetchWithTimeout(`${apiBase}/dashboard/billing/subscription`, { method: 'GET', headers, allowLocalRelay }, 10000);
    if (subRes.ok && subRes.json && (typeof subRes.json.hard_limit_usd === 'number' || typeof subRes.json.system_hard_limit_usd === 'number')) {
      const totalUsd = roundUsd(Number(subRes.json.hard_limit_usd ?? subRes.json.system_hard_limit_usd ?? 0));
      const endDate = new Date();
      endDate.setDate(endDate.getDate() + 1);
      const startDate = new Date();
      startDate.setDate(startDate.getDate() - 99);
      let usedUsd = null;
      try {
        const usageRes = await fetchWithTimeout(`${apiBase}/dashboard/billing/usage?start_date=${formatDate(startDate)}&end_date=${formatDate(endDate)}`, { method: 'GET', headers, allowLocalRelay }, 10000);
        if (usageRes.ok && usageRes.json && typeof usageRes.json.total_usage === 'number') usedUsd = roundUsd(usageRes.json.total_usage / 100);
      } catch {
        // 用量接口失败时仍返回总额度
      }
      const unlimited = totalUsd >= 100000000;
      return {
        ok: true, unlimited, totalUsd: unlimited ? null : totalUsd, usedUsd,
        remainingUsd: unlimited ? null : (usedUsd !== null ? roundUsd(Math.max(0, totalUsd - usedUsd)) : null),
        currency: '$', scope: 'token',
        expiresAt: subRes.json.access_until && Number(subRes.json.access_until) > 0 ? new Date(Number(subRes.json.access_until) * 1000).toISOString().slice(0, 10) : null,
        source: '/v1/dashboard/billing/*', checkedAt, error: null,
      };
    }

    const errMsg = subRes.json?.error?.message || subRes.json?.message || `HTTP ${subRes.status}`;
    return balanceFail('$', 'token', null, checkedAt, `该站点未开放 Key 余额查询接口（${errMsg}），可在编辑中配置自定义余额接口`);
  } catch (err) {
    return balanceFail('$', 'token', null, checkedAt, err?.name === 'AbortError' ? '余额查询超时' : (err?.message || '余额查询失败'));
  }
}
