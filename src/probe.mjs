const DEFAULT_TIMEOUT_MS = 15000;
const DEFAULT_CHAT_TIMEOUT_MS = 30000;
const DEFAULT_PROMPT = '请只回复 "OK" 两个字母，不要输出其他内容。';

const DIAG_HEADER_KEYS = new Set([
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

/**
 * 将条目的 providerType 映射为探测协议类型
 * @param {string} providerType
 * @returns {'openai'|'anthropic'|'gemini'}
 */
export function resolveProtocol(providerType) {
  const p = String(providerType || '').toLowerCase();
  if (p === 'anthropic' || p === 'claude') return 'anthropic';
  if (p === 'gemini' || p === 'google') return 'gemini';
  return 'openai';
}

/**
 * 规范化基础地址
 * @param {string} rawBaseUrl
 */
function parseBaseUrl(rawBaseUrl) {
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
 * 拼装 OpenAI 兼容协议的 chat 与 models 地址
 * @param {string} baseUrl
 */
function normalizeOpenAiUrls(baseUrl) {
  const { clean, pathname } = parseBaseUrl(baseUrl);
  if (pathname.endsWith('/chat/completions')) {
    const chatUrl = clean;
    const modelsUrl = clean.slice(0, -'/chat/completions'.length) + '/models';
    return { chatUrl, modelsUrl };
  }
  if (!pathname) {
    return { chatUrl: `${clean}/v1/chat/completions`, modelsUrl: `${clean}/v1/models` };
  }
  return { chatUrl: `${clean}/chat/completions`, modelsUrl: `${clean}/models` };
}

/**
 * 拼装 Anthropic 协议的 messages 与 models 地址
 * @param {string} baseUrl
 */
function normalizeAnthropicUrls(baseUrl) {
  const { clean, pathname } = parseBaseUrl(baseUrl);
  if (pathname.endsWith('/messages')) {
    const chatUrl = clean;
    const modelsUrl = clean.slice(0, -'/messages'.length) + '/models';
    return { chatUrl, modelsUrl };
  }
  if (!pathname) {
    return { chatUrl: `${clean}/v1/messages`, modelsUrl: `${clean}/v1/models` };
  }
  return { chatUrl: `${clean}/messages`, modelsUrl: `${clean}/models` };
}

/**
 * 拼装 Gemini 协议的 generateContent 与 models 地址
 * @param {string} baseUrl
 * @param {string} model
 * @param {boolean} stream
 */
function normalizeGeminiUrls(baseUrl, model, stream) {
  const { clean, pathname } = parseBaseUrl(baseUrl);
  const prefix = pathname.includes('/v1beta') || pathname.includes('/v1') ? clean : `${clean}/v1beta`;
  const cleanModel = String(model || 'gemini-2.5-flash').replace(/^models\//, '');
  const action = stream ? 'streamGenerateContent?alt=sse' : 'generateContent';
  return {
    chatUrl: `${prefix}/models/${cleanModel}:${action}`,
    modelsUrl: `${prefix}/models`,
  };
}

/**
 * 提取诊断用响应头
 * @param {Headers} headers
 */
function extractDiagHeaders(headers) {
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
function diagnoseHttpError(status, body = '') {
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
 * 带超时控制的 fetch 封装
 * @param {string} url
 * @param {RequestInit} options
 * @param {number} timeoutMs
 */
async function fetchWithTimeout(url, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const startedAt = performance.now();
  try {
    const res = await fetch(url, { ...options, signal: controller.signal });
    const latencyMs = Math.round(performance.now() - startedAt);
    const text = await res.text();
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
 * 测试中转站连通性并拉取可用模型列表（支持 OpenAI / Anthropic / Gemini）
 * @param {{ baseUrl: string, apiKey: string, providerType?: string }} entry
 */
export async function testConnectivityAndModels(entry) {
  const testedAt = new Date().toISOString();
  const protocol = resolveProtocol(entry.providerType);

  let url = '';
  const headers = {
    Accept: 'application/json',
    'User-Agent': 'api-key-vault/0.1.6',
  };

  try {
    if (protocol === 'openai') {
      url = normalizeOpenAiUrls(entry.baseUrl).modelsUrl;
      if (entry.apiKey) headers.Authorization = `Bearer ${entry.apiKey}`;
    } else if (protocol === 'anthropic') {
      url = normalizeAnthropicUrls(entry.baseUrl).modelsUrl;
      if (entry.apiKey) headers['x-api-key'] = entry.apiKey;
      headers['anthropic-version'] = '2023-06-01';
    } else {
      url = normalizeGeminiUrls(entry.baseUrl, 'gemini-2.5-flash', false).modelsUrl;
      if (entry.apiKey) headers['x-goog-api-key'] = entry.apiKey;
    }

    const res = await fetchWithTimeout(url, { method: 'GET', headers }, DEFAULT_TIMEOUT_MS);

    if (!res.ok) {
      const detail = res.json?.error?.message || res.json?.message || res.text.slice(0, 180) || `HTTP ${res.status}`;
      return {
        models: null,
        lastTest: {
          ok: false,
          protocol,
          requestUrl: url,
          status: res.status,
          latencyMs: res.latencyMs,
          modelCount: 0,
          headers: res.headers,
          testedAt,
          hint: diagnoseHttpError(res.status, res.text),
          error: `HTTP ${res.status}: ${detail}`,
        },
      };
    }

    let rawList = [];
    if (Array.isArray(res.json?.data)) {
      rawList = res.json.data;
    } else if (Array.isArray(res.json?.models)) {
      rawList = res.json.models;
    } else if (Array.isArray(res.json)) {
      rawList = res.json;
    }

    const models = [...new Set(
      rawList
        .map((item) => {
          if (typeof item === 'string') return item;
          const id = item?.id || item?.name || '';
          return String(id).replace(/^models\//, '');
        })
        .map((m) => m.trim())
        .filter(Boolean)
    )].sort((a, b) => a.localeCompare(b));

    return {
      models,
      lastTest: {
        ok: true,
        protocol,
        requestUrl: url,
        status: res.status,
        latencyMs: res.latencyMs,
        modelCount: models.length,
        headers: res.headers,
        testedAt,
        hint: null,
        error: null,
      },
    };
  } catch (err) {
    const message = err?.name === 'AbortError' ? '请求超时（15秒）' : (err?.message || '网络连接失败');
    return {
      models: null,
      lastTest: {
        ok: false,
        protocol,
        requestUrl: url,
        status: 0,
        latencyMs: null,
        modelCount: 0,
        headers: {},
        testedAt,
        hint: message,
        error: message,
      },
    };
  }
}

/**
 * 提取流式 SSE 单个 JSON 块中的正文、思考内容与用量
 * @param {'openai'|'anthropic'|'gemini'} protocol
 * @param {any} obj
 */
function extractStreamParts(protocol, obj) {
  if (protocol === 'openai') {
    const usage = obj?.usage && typeof obj.usage === 'object' ? obj.usage : null;
    const delta = obj?.choices?.[0]?.delta || {};
    return {
      content: String(delta.content || ''),
      reasoning: String(delta.reasoning_content || delta.reasoning || ''),
      usage,
    };
  }
  if (protocol === 'anthropic') {
    if (obj?.type === 'content_block_delta') {
      const delta = obj.delta || {};
      if (delta.type === 'thinking_delta') {
        return { content: '', reasoning: String(delta.thinking || ''), usage: null };
      }
      return { content: String(delta.text || ''), reasoning: '', usage: null };
    }
    if (obj?.type === 'message_delta' && obj?.usage) {
      return { content: '', reasoning: '', usage: obj.usage };
    }
    return { content: '', reasoning: '', usage: null };
  }
  if (protocol === 'gemini') {
    const usage = obj?.usageMetadata || null;
    const parts = obj?.candidates?.[0]?.content?.parts || [];
    let content = '';
    let reasoning = '';
    for (const p of parts) {
      if (!p?.text) continue;
      if (p.thought) reasoning += String(p.text);
      else content += String(p.text);
    }
    return { content, reasoning, usage };
  }
  return { content: '', reasoning: '', usage: null };
}

/**
 * 提取非流式响应中的正文、思考内容与用量
 * @param {'openai'|'anthropic'|'gemini'} protocol
 * @param {any} data
 */
function extractNonStreamParts(protocol, data) {
  if (protocol === 'openai') {
    const msg = data?.choices?.[0]?.message || {};
    return {
      reply: String(msg.content || '').trim(),
      reasoning: String(msg.reasoning_content || msg.reasoning || '').trim(),
      usage: data?.usage || null,
    };
  }
  if (protocol === 'anthropic') {
    const blocks = Array.isArray(data?.content) ? data.content : [];
    const texts = [];
    const thoughts = [];
    for (const b of blocks) {
      if (b?.type === 'text') texts.push(String(b.text || ''));
      else if (b?.type === 'thinking') thoughts.push(String(b.thinking || ''));
    }
    return {
      reply: texts.join('').trim(),
      reasoning: thoughts.join('').trim(),
      usage: data?.usage || null,
    };
  }
  if (protocol === 'gemini') {
    const parts = data?.candidates?.[0]?.content?.parts || [];
    const texts = [];
    const thoughts = [];
    for (const p of parts) {
      if (!p?.text) continue;
      if (p.thought) thoughts.push(String(p.text));
      else texts.push(String(p.text));
    }
    return {
      reply: texts.join('').trim(),
      reasoning: thoughts.join('').trim(),
      usage: data?.usageMetadata || null,
    };
  }
  return { reply: '', reasoning: '', usage: null };
}

/**
 * 执行真实对话探针（支持 OpenAI / Anthropic / Gemini，支持流式测 TTFT）
 * @param {{ baseUrl: string, apiKey: string, providerType?: string }} entry
 * @param {{ model: string, prompt?: string, stream?: boolean, maxTokens?: number, protocol?: string }} options
 */
export async function executeChatProbe(entry, options = {}) {
  const testedAt = new Date().toISOString();
  const protocol = options.protocol ? resolveProtocol(options.protocol) : resolveProtocol(entry.providerType);
  const model = String(options.model || '').trim();
  const prompt = String(options.prompt || DEFAULT_PROMPT).trim() || DEFAULT_PROMPT;
  const stream = options.stream !== false;
  const maxTokens = Number(options.maxTokens) > 0 ? Number(options.maxTokens) : 256;

  if (!model) {
    return {
      ok: false,
      protocol,
      model: '',
      status: 0,
      testedAt,
      hint: '请先选择或填写要测试的模型名称。',
      error: '缺少模型名称',
    };
  }

  let url = '';
  const headers = {
    'Content-Type': 'application/json',
    'User-Agent': 'api-key-vault/0.1.6',
  };
  let payload = {};

  try {
    if (protocol === 'openai') {
      url = normalizeOpenAiUrls(entry.baseUrl).chatUrl;
      if (entry.apiKey) headers.Authorization = `Bearer ${entry.apiKey}`;
      payload = {
        model,
        messages: [{ role: 'user', content: prompt }],
        stream,
        max_tokens: maxTokens,
      };
    } else if (protocol === 'anthropic') {
      url = normalizeAnthropicUrls(entry.baseUrl).chatUrl;
      if (entry.apiKey) headers['x-api-key'] = entry.apiKey;
      headers['anthropic-version'] = '2023-06-01';
      payload = {
        model,
        max_tokens: maxTokens,
        messages: [{ role: 'user', content: prompt }],
        stream,
      };
    } else {
      url = normalizeGeminiUrls(entry.baseUrl, model, stream).chatUrl;
      if (entry.apiKey) headers['x-goog-api-key'] = entry.apiKey;
      payload = {
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: { maxOutputTokens: maxTokens },
      };
    }
  } catch (err) {
    return {
      ok: false,
      protocol,
      model,
      status: 0,
      testedAt,
      hint: `地址解析失败：${err.message}`,
      error: err.message,
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DEFAULT_CHAT_TIMEOUT_MS);
  const startedAt = performance.now();

  try {
    const res = await fetch(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: controller.signal,
    });

    const diagHeaders = extractDiagHeaders(res.headers);
    const contentType = String(res.headers.get('content-type') || '').toLowerCase();

    if (!res.ok) {
      const body = await res.text();
      const latencyMs = Math.round(performance.now() - startedAt);
      return {
        ok: false,
        protocol,
        model,
        stream,
        requestUrl: url,
        status: res.status,
        latencyMs,
        ttftMs: null,
        headers: diagHeaders,
        testedAt,
        hint: diagnoseHttpError(res.status, body),
        error: body.slice(0, 400) || `HTTP ${res.status}`,
      };
    }

    // 流式响应解析（测量真实 TTFT 首字延迟）
    if (stream && !contentType.includes('application/json') && res.body) {
      const reader = res.body.getReader();
      const decoder = new TextDecoder('utf-8');
      let buffer = '';
      let ttftMs = null;
      const contentChunks = [];
      const reasoningChunks = [];
      let usage = null;
      let fallbackFullText = '';

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        const textChunk = decoder.decode(value, { stream: true });
        fallbackFullText += textChunk;
        buffer += textChunk;

        const lines = buffer.split(/\r?\n/);
        buffer = lines.pop() || '';

        for (const rawLine of lines) {
          const line = rawLine.trim();
          if (!line || !line.startsWith('data:')) continue;
          const dataStr = line.slice(5).trim();
          if (dataStr === '[DONE]') continue;
          try {
            const obj = JSON.parse(dataStr);
            const parts = extractStreamParts(protocol, obj);
            if (parts.usage) usage = parts.usage;
            if (parts.content || parts.reasoning) {
              if (ttftMs === null) {
                ttftMs = Math.round(performance.now() - startedAt);
              }
              if (parts.content) contentChunks.push(parts.content);
              if (parts.reasoning) reasoningChunks.push(parts.reasoning);
            }
          } catch {
            // 忽略非 JSON SSE 行
          }
        }
      }

      const latencyMs = Math.round(performance.now() - startedAt);

      // 兼容中转站忽略 stream=true 直接返回整段 JSON 的情况
      if (!contentChunks.length && !reasoningChunks.length && fallbackFullText.trim().startsWith('{')) {
        try {
          const parsed = JSON.parse(fallbackFullText);
          const parts = extractNonStreamParts(protocol, parsed);
          return {
            ok: true,
            protocol,
            model,
            stream: false,
            requestUrl: url,
            status: res.status,
            ttftMs: null,
            latencyMs,
            reply: parts.reply,
            reasoning: parts.reasoning,
            usage: parts.usage,
            headers: diagHeaders,
            testedAt,
            hint: null,
            error: null,
          };
        } catch {
          // 继续走下方返回
        }
      }

      return {
        ok: true,
        protocol,
        model,
        stream: true,
        requestUrl: url,
        status: res.status,
        ttftMs: ttftMs ?? latencyMs,
        latencyMs,
        reply: contentChunks.join('').trim(),
        reasoning: reasoningChunks.join('').trim(),
        usage,
        headers: diagHeaders,
        testedAt,
        hint: null,
        error: null,
      };
    }

    // 非流式 JSON 响应
    const rawText = await res.text();
    const latencyMs = Math.round(performance.now() - startedAt);
    let data = null;
    try {
      data = JSON.parse(rawText);
    } catch {
      return {
        ok: false,
        protocol,
        model,
        stream,
        requestUrl: url,
        status: res.status,
        latencyMs,
        ttftMs: null,
        headers: diagHeaders,
        testedAt,
        hint: '接口返回了 200，但内容不是合法 JSON（可能命中了网页重定向或登录页）。',
        error: rawText.slice(0, 300),
      };
    }

    const parts = extractNonStreamParts(protocol, data);
    return {
      ok: true,
      protocol,
      model,
      stream: false,
      requestUrl: url,
      status: res.status,
      ttftMs: null,
      latencyMs,
      reply: parts.reply,
      reasoning: parts.reasoning,
      usage: parts.usage,
      headers: diagHeaders,
      testedAt,
      hint: null,
      error: null,
    };
  } catch (err) {
    const latencyMs = Math.round(performance.now() - startedAt);
    const message = err?.name === 'AbortError' ? '对话请求超时（30秒）' : (err?.message || '请求失败');
    return {
      ok: false,
      protocol,
      model,
      stream,
      requestUrl: url,
      status: 0,
      latencyMs,
      ttftMs: null,
      headers: {},
      testedAt,
      hint: message,
      error: message,
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * 将数字安全格式化为 4 位小数的美元值
 * @param {number} n
 */
function roundUsd(n) {
  return Math.round(n * 10000) / 10000;
}

/**
 * 格式化 YYYY-MM-DD 日期字符串
 * @param {Date} date
 */
function formatDate(date) {
  return date.toISOString().slice(0, 10);
}

/**
 * 将 JSON 值安全解析为有限数字（兼容 "12.34" 这类数字字符串）
 * @param {unknown} val
 * @returns {number|null}
 */
function toFiniteNumber(val) {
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
 * 按点路径读取对象属性（支持 data.quota、balance_infos.0.total_balance、balance_infos[0].total_balance）
 * @param {any} obj
 * @param {string} pathStr
 */
function readDotPath(obj, pathStr) {
  const clean = String(pathStr || '').trim();
  if (!clean || !obj || typeof obj !== 'object') return undefined;
  const parts = clean.replace(/\[(\d+)\]/g, '.$1').split('.').map((s) => s.trim()).filter(Boolean);
  let cur = obj;
  for (const seg of parts) {
    if (seg === '__proto__' || seg === 'constructor' || seg === 'prototype') return undefined;
    if (cur == null || typeof cur !== 'object') return undefined;
    cur = cur[seg];
  }
  return cur;
}

/**
 * 解析多行自定义请求头（支持 JSON 对象或每行 "Header: Value"，支持 {{key}} 占位符）
 * @param {string} rawText
 * @param {string} apiKey
 */
function parseCustomHeaders(rawText, apiKey) {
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
          if (name && !/[\r\n:]/.test(name)) {
            result[name] = replaceVars(v).replace(/[\r\n]/g, '');
          }
        }
        return result;
      }
    } catch {
      // 回退按逐行解析
    }
  }

  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const idx = trimmed.indexOf(':');
    if (idx <= 0) continue;
    const name = trimmed.slice(0, idx).trim();
    const val = trimmed.slice(idx + 1).trim();
    if (name && !/[\r\n]/.test(name)) {
      result[name] = replaceVars(val).replace(/[\r\n]/g, '');
    }
  }
  return result;
}

/**
 * 当用户未指定余额字段路径时，按常见字段名自动猜测数值
 * @param {any} json
 */
function guessBalanceNumber(json) {
  const candidates = [
    'data.quota',
    'data.totalBalance',
    'data.balance',
    'data.remaining',
    'data.total_available',
    'balance_infos.0.total_balance',
    'total_available',
    'remaining',
    'balance',
    'quota',
    'credit',
    'data.credit',
  ];
  for (const p of candidates) {
    const num = toFiniteNumber(readDotPath(json, p));
    if (num !== null) return { num, matchedPath: p };
  }
  return { num: null, matchedPath: '' };
}

/**
 * 执行自定义余额查询接口
 * @param {{ baseUrl?: string, apiKey?: string, balanceConfig?: object }} entry
 * @param {{ includeRaw?: boolean }} [options]
 */
export async function queryCustomBalance(entry, options = {}) {
  const checkedAt = new Date().toISOString();
  const cfg = entry?.balanceConfig;
  const includeRaw = Boolean(options.includeRaw);
  const currency = String(cfg?.currency || '$').trim() || '$';
  const scope = cfg?.scope === 'token' ? 'token' : 'wallet';
  const divisor = Number(cfg?.divisor) > 0 ? Number(cfg.divisor) : 1;

  if (!cfg || !cfg.url) {
    return {
      ok: false,
      unlimited: false,
      totalUsd: null,
      usedUsd: null,
      remainingUsd: null,
      currency,
      scope,
      source: 'custom',
      checkedAt,
      error: '请填写自定义余额接口地址',
    };
  }

  let requestUrl = '';
  try {
    const rawUrl = String(cfg.url).trim();
    if (rawUrl.startsWith('/')) {
      const { origin } = parseBaseUrl(entry.baseUrl);
      requestUrl = `${origin}${rawUrl}`;
    } else {
      const u = new URL(rawUrl);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') {
        throw new Error('自定义余额地址仅支持 http:// 或 https://');
      }
      requestUrl = u.href;
    }

    const method = String(cfg.method || 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET';
    const authType = String(cfg.authType || 'bearer');
    const customHeaders = parseCustomHeaders(cfg.headers || '', entry.apiKey || '');
    const headers = {
      Accept: 'application/json',
      'User-Agent': 'api-key-vault/0.1.6',
      ...customHeaders,
    };

    const hasHeader = (target) => Object.keys(headers).some((k) => k.toLowerCase() === target);
    if (authType === 'bearer' && entry.apiKey && !hasHeader('authorization')) {
      headers.Authorization = `Bearer ${entry.apiKey}`;
    } else if (authType === 'x-api-key' && entry.apiKey && !hasHeader('x-api-key')) {
      headers['x-api-key'] = entry.apiKey;
    } else if (authType === 'query' && entry.apiKey) {
      const u = new URL(requestUrl);
      u.searchParams.set(cfg.queryParam || 'key', entry.apiKey);
      requestUrl = u.href;
    }

    const res = await fetchWithTimeout(requestUrl, { method, headers }, 10000);
    const rawPreview = res.json !== null
      ? JSON.stringify(res.json, null, 2).slice(0, 6000)
      : String(res.text || '').slice(0, 2000);

    if (!res.ok) {
      const errMsg = res.json?.error?.message || res.json?.message || `HTTP ${res.status}`;
      return {
        ok: false,
        unlimited: false,
        totalUsd: null,
        usedUsd: null,
        remainingUsd: null,
        currency,
        scope,
        source: cfg.url,
        checkedAt,
        error: `接口返回异常（${errMsg}）`,
        ...(includeRaw ? { rawJson: rawPreview, requestUrl, status: res.status } : {}),
      };
    }

    if (!res.json || typeof res.json !== 'object') {
      return {
        ok: false,
        unlimited: false,
        totalUsd: null,
        usedUsd: null,
        remainingUsd: null,
        currency,
        scope,
        source: cfg.url,
        checkedAt,
        error: '接口未返回有效的 JSON 数据',
        ...(includeRaw ? { rawJson: rawPreview, requestUrl, status: res.status } : {}),
      };
    }

    let remRaw = cfg.remainingPath ? toFiniteNumber(readDotPath(res.json, cfg.remainingPath)) : null;
    const usedRaw = cfg.usedPath ? toFiniteNumber(readDotPath(res.json, cfg.usedPath)) : null;
    const totalRaw = cfg.totalPath ? toFiniteNumber(readDotPath(res.json, cfg.totalPath)) : null;
    let matchedPath = cfg.remainingPath || '';

    if (remRaw === null && totalRaw !== null && usedRaw !== null) {
      remRaw = Math.max(0, totalRaw - usedRaw);
      matchedPath = `${cfg.totalPath} - ${cfg.usedPath}`;
    } else if (remRaw === null && !cfg.remainingPath) {
      const guessed = guessBalanceNumber(res.json);
      remRaw = guessed.num;
      matchedPath = guessed.matchedPath;
    }

    if (remRaw === null && totalRaw === null) {
      return {
        ok: false,
        unlimited: false,
        totalUsd: null,
        usedUsd: null,
        remainingUsd: null,
        currency,
        scope,
        source: cfg.url,
        checkedAt,
        error: cfg.remainingPath
          ? `未在 JSON 中找到数值字段「${cfg.remainingPath}」，请对照预览 JSON 调整路径`
          : '未能自动识别余额字段，请填写「余额字段路径」',
        ...(includeRaw ? { rawJson: rawPreview, requestUrl, status: res.status } : {}),
      };
    }

    const totalVal = totalRaw !== null ? roundUsd(totalRaw / divisor) : null;
    const usedVal = usedRaw !== null ? roundUsd(usedRaw / divisor) : null;
    const remainingVal = remRaw !== null ? roundUsd(remRaw / divisor) : totalVal;

    return {
      ok: true,
      unlimited: false,
      totalUsd: totalVal,
      usedUsd: usedVal,
      remainingUsd: remainingVal,
      currency,
      scope,
      matchedPath,
      source: cfg.url,
      checkedAt,
      error: null,
      ...(includeRaw ? { rawJson: rawPreview, requestUrl, status: res.status } : {}),
    };
  } catch (err) {
    const message = err?.name === 'AbortError' ? '自定义余额接口超时（10秒）' : (err?.message || '自定义余额查询失败');
    return {
      ok: false,
      unlimited: false,
      totalUsd: null,
      usedUsd: null,
      remainingUsd: null,
      currency,
      scope,
      source: cfg.url,
      checkedAt,
      error: message,
      ...(includeRaw ? { rawJson: '', requestUrl, status: 0 } : {}),
    };
  }
}

/**
 * 查询中转站余额/额度（优先执行自定义余额配置，未配置时自动兼容 One-API / New-API 等常见协议）
 * @param {{ baseUrl: string, apiKey: string, balanceConfig?: object|null }} entry
 */
export async function queryBalance(entry) {
  if (entry?.balanceConfig && entry.balanceConfig.url) {
    return queryCustomBalance(entry, { includeRaw: false });
  }
  const checkedAt = new Date().toISOString();
  try {
    const { clean, origin, pathname } = parseBaseUrl(entry.baseUrl);
    const headers = {
      Authorization: `Bearer ${entry.apiKey}`,
      Accept: 'application/json',
      'User-Agent': 'api-key-vault/0.1.6',
    };

    // 1. 优先尝试 New-API / One-API 令牌余额接口 (/api/usage/token)
    const tokenUsageUrl = `${origin}/api/usage/token`;
    try {
      const tokenRes = await fetchWithTimeout(tokenUsageUrl, { method: 'GET', headers }, 8000);
      if (tokenRes.ok && tokenRes.json) {
        const d = tokenRes.json.data || tokenRes.json;
        const hasFields =
          d &&
          (typeof d.total_granted === 'number' ||
            typeof d.total_available === 'number' ||
            typeof d.total_used === 'number' ||
            typeof d.unlimited_quota === 'boolean');

        if (hasFields) {
          const maxVal = Math.max(
            Number(d.total_granted || 0),
            Number(d.total_available || 0),
            Number(d.total_used || 0)
          );
          const divisor = maxVal > 10000 ? 500000 : 1;
          const unlimited = Boolean(d.unlimited_quota);
          const totalUsd = unlimited ? null : roundUsd(Number(d.total_granted || 0) / divisor);
          const usedUsd = roundUsd(Number(d.total_used || 0) / divisor);
          const remainingUsd = unlimited
            ? null
            : d.total_available !== undefined
              ? roundUsd(Number(d.total_available) / divisor)
              : roundUsd(Math.max(0, (totalUsd || 0) - usedUsd));

          return {
            ok: true,
            unlimited,
            totalUsd,
            usedUsd,
            remainingUsd,
            currency: '$',
            scope: 'token',
            expiresAt: d.expires_at && Number(d.expires_at) > 0
              ? new Date(Number(d.expires_at) * 1000).toISOString().slice(0, 10)
              : null,
            source: '/api/usage/token',
            checkedAt,
            error: null,
          };
        }
      }
    } catch {
      // 回退到 OpenAI 兼容账单接口
    }

    // 2. 回退尝试 OpenAI / One-API 标准账单接口 (/v1/dashboard/billing/subscription & usage)
    const apiBase = /\/v\d+$/i.test(pathname) ? clean : `${origin}/v1`;
    const subUrl = `${apiBase}/dashboard/billing/subscription`;
    const subRes = await fetchWithTimeout(subUrl, { method: 'GET', headers }, 10000);

    if (subRes.ok && subRes.json && (typeof subRes.json.hard_limit_usd === 'number' || typeof subRes.json.system_hard_limit_usd === 'number')) {
      const totalUsd = roundUsd(
        Number(subRes.json.hard_limit_usd ?? subRes.json.system_hard_limit_usd ?? 0)
      );

      const endDate = new Date();
      endDate.setDate(endDate.getDate() + 1);
      const startDate = new Date();
      startDate.setDate(startDate.getDate() - 99);

      const usageUrl = `${apiBase}/dashboard/billing/usage?start_date=${formatDate(startDate)}&end_date=${formatDate(endDate)}`;
      let usedUsd = null;
      try {
        const usageRes = await fetchWithTimeout(usageUrl, { method: 'GET', headers }, 10000);
        if (usageRes.ok && usageRes.json && typeof usageRes.json.total_usage === 'number') {
          usedUsd = roundUsd(usageRes.json.total_usage / 100);
        }
      } catch {
        // 用量接口失败时仍返回总额度
      }

      const remainingUsd = usedUsd !== null ? roundUsd(Math.max(0, totalUsd - usedUsd)) : null;
      const accessUntil = subRes.json.access_until && Number(subRes.json.access_until) > 0
        ? new Date(Number(subRes.json.access_until) * 1000).toISOString().slice(0, 10)
        : null;

      return {
        ok: true,
        unlimited: totalUsd >= 100000000,
        totalUsd: totalUsd >= 100000000 ? null : totalUsd,
        usedUsd,
        remainingUsd: totalUsd >= 100000000 ? null : remainingUsd,
        currency: '$',
        scope: 'token',
        expiresAt: accessUntil,
        source: '/v1/dashboard/billing/*',
        checkedAt,
        error: null,
      };
    }

    const errMsg = subRes.json?.error?.message || subRes.json?.message || `HTTP ${subRes.status}`;
    return {
      ok: false,
      unlimited: false,
      totalUsd: null,
      usedUsd: null,
      remainingUsd: null,
      currency: '$',
      scope: 'token',
      source: null,
      checkedAt,
      error: `该站点未开放 Key 余额查询接口（${errMsg}），可在编辑中配置自定义余额接口`,
    };
  } catch (err) {
    const message = err?.name === 'AbortError' ? '余额查询超时' : (err?.message || '余额查询失败');
    return {
      ok: false,
      unlimited: false,
      totalUsd: null,
      usedUsd: null,
      remainingUsd: null,
      currency: '$',
      scope: 'token',
      source: null,
      checkedAt,
      error: message,
    };
  }
}

const DELIVER_FILE_TOOL_DEF = {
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

const SANDBOX_TOOL_DEFS = [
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
 * 将通用消息数组转换为 OpenAI 协议格式
 */
function buildOpenAiMessages(messages, systemPrompt) {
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
 * 将通用消息数组转换为 Anthropic 协议格式
 */
function buildAnthropicMessages(messages) {
  const out = [];
  for (const m of messages || []) {
    if (!m || !m.role || m.role === 'system') continue;
    if (m.role === 'tool') {
      out.push({
        role: 'user',
        content: [
          {
            type: 'tool_result',
            tool_use_id: m.toolCallId || 'call_0',
            content: typeof m.content === 'string' ? m.content : JSON.stringify(m.content ?? ''),
          },
        ],
      });
      continue;
    }
    if (m.role === 'assistant' && Array.isArray(m.toolCalls) && m.toolCalls.length > 0) {
      const blocks = [];
      if (m.content) blocks.push({ type: 'text', text: String(m.content) });
      for (const tc of m.toolCalls) {
        let inputObj = {};
        try {
          inputObj = typeof tc.arguments === 'string' ? JSON.parse(tc.arguments || '{}') : (tc.arguments || {});
        } catch {
          inputObj = {};
        }
        blocks.push({
          type: 'tool_use',
          id: tc.id || `toolu_${Math.random().toString(36).slice(2, 8)}`,
          name: tc.name,
          input: inputObj,
        });
      }
      out.push({ role: 'assistant', content: blocks });
      continue;
    }
    if (m.role === 'user' && Array.isArray(m.images) && m.images.length > 0) {
      const blocks = [];
      for (const img of m.images) {
        const match = String(img?.dataUrl || '').match(/^data:([^;]+);base64,(.+)$/);
        if (match) {
          blocks.push({
            type: 'image',
            source: { type: 'base64', media_type: match[1], data: match[2] },
          });
        }
      }
      if (m.content) blocks.push({ type: 'text', text: String(m.content) });
      out.push({ role: 'user', content: blocks });
      continue;
    }
    out.push({ role: m.role === 'assistant' ? 'assistant' : 'user', content: String(m.content ?? '') });
  }
  return out;
}

/**
 * 将通用消息数组转换为 Gemini 协议格式
 */
function buildGeminiContents(messages) {
  const out = [];
  for (const m of messages || []) {
    if (!m || !m.role || m.role === 'system') continue;
    if (m.role === 'tool') {
      let respObj = { result: m.content };
      try {
        respObj = typeof m.content === 'string' ? JSON.parse(m.content) : (m.content || {});
      } catch {
        respObj = { result: String(m.content ?? '') };
      }
      out.push({
        role: 'user',
        parts: [{ functionResponse: { name: m.toolName || 'tool', response: respObj } }],
      });
      continue;
    }
    if (m.role === 'assistant' && Array.isArray(m.toolCalls) && m.toolCalls.length > 0) {
      const parts = [];
      if (m.content) parts.push({ text: String(m.content) });
      for (const tc of m.toolCalls) {
        let argsObj = {};
        try {
          argsObj = typeof tc.arguments === 'string' ? JSON.parse(tc.arguments || '{}') : (tc.arguments || {});
        } catch {
          argsObj = {};
        }
        parts.push({ functionCall: { name: tc.name, args: argsObj } });
      }
      out.push({ role: 'model', parts });
      continue;
    }
    const parts = [];
    if (m.role === 'user' && Array.isArray(m.images) && m.images.length > 0) {
      for (const img of m.images) {
        const match = String(img?.dataUrl || '').match(/^data:([^;]+);base64,(.+)$/);
        if (match) {
          parts.push({ inlineData: { mimeType: match[1], data: match[2] } });
        }
      }
    }
    if (m.content) parts.push({ text: String(m.content) });
    if (parts.length > 0) {
      out.push({ role: m.role === 'assistant' ? 'model' : 'user', parts });
    }
  }
  return out;
}

/**
 * 独立探针工作台：多轮流式对话（支持 TTFT、Reasoning、多模态图片与沙箱文件工具调用）
 * @param {{ baseUrl: string, apiKey: string, providerType?: string }} entry
 * @param {object} options
 * @param {(event: string, data: object) => void} emit
 * @param {AbortSignal} [externalSignal]
 */
export async function streamChatStudio(entry, options, emit, externalSignal) {
  const protocol = options?.protocol || resolveProtocol(entry.providerType);
  const model = String(options?.model || '').trim();
  const stream = options?.stream !== false;
  const maxTokens = Math.max(64, Math.min(131072, Number(options?.maxTokens) || 32768));
  const reasoningEffortRaw = String(options?.reasoningEffort || '').trim().toLowerCase();
  const reasoningEffort = ['off', 'low', 'medium', 'high'].includes(reasoningEffortRaw) ? reasoningEffortRaw : '';
  const systemPrompt = String(options?.systemPrompt || '').trim();
  const messages = Array.isArray(options?.messages) ? options.messages : [];
  const enableTools = Boolean(options?.enableTools);
  const enableDeliverFile = Boolean(options?.enableDeliverFile);
  const activeToolDefs = [
    ...(enableDeliverFile ? [DELIVER_FILE_TOOL_DEF] : []),
    ...(enableTools ? SANDBOX_TOOL_DEFS : []),
  ];
  const hasTools = activeToolDefs.length > 0;
  // 采用流式空闲超时（默认 180 秒）：只要上游持续吐字就自动续期，避免长思考被固定总时长误杀
  const idleTimeoutMs = Math.max(15000, Number(options?.idleTimeoutMs || options?.timeoutMs) || 180000);

  if (!model) {
    emit('done', { ok: false, error: '请先选择或填写测试模型', hint: '请填写模型 ID' });
    return;
  }

  let url = '';
  let headers = { 'Content-Type': 'application/json' };
  let payload = {};

  if (protocol === 'anthropic') {
    url = normalizeAnthropicUrls(entry.baseUrl).chatUrl;
    headers['x-api-key'] = entry.apiKey;
    headers['anthropic-version'] = '2023-06-01';
    payload = {
      model,
      max_tokens: maxTokens,
      stream,
      messages: buildAnthropicMessages(messages),
    };
    if (systemPrompt) payload.system = systemPrompt;
    if (reasoningEffort === 'off') {
      payload.thinking = { type: 'disabled' };
    } else if (reasoningEffort) {
      const budgetMap = { low: 2048, medium: 8192, high: 24576 };
      const budget = Math.min(budgetMap[reasoningEffort], Math.max(1024, maxTokens - 1024));
      if (maxTokens <= budget) payload.max_tokens = budget + 4096;
      payload.thinking = { type: 'enabled', budget_tokens: budget };
    }
    if (hasTools) {
      payload.tools = activeToolDefs.map((t) => ({
        name: t.name,
        description: t.description,
        input_schema: t.parameters,
      }));
    }
  } else if (protocol === 'gemini') {
    url = normalizeGeminiUrls(entry.baseUrl, model, stream).chatUrl;
    headers['x-goog-api-key'] = entry.apiKey;
    payload = {
      contents: buildGeminiContents(messages),
      generationConfig: { maxOutputTokens: maxTokens },
    };
    if (reasoningEffort === 'off') {
      payload.generationConfig.thinkingConfig = { thinkingBudget: 0 };
    } else if (reasoningEffort) {
      const budgetMap = { low: 1024, medium: 4096, high: 16384 };
      payload.generationConfig.thinkingConfig = { thinkingBudget: budgetMap[reasoningEffort] };
    }
    if (systemPrompt) {
      payload.systemInstruction = { parts: [{ text: systemPrompt }] };
    }
    if (hasTools) {
      payload.tools = [{ functionDeclarations: activeToolDefs }];
    }
  } else {
    url = normalizeOpenAiUrls(entry.baseUrl).chatUrl;
    headers.Authorization = `Bearer ${entry.apiKey}`;
    payload = {
      model,
      max_tokens: maxTokens,
      stream,
      messages: buildOpenAiMessages(messages, systemPrompt),
    };
    if (stream) {
      payload.stream_options = { include_usage: true };
    }
    if (reasoningEffort === 'off') {
      // 兼顾智谱 GLM (thinking.type=disabled) 与 Qwen3/vLLM/SiliconFlow (enable_thinking=false)，遇不兼容中转由下方 400 自适应降级
      payload.thinking = { type: 'disabled' };
      payload.enable_thinking = false;
    } else if (reasoningEffort) {
      payload.reasoning_effort = reasoningEffort;
    }
    if (hasTools) {
      payload.tools = activeToolDefs.map((t) => ({
        type: 'function',
        function: {
          name: t.name,
          description: t.description,
          parameters: t.parameters,
        },
      }));
    }
  }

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
  resetIdleTimer();
  const onExternalAbort = () => {
    abortReason = 'user';
    controller.abort();
  };
  if (externalSignal) {
    if (externalSignal.aborted) {
      abortReason = 'user';
      controller.abort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  const start = performance.now();
  let ttftMs = null;
  let usage = null;
  let finishReason = null;
  let sawDoneMarker = false;
  let reasoningChars = 0;
  let contentChars = 0;
  let isSseStream = false;
  const markTtft = () => {
    if (ttftMs === null) {
      ttftMs = Math.round(performance.now() - start);
      emit('ttft', { ttftMs });
    }
  };

  const extractUpstreamErr = (raw) => {
    const s = String(raw || '').trim();
    if (!s) return '';
    try {
      const obj = JSON.parse(s);
      const msg = obj?.error?.message || obj?.message || obj?.detail || (typeof obj?.error === 'string' ? obj.error : '');
      if (msg) return String(msg).trim().slice(0, 500);
    } catch {}
    return s.slice(0, 500);
  };

  try {
    let res = await fetch(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: controller.signal,
    });

    // 针对常见中转站 HTTP 400 参数兼容差异，自动降级不兼容字段并静默重试一次
    if (res.status === 400) {
      const firstRaw = await res.text();
      const lower = firstRaw.toLowerCase();
      let patched = false;
      const retryPayload = JSON.parse(JSON.stringify(payload));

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
      if (retryPayload.thinking && (hasThinkingErr || lower.includes('extra_forbidden') || lower.includes('unrecognized') || lower.includes('unknown field'))) {
        delete retryPayload.thinking;
        patched = true;
      }
      if (Object.prototype.hasOwnProperty.call(retryPayload, 'enable_thinking') && (lower.includes('enable_thinking') || lower.includes('思考') || lower.includes('always think') || lower.includes('cannot disable') || lower.includes('extra_forbidden') || lower.includes('unrecognized') || lower.includes('unknown field'))) {
        delete retryPayload.enable_thinking;
        patched = true;
      }
      // 若上游明确提示“始终思考，不支持关闭思考，请使用 low...”，自动平滑降级为 low 档继续发送
      if (reasoningEffort === 'off' && patched && (lower.includes('始终思考') || lower.includes('不支持关闭思考') || lower.includes('always think')) && lower.includes('low') && protocol === 'openai') {
        retryPayload.reasoning_effort = 'low';
      }
      if (retryPayload.generationConfig?.thinkingConfig && (lower.includes('thinkingconfig') || lower.includes('thinking_config') || lower.includes('thinkingbudget'))) {
        delete retryPayload.generationConfig.thinkingConfig;
        patched = true;
      }
      if (retryPayload.max_tokens && lower.includes('max_completion_tokens')) {
        retryPayload.max_completion_tokens = retryPayload.max_tokens;
        delete retryPayload.max_tokens;
        patched = true;
      } else if (retryPayload.max_tokens > 4096 && (lower.includes('max_tokens') || lower.includes('token') || lower.includes('range') || lower.includes('exceed') || lower.includes('maximum'))) {
        const capMatch = firstRaw.match(/(?:<=|max(?:imum)?\s*(?:is|of|:)?|limit\s*(?:is|of|:)?|\[1,\s*)(\d{3,6})/i);
        const fallbackCap = retryPayload.max_tokens > 16384 ? 16384 : (retryPayload.max_tokens > 8192 ? 8192 : 4096);
        const targetCap = capMatch ? Math.max(256, Math.min(retryPayload.max_tokens - 1, Number(capMatch[1]))) : fallbackCap;
        if (targetCap < retryPayload.max_tokens) {
          retryPayload.max_tokens = targetCap;
          patched = true;
        }
      }
      if (retryPayload.generationConfig?.maxOutputTokens > 8192 && (lower.includes('maxoutputtokens') || lower.includes('max_output_tokens') || lower.includes('limit'))) {
        retryPayload.generationConfig.maxOutputTokens = 8192;
        patched = true;
      }

      if (patched) {
        resetIdleTimer();
        res = await fetch(url, {
          method: 'POST',
          headers,
          body: JSON.stringify(retryPayload),
          signal: controller.signal,
        });
      } else {
        const diagHeaders = extractDiagHeaders(res.headers);
        emit('meta', { status: res.status, headers: diagHeaders, model, protocol });
        emit('done', {
          ok: false,
          status: res.status,
          latencyMs: Math.round(performance.now() - start),
          ttftMs,
          headers: diagHeaders,
          error: extractUpstreamErr(firstRaw) || `HTTP ${res.status}`,
          hint: diagnoseHttpError(res.status, firstRaw),
        });
        return;
      }
    }

    const diagHeaders = extractDiagHeaders(res.headers);
    emit('meta', { status: res.status, headers: diagHeaders, model, protocol });

    if (!res.ok) {
      const rawText = await res.text();
      emit('done', {
        ok: false,
        status: res.status,
        latencyMs: Math.round(performance.now() - start),
        ttftMs,
        headers: diagHeaders,
        error: extractUpstreamErr(rawText) || `HTTP ${res.status}`,
        hint: diagnoseHttpError(res.status, rawText),
      });
      return;
    }

    const toolCallsMap = new Map();
    const recordToolCall = (idx, patch) => {
      const key = String(idx);
      const cur = toolCallsMap.get(key) || { id: '', name: '', arguments: '' };
      if (patch.id) cur.id = patch.id;
      if (patch.name) cur.name = patch.name;
      if (patch.argumentsDelta) cur.arguments += patch.argumentsDelta;
      if (patch.argumentsFull !== undefined) cur.arguments = patch.argumentsFull;
      toolCallsMap.set(key, cur);
    };

    const ct = (res.headers.get('content-type') || '').toLowerCase();
    const isSse = stream && (ct.includes('text/event-stream') || ct.includes('text/plain'));
    isSseStream = isSse;

    if (!isSse || !res.body) {
      const rawText = await res.text();
      let data = null;
      try {
        data = JSON.parse(rawText);
      } catch {
        data = null;
      }
      if (data) {
        if (protocol === 'anthropic') {
          usage = data.usage || null;
          if (data.stop_reason) finishReason = data.stop_reason;
          for (const block of data.content || []) {
            if (block.type === 'thinking' && block.thinking) {
              markTtft();
              emit('reasoning', { delta: block.thinking });
            } else if (block.type === 'text' && block.text) {
              markTtft();
              emit('content', { delta: block.text });
            } else if (block.type === 'tool_use') {
              markTtft();
              recordToolCall(block.id || toolCallsMap.size, {
                id: block.id,
                name: block.name,
                argumentsFull: JSON.stringify(block.input || {}),
              });
            }
          }
        } else if (protocol === 'gemini') {
          usage = data.usageMetadata || null;
          if (data.candidates?.[0]?.finishReason) finishReason = data.candidates[0].finishReason;
          const parts = data.candidates?.[0]?.content?.parts || [];
          for (const part of parts) {
            if (part.thought && part.text) {
              markTtft();
              emit('reasoning', { delta: part.text });
            } else if (part.text) {
              markTtft();
              emit('content', { delta: part.text });
            } else if (part.functionCall) {
              markTtft();
              recordToolCall(toolCallsMap.size, {
                id: `gem_${toolCallsMap.size}`,
                name: part.functionCall.name,
                argumentsFull: JSON.stringify(part.functionCall.args || {}),
              });
            }
          }
        } else {
          usage = data.usage || null;
          if (data.choices?.[0]?.finish_reason) finishReason = data.choices[0].finish_reason;
          const msg = data.choices?.[0]?.message || {};
          const msgReasoning = msg.reasoning_content || msg.reasoning || msg.thinking || '';
          if (msgReasoning) {
            markTtft();
            reasoningChars += msgReasoning.length;
            emit('reasoning', { delta: msgReasoning });
          }
          if (msg.content) {
            markTtft();
            contentChars += msg.content.length;
            emit('content', { delta: msg.content });
          }
          if (Array.isArray(msg.tool_calls)) {
            markTtft();
            msg.tool_calls.forEach((tc, i) => {
              recordToolCall(i, {
                id: tc.id || `call_${i}`,
                name: tc.function?.name || '',
                argumentsFull: tc.function?.arguments || '{}',
              });
            });
          }
        }
      } else if (rawText) {
        markTtft();
        emit('content', { delta: rawText });
      }
    } else {
      const reader = res.body.getReader();
      const decoder = new TextDecoder('utf-8');
      let buffer = '';
      let anthropicBlockIdx = 0;

      const processSseLine = (rawLine) => {
        const line = rawLine.trim();
        if (!line.startsWith('data:')) return;
        const payloadStr = line.slice(5).trim();
        if (!payloadStr) return;
        if (payloadStr === '[DONE]') {
          sawDoneMarker = true;
          return;
        }

        let evt = null;
        try {
          evt = JSON.parse(payloadStr);
        } catch {
          return;
        }

        if (protocol === 'anthropic') {
          if (evt.type === 'message_stop') {
            sawDoneMarker = true;
          } else if (evt.type === 'message_start' && evt.message?.usage) {
            usage = { ...(usage || {}), ...evt.message.usage };
          } else if (evt.type === 'message_delta') {
            if (evt.usage) usage = { ...(usage || {}), ...evt.usage };
            if (evt.delta?.stop_reason) finishReason = evt.delta.stop_reason;
          } else if (evt.type === 'content_block_start' && evt.content_block?.type === 'tool_use') {
            anthropicBlockIdx = evt.index ?? toolCallsMap.size;
            markTtft();
            recordToolCall(anthropicBlockIdx, {
              id: evt.content_block.id || `toolu_${anthropicBlockIdx}`,
              name: evt.content_block.name || '',
            });
          } else if (evt.type === 'content_block_delta') {
            const d = evt.delta || {};
            if (d.type === 'thinking_delta' && d.thinking) {
              markTtft();
              reasoningChars += d.thinking.length;
              emit('reasoning', { delta: d.thinking });
            } else if (d.type === 'text_delta' && d.text) {
              markTtft();
              contentChars += d.text.length;
              emit('content', { delta: d.text });
            } else if (d.type === 'input_json_delta' && d.partial_json) {
              recordToolCall(evt.index ?? anthropicBlockIdx, { argumentsDelta: d.partial_json });
            }
          }
        } else if (protocol === 'gemini') {
          if (evt.usageMetadata) usage = evt.usageMetadata;
          if (evt.candidates?.[0]?.finishReason) {
            finishReason = evt.candidates[0].finishReason;
            sawDoneMarker = true;
          }
          const parts = evt.candidates?.[0]?.content?.parts || [];
          for (const part of parts) {
            if (part.thought && part.text) {
              markTtft();
              reasoningChars += part.text.length;
              emit('reasoning', { delta: part.text });
            } else if (part.text) {
              markTtft();
              contentChars += part.text.length;
              emit('content', { delta: part.text });
            } else if (part.functionCall) {
              markTtft();
              recordToolCall(toolCallsMap.size, {
                id: `gem_${toolCallsMap.size}`,
                name: part.functionCall.name,
                argumentsFull: JSON.stringify(part.functionCall.args || {}),
              });
            }
          }
        } else {
          if (evt.usage) usage = evt.usage;
          if (evt.choices?.[0]?.finish_reason) finishReason = evt.choices[0].finish_reason;
          const delta = evt.choices?.[0]?.delta || {};
          const reasoningDelta = delta.reasoning_content || delta.reasoning || delta.thinking || '';
          if (reasoningDelta) {
            markTtft();
            reasoningChars += reasoningDelta.length;
            emit('reasoning', { delta: reasoningDelta });
          }
          if (delta.content) {
            markTtft();
            contentChars += delta.content.length;
            emit('content', { delta: delta.content });
          }
          if (Array.isArray(delta.tool_calls)) {
            markTtft();
            for (const tc of delta.tool_calls) {
              const idx = tc.index ?? 0;
              recordToolCall(idx, {
                id: tc.id || undefined,
                name: tc.function?.name || undefined,
                argumentsDelta: tc.function?.arguments || '',
              });
            }
          }
        }
      };

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        resetIdleTimer();
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split(/\r?\n/);
        buffer = lines.pop() || '';
        for (const rawLine of lines) processSseLine(rawLine);
      }
      buffer += decoder.decode();
      if (buffer.trim()) {
        for (const rawLine of buffer.split(/\r?\n/)) processSseLine(rawLine);
      }
    }

    const calls = Array.from(toolCallsMap.values()).filter((c) => c.name);
    if (calls.length > 0) {
      emit('tool_calls', { calls });
    }

    // 检测上游静默断流：SSE 连接提前关闭且未收到结束标记与 finish_reason（常见于中转站/Cloudflare 思考超时断流）
    const streamDropped =
      isSseStream &&
      !sawDoneMarker &&
      !finishReason &&
      calls.length === 0 &&
      (reasoningChars > 0 || contentChars > 0);
    const effectiveFinishReason = finishReason || (streamDropped ? 'stream_dropped' : null);
    const truncated =
      streamDropped || ['length', 'max_tokens', 'MAX_TOKENS'].includes(String(effectiveFinishReason || ''));

    emit('done', {
      ok: true,
      status: res.status,
      ttftMs,
      latencyMs: Math.round(performance.now() - start),
      usage,
      finishReason: effectiveFinishReason,
      truncated,
      streamDropped,
      headers: diagHeaders,
    });
  } catch (err) {
    const aborted = err?.name === 'AbortError';
    const isIdleTimeout = aborted && abortReason === 'timeout';
    const hasPartial = reasoningChars > 0 || contentChars > 0;
    const streamDropped = !aborted || isIdleTimeout ? hasPartial : false;
    const idleSec = Math.round(idleTimeoutMs / 1000);
    emit('done', {
      ok: false,
      aborted,
      latencyMs: Math.round(performance.now() - start),
      ttftMs,
      finishReason: finishReason || (isIdleTimeout ? 'idle_timeout' : (streamDropped ? 'stream_dropped' : null)),
      truncated: streamDropped,
      streamDropped,
      error: isIdleTimeout
        ? `上游连续 ${idleSec} 秒无响应，已自动断开`
        : (aborted ? '已手动停止生成' : (err?.message || '流式对话失败')),
      hint: isIdleTimeout
        ? '上游长时间未吐出任何新内容，可能是中转站超时或断流；可点击「带着已有思路继续生成」续写'
        : (aborted ? '用户取消生成' : (streamDropped ? '上游在流式输出途中意外断开连接，可点击「带着已有思路继续生成」续写' : '请检查 Base URL、网络或模型名称')),
    });
  } finally {
    if (timer) clearTimeout(timer);
    if (externalSignal) externalSignal.removeEventListener('abort', onExternalAbort);
  }
}
