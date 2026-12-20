/**
 * 通用 HTTP / SSE 流式传输解析、超时控制与断流检测工具集
 */

export const USER_AGENT = 'api-key-vault/0.1.6';
export const DEFAULT_TIMEOUT_MS = 15000;
export const DEFAULT_CHAT_TIMEOUT_MS = 30000;
export const DEFAULT_PROMPT = '请只回复 "OK" 两个字母，不要输出其他内容。';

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
 * 带超时控制的 fetch 封装
 * @param {string} url
 * @param {RequestInit} options
 * @param {number} timeoutMs
 */
export async function fetchWithTimeout(url, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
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
 * 解析 SSE ReadableStream：UTF-8 流式解码、逐行拆帧、尾缓冲 flush 与 [DONE] 检测
 * @param {ReadableStream<Uint8Array>} body
 * @param {{ onJson?: (evt: any) => void, onDone?: () => void, onActivity?: () => void, collectRaw?: boolean }} [handlers]
 */
export async function consumeSseStream(body, handlers = {}) {
  const { onJson, onDone, onActivity, collectRaw = false } = handlers;
  const reader = body.getReader();
  const decoder = new TextDecoder('utf-8');
  let buffer = '';
  let rawText = '';
  let sawDoneMarker = false;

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

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    if (onActivity) onActivity();
    const chunk = decoder.decode(value, { stream: true });
    if (collectRaw) rawText += chunk;
    buffer += chunk;

    const lines = buffer.split(/\r?\n/);
    buffer = lines.pop() || '';
    for (const rawLine of lines) processLine(rawLine);
  }

  // 刷新 UTF-8 解码器残余字节与缺少末尾换行的尾行缓冲
  const tail = decoder.decode();
  if (tail) {
    if (collectRaw) rawText += tail;
    buffer += tail;
  }
  if (buffer.trim()) {
    for (const rawLine of buffer.split(/\r?\n/)) processLine(rawLine);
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
