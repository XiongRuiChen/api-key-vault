/**
 * Google Gemini 协议适配器（streamGenerateContent 请求构造、thinkingConfig、functionCall 解析与 400 回退）
 */
import { USER_AGENT, parseBaseUrl } from './sse.mjs';

/**
 * 拼装 Gemini 协议的 generateContent 与 models 地址
 * @param {string} baseUrl
 * @param {string} model
 * @param {boolean} stream
 */
export function normalizeGeminiUrls(baseUrl, model, stream) {
  const { clean, pathname } = parseBaseUrl(baseUrl);
  const prefix = pathname.includes('/v1beta') || pathname.includes('/v1') ? clean : `${clean}/v1beta`;
  const cleanModel = String(model || 'gemini-2.5-flash').trim().replace(/^models\//, '');
  if (!cleanModel || !/^[a-zA-Z0-9._:/-]+$/.test(cleanModel) || cleanModel.includes('..')) {
    throw new Error('非法 Gemini 模型名称：禁止包含路径穿越或查询参数字符');
  }
  const encodedModel = cleanModel
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
  const action = stream ? 'streamGenerateContent?alt=sse' : 'generateContent';
  return {
    chatUrl: `${prefix}/models/${encodedModel}:${action}`,
    modelsUrl: `${prefix}/models`,
  };
}

/**
 * 构造 Gemini 模型列表探测请求
 */
export function buildGeminiModelsRequest(entry) {
  const headers = {
    Accept: 'application/json',
    'User-Agent': USER_AGENT,
  };
  if (entry.apiKey) headers['x-goog-api-key'] = entry.apiKey;
  return {
    url: normalizeGeminiUrls(entry.baseUrl, 'gemini-2.5-flash', false).modelsUrl,
    headers,
  };
}

/**
 * 构造 Gemini 单次对话探针请求
 */
export function buildGeminiProbeRequest(entry, { model, prompt, stream, maxTokens }) {
  const headers = {
    'Content-Type': 'application/json',
    'User-Agent': USER_AGENT,
  };
  if (entry.apiKey) headers['x-goog-api-key'] = entry.apiKey;
  return {
    url: normalizeGeminiUrls(entry.baseUrl, model, stream).chatUrl,
    headers,
    payload: {
      contents: [{ parts: [{ text: prompt }] }],
      generationConfig: { maxOutputTokens: maxTokens },
    },
  };
}

/**
 * 将通用消息数组转换为 Gemini contents 格式
 */
export function buildGeminiContents(messages) {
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
 * 构造 Gemini 工作台多轮对话请求
 */
export function buildGeminiStudioRequest(entry, options, activeToolDefs = []) {
  const { model, stream, maxTokens, reasoningEffort, systemPrompt, messages } = options;
  const headers = {
    'Content-Type': 'application/json',
    'x-goog-api-key': entry.apiKey,
  };
  const payload = {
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
  if (activeToolDefs.length > 0) {
    payload.tools = [{ functionDeclarations: activeToolDefs }];
  }
  return {
    url: normalizeGeminiUrls(entry.baseUrl, model, stream).chatUrl,
    headers,
    payload,
  };
}

/**
 * 提取 Gemini 流式单块的正文、思考内容与用量（用于轻量对话探针）
 */
export function extractGeminiStreamParts(obj) {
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

/**
 * 提取 Gemini 非流式响应的正文、思考内容与用量（用于轻量对话探针）
 */
export function extractGeminiNonStreamParts(data) {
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

/**
 * 分发 Gemini candidate parts 到工作台 sink
 */
function dispatchGeminiParts(parts, sink) {
  for (const part of parts) {
    if (part.thought && part.text) {
      sink.onReasoning(part.text);
    } else if (part.text) {
      sink.onContent(part.text);
    } else if (part.functionCall) {
      const idx = sink.getToolCallCount();
      sink.onToolCall(idx, {
        id: `gem_${idx}`,
        name: part.functionCall.name,
        argumentsFull: JSON.stringify(part.functionCall.args || {}),
      });
    }
  }
}

/**
 * 解析 Gemini 非流式工作台响应并写入 sink
 */
export function parseGeminiNonStream(data, sink) {
  sink.setUsage(data.usageMetadata || null);
  if (data.candidates?.[0]?.finishReason) {
    sink.setFinishReason(data.candidates[0].finishReason);
  }
  dispatchGeminiParts(data.candidates?.[0]?.content?.parts || [], sink);
}

/**
 * 创建 Gemini 流式 SSE 事件解析器
 */
export function createGeminiStreamParser(sink) {
  return (evt) => {
    if (evt.usageMetadata) sink.setUsage(evt.usageMetadata);
    if (evt.candidates?.[0]?.finishReason) {
      sink.setFinishReason(evt.candidates[0].finishReason);
      sink.markDone();
    }
    dispatchGeminiParts(evt.candidates?.[0]?.content?.parts || [], sink);
  };
}

/**
 * 针对 Gemini 上游 HTTP 400 参数差异执行智能降级修补
 * @param {object} payload
 * @param {string} firstRaw
 */
export function patchGeminiRetryPayload(payload, firstRaw) {
  const lower = String(firstRaw || '').toLowerCase();
  const retryPayload = JSON.parse(JSON.stringify(payload));
  let patched = false;

  if (
    retryPayload.generationConfig?.thinkingConfig &&
    (lower.includes('thinkingconfig') ||
      lower.includes('thinking_config') ||
      lower.includes('thinkingbudget') ||
      lower.includes('thinking_budget'))
  ) {
    delete retryPayload.generationConfig.thinkingConfig;
    patched = true;
  }
  if (
    retryPayload.generationConfig?.maxOutputTokens > 8192 &&
    (lower.includes('maxoutputtokens') || lower.includes('max_output_tokens') || lower.includes('limit'))
  ) {
    retryPayload.generationConfig.maxOutputTokens = 8192;
    patched = true;
  }

  return { patched, payload: retryPayload };
}

export const geminiProvider = {
  protocol: 'gemini',
  normalizeUrls: normalizeGeminiUrls,
  buildModelsRequest: buildGeminiModelsRequest,
  buildProbeRequest: buildGeminiProbeRequest,
  buildStudioRequest: buildGeminiStudioRequest,
  extractStreamParts: extractGeminiStreamParts,
  extractNonStreamParts: extractGeminiNonStreamParts,
  parseNonStream: parseGeminiNonStream,
  createStreamParser: createGeminiStreamParser,
  patchRetryPayload: patchGeminiRetryPayload,
};
