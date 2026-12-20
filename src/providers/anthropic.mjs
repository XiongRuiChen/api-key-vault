/**
 * Anthropic Messages 协议适配器（请求构造、thinking.budget_tokens、tool_use 增量拼装与 400 回退）
 */
import { USER_AGENT, parseBaseUrl } from './sse.mjs';

const ANTHROPIC_VERSION = '2023-06-01';

/**
 * 拼装 Anthropic 协议的 messages 与 models 地址
 * @param {string} baseUrl
 */
export function normalizeAnthropicUrls(baseUrl) {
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
 * 构造 Anthropic 模型列表探测请求
 */
export function buildAnthropicModelsRequest(entry) {
  const headers = {
    Accept: 'application/json',
    'User-Agent': USER_AGENT,
    'anthropic-version': ANTHROPIC_VERSION,
  };
  if (entry.apiKey) headers['x-api-key'] = entry.apiKey;
  return {
    url: normalizeAnthropicUrls(entry.baseUrl).modelsUrl,
    headers,
  };
}

/**
 * 构造 Anthropic 单次对话探针请求
 */
export function buildAnthropicProbeRequest(entry, { model, prompt, stream, maxTokens }) {
  const headers = {
    'Content-Type': 'application/json',
    'User-Agent': USER_AGENT,
    'anthropic-version': ANTHROPIC_VERSION,
  };
  if (entry.apiKey) headers['x-api-key'] = entry.apiKey;
  return {
    url: normalizeAnthropicUrls(entry.baseUrl).chatUrl,
    headers,
    payload: {
      model,
      max_tokens: maxTokens,
      messages: [{ role: 'user', content: prompt }],
      stream,
    },
  };
}

/**
 * 将通用消息数组转换为 Anthropic Messages 格式
 */
export function buildAnthropicMessages(messages) {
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
 * 构造 Anthropic 工作台多轮对话请求
 */
export function buildAnthropicStudioRequest(entry, options, activeToolDefs = []) {
  const { model, stream, maxTokens, reasoningEffort, systemPrompt, messages } = options;
  const headers = {
    'Content-Type': 'application/json',
    'x-api-key': entry.apiKey,
    'anthropic-version': ANTHROPIC_VERSION,
  };
  const payload = {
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
  if (activeToolDefs.length > 0) {
    payload.tools = activeToolDefs.map((t) => ({
      name: t.name,
      description: t.description,
      input_schema: t.parameters,
    }));
  }
  return {
    url: normalizeAnthropicUrls(entry.baseUrl).chatUrl,
    headers,
    payload,
  };
}

/**
 * 提取 Anthropic 流式单块的正文、思考内容与用量（用于轻量对话探针）
 */
export function extractAnthropicStreamParts(obj) {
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

/**
 * 提取 Anthropic 非流式响应的正文、思考内容与用量（用于轻量对话探针）
 */
export function extractAnthropicNonStreamParts(data) {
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

/**
 * 解析 Anthropic 非流式工作台响应并写入 sink
 */
export function parseAnthropicNonStream(data, sink) {
  sink.setUsage(data.usage || null);
  if (data.stop_reason) sink.setFinishReason(data.stop_reason);
  for (const block of data.content || []) {
    if (block.type === 'thinking' && block.thinking) {
      sink.onReasoning(block.thinking);
    } else if (block.type === 'text' && block.text) {
      sink.onContent(block.text);
    } else if (block.type === 'tool_use') {
      sink.onToolCall(block.id || sink.getToolCallCount(), {
        id: block.id,
        name: block.name,
        argumentsFull: JSON.stringify(block.input || {}),
      });
    }
  }
}

/**
 * 创建 Anthropic 流式 SSE 事件解析器
 */
export function createAnthropicStreamParser(sink) {
  let activeBlockIdx = 0;
  return (evt) => {
    if (evt.type === 'message_stop') {
      sink.markDone();
    } else if (evt.type === 'message_start' && evt.message?.usage) {
      sink.setUsage(evt.message.usage, true);
    } else if (evt.type === 'message_delta') {
      if (evt.usage) sink.setUsage(evt.usage, true);
      if (evt.delta?.stop_reason) sink.setFinishReason(evt.delta.stop_reason);
    } else if (evt.type === 'content_block_start' && evt.content_block?.type === 'tool_use') {
      activeBlockIdx = evt.index ?? sink.getToolCallCount();
      sink.onToolCall(activeBlockIdx, {
        id: evt.content_block.id || `toolu_${activeBlockIdx}`,
        name: evt.content_block.name || '',
      });
    } else if (evt.type === 'content_block_delta') {
      const d = evt.delta || {};
      if (d.type === 'thinking_delta' && d.thinking) {
        sink.onReasoning(d.thinking);
      } else if (d.type === 'text_delta' && d.text) {
        sink.onContent(d.text);
      } else if (d.type === 'input_json_delta' && d.partial_json) {
        sink.appendToolCallDelta(evt.index ?? activeBlockIdx, { argumentsDelta: d.partial_json });
      }
    }
  };
}

/**
 * 针对 Anthropic 协议上游 HTTP 400 参数差异执行智能降级修补
 * @param {object} payload
 * @param {string} firstRaw
 */
export function patchAnthropicRetryPayload(payload, firstRaw) {
  const lower = String(firstRaw || '').toLowerCase();
  const retryPayload = JSON.parse(JSON.stringify(payload));
  let patched = false;

  const hasThinkingErr =
    /(?:^|[^a-z0-9_])thinking(?:[^a-z0-9_]|$)/.test(lower) ||
    lower.includes('budget_tokens') ||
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

export const anthropicProvider = {
  protocol: 'anthropic',
  normalizeUrls: normalizeAnthropicUrls,
  buildModelsRequest: buildAnthropicModelsRequest,
  buildProbeRequest: buildAnthropicProbeRequest,
  buildStudioRequest: buildAnthropicStudioRequest,
  extractStreamParts: extractAnthropicStreamParts,
  extractNonStreamParts: extractAnthropicNonStreamParts,
  parseNonStream: parseAnthropicNonStream,
  createStreamParser: createAnthropicStreamParser,
  patchRetryPayload: patchAnthropicRetryPayload,
};
