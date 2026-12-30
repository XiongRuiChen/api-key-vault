/**
 * 探针与对话工作台统一门面：路由 OpenAI / Anthropic / Gemini 协议适配器、余额查询与流式调度
 */
import {
  DEFAULT_CHAT_TIMEOUT_MS,
  DEFAULT_PROMPT,
  DEFAULT_TIMEOUT_MS,
  DELIVER_FILE_TOOL_DEF,
  DIAG_HEADER_KEYS,
  MAX_RESPONSE_BYTES,
  SANDBOX_TOOL_DEFS,
  assertNoRedirect,
  assertSafeOutboundUrl,
  buildStreamErrorDone,
  consumeSseStream,
  createIdleAbortController,
  createStreamSink,
  diagnoseHttpError,
  evaluateStreamCompletion,
  extractDiagHeaders,
  extractUpstreamError,
  fetchWithTimeout,
  getActiveToolDefs,
  pinnedFetch,
  readResponseTextWithLimit,
} from './providers/sse.mjs';
import { openaiProvider, queryBalance, queryCustomBalance } from './providers/openai.mjs';
import { anthropicProvider } from './providers/anthropic.mjs';
import { geminiProvider } from './providers/gemini.mjs';

export {
  DEFAULT_CHAT_TIMEOUT_MS,
  DEFAULT_PROMPT,
  DEFAULT_TIMEOUT_MS,
  DELIVER_FILE_TOOL_DEF,
  DIAG_HEADER_KEYS,
  SANDBOX_TOOL_DEFS,
  queryBalance,
  queryCustomBalance,
};

const PROVIDERS = {
  openai: openaiProvider,
  anthropic: anthropicProvider,
  gemini: geminiProvider,
};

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
 * 测试中转站连通性并拉取可用模型列表（支持 OpenAI / Anthropic / Gemini）
 * @param {{ baseUrl: string, apiKey: string, providerType?: string }} entry
 */
export async function testConnectivityAndModels(entry, options = {}) {
  const testedAt = new Date().toISOString();
  const protocol = resolveProtocol(entry.providerType);
  const provider = PROVIDERS[protocol];
  const allowLocalRelay = Boolean(options?.allowLocalRelay ?? entry?.allowLocalRelay);
  let url = '';

  try {
    const req = provider.buildModelsRequest(entry);
    url = req.url;
    const res = await fetchWithTimeout(
      url,
      { method: 'GET', headers: req.headers, allowLocalRelay },
      DEFAULT_TIMEOUT_MS,
    );

    if (!res.ok) {
      const detail = res.json?.error?.message || res.json?.message || res.text.slice(0, 180) || `HTTP ${res.status}`;
      return {
        models: null,
        lastTest: {
          ok: false, protocol, requestUrl: url, status: res.status, latencyMs: res.latencyMs,
          modelCount: 0, headers: res.headers, testedAt,
          hint: diagnoseHttpError(res.status, res.text), error: `HTTP ${res.status}: ${detail}`,
        },
      };
    }

    const rawList = Array.isArray(res.json?.data)
      ? res.json.data
      : Array.isArray(res.json?.models)
        ? res.json.models
        : Array.isArray(res.json)
          ? res.json
          : [];
    const models = [...new Set(
      rawList
        .map((item) => (typeof item === 'string' ? item : String(item?.id || item?.name || '').replace(/^models\//, '')))
        .map((m) => m.trim())
        .filter(Boolean)
    )].sort((a, b) => a.localeCompare(b));

    return {
      models,
      lastTest: {
        ok: true, protocol, requestUrl: url, status: res.status, latencyMs: res.latencyMs,
        modelCount: models.length, headers: res.headers, testedAt, hint: null, error: null,
      },
    };
  } catch (err) {
    const message = err?.name === 'AbortError' ? '请求超时（15秒）' : (err?.message || '网络连接失败');
    return {
      models: null,
      lastTest: {
        ok: false, protocol, requestUrl: url, status: 0, latencyMs: null,
        modelCount: 0, headers: {}, testedAt, hint: message, error: message,
      },
    };
  }
}

/**
 * 执行真实对话探针（支持 OpenAI / Anthropic / Gemini，支持流式测 TTFT）
 * @param {{ baseUrl: string, apiKey: string, providerType?: string }} entry
 * @param {{ model: string, prompt?: string, stream?: boolean, maxTokens?: number, protocol?: string }} options
 */
export async function executeChatProbe(entry, options = {}) {
  const testedAt = new Date().toISOString();
  const protocol = options.protocol ? resolveProtocol(options.protocol) : resolveProtocol(entry.providerType);
  const provider = PROVIDERS[protocol];
  const model = String(options.model || '').trim();
  const prompt = String(options.prompt || DEFAULT_PROMPT).trim() || DEFAULT_PROMPT;
  const stream = options.stream !== false;
  const maxTokens = Number(options.maxTokens) > 0 ? Number(options.maxTokens) : 256;

  if (!model) {
    return { ok: false, protocol, model: '', status: 0, testedAt, hint: '请先选择或填写要测试的模型名称。', error: '缺少模型名称' };
  }

  const allowLocalRelay = Boolean(options?.allowLocalRelay ?? entry?.allowLocalRelay);

  let req;
  try {
    req = provider.buildProbeRequest(entry, { model, prompt, stream, maxTokens });
    assertSafeOutboundUrl(req.url, { allowLocalRelay });
  } catch (err) {
    return { ok: false, protocol, model, status: 0, testedAt, hint: `地址解析失败：${err.message}`, error: err.message };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DEFAULT_CHAT_TIMEOUT_MS);
  const startedAt = performance.now();
  const makeFail = (status, latencyMs, headers, hint, error) => ({
    ok: false, protocol, model, stream, requestUrl: req.url, status, latencyMs, ttftMs: null, headers, testedAt, hint, error,
  });

  try {
    const res = await pinnedFetch(req.url, {
      method: 'POST',
      headers: req.headers,
      body: JSON.stringify(req.payload),
      allowLocalRelay,
      lookupFn: options?.lookupFn,
      redirect: 'manual',
      signal: controller.signal,
    });
    assertNoRedirect(res);
    const diagHeaders = extractDiagHeaders(res.headers);
    const contentType = String(res.headers.get('content-type') || '').toLowerCase();

    if (!res.ok) {
      const body = await readResponseTextWithLimit(res, MAX_RESPONSE_BYTES);
      return makeFail(res.status, Math.round(performance.now() - startedAt), diagHeaders, diagnoseHttpError(res.status, body), body.slice(0, 400) || `HTTP ${res.status}`);
    }

    if (stream && !contentType.includes('application/json') && res.body) {
      let ttftMs = null;
      const contentChunks = [];
      const reasoningChunks = [];
      let usage = null;
      const { rawText } = await consumeSseStream(res.body, {
        collectRaw: true,
        onJson(obj) {
          const parts = provider.extractStreamParts(obj);
          if (parts.usage) usage = parts.usage;
          if (parts.content || parts.reasoning) {
            if (ttftMs === null) ttftMs = Math.round(performance.now() - startedAt);
            if (parts.content) contentChunks.push(parts.content);
            if (parts.reasoning) reasoningChunks.push(parts.reasoning);
          }
        },
      });
      const latencyMs = Math.round(performance.now() - startedAt);

      // 兼容中转站忽略 stream=true 直接返回整段 JSON 的情况
      if (!contentChunks.length && !reasoningChunks.length && rawText.trim().startsWith('{')) {
        try {
          const parts = provider.extractNonStreamParts(JSON.parse(rawText));
          return {
            ok: true, protocol, model, stream: false, requestUrl: req.url, status: res.status, ttftMs: null, latencyMs,
            reply: parts.reply, reasoning: parts.reasoning, usage: parts.usage, headers: diagHeaders, testedAt, hint: null, error: null,
          };
        } catch {
          // 保持流式空结果返回
        }
      }

      return {
        ok: true, protocol, model, stream: true, requestUrl: req.url, status: res.status, ttftMs: ttftMs ?? latencyMs, latencyMs,
        reply: contentChunks.join('').trim(), reasoning: reasoningChunks.join('').trim(), usage, headers: diagHeaders, testedAt, hint: null, error: null,
      };
    }

    const rawText = await readResponseTextWithLimit(res, MAX_RESPONSE_BYTES);
    const latencyMs = Math.round(performance.now() - startedAt);
    let data = null;
    try {
      data = JSON.parse(rawText);
    } catch {
      return makeFail(res.status, latencyMs, diagHeaders, '接口返回了 200，但内容不是合法 JSON（可能命中了网页重定向或登录页）。', rawText.slice(0, 300));
    }
    const parts = provider.extractNonStreamParts(data);
    return {
      ok: true, protocol, model, stream: false, requestUrl: req.url, status: res.status, ttftMs: null, latencyMs,
      reply: parts.reply, reasoning: parts.reasoning, usage: parts.usage, headers: diagHeaders, testedAt, hint: null, error: null,
    };
  } catch (err) {
    const message = err?.name === 'AbortError' ? '对话请求超时（30秒）' : (err?.message || '请求失败');
    return makeFail(0, Math.round(performance.now() - startedAt), {}, message, message);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * 独立探针工作台：多轮流式对话（支持 TTFT、Reasoning、多模态图片与沙箱文件工具调用）
 * @param {{ baseUrl: string, apiKey: string, providerType?: string }} entry
 * @param {object} options
 * @param {(event: string, data: object) => void} emit
 * @param {AbortSignal} [externalSignal]
 */
export async function streamChatStudio(entry, options, emit, externalSignal) {
  const protocol = resolveProtocol(options?.protocol || entry.providerType);
  const provider = PROVIDERS[protocol];
  const model = String(options?.model || '').trim();
  const stream = options?.stream !== false;
  const maxTokens = Math.max(64, Math.min(131072, Number(options?.maxTokens) || 32768));
  const reasoningRaw = String(options?.reasoningEffort || '').trim().toLowerCase();
  const reasoningEffort = ['off', 'low', 'medium', 'high'].includes(reasoningRaw) ? reasoningRaw : '';
  const systemPrompt = String(options?.systemPrompt || '').trim();
  const messages = Array.isArray(options?.messages) ? options.messages : [];
  const activeToolDefs = getActiveToolDefs(options);
  // 采用流式空闲超时（默认 180 秒）：只要上游持续吐字就自动续期，避免长思考被固定总时长误杀
  const idleTimeoutMs = Math.max(15000, Number(options?.idleTimeoutMs || options?.timeoutMs) || 180000);

  if (!model) {
    emit('done', { ok: false, error: '请先选择或填写测试模型', hint: '请填写模型 ID' });
    return;
  }

  const allowLocalRelay = Boolean(options?.allowLocalRelay ?? entry?.allowLocalRelay);

  let built;
  try {
    built = provider.buildStudioRequest(
      entry,
      { model, stream, maxTokens, reasoningEffort, systemPrompt, messages },
      activeToolDefs
    );
    assertSafeOutboundUrl(built.url, { allowLocalRelay });
  } catch (err) {
    emit('done', {
      ok: false,
      aborted: false,
      latencyMs: 0,
      ttftMs: null,
      error: err?.message || '请求地址校验失败',
      hint: '请检查 Base URL、模型名称与安全策略设置',
    });
    return;
  }

  const { url, headers, payload } = built;
  const idleCtrl = createIdleAbortController(idleTimeoutMs, externalSignal);
  const start = performance.now();
  const { sink, getState } = createStreamSink(emit, start);
  let isSseStream = false;

  try {
    let activePayload = payload;
    let res = await pinnedFetch(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(activePayload),
      allowLocalRelay,
      lookupFn: options?.lookupFn,
      redirect: 'manual',
      signal: idleCtrl.signal,
    });
    assertNoRedirect(res);

    // 针对常见中转站 HTTP 400 参数兼容差异，自动降级不兼容字段并静默重试（最多两轮以兼容连续字段校验）
    for (let attempt = 0; attempt < 2 && res.status === 400; attempt++) {
      const firstRaw = await readResponseTextWithLimit(res, MAX_RESPONSE_BYTES);
      const { patched, payload: retryPayload } = provider.patchRetryPayload(activePayload, firstRaw, { reasoningEffort });
      if (!patched) {
        const diagHeaders = extractDiagHeaders(res.headers);
        emit('meta', { status: res.status, headers: diagHeaders, model, protocol });
        emit('done', {
          ok: false, status: res.status, latencyMs: Math.round(performance.now() - start), ttftMs: getState().ttftMs, headers: diagHeaders,
          error: extractUpstreamError(firstRaw) || `HTTP ${res.status}`, hint: diagnoseHttpError(res.status, firstRaw),
        });
        return;
      }
      activePayload = retryPayload;
      idleCtrl.resetIdleTimer();
      res = await pinnedFetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify(activePayload),
        allowLocalRelay,
        lookupFn: options?.lookupFn,
        redirect: 'manual',
        signal: idleCtrl.signal,
      });
      assertNoRedirect(res);
    }

    const diagHeaders = extractDiagHeaders(res.headers);
    emit('meta', { status: res.status, headers: diagHeaders, model, protocol });
    if (!res.ok) {
      const rawText = await readResponseTextWithLimit(res, MAX_RESPONSE_BYTES);
      emit('done', {
        ok: false, status: res.status, latencyMs: Math.round(performance.now() - start), ttftMs: getState().ttftMs, headers: diagHeaders,
        error: extractUpstreamError(rawText) || `HTTP ${res.status}`, hint: diagnoseHttpError(res.status, rawText),
      });
      return;
    }

    const ct = (res.headers.get('content-type') || '').toLowerCase();
    isSseStream = stream && (ct.includes('text/event-stream') || ct.includes('text/plain'));
    if (!isSseStream || !res.body) {
      const rawText = await readResponseTextWithLimit(res, MAX_RESPONSE_BYTES);
      let data = null;
      try {
        data = JSON.parse(rawText);
      } catch {
        data = null;
      }
      if (data) provider.parseNonStream(data, sink);
      else if (rawText) sink.onContent(rawText);
    } else {
      await consumeSseStream(res.body, {
        onActivity: idleCtrl.resetIdleTimer,
        onDone: () => sink.markDone(),
        onJson: provider.createStreamParser(sink),
      });
    }

    const st = getState();
    if (st.calls.length > 0) emit('tool_calls', { calls: st.calls });

    const { streamDropped, effectiveFinishReason, truncated } = evaluateStreamCompletion({
      isSseStream,
      sawDoneMarker: st.sawDoneMarker,
      finishReason: st.finishReason,
      hasToolCalls: st.calls.length > 0,
      reasoningChars: st.reasoningChars,
      contentChars: st.contentChars,
    });
    emit('done', {
      ok: true, status: res.status, ttftMs: st.ttftMs, latencyMs: Math.round(performance.now() - start),
      usage: st.usage, finishReason: effectiveFinishReason, truncated, streamDropped, headers: diagHeaders,
    });
  } catch (err) {
    const st = getState();
    emit('done', buildStreamErrorDone(err, {
      abortReason: idleCtrl.getAbortReason(), idleTimeoutMs, startTime: start,
      ttftMs: st.ttftMs, finishReason: st.finishReason, reasoningChars: st.reasoningChars, contentChars: st.contentChars,
    }));
  } finally {
    idleCtrl.cleanup();
  }
}
