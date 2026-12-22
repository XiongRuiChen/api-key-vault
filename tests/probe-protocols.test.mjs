import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  executeChatProbe,
  queryBalance,
  queryCustomBalance,
  resolveProtocol,
  streamChatStudio,
  testConnectivityAndModels,
} from '../src/probe.mjs';
import { assertSafeOutboundUrl, USER_AGENT } from '../src/providers/sse.mjs';
import { buildOpenAiResponsesRequest } from '../src/providers/openai.mjs';
import { normalizeGeminiUrls } from '../src/providers/gemini.mjs';

/**
 * 启动本地临时 Mock 上游 HTTP 服务（自动跟踪连接，关闭时立即销毁防止句柄悬挂）
 */
function startMockServer(handler, pathSuffix = '/v1') {
  return new Promise((resolve) => {
    const sockets = new Set();
    const srv = http.createServer(handler);
    srv.on('connection', (socket) => {
      sockets.add(socket);
      socket.on('close', () => sockets.delete(socket));
    });
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolve({
        srv,
        baseUrl: `http://127.0.0.1:${addr.port}${pathSuffix}`,
        close: () =>
          new Promise((done) => {
            for (const s of sockets) s.destroy();
            srv.close(() => done());
          }),
      });
    });
  });
}

/** 读取请求体 JSON */
function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

/** 收集 streamChatStudio 发射的全部事件 */
function createCollector() {
  const state = {
    meta: null,
    ttftEvents: [],
    reasoning: '',
    content: '',
    toolCalls: [],
    done: null,
  };
  const emit = (evt, data) => {
    if (evt === 'meta') state.meta = data;
    else if (evt === 'ttft') state.ttftEvents.push(data.ttftMs);
    else if (evt === 'reasoning') state.reasoning += data.delta;
    else if (evt === 'content') state.content += data.delta;
    else if (evt === 'tool_calls') state.toolCalls = data.calls;
    else if (evt === 'done') state.done = data;
  };
  return { state, emit };
}

test('1. OpenAI 正常流式输出：验证 reasoning_content、正文、usage 与 TTFT', async () => {
  let seenAuth = '';
  let seenBody = null;
  const mock = await startMockServer(async (req, res) => {
    seenAuth = req.headers.authorization || '';
    seenBody = await readJsonBody(req);
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'x-request-id': 'req-openai-001',
    });
    await new Promise((r) => setTimeout(r, 15));
    res.write('data: {"choices":[{"delta":{"reasoning_content":"先分析问题，"}}]}\n\n');
    res.write('data: {"choices":[{"delta":{"reasoning_content":"再给出结论。"}}]}\n\n');
    res.write('data: {"choices":[{"delta":{"content":"你好，"}}]}\n\n');
    res.write('data: {"choices":[{"delta":{"content":"世界！"},"finish_reason":"stop"}]}\n\n');
    res.write('data: {"choices":[],"usage":{"prompt_tokens":18,"completion_tokens":24,"total_tokens":42}}\n\n');
    res.end('data: [DONE]\n\n');
  });

  try {
    const { state, emit } = createCollector();
    await streamChatStudio(
      { baseUrl: mock.baseUrl, apiKey: 'sk-openai-test', providerType: 'openai', allowLocalRelay: true },
      {
        model: 'deepseek-reasoner',
        systemPrompt: '你是严谨的助手',
        messages: [{ role: 'user', content: '打个招呼' }],
        stream: true,
      },
      emit,
    );

    assert.equal(seenAuth, 'Bearer sk-openai-test');
    assert.deepEqual(seenBody.stream_options, { include_usage: true });
    assert.equal(seenBody.messages[0].role, 'system');
    assert.equal(state.meta.headers['x-request-id'], 'req-openai-001');
    assert.equal(state.ttftEvents.length, 1);
    assert.ok(state.ttftEvents[0] >= 0);
    assert.equal(state.reasoning, '先分析问题，再给出结论。');
    assert.equal(state.content, '你好，世界！');
    assert.deepEqual(state.done.usage, { prompt_tokens: 18, completion_tokens: 24, total_tokens: 42 });
    assert.equal(state.done.ok, true);
    assert.equal(state.done.ttftMs, state.ttftEvents[0]);
    assert.equal(state.done.finishReason, 'stop');
    assert.equal(state.done.streamDropped, false);
    assert.equal(state.done.truncated, false);
  } finally {
    await mock.close();
  }
});

test('2. OpenAI 流式 tool_calls 跨多个分片正确拼装（支持并行多工具调用）', async () => {
  let seenBody = null;
  const mock = await startMockServer(async (req, res) => {
    seenBody = await readJsonBody(req);
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
    res.write('data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_a1","type":"function","function":{"name":"read_file","arguments":"{\\"path\\":"}}]}}]}\n\n');
    res.write('data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\\"src/app.js\\"}"}}]}}]}\n\n');
    res.write('data: {"choices":[{"delta":{"tool_calls":[{"index":1,"id":"call_b2","type":"function","function":{"name":"deliver_file","arguments":"{\\"filename\\":\\"a.txt\\","}}]}}]}\n\n');
    res.write('data: {"choices":[{"delta":{"tool_calls":[{"index":1,"function":{"arguments":"\\"content\\":\\"ok\\"}"}}]},"finish_reason":"tool_calls"}]}\n\n');
    res.end('data: [DONE]\n\n');
  });

  try {
    const { state, emit } = createCollector();
    await streamChatStudio(
      { baseUrl: mock.baseUrl, apiKey: 'sk-openai-tools', providerType: 'openai', allowLocalRelay: true },
      {
        model: 'gpt-4o',
        enableTools: true,
        enableDeliverFile: true,
        messages: [{ role: 'user', content: '读取并交付文件' }],
        stream: true,
      },
      emit,
    );

    assert.ok(Array.isArray(seenBody.tools) && seenBody.tools.length === 5);
    assert.equal(state.toolCalls.length, 2);
    assert.deepEqual(state.toolCalls[0], {
      id: 'call_a1',
      name: 'read_file',
      arguments: '{"path":"src/app.js"}',
    });
    assert.deepEqual(state.toolCalls[1], {
      id: 'call_b2',
      name: 'deliver_file',
      arguments: '{"filename":"a.txt","content":"ok"}',
    });
    assert.equal(state.done.ok, true);
    assert.equal(state.done.finishReason, 'tool_calls');
    assert.equal(state.done.streamDropped, false);
  } finally {
    await mock.close();
  }
});

test('3a. OpenAI HTTP 400 智能回退：max_tokens 自动转换为 max_completion_tokens', async () => {
  const seenPayloads = [];
  const mock = await startMockServer(async (req, res) => {
    const body = await readJsonBody(req);
    seenPayloads.push(body);
    if (body.max_tokens !== undefined) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        error: {
          message: "Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.",
        },
      }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
    res.write('data: {"choices":[{"delta":{"content":"o3 回复成功"},"finish_reason":"stop"}]}\n\n');
    res.end('data: [DONE]\n\n');
  });

  try {
    const { state, emit } = createCollector();
    await streamChatStudio(
      { baseUrl: mock.baseUrl, apiKey: 'sk-o3', providerType: 'openai', allowLocalRelay: true },
      { model: 'o3-mini', maxTokens: 4096, messages: [{ role: 'user', content: 'hi' }], stream: true },
      emit,
    );

    assert.equal(seenPayloads.length, 2);
    assert.equal(seenPayloads[0].max_tokens, 4096);
    assert.equal(seenPayloads[1].max_tokens, undefined);
    assert.equal(seenPayloads[1].max_completion_tokens, 4096);
    assert.equal(state.content, 'o3 回复成功');
    assert.equal(state.done.ok, true);
  } finally {
    await mock.close();
  }
});

test('3b. OpenAI HTTP 400 智能回退：自动剥离不支持的 stream_options 并截断过大 max_tokens', async () => {
  const seenPayloads = [];
  const mock = await startMockServer(async (req, res) => {
    const body = await readJsonBody(req);
    seenPayloads.push(body);
    if (body.stream_options) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'Unknown field: stream_options' } }));
      return;
    }
    if (body.max_tokens > 8192) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'max_tokens limit is 8192' } }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
    res.write('data: {"choices":[{"delta":{"content":"兼容中转成功"},"finish_reason":"stop"}]}\n\n');
    res.end('data: [DONE]\n\n');
  });

  try {
    const { state, emit } = createCollector();
    await streamChatStudio(
      { baseUrl: mock.baseUrl, apiKey: 'sk-relay', providerType: 'openai', allowLocalRelay: true },
      { model: 'compat-model', maxTokens: 32768, messages: [{ role: 'user', content: 'hi' }], stream: true },
      emit,
    );

    assert.equal(seenPayloads.length, 3);
    assert.ok(seenPayloads[0].stream_options);
    assert.equal(seenPayloads[1].stream_options, undefined);
    assert.equal(seenPayloads[1].max_tokens, 32768);
    assert.equal(seenPayloads[2].max_tokens, 8192);
    assert.equal(state.content, '兼容中转成功');
    assert.equal(state.done.ok, true);
  } finally {
    await mock.close();
  }
});

test('3c. OpenAI HTTP 400 智能回退：中文「始终思考，不支持关闭思考」自动从 off 平滑降级为 reasoning_effort=low', async () => {
  const seenPayloads = [];
  const mock = await startMockServer(async (req, res) => {
    const body = await readJsonBody(req);
    seenPayloads.push(body);
    if (body.thinking || Object.prototype.hasOwnProperty.call(body, 'enable_thinking')) {
      res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({
        error: { message: '该模型始终思考，不支持关闭思考，请使用 low / medium / high 档位' },
      }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
    res.write('data: {"choices":[{"delta":{"reasoning_content":"低档轻思考"},"finish_reason":null}]}\n\n');
    res.write('data: {"choices":[{"delta":{"content":"降级成功"},"finish_reason":"stop"}]}\n\n');
    res.end('data: [DONE]\n\n');
  });

  try {
    const { state, emit } = createCollector();
    await streamChatStudio(
      { baseUrl: mock.baseUrl, apiKey: 'sk-think', providerType: 'openai', allowLocalRelay: true },
      { model: 'always-think-model', reasoningEffort: 'off', messages: [{ role: 'user', content: 'hi' }], stream: true },
      emit,
    );

    assert.equal(seenPayloads.length, 2);
    assert.deepEqual(seenPayloads[0].thinking, { type: 'disabled' });
    assert.equal(seenPayloads[0].enable_thinking, false);
    assert.equal(seenPayloads[1].thinking, undefined);
    assert.equal(Object.prototype.hasOwnProperty.call(seenPayloads[1], 'enable_thinking'), false);
    assert.equal(seenPayloads[1].reasoning_effort, 'low');
    assert.equal(state.reasoning, '低档轻思考');
    assert.equal(state.content, '降级成功');
    assert.equal(state.done.ok, true);
  } finally {
    await mock.close();
  }
});

test('4. Anthropic 流式输出：完整解析 thinking_delta、text_delta、tool_use input_json_delta 与 message_delta stop_reason', async () => {
  let seenHeaders = null;
  let seenBody = null;
  const mock = await startMockServer(async (req, res) => {
    seenHeaders = req.headers;
    seenBody = await readJsonBody(req);
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
    res.write('data: {"type":"message_start","message":{"usage":{"input_tokens":120}}}\n\n');
    res.write('data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"先查目录结构。"}}\n\n');
    res.write('data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"我来读取文件："}}\n\n');
    res.write('data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_01abc","name":"write_file"}}\n\n');
    res.write('data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\\"path\\":\\"demo.html\\","}}\n\n');
    res.write('data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"\\"content\\":\\"<h1>Hi</h1>\\"}"}}\n\n');
    res.write('data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":64}}\n\n');
    res.end('data: {"type":"message_stop"}\n\n');
  });

  try {
    const { state, emit } = createCollector();
    await streamChatStudio(
      { baseUrl: mock.baseUrl, apiKey: 'sk-ant-key', providerType: 'anthropic', allowLocalRelay: true },
      {
        model: 'claude-sonnet-4-20250514',
        reasoningEffort: 'low',
        maxTokens: 8192,
        enableTools: true,
        messages: [{ role: 'user', content: '创建 demo.html' }],
        stream: true,
      },
      emit,
    );

    assert.equal(seenHeaders['x-api-key'], 'sk-ant-key');
    assert.equal(seenHeaders['anthropic-version'], '2023-06-01');
    assert.deepEqual(seenBody.thinking, { type: 'enabled', budget_tokens: 2048 });
    assert.equal(seenBody.tools[0].input_schema.type, 'object');
    assert.equal(state.reasoning, '先查目录结构。');
    assert.equal(state.content, '我来读取文件：');
    assert.deepEqual(state.toolCalls, [
      {
        id: 'toolu_01abc',
        name: 'write_file',
        arguments: '{"path":"demo.html","content":"<h1>Hi</h1>"}',
      },
    ]);
    assert.deepEqual(state.done.usage, { input_tokens: 120, output_tokens: 64 });
    assert.equal(state.done.ok, true);
    assert.equal(state.done.finishReason, 'tool_use');
    assert.equal(state.done.streamDropped, false);
    assert.equal(state.done.truncated, false);
  } finally {
    await mock.close();
  }
});

test('5. Anthropic HTTP 400 智能回退：不支持 thinking budget 时自动剥离并重试成功', async () => {
  const seenPayloads = [];
  const mock = await startMockServer(async (req, res) => {
    const body = await readJsonBody(req);
    seenPayloads.push(body);
    if (body.thinking) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        error: { message: 'thinking.budget_tokens is not supported on claude-3-5-haiku' },
      }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
    res.write('data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"已自动关闭思考并回复"}}\n\n');
    res.write('data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}\n\n');
    res.end('data: {"type":"message_stop"}\n\n');
  });

  try {
    const { state, emit } = createCollector();
    await streamChatStudio(
      { baseUrl: mock.baseUrl, apiKey: 'sk-ant-fallback', providerType: 'claude', allowLocalRelay: true },
      {
        model: 'claude-3-5-haiku',
        reasoningEffort: 'medium',
        maxTokens: 16384,
        messages: [{ role: 'user', content: 'hi' }],
        stream: true,
      },
      emit,
    );

    assert.equal(seenPayloads.length, 2);
    assert.deepEqual(seenPayloads[0].thinking, { type: 'enabled', budget_tokens: 8192 });
    assert.equal(seenPayloads[1].thinking, undefined);
    assert.equal(state.content, '已自动关闭思考并回复');
    assert.equal(state.done.ok, true);
    assert.equal(state.done.finishReason, 'end_turn');
  } finally {
    await mock.close();
  }
});

test('6. Gemini 流式输出：解析 thought/text/functionCall 与 finishReason=MAX_TOKENS 截断标记，并验证 400 回退', async () => {
  let seenPath = '';
  let seenApiKey = '';
  const seenPayloads = [];
  const mock = await startMockServer(async (req, res) => {
    seenPath = req.url || '';
    seenApiKey = req.headers['x-goog-api-key'] || '';
    const body = await readJsonBody(req);
    seenPayloads.push(body);
    if (body.generationConfig?.thinkingConfig) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'Unknown name "thinkingConfig" in generationConfig' } }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
    res.write('data: {"candidates":[{"content":{"parts":[{"thought":true,"text":"推导计算过程..."}]}}]}\n\n');
    res.write('data: {"candidates":[{"content":{"parts":[{"text":"计算完成，调用工具："},{"functionCall":{"name":"list_files","args":{"path":"src"}}}]}}]}\n\n');
    res.write('data: {"candidates":[{"content":{"parts":[{"text":"输出被长度截断"}]},"finishReason":"MAX_TOKENS"}],"usageMetadata":{"promptTokenCount":15,"candidatesTokenCount":128,"totalTokenCount":143}}\n\n');
    res.end();
  }, '');

  try {
    const { state, emit } = createCollector();
    await streamChatStudio(
      { baseUrl: mock.baseUrl, apiKey: 'AIza-mock-key', providerType: 'google', allowLocalRelay: true },
      {
        model: 'gemini-2.5-pro',
        reasoningEffort: 'high',
        maxTokens: 4096,
        enableTools: true,
        messages: [{ role: 'user', content: '列出 src 文件' }],
        stream: true,
      },
      emit,
    );

    assert.equal(seenApiKey, 'AIza-mock-key');
    assert.equal(seenPath, '/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse');
    assert.equal(seenPayloads.length, 2);
    assert.deepEqual(seenPayloads[0].generationConfig.thinkingConfig, { thinkingBudget: 16384 });
    assert.equal(seenPayloads[1].generationConfig.thinkingConfig, undefined);
    assert.equal(state.reasoning, '推导计算过程...');
    assert.equal(state.content, '计算完成，调用工具：输出被长度截断');
    assert.deepEqual(state.toolCalls, [
      { id: 'gem_0', name: 'list_files', arguments: '{"path":"src"}' },
    ]);
    assert.deepEqual(state.done.usage, { promptTokenCount: 15, candidatesTokenCount: 128, totalTokenCount: 143 });
    assert.equal(state.done.ok, true);
    assert.equal(state.done.finishReason, 'MAX_TOKENS');
    assert.equal(state.done.truncated, true);
    assert.equal(state.done.streamDropped, false);
  } finally {
    await mock.close();
  }
});

test('7a. 中途静默 EOF 断流准确标记 streamDropped=true、truncated=true 与 finishReason=stream_dropped', async () => {
  const mock = await startMockServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
    res.write('data: {"choices":[{"delta":{"content":"输出到一半突然"}}]}\n\n');
    res.end();
  });

  try {
    const { state, emit } = createCollector();
    await streamChatStudio(
      { baseUrl: mock.baseUrl, apiKey: 'sk-drop', providerType: 'openai', allowLocalRelay: true },
      { model: 'gpt-4o-mini', messages: [{ role: 'user', content: '写一篇长文' }], stream: true },
      emit,
    );

    assert.equal(state.content, '输出到一半突然');
    assert.equal(state.done.ok, true);
    assert.equal(state.done.streamDropped, true);
    assert.equal(state.done.truncated, true);
    assert.equal(state.done.finishReason, 'stream_dropped');
  } finally {
    await mock.close();
  }
});

test('7b. AbortSignal 取消流式请求：正确标记 aborted=true 且不误报 streamDropped', async () => {
  const abortController = new AbortController();
  const mock = await startMockServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
    res.write('data: {"choices":[{"delta":{"content":"第一段内容"}}]}\n\n');
    // 保持连接开启，等待客户端通过 AbortSignal 主动中断
  });

  try {
    const { state, emit } = createCollector();
    await streamChatStudio(
      { baseUrl: mock.baseUrl, apiKey: 'sk-abort', providerType: 'openai', allowLocalRelay: true },
      { model: 'gpt-4o', messages: [{ role: 'user', content: '长输出' }], stream: true },
      (evt, data) => {
        emit(evt, data);
        if (evt === 'content') abortController.abort();
      },
      abortController.signal,
    );

    assert.equal(state.content, '第一段内容');
    assert.equal(state.done.ok, false);
    assert.equal(state.done.aborted, true);
    assert.equal(state.done.streamDropped, false);
    assert.equal(state.done.truncated, false);
    assert.equal(state.done.error, '已手动停止生成');
  } finally {
    await mock.close();
  }
});

test('8. 门面回归：resolveProtocol、testConnectivityAndModels、executeChatProbe 与 OpenAI Responses 端点', async () => {
  assert.equal(resolveProtocol('claude'), 'anthropic');
  assert.equal(resolveProtocol('google'), 'gemini');
  assert.equal(resolveProtocol('deepseek'), 'openai');

  const mock = await startMockServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/v1/models') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ data: [{ id: 'gpt-4.1' }, { id: 'o3-mini' }] }));
      return;
    }
    if (req.method === 'POST' && req.url === '/v1/chat/completions') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
      res.write('data: {"choices":[{"delta":{"content":"OK"}}]}\n\n');
      res.end('data: [DONE]\n\n');
      return;
    }
    if (req.method === 'POST' && req.url === '/v1/responses') {
      const body = await readJsonBody(req);
      assert.equal(body.instructions, '保持简洁');
      res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
      res.write('data: {"type":"response.reasoning_summary_text.delta","delta":"简短思考"}\n\n');
      res.write('data: {"type":"response.output_text.delta","delta":"Responses 成功"}\n\n');
      res.end('data: {"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":5,"output_tokens":7}}}\n\n');
      return;
    }
    res.writeHead(404).end();
  });

  try {
    const modelsRes = await testConnectivityAndModels({ baseUrl: mock.baseUrl, apiKey: 'sk-test', providerType: 'openai', allowLocalRelay: true });
    assert.equal(modelsRes.lastTest.ok, true);
    assert.deepEqual(modelsRes.models, ['gpt-4.1', 'o3-mini']);

    const probeRes = await executeChatProbe(
      { baseUrl: mock.baseUrl, apiKey: 'sk-test', providerType: 'openai', allowLocalRelay: true },
      { model: 'gpt-4.1', stream: true },
    );
    assert.equal(probeRes.ok, true);
    assert.equal(probeRes.reply, 'OK');
    assert.equal(probeRes.stream, true);

    const { state, emit } = createCollector();
    await streamChatStudio(
      { baseUrl: `${mock.baseUrl}/responses`, apiKey: 'sk-test', providerType: 'openai', allowLocalRelay: true },
      { model: 'gpt-4.1', systemPrompt: '保持简洁', messages: [{ role: 'user', content: 'hi' }], stream: true },
      emit,
    );
    assert.equal(state.reasoning, '简短思考');
    assert.equal(state.content, 'Responses 成功');
    assert.deepEqual(state.done.usage, { input_tokens: 5, output_tokens: 7 });
    assert.equal(state.done.ok, true);
    assert.equal(state.done.streamDropped, false);
  } finally {
    await mock.close();
  }
});

test('9. 安全加固：SSRF 拦截（169.254.169.254 / 内网 / 本机）、302 重定向拦截与动态 USER_AGENT', async () => {
  assert.match(USER_AGENT, /^api-key-vault\/\d+\.\d+\.\d+/);

  // 云元数据地址即使开启 allowLocalRelay 也必须拦截
  assert.throws(() => assertSafeOutboundUrl('http://169.254.169.254/latest/meta-data/', { allowLocalRelay: true }), /安全限制/);
  assert.throws(() => assertSafeOutboundUrl('http://127.0.0.1:8080/v1/models'), /安全限制/);
  assert.throws(() => assertSafeOutboundUrl('http://localhost:11434/v1/models'), /安全限制/);
  assert.throws(() => assertSafeOutboundUrl('http://10.0.0.1/v1/models'), /安全限制/);
  assert.throws(() => assertSafeOutboundUrl('http://172.16.0.1/v1/models'), /安全限制/);
  assert.throws(() => assertSafeOutboundUrl('http://192.168.1.1/v1/models'), /安全限制/);
  assert.throws(() => assertSafeOutboundUrl('http://[::1]:8080/v1/models'), /安全限制/);
  assert.throws(() => assertSafeOutboundUrl('file:///etc/passwd'), /安全限制/);

  // 探测云元数据应返回安全拦截错误
  const metaProbe = await testConnectivityAndModels({
    baseUrl: 'http://169.254.169.254/latest',
    apiKey: 'sk-secret',
    providerType: 'openai',
  });
  assert.equal(metaProbe.lastTest.ok, false);
  assert.match(metaProbe.lastTest.error, /安全限制/);

  // 302 重定向必须被拦截（防止自动跟随泄露 API Key 或绕过 SSRF）
  const redirectMock = await startMockServer((req, res) => {
    res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
    res.end();
  });
  try {
    const modelsRedirect = await testConnectivityAndModels({
      baseUrl: redirectMock.baseUrl,
      apiKey: 'sk-secret-key',
      providerType: 'openai',
      allowLocalRelay: true,
    });
    assert.equal(modelsRedirect.lastTest.ok, false);
    assert.match(modelsRedirect.lastTest.error, /上游返回重定向，已按安全策略拦截/);

    const { state, emit } = createCollector();
    await streamChatStudio(
      { baseUrl: redirectMock.baseUrl, apiKey: 'sk-secret-key', providerType: 'openai', allowLocalRelay: true },
      { model: 'gpt-4o', messages: [{ role: 'user', content: 'hi' }], stream: true },
      emit,
    );
    assert.equal(state.done.ok, false);
    assert.match(state.done.error, /上游返回重定向，已按安全策略拦截/);
  } finally {
    await redirectMock.close();
  }
});

test('10. 协议安全加固：Gemini 路径注入拦截、query 鉴权余额脱敏与 OpenAI Responses 多轮 toolCalls', async () => {
  // Gemini 模型名禁止 ../ 路径穿越、查询参数与空白
  assert.throws(() => normalizeGeminiUrls('https://generativelanguage.googleapis.com', '../secret', false), /非法 Gemini 模型名称/);
  assert.throws(() => normalizeGeminiUrls('https://generativelanguage.googleapis.com', 'gemini-2.5-flash?key=evil', false), /非法 Gemini 模型名称/);
  assert.throws(() => normalizeGeminiUrls('https://generativelanguage.googleapis.com', 'gemini 2.5', false), /非法 Gemini 模型名称/);
  const validGem = normalizeGeminiUrls('https://generativelanguage.googleapis.com', 'gemini-2.5-pro', true);
  assert.equal(validGem.chatUrl, 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse');

  // OpenAI Responses API 正确将 assistant.toolCalls 转为 function_call 项
  const respReq = buildOpenAiResponsesRequest(
    { baseUrl: 'https://api.openai.com/v1/responses', apiKey: 'sk-test' },
    {
      model: 'gpt-4.1',
      stream: true,
      maxTokens: 1024,
      messages: [
        { role: 'user', content: '读取 README.md' },
        {
          role: 'assistant',
          content: '好的，我来读取',
          toolCalls: [{ id: 'call_read_1', name: 'read_file', arguments: '{"path":"README.md"}' }],
        },
        { role: 'tool', toolCallId: 'call_read_1', content: '# Hello' },
      ],
    },
  );
  assert.deepEqual(respReq.payload.input[1], { role: 'assistant', content: '好的，我来读取' });
  assert.deepEqual(respReq.payload.input[2], {
    type: 'function_call',
    call_id: 'call_read_1',
    name: 'read_file',
    arguments: '{"path":"README.md"}',
  });
  assert.deepEqual(respReq.payload.input[3], {
    type: 'function_call_output',
    call_id: 'call_read_1',
    output: '# Hello',
  });

  // query 鉴权模式自定义余额查询返回中必须对 apiKey 脱敏
  const balMock = await startMockServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ balance: 42.5 }));
  }, '');
  try {
    const bal = await queryCustomBalance(
      {
        baseUrl: balMock.baseUrl,
        apiKey: 'sk-super-secret-query-token',
        balanceConfig: {
          url: '/api/balance',
          method: 'GET',
          authType: 'query',
          queryParam: 'token',
          remainingPath: 'balance',
        },
      },
      { includeRaw: true, allowLocalRelay: true },
    );
    assert.equal(bal.ok, true);
    assert.equal(bal.remainingUsd, 42.5);
    assert.ok(bal.requestUrl.includes('token=***'), `requestUrl 应脱敏为 ***: ${bal.requestUrl}`);
    assert.equal(bal.requestUrl.includes('sk-super-secret-query-token'), false);
  } finally {
    await balMock.close();
  }
});

test('11. 余额单位换算：New-API / One-API 低余额 500k 单位制不误判为美元，且兼容浮点美元与标准 OpenAI 账单接口', async () => {
  // 11a. 低余额 500k 单位制（无 total_available，total_granted=5000, total_used=1000 -> $0.01 / $0.002 / $0.008，而非 $4000）
  const lowBalMock = await startMockServer((req, res) => {
    if (req.url === '/api/usage/token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        code: true,
        data: {
          total_granted: 5000,
          total_used: 1000,
        },
      }));
      return;
    }
    res.writeHead(404).end();
  }, '/v1');
  try {
    const res = await queryBalance({
      baseUrl: lowBalMock.baseUrl,
      apiKey: 'sk-low-balance',
      allowLocalRelay: true,
    });
    assert.equal(res.ok, true);
    assert.equal(res.source, '/api/usage/token');
    assert.equal(res.totalUsd, 0.01);
    assert.equal(res.usedUsd, 0.002);
    assert.equal(res.remainingUsd, 0.008);
  } finally {
    await lowBalMock.close();
  }

  // 11b. 极低余额 + 标准 New-API 完整字段（object='token_usage', unlimited_quota=false, 2500 -> $0.005）
  const newApiLowMock = await startMockServer((req, res) => {
    if (req.url === '/api/usage/token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        code: true,
        data: {
          object: 'token_usage',
          total_granted: 2500,
          total_used: 500,
          total_available: 2000,
          unlimited_quota: false,
          expires_at: 0,
        },
      }));
      return;
    }
    res.writeHead(404).end();
  }, '/v1');
  try {
    const res = await queryBalance({
      baseUrl: newApiLowMock.baseUrl,
      apiKey: 'sk-newapi-low',
      allowLocalRelay: true,
    });
    assert.equal(res.ok, true);
    assert.equal(res.source, '/api/usage/token');
    assert.equal(res.totalUsd, 0.005);
    assert.equal(res.usedUsd, 0.001);
    assert.equal(res.remainingUsd, 0.004);
  } finally {
    await newApiLowMock.close();
  }

  // 11c. /api/usage/token 返回直接浮点美元（如非整数 12.5 / 2.25 / 10.25）时按 divisor=1 解析
  const floatTokenMock = await startMockServer((req, res) => {
    if (req.url === '/api/usage/token') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        total_granted: 12.5,
        total_used: 2.25,
        total_available: 10.25,
      }));
      return;
    }
    res.writeHead(404).end();
  }, '/v1');
  try {
    const res = await queryBalance({
      baseUrl: floatTokenMock.baseUrl,
      apiKey: 'sk-float-token',
      allowLocalRelay: true,
    });
    assert.equal(res.ok, true);
    assert.equal(res.source, '/api/usage/token');
    assert.equal(res.totalUsd, 12.5);
    assert.equal(res.usedUsd, 2.25);
    assert.equal(res.remainingUsd, 10.25);
  } finally {
    await floatTokenMock.close();
  }

  // 11d. 标准 OpenAI /v1/dashboard/billing/* 返回直接美元浮点与美分用量
  const openaiBillingMock = await startMockServer((req, res) => {
    if (req.url === '/api/usage/token') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'Not Found' } }));
      return;
    }
    if (req.url === '/v1/dashboard/billing/subscription') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ hard_limit_usd: 20.5 }));
      return;
    }
    if (req.url.startsWith('/v1/dashboard/billing/usage')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ total_usage: 325 })); // 325 cents = $3.25
      return;
    }
    res.writeHead(404).end();
  }, '/v1');
  try {
    const res = await queryBalance({
      baseUrl: openaiBillingMock.baseUrl,
      apiKey: 'sk-openai-billing',
      allowLocalRelay: true,
    });
    assert.equal(res.ok, true);
    assert.equal(res.source, '/v1/dashboard/billing/*');
    assert.equal(res.totalUsd, 20.5);
    assert.equal(res.usedUsd, 3.25);
    assert.equal(res.remainingUsd, 17.25);
  } finally {
    await openaiBillingMock.close();
  }
});
