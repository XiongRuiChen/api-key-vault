import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { streamChatStudio } from '../src/probe.mjs';

function startMockUpstream(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolve({ srv, baseUrl: `http://127.0.0.1:${addr.port}/v1` });
    });
  });
}

test('streamChatStudio：上游在思考途中静默断流（无 [DONE] 且无 finish_reason）准确标记 streamDropped 与 truncated', async () => {
  const { srv, baseUrl } = await startMockUpstream((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
    res.write('data: {"choices":[{"delta":{"reasoning_content":"第一步分析需求..."}}]}\n\n');
    res.write('data: {"choices":[{"delta":{"reasoning":"第二步推导架构..."}}]}\n\n');
    // 模拟 Cloudflare / 中转站网关在思考途中提前关闭连接，不发 finish_reason 也不发 [DONE]
    res.end();
  });

  try {
    let reasoning = '';
    let content = '';
    let donePayload = null;

    await streamChatStudio(
      { baseUrl, apiKey: 'sk-mock', protocol: 'openai', allowLocalRelay: true },
      { model: 'deepseek-reasoner', messages: [{ role: 'user', content: 'hi' }], stream: true },
      (evt, data) => {
        if (evt === 'reasoning') reasoning += data.delta;
        if (evt === 'content') content += data.delta;
        if (evt === 'done') donePayload = data;
      },
    );

    assert.equal(reasoning, '第一步分析需求...第二步推导架构...');
    assert.equal(content, '');
    assert.ok(donePayload);
    assert.equal(donePayload.ok, true);
    assert.equal(donePayload.streamDropped, true);
    assert.equal(donePayload.truncated, true);
    assert.equal(donePayload.finishReason, 'stream_dropped');
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('streamChatStudio：完整 SSE 流（含无末尾换行的尾行与 delta.reasoning）正常结束且不误报断流', async () => {
  const { srv, baseUrl } = await startMockUpstream((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
    res.write('data: {"choices":[{"delta":{"reasoning":"思考完成"}}]}\n\n');
    res.write('data: {"choices":[{"delta":{"content":"最终回答"},"finish_reason":"stop"}]}\n\n');
    // 故意省略末尾换行符，验证尾缓冲 flush
    res.end('data: [DONE]');
  });

  try {
    let reasoning = '';
    let content = '';
    let donePayload = null;

    await streamChatStudio(
      { baseUrl, apiKey: 'sk-mock', protocol: 'openai', allowLocalRelay: true },
      { model: 'glm-5.3-flash', messages: [{ role: 'user', content: 'hi' }], stream: true },
      (evt, data) => {
        if (evt === 'reasoning') reasoning += data.delta;
        if (evt === 'content') content += data.delta;
        if (evt === 'done') donePayload = data;
      },
    );

    assert.equal(reasoning, '思考完成');
    assert.equal(content, '最终回答');
    assert.equal(donePayload.ok, true);
    assert.equal(donePayload.streamDropped, false);
    assert.equal(donePayload.truncated, false);
    assert.equal(donePayload.finishReason, 'stop');
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('streamChatStudio：Anthropic 协议设置 reasoningEffort 时自动透传 thinking.budget_tokens 并正确解析 thinking_delta', async () => {
  let receivedBody = null;
  const { srv, baseUrl } = await startMockUpstream((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      receivedBody = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
      res.write('data: {"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"Claude 深度思考中"}}\n\n');
      res.write('data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Claude 正文结果"}}\n\n');
      res.write('data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}\n\n');
      res.write('data: {"type":"message_stop"}\n\n');
      res.end();
    });
  });

  try {
    let reasoning = '';
    let content = '';
    let donePayload = null;

    await streamChatStudio(
      { baseUrl, apiKey: 'sk-ant-mock', protocol: 'anthropic', allowLocalRelay: true },
      { protocol: 'anthropic', model: 'claude-3-7-sonnet', reasoningEffort: 'medium', maxTokens: 16384, messages: [{ role: 'user', content: 'hi' }], stream: true },
      (evt, data) => {
        if (evt === 'reasoning') reasoning += data.delta;
        if (evt === 'content') content += data.delta;
        if (evt === 'done') donePayload = data;
      },
    );

    assert.deepEqual(receivedBody.thinking, { type: 'enabled', budget_tokens: 8192 });
    assert.equal(reasoning, 'Claude 深度思考中');
    assert.equal(content, 'Claude 正文结果');
    assert.equal(donePayload.ok, true);
    assert.equal(donePayload.streamDropped, false);
    assert.equal(donePayload.finishReason, 'end_turn');
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('streamChatStudio：reasoningEffort=off 透传关闭思考参数，且遇严格中转返回 400 时自动降级剥离不兼容字段重试成功', async () => {
  const seenPayloads = [];
  const { srv, baseUrl } = await startMockUpstream((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      seenPayloads.push(body);
      if (Object.prototype.hasOwnProperty.call(body, 'enable_thinking')) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'Unsupported parameter: enable_thinking' } }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
      res.write('data: {"choices":[{"delta":{"content":"直出成功"},"finish_reason":"stop"}]}\n\n');
      res.end('data: [DONE]\n\n');
    });
  });

  try {
    let content = '';
    let donePayload = null;
    await streamChatStudio(
      { baseUrl, apiKey: 'sk-mock', protocol: 'openai', allowLocalRelay: true },
      { protocol: 'openai', model: 'glm-5.3-flash', reasoningEffort: 'off', messages: [{ role: 'user', content: 'hi' }], stream: true },
      (evt, data) => {
        if (evt === 'content') content += data.delta;
        if (evt === 'done') donePayload = data;
      },
    );

    assert.equal(seenPayloads.length, 2);
    assert.deepEqual(seenPayloads[0].thinking, { type: 'disabled' });
    assert.equal(seenPayloads[0].enable_thinking, false);
    assert.equal(Object.prototype.hasOwnProperty.call(seenPayloads[1], 'enable_thinking'), false);
    assert.deepEqual(seenPayloads[1].thinking, { type: 'disabled' });
    assert.equal(content, '直出成功');
    assert.equal(donePayload.ok, true);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});
