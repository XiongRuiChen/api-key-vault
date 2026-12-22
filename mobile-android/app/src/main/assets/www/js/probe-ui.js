/* =========================================================
   API Key Vault · Android 移动端迷你探针、测速与余额查询模块
   ========================================================= */

import {
  appHooks,
  bridge,
  state,
  dom,
  esc,
  maskKey,
  showToast,
  isPublicCleartextHttp,
  httpRequestWithPolicyConfirm,
  persistVault,
  findEntry,
  formatBalanceBadge,
  resolveProtocol,
  parseBaseUrl,
  buildProtocolUrls,
  diagnoseHttpStatus,
  syncCustomSelectLabel,
  openCustomPickerSheet
} from './bridge.js';

let currentProbeModels = [];

// ==================== 锁库清理 ====================
export function resetProbeOnLock() {
  state.probeLastReply = '';
  state.probeLastReasoning = '';
  currentProbeModels = [];

  if (dom.probeSiteSelect) {
    dom.probeSiteSelect.innerHTML = '';
    syncCustomSelectLabel(dom.probeSiteSelect);
  }
  if (dom.probeKeySelect) {
    dom.probeKeySelect.innerHTML = '';
    syncCustomSelectLabel(dom.probeKeySelect);
  }
  if (dom.probeResultCard) dom.probeResultCard.classList.add('hidden');
  if (dom.probeReplyText) dom.probeReplyText.textContent = '';
  if (dom.probeTokensBar) {
    dom.probeTokensBar.textContent = '';
    dom.probeTokensBar.classList.add('hidden');
  }
  if (dom.probeHintBox) {
    dom.probeHintBox.textContent = '';
    dom.probeHintBox.classList.add('hidden');
  }
  const reasoningBox = document.getElementById('probe-reasoning-box');
  const reasoningText = document.getElementById('probe-reasoning-text');
  const btnContinue = document.getElementById('btn-probe-continue');
  if (reasoningBox) reasoningBox.classList.add('hidden');
  if (reasoningText) reasoningText.textContent = '';
  if (btnContinue) btnContinue.classList.add('hidden');
}

// ==================== 测速与模型拉取 ====================
export async function testSiteSpeedAndModels(entryId, btnEl) {
  const entry = findEntry(entryId);
  if (!entry) return;
  if (btnEl) { btnEl.disabled = true; btnEl.textContent = '测速中...'; }

  try {
    const protocol = resolveProtocol(entry.providerType);
    const urls = buildProtocolUrls(entry.baseUrl, protocol);
    const headers = { Accept: 'application/json' };
    const apiKey = entry.apiKey || (entry.keys[0] && entry.keys[0].key) || '';
    if (protocol === 'openai' && apiKey) {
      headers.Authorization = 'Bearer ' + apiKey;
    } else if (protocol === 'anthropic') {
      if (apiKey) headers['x-api-key'] = apiKey;
      headers['anthropic-version'] = '2023-06-01';
    } else if (protocol === 'gemini' && apiKey) {
      headers['x-goog-api-key'] = apiKey;
    }

    const res = await httpRequestWithPolicyConfirm({ url: urls.modelsUrl, method: 'GET', headers: headers, timeoutMs: 15000 });
    let models = [];
    if (res.ok && res.body) {
      try {
        const parsed = JSON.parse(res.body);
        if (Array.isArray(parsed.data)) {
          models = parsed.data.map(function (m) { return m.id || m.name; }).filter(Boolean);
        } else if (Array.isArray(parsed.models)) {
          models = parsed.models.map(function (m) { return String(m.name || m.id || '').replace(/^models\//, ''); }).filter(Boolean);
        }
      } catch (_) {}
    }

    entry.lastTest = {
      ok: Boolean(res.ok),
      status: res.status || 0,
      latencyMs: res.latencyMs || 0,
      modelCount: models.length,
      testedAt: new Date().toISOString()
    };
    if (models.length > 0) {
      entry.models = Array.from(new Set(models));
    }
    await persistVault();
    appHooks.renderAll();

    if (res.ok) {
      showToast('连通成功 · ' + res.latencyMs + 'ms · ' + models.length + ' 个模型', 'ok');
    } else {
      showToast('测速失败：' + (res.error || ('HTTP ' + res.status)), 'err');
    }
  } catch (err) {
    showToast('测速异常：' + err.message, 'err');
  } finally {
    if (btnEl) { btnEl.disabled = false; btnEl.textContent = '测速与模型'; }
  }
}

// ==================== 余额查询（New-API + OpenAI 账单回退） ====================
function roundUsd(n) {
  return Math.round(Number(n || 0) * 10000) / 10000;
}

function formatDateYmd(d) {
  return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
}

export async function checkSiteBalance(entryId, btnEl) {
  const entry = findEntry(entryId);
  if (!entry) return;
  const apiKey = entry.apiKey || (entry.keys[0] && entry.keys[0].key) || '';
  if (!apiKey) {
    showToast('该站点未配置 API Key', 'err');
    return;
  }
  if (btnEl) { btnEl.disabled = true; btnEl.textContent = '查询中...'; }

  try {
    const p = parseBaseUrl(entry.baseUrl);
    const headers = { Authorization: 'Bearer ' + apiKey, Accept: 'application/json' };
    let result = null;

    // 1. 优先尝试 New-API / One-API 令牌余额接口
    let allowInsecureOnce = false;
    const tokenRes = await httpRequestWithPolicyConfirm({ url: p.origin + '/api/usage/token', method: 'GET', headers: headers, timeoutMs: 8000 });
    if (tokenRes && tokenRes._approvedInsecureHttp) allowInsecureOnce = true;
    if (tokenRes && tokenRes.policyBlocked && !allowInsecureOnce) {
      showToast(tokenRes.error || '已取消非局域网明文 HTTP 请求', 'err');
      return;
    }
    if (tokenRes.ok && tokenRes.body) {
      try {
        const parsed = JSON.parse(tokenRes.body);
        const d = parsed.data || parsed;
        if (d && (typeof d.total_granted === 'number' || typeof d.total_available === 'number' || typeof d.unlimited_quota === 'boolean')) {
          const maxVal = Math.max(Number(d.total_granted || 0), Number(d.total_available || 0), Number(d.total_used || 0));
          const divisor = maxVal > 10000 ? 500000 : 1;
          const unlimited = Boolean(d.unlimited_quota);
          const totalUsd = unlimited ? null : roundUsd(Number(d.total_granted || 0) / divisor);
          const usedUsd = roundUsd(Number(d.total_used || 0) / divisor);
          const remainingUsd = unlimited ? null : (d.total_available !== undefined ? roundUsd(Number(d.total_available) / divisor) : roundUsd(Math.max(0, (totalUsd || 0) - usedUsd)));
          result = {
            ok: true,
            unlimited: unlimited,
            totalUsd: totalUsd,
            usedUsd: usedUsd,
            remainingUsd: remainingUsd,
            currency: '$',
            checkedAt: new Date().toISOString()
          };
        }
      } catch (_) {}
    }

    // 2. 回退尝试 OpenAI / One-API 标准账单接口
    if (!result) {
      const apiBase = /\/v\d+$/i.test(p.pathname) ? p.clean : (p.origin + '/v1');
      const subRes = await httpRequestWithPolicyConfirm({
        url: apiBase + '/dashboard/billing/subscription',
        method: 'GET',
        headers: headers,
        timeoutMs: 10000,
        allowInsecureHttp: allowInsecureOnce
      });
      if (subRes && subRes._approvedInsecureHttp) allowInsecureOnce = true;
      if (subRes && subRes.policyBlocked && !allowInsecureOnce) {
        showToast(subRes.error || '已取消非局域网明文 HTTP 请求', 'err');
        return;
      }
      if (subRes.ok && subRes.body) {
        try {
          const subJson = JSON.parse(subRes.body);
          if (typeof subJson.hard_limit_usd === 'number' || typeof subJson.system_hard_limit_usd === 'number') {
            const total = roundUsd(Number(subJson.hard_limit_usd != null ? subJson.hard_limit_usd : subJson.system_hard_limit_usd));
            const endD = new Date();
            endD.setDate(endD.getDate() + 1);
            const startD = new Date();
            startD.setDate(startD.getDate() - 99);
            const usageRes = await httpRequestWithPolicyConfirm({
              url: apiBase + '/dashboard/billing/usage?start_date=' + formatDateYmd(startD) + '&end_date=' + formatDateYmd(endD),
              method: 'GET',
              headers: headers,
              timeoutMs: 10000,
              allowInsecureHttp: allowInsecureOnce
            });
            let used = null;
            if (usageRes.ok && usageRes.body) {
              try {
                const uJson = JSON.parse(usageRes.body);
                if (typeof uJson.total_usage === 'number') used = roundUsd(uJson.total_usage / 100);
              } catch (_) {}
            }
            const rem = used !== null ? roundUsd(Math.max(0, total - used)) : null;
            result = {
              ok: true,
              unlimited: total >= 100000000,
              totalUsd: total >= 100000000 ? null : total,
              usedUsd: used,
              remainingUsd: total >= 100000000 ? null : rem,
              currency: '$',
              checkedAt: new Date().toISOString()
            };
          }
        } catch (_) {}
      }
    }

    if (result && result.ok) {
      entry.lastBalance = result;
      await persistVault();
      appHooks.renderAll();
      showToast('余额查询成功：' + formatBalanceBadge(result), 'ok');
    } else {
      showToast('该站点未开放标准余额查询接口', 'err');
    }
  } catch (err) {
    showToast('余额查询异常：' + err.message, 'err');
  } finally {
    if (btnEl) { btnEl.disabled = false; btnEl.textContent = '查询余额'; }
  }
}

// ==================== Tab 3: 迷你探针 ====================
export function populateProbeSelectors(preselectEntryId, preselectKeyId) {
  const entries = state.vault.entries || [];
  if (entries.length === 0) {
    dom.probeSiteSelect.innerHTML = '<option value="">请先在保险库添加站点</option>';
    dom.probeKeySelect.innerHTML = '<option value="">无可用 Key</option>';
    if (dom.probeHttpRiskBadge) dom.probeHttpRiskBadge.classList.add('hidden');
    currentProbeModels = [];
    syncCustomSelectLabel(dom.probeSiteSelect);
    syncCustomSelectLabel(dom.probeKeySelect);
    return;
  }

  let currentSiteId = preselectEntryId || dom.probeSiteSelect.value || entries[0].id;
  if (!findEntry(currentSiteId)) currentSiteId = entries[0].id;

  dom.probeSiteSelect.innerHTML = entries.map(function (e) {
    return '<option value="' + esc(e.id) + '"' + (e.id === currentSiteId ? ' selected' : '') + '>' + esc(e.name) + '</option>';
  }).join('');
  syncCustomSelectLabel(dom.probeSiteSelect);

  syncProbeSiteDetails(currentSiteId, preselectKeyId);
}

export function syncProbeSiteDetails(entryId, preselectKeyId) {
  const entry = findEntry(entryId);
  if (!entry) {
    if (dom.probeHttpRiskBadge) dom.probeHttpRiskBadge.classList.add('hidden');
    return;
  }
  if (dom.probeHttpRiskBadge) {
    dom.probeHttpRiskBadge.classList.toggle('hidden', !isPublicCleartextHttp(entry.baseUrl));
  }
  const keys = entry.keys || [];
  // option value 仅存放 key id，避免明文 API Key 长期暴露在 DOM 属性中
  dom.probeKeySelect.innerHTML = keys.map(function (k) {
    const sel = preselectKeyId && k.id === preselectKeyId ? ' selected' : '';
    return '<option value="' + esc(k.id) + '"' + sel + '>' + esc(k.label) + ' (' + esc(maskKey(k.key)) + ')</option>';
  }).join('');
  syncCustomSelectLabel(dom.probeKeySelect);

  const proto = resolveProtocol(entry.providerType);
  dom.probeProtocolSelect.value = proto;
  syncCustomSelectLabel(dom.probeProtocolSelect);

  const models = entry.models && entry.models.length ? entry.models : (
    proto === 'anthropic' ? ['claude-3-7-sonnet-20250219', 'claude-3-5-haiku-20241022']
      : (proto === 'gemini' ? ['gemini-2.5-flash', 'gemini-2.5-pro'] : ['gpt-4o-mini', 'gpt-4o', 'deepseek-chat'])
  );
  currentProbeModels = models.slice();
  if (!dom.probeModelInput.value.trim() || models.indexOf(dom.probeModelInput.value.trim()) === -1) {
    dom.probeModelInput.value = models[0] || '';
  }
}

export function resolveProbeApiKey(entry) {
  if (!entry) return '';
  const selectedKeyId = dom.probeKeySelect ? dom.probeKeySelect.value : '';
  const keys = Array.isArray(entry.keys) ? entry.keys : [];
  const matched = keys.find(function (k) { return k && k.id === selectedKeyId; });
  if (matched && matched.key) return matched.key;
  return entry.apiKey || (keys[0] && keys[0].key) || '';
}

// 在探针页直接拉取当前站点的实时模型列表（与桌面端 Probe Studio 一致）
export async function handleProbeFetchModels() {
  const entry = findEntry(dom.probeSiteSelect.value);
  if (!entry) {
    showToast('请先选择一个站点', 'err');
    return;
  }
  const btn = dom.btnProbeFetchModels;
  if (btn) { btn.disabled = true; btn.textContent = '拉取中...'; }
  try {
    const protocol = dom.probeProtocolSelect.value || resolveProtocol(entry.providerType);
    const urls = buildProtocolUrls(entry.baseUrl, protocol);
    const apiKey = resolveProbeApiKey(entry);
    const headers = { Accept: 'application/json' };
    if (protocol === 'openai' && apiKey) {
      headers.Authorization = 'Bearer ' + apiKey;
    } else if (protocol === 'anthropic') {
      if (apiKey) headers['x-api-key'] = apiKey;
      headers['anthropic-version'] = '2023-06-01';
    } else if (protocol === 'gemini' && apiKey) {
      headers['x-goog-api-key'] = apiKey;
    }

    const res = await httpRequestWithPolicyConfirm({ url: urls.modelsUrl, method: 'GET', headers: headers, timeoutMs: 15000 });
    if (!res.ok || !res.body) {
      throw new Error(res.error || ('HTTP ' + (res.status || 'ERR')));
    }
    const parsed = JSON.parse(res.body);
    let models = [];
    if (Array.isArray(parsed.data)) {
      models = parsed.data.map(function (m) { return m.id || m.name; }).filter(Boolean);
    } else if (Array.isArray(parsed.models)) {
      models = parsed.models.map(function (m) { return String(m.name || m.id || '').replace(/^models\//, ''); }).filter(Boolean);
    }
    models = Array.from(new Set(models)).sort();
    if (models.length === 0) {
      throw new Error('接口返回成功但未解析到模型列表');
    }
    entry.models = models;
    currentProbeModels = models.slice();
    if (!dom.probeModelInput.value.trim()) {
      dom.probeModelInput.value = models[0];
    }
    await persistVault();
    showToast('已拉取 ' + models.length + ' 个可用模型', 'ok');
    openCustomPickerSheet('选择测试模型 (' + models.length + ')', models.map(function (m) {
      return { value: m, label: m };
    }), dom.probeModelInput.value.trim(), function (val) {
      dom.probeModelInput.value = val;
    });
  } catch (err) {
    showToast('拉取模型失败：' + (err.message || '未知错误'), 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '拉取模型列表'; }
  }
}

export async function handleProbeSubmit(e, overridePrompt) {
  if (e && typeof e.preventDefault === 'function') e.preventDefault();
  const entry = findEntry(dom.probeSiteSelect.value);
  if (!entry) {
    showToast('请先选择一个站点', 'err');
    return;
  }
  const apiKey = resolveProbeApiKey(entry);
  const protocol = dom.probeProtocolSelect.value;
  const model = dom.probeModelInput.value.trim();
  const prompt = typeof overridePrompt === 'string' ? overridePrompt.trim() : dom.probePromptInput.value.trim();
  if (!model || !prompt) {
    showToast('请填写测试模型与提示词', 'err');
    return;
  }

  const maxTokensEl = document.getElementById('probe-max-tokens');
  const reasoningEl = document.getElementById('probe-reasoning-effort');
  const maxTokens = Math.max(64, Math.min(131072, Number(maxTokensEl && maxTokensEl.value) || 32768));
  const reasoningEffort = reasoningEl ? String(reasoningEl.value || '').trim().toLowerCase() : '';
  const reasoningBox = document.getElementById('probe-reasoning-box');
  const reasoningSummary = document.getElementById('probe-reasoning-summary');
  const reasoningTextEl = document.getElementById('probe-reasoning-text');
  const btnContinue = document.getElementById('btn-probe-continue');

  dom.btnProbeSend.disabled = true;
  dom.btnProbeSend.textContent = '正在探测（长思考最长等待 180 秒）...';

  try {
    const urls = buildProtocolUrls(entry.baseUrl, protocol, model);
    const headers = { 'Content-Type': 'application/json' };
    let bodyObj = {};

    if (protocol === 'openai') {
      if (apiKey) headers.Authorization = 'Bearer ' + apiKey;
      bodyObj = { model: model, messages: [{ role: 'user', content: prompt }], max_tokens: maxTokens, stream: false };
      if (reasoningEffort === 'off') {
        bodyObj.thinking = { type: 'disabled' };
        bodyObj.enable_thinking = false;
      } else if (reasoningEffort) {
        bodyObj.reasoning_effort = reasoningEffort;
      }
    } else if (protocol === 'anthropic') {
      if (apiKey) headers['x-api-key'] = apiKey;
      headers['anthropic-version'] = '2023-06-01';
      bodyObj = { model: model, max_tokens: maxTokens, messages: [{ role: 'user', content: prompt }], stream: false };
      if (reasoningEffort === 'off') {
        bodyObj.thinking = { type: 'disabled' };
      } else if (reasoningEffort) {
        const antBudgetMap = { low: 2048, medium: 8192, high: 24576 };
        const antBudget = Math.min(antBudgetMap[reasoningEffort] || 8192, Math.max(1024, maxTokens - 1024));
        if (maxTokens <= antBudget) bodyObj.max_tokens = antBudget + 4096;
        bodyObj.thinking = { type: 'enabled', budget_tokens: antBudget };
      }
    } else {
      if (apiKey) headers['x-goog-api-key'] = apiKey;
      bodyObj = { contents: [{ parts: [{ text: prompt }] }], generationConfig: { maxOutputTokens: maxTokens } };
      if (reasoningEffort === 'off') {
        bodyObj.generationConfig.thinkingConfig = { thinkingBudget: 0 };
      } else if (reasoningEffort) {
        const gemBudgetMap = { low: 1024, medium: 4096, high: 16384 };
        bodyObj.generationConfig.thinkingConfig = { thinkingBudget: gemBudgetMap[reasoningEffort] || 4096 };
      }
    }

    let res = await httpRequestWithPolicyConfirm({
      url: urls.chatUrl,
      method: 'POST',
      headers: headers,
      body: JSON.stringify(bodyObj),
      timeoutMs: 180000
    });

    // 与桌面端对齐：遇到严格中转站返回 HTTP 400 参数不兼容时，精准降级不兼容字段并静默重试一次
    if (res && res.status === 400) {
      const firstRaw = String(res.body || '');
      const lower = firstRaw.toLowerCase();
      let patched = false;
      const retryBody = JSON.parse(JSON.stringify(bodyObj));
      const hasThinkingErr =
        /(?:^|[^a-z0-9_])thinking(?:[^a-z0-9_]|$)/.test(lower) ||
        lower.indexOf('思考') !== -1 ||
        lower.indexOf('always think') !== -1 ||
        lower.indexOf('cannot disable') !== -1;
      if (retryBody.reasoning_effort && lower.indexOf('reasoning_effort') !== -1) {
        delete retryBody.reasoning_effort;
        patched = true;
      }
      if (retryBody.thinking && (hasThinkingErr || lower.indexOf('extra_forbidden') !== -1 || lower.indexOf('unrecognized') !== -1 || lower.indexOf('unknown field') !== -1)) {
        delete retryBody.thinking;
        patched = true;
      }
      if (Object.prototype.hasOwnProperty.call(retryBody, 'enable_thinking') && (lower.indexOf('enable_thinking') !== -1 || lower.indexOf('思考') !== -1 || lower.indexOf('always think') !== -1 || lower.indexOf('cannot disable') !== -1 || lower.indexOf('extra_forbidden') !== -1 || lower.indexOf('unrecognized') !== -1 || lower.indexOf('unknown field') !== -1)) {
        delete retryBody.enable_thinking;
        patched = true;
      }
      if (reasoningEffort === 'off' && patched && (lower.indexOf('始终思考') !== -1 || lower.indexOf('不支持关闭思考') !== -1 || lower.indexOf('always think') !== -1) && lower.indexOf('low') !== -1 && protocol === 'openai') {
        retryBody.reasoning_effort = 'low';
      }
      if (retryBody.generationConfig && retryBody.generationConfig.thinkingConfig && (lower.indexOf('thinkingconfig') !== -1 || lower.indexOf('thinking_config') !== -1 || lower.indexOf('thinkingbudget') !== -1)) {
        delete retryBody.generationConfig.thinkingConfig;
        patched = true;
      }
      if (retryBody.max_tokens && lower.indexOf('max_completion_tokens') !== -1) {
        retryBody.max_completion_tokens = retryBody.max_tokens;
        delete retryBody.max_tokens;
        patched = true;
      } else if (retryBody.max_tokens > 4096 && (lower.indexOf('max_tokens') !== -1 || lower.indexOf('token') !== -1 || lower.indexOf('range') !== -1 || lower.indexOf('exceed') !== -1 || lower.indexOf('maximum') !== -1)) {
        const capMatch = firstRaw.match(/(?:<=|max(?:imum)?\s*(?:is|of|:)?|limit\s*(?:is|of|:)?|\[1,\s*)(\d{3,6})/i);
        const targetCap = capMatch ? Math.max(256, Math.min(retryBody.max_tokens - 1, Number(capMatch[1]))) : (retryBody.max_tokens > 8192 ? 8192 : 4096);
        if (targetCap < retryBody.max_tokens) {
          retryBody.max_tokens = targetCap;
          patched = true;
        }
      }
      if (retryBody.generationConfig && retryBody.generationConfig.maxOutputTokens > 8192 && (lower.indexOf('maxoutputtokens') !== -1 || lower.indexOf('max_output_tokens') !== -1 || lower.indexOf('limit') !== -1)) {
        retryBody.generationConfig.maxOutputTokens = 8192;
        patched = true;
      }
      if (patched) {
        res = await httpRequestWithPolicyConfirm({
          url: urls.chatUrl,
          method: 'POST',
          headers: headers,
          body: JSON.stringify(retryBody),
          timeoutMs: 180000
        });
      }
    }

    dom.probeResultCard.classList.remove('hidden');
    dom.probeStatusBadge.textContent = 'HTTP ' + (res.status || 'ERR');
    dom.probeStatusBadge.className = 'status-badge ' + (res.ok ? 'is-ok' : 'is-err');
    dom.probeLatencyBadge.textContent = (res.latencyMs || 0) + ' ms';

    if (!res.ok) {
      dom.probeTokensBar.classList.add('hidden');
      if (reasoningBox) reasoningBox.classList.add('hidden');
      if (btnContinue) btnContinue.classList.add('hidden');
      dom.probeHintBox.textContent = res.status ? diagnoseHttpStatus(res.status, res.body) : (res.error || '网络连接失败');
      dom.probeHintBox.classList.remove('hidden');
      state.probeLastReply = res.body || res.error || '';
      state.probeLastReasoning = '';
      dom.probeReplyText.textContent = state.probeLastReply.slice(0, 1200);
      return;
    }

    let replyText = '';
    let reasoningText = '';
    let finishReason = '';
    let tokenSummary = '';
    try {
      const json = JSON.parse(res.body);
      if (protocol === 'openai') {
        const choice = json.choices && json.choices[0];
        const msg = choice && choice.message;
        finishReason = String((choice && choice.finish_reason) || '');
        if (msg) {
          replyText = String(msg.content || '');
          reasoningText = String(msg.reasoning_content || msg.reasoning || msg.thinking || '');
        } else {
          replyText = res.body;
        }
        if (json.usage) {
          tokenSummary = 'Tokens: 输入 ' + (json.usage.prompt_tokens || 0) + ' / 输出 ' + (json.usage.completion_tokens || 0) + ' / 总计 ' + (json.usage.total_tokens || 0);
        }
      } else if (protocol === 'anthropic') {
        finishReason = String(json.stop_reason || '');
        if (Array.isArray(json.content)) {
          const texts = [];
          const thoughts = [];
          json.content.forEach(function (b) {
            if (!b) return;
            if (b.type === 'thinking' && b.thinking) thoughts.push(String(b.thinking));
            else if (b.text) texts.push(String(b.text));
          });
          replyText = texts.join('');
          reasoningText = thoughts.join('');
        } else {
          replyText = res.body;
        }
        if (json.usage) {
          tokenSummary = 'Tokens: 输入 ' + (json.usage.input_tokens || 0) + ' / 输出 ' + (json.usage.output_tokens || 0);
        }
      } else {
        const cand = json.candidates && json.candidates[0];
        finishReason = String((cand && cand.finishReason) || '');
        const parts = cand && cand.content && cand.content.parts;
        if (Array.isArray(parts)) {
          const gTexts = [];
          const gThoughts = [];
          parts.forEach(function (pt) {
            if (!pt || !pt.text) return;
            if (pt.thought) gThoughts.push(String(pt.text));
            else gTexts.push(String(pt.text));
          });
          replyText = gTexts.join('');
          reasoningText = gThoughts.join('');
        } else {
          replyText = res.body;
        }
        if (json.usageMetadata) {
          tokenSummary = 'Tokens: 输入 ' + (json.usageMetadata.promptTokenCount || 0) + ' / 输出 ' + (json.usageMetadata.candidatesTokenCount || 0);
        }
      }
    } catch (_) {
      replyText = res.body || '(空响应)';
    }

    const isTruncated = ['length', 'max_tokens', 'MAX_TOKENS'].indexOf(finishReason) !== -1;
    if (isTruncated && !replyText.trim() && reasoningText.trim()) {
      dom.probeHintBox.textContent = '思考阶段耗尽了 max_tokens 上限 (' + finishReason + ')，正文为空。可点击「带着思路续写」直接承接推导输出正文，或调高最大 Token。';
      dom.probeHintBox.classList.remove('hidden');
    } else if (isTruncated) {
      dom.probeHintBox.textContent = '回复已达到最大 Token 上限 (' + finishReason + ') 被截断，可点击「继续生成」或调高最大 Token。';
      dom.probeHintBox.classList.remove('hidden');
    } else {
      dom.probeHintBox.classList.add('hidden');
    }

    if (reasoningBox && reasoningSummary && reasoningTextEl) {
      if (reasoningText.trim()) {
        reasoningSummary.textContent = '思考过程 (' + reasoningText.length + ' 字)';
        reasoningTextEl.textContent = reasoningText;
        reasoningBox.classList.remove('hidden');
        reasoningBox.open = !replyText.trim();
      } else {
        reasoningBox.classList.add('hidden');
        reasoningTextEl.textContent = '';
      }
    }

    if (btnContinue) {
      if (isTruncated || (!replyText.trim() && reasoningText.trim())) {
        btnContinue.textContent = !replyText.trim() && reasoningText.trim() ? '带着思路续写' : '继续生成';
        btnContinue.classList.remove('hidden');
        btnContinue.onclick = function () {
          if (!replyText.trim() && reasoningText.trim()) {
            const excerpt = reasoningText.length > 2600 ? '...' + reasoningText.slice(-2600) : reasoningText;
            handleProbeSubmit(null, '上一轮回复在思考阶段达到输出上限，未能输出正文。你已完成的核心推导如下：\n\n<reasoning_excerpt>\n' + excerpt + '\n</reasoning_excerpt>\n\n请不要从头重新思考，直接基于上述推导立即输出最终完整正文。');
          } else {
            const tail = replyText.slice(-1200);
            handleProbeSubmit(null, '请直接从下面截断处继续输出剩余完整内容，不要重复已输出部分：\n\n' + tail);
          }
        };
      } else {
        btnContinue.classList.add('hidden');
      }
    }

    if (tokenSummary) {
      dom.probeTokensBar.textContent = tokenSummary + (finishReason ? ' · ' + finishReason : '');
      dom.probeTokensBar.classList.remove('hidden');
    } else {
      dom.probeTokensBar.classList.add('hidden');
    }
    state.probeLastReply = replyText || reasoningText;
    state.probeLastReasoning = reasoningText;
    dom.probeReplyText.textContent = replyText;
  } catch (err) {
    showToast('探测异常：' + err.message, 'err');
  } finally {
    dom.btnProbeSend.disabled = false;
    dom.btnProbeSend.textContent = '发送探测请求';
  }
}

// ==================== 事件绑定（迷你探针） ====================
export function bindProbeEvents() {
  dom.probeSiteSelect.addEventListener('change', function () {
    syncProbeSiteDetails(dom.probeSiteSelect.value);
  });
  if (dom.btnProbeModelPicker) {
    dom.btnProbeModelPicker.addEventListener('click', function () {
      const list = currentProbeModels.length ? currentProbeModels : ['gpt-4o-mini', 'gpt-4o', 'claude-3-7-sonnet-20250219', 'gemini-2.5-flash'];
      openCustomPickerSheet('选择测试模型 (' + list.length + ')', list.map(function (m) {
        return { value: m, label: m };
      }), dom.probeModelInput.value.trim(), function (val) {
        dom.probeModelInput.value = val;
      });
    });
  }
  if (dom.btnProbeFetchModels) {
    dom.btnProbeFetchModels.addEventListener('click', handleProbeFetchModels);
  }
  document.querySelectorAll('[data-probe-preset]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      dom.probePromptInput.value = btn.getAttribute('data-probe-preset');
    });
  });
  dom.probeForm.addEventListener('submit', handleProbeSubmit);
  dom.btnProbeCopy.addEventListener('click', function () {
    if (state.probeLastReply) {
      bridge.copySensitive(state.probeLastReply, state.clipboardTtl);
      showToast('已复制回复内容', 'ok');
    }
  });
}
