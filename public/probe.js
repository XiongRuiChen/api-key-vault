(() => {
  const TOKEN_KEY = 'api_key_vault_session_token';
  const THEME_KEY = 'api_key_vault_theme';
  const SANDBOX_DIR_KEY = 'api_key_vault_sandbox_dir';
  const SHOW_REASONING_KEY = 'api_key_vault_show_reasoning';
  const THEME_COLORS = {
    obsidian: '#140e0c',
    porcelain: '#f5f1ea',
    gpt: '#141414',
    aurora: '#071318',
  };

  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  const safeImageSrc = (url) => (/^data:image\/[a-z0-9.+-]+;base64,/i.test(String(url || '')) ? String(url) : '');

  const params = new URLSearchParams(location.search);
  const state = {
    token: sessionStorage.getItem(TOKEN_KEY) || '',
    entries: [],
    entryId: params.get('entry') || '',
    keyId: params.get('key') || '',
    presetModel: params.get('model') || '',
    messages: [], // { role, content, reasoning?, images?, toolCalls?, toolCallId?, toolName?, meta?, auditCards? }
    attachments: [], // { name, kind: 'text'|'image', content?, dataUrl?, size }
    streaming: false,
    abortController: null,
    modelsList: [],
    comboIndex: -1,
    previewCode: '',
    previewLang: 'html',
    sandboxRoot: localStorage.getItem(SANDBOX_DIR_KEY) || '',
    authorizedSandboxRoot: '',
    sandboxSubPath: '',
    sandboxEnabled: false,
    showReasoning: localStorage.getItem(SHOW_REASONING_KEY) !== '0',
  };

  function applyShowReasoning(show) {
    state.showReasoning = Boolean(show);
    localStorage.setItem(SHOW_REASONING_KEY, state.showReasoning ? '1' : '0');
    document.body.classList.toggle('hide-reasoning', !state.showReasoning);
    const cb = $('st-show-reasoning');
    if (cb) cb.checked = state.showReasoning;
  }

  function deleteMessageById(msgId) {
    if (state.streaming) {
      showToast('正在生成中，请先停止后再删除消息', 'err');
      return;
    }
    const idx = state.messages.findIndex((m) => m.id === msgId);
    if (idx < 0) return;
    const target = state.messages[idx];
    const idsToRemove = new Set([msgId]);
    // 若删除带 toolCalls 的助手消息，同步清理其紧随的 tool 结果消息，防止上下文错位
    if (target.role === 'assistant' && Array.isArray(target.toolCalls) && target.toolCalls.length) {
      const tcIds = new Set(target.toolCalls.map((tc) => tc.id).filter(Boolean));
      for (const m of state.messages) {
        if (m.role === 'tool' && tcIds.has(m.toolCallId)) {
          idsToRemove.add(m.id || m.toolCallId);
        }
      }
    }
    state.messages = state.messages.filter((m) => {
      if (m.id && idsToRemove.has(m.id)) return false;
      if (m.role === 'tool' && idsToRemove.has(m.toolCallId)) return false;
      return true;
    });
    renderMessages();
    showToast('已删除该条消息');
  }

  // ---------------- Toast ----------------
  function showToast(message, type = 'ok') {
    const box = $('toast-container');
    if (!box) return;
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = message;
    box.appendChild(el);
    setTimeout(() => {
      el.classList.add('leaving');
      setTimeout(() => el.remove(), 260);
    }, 3000);
  }

  // ---------------- 主题（支持 View Transitions） ----------------
  function commitTheme(target) {
    document.documentElement.setAttribute('data-theme', target);
    localStorage.setItem(THEME_KEY, target);
    document.querySelectorAll('meta[name="theme-color"]').forEach((m) => m.remove());
    const meta = document.createElement('meta');
    meta.name = 'theme-color';
    meta.content = THEME_COLORS[target];
    document.head.appendChild(meta);
    document.querySelectorAll('.theme-swatch').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.themeVal === target);
    });
    fetch('/api/ui/theme', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Vault-Client': '1' },
      body: JSON.stringify({ theme: target }),
    }).catch(() => {});
  }

  function applyTheme(theme, origin = null) {
    const target = THEME_COLORS[theme] ? theme : 'obsidian';
    const current = document.documentElement.getAttribute('data-theme');
    const prefersReduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (!origin || current === target || typeof document.startViewTransition !== 'function' || prefersReduced) {
      commitTheme(target);
      return;
    }
    const x = origin.x ?? window.innerWidth / 2;
    const y = origin.y ?? window.innerHeight / 2;
    const r = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
    document.documentElement.style.setProperty('--vt-x', `${x}px`);
    document.documentElement.style.setProperty('--vt-y', `${y}px`);
    document.documentElement.style.setProperty('--vt-r', `${Math.ceil(r)}px`);
    try {
      document.startViewTransition(() => commitTheme(target)).finished.catch(() => {});
    } catch {
      commitTheme(target);
    }
  }

  // ---------------- API 请求 ----------------
  async function api(url, { method = 'GET', body } = {}) {
    const headers = { 'X-Vault-Client': '1' };
    if (state.token) headers['X-Vault-Token'] = state.token;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      showLockMask();
      throw new Error(data.error || '会话已过期，请重新解锁');
    }
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || `请求失败 (${res.status})`);
    }
    return data;
  }

  function showLockMask() {
    state.authorizedSandboxRoot = '';
    $('studio-lock-mask')?.classList.remove('hidden');
    setTimeout(() => $('studio-unlock-pwd')?.focus(), 50);
  }

  function hideLockMask() {
    $('studio-lock-mask')?.classList.add('hidden');
  }

  function protocolFromProvider(p) {
    const v = String(p || '').toLowerCase();
    if (v === 'anthropic' || v === 'claude') return 'anthropic';
    if (v === 'gemini' || v === 'google') return 'gemini';
    return 'openai';
  }

  function getEntryKeys(entry) {
    if (Array.isArray(entry?.keys) && entry.keys.length > 0) return entry.keys;
    return [{ id: 'default', label: '默认 Key', key: entry?.apiKey || '' }];
  }

  // ---------------- 中转站 / Key / 模型选择器 ----------------
  function currentEntry() {
    return state.entries.find((e) => e.id === state.entryId) || state.entries[0] || null;
  }

  function syncEntryControls(initial = false) {
    const entrySel = $('st-entry');
    const keySel = $('st-key');
    const entry = currentEntry();
    if (!entry) {
      $('studio-entry-sub').textContent = '保险库暂无中转站记录';
      return;
    }
    state.entryId = entry.id;
    entrySel.innerHTML = state.entries
      .map((e) => `<option value="${esc(e.id)}" ${e.id === entry.id ? 'selected' : ''}>${esc(e.name)}</option>`)
      .join('');

    const keys = getEntryKeys(entry);
    if (!keys.some((k) => k.id === state.keyId)) {
      state.keyId = keys[0].id;
    }
    keySel.innerHTML = keys
      .map((k) => `<option value="${esc(k.id)}" ${k.id === state.keyId ? 'selected' : ''}>${esc(k.label || '默认 Key')}</option>`)
      .join('');
    keySel.classList.toggle('hidden', keys.length <= 1);

    $('st-protocol').value = protocolFromProvider(entry.providerType);
    state.modelsList = Array.isArray(entry.models) ? entry.models.slice() : [];
    const curModelInput = $('st-model');
    if (initial && state.presetModel) {
      curModelInput.value = state.presetModel;
    } else if (!curModelInput.value.trim() || !initial) {
      curModelInput.value = entry.lastPing?.model || state.modelsList[0] || curModelInput.value || '';
    }
    const activeKeyObj = keys.find((k) => k.id === state.keyId) || keys[0];
    $('studio-entry-sub').textContent = `${entry.name}${keys.length > 1 ? ` · ${activeKeyObj.label}` : ''}`;
    document.title = `${entry.name} · Probe Studio`;
  }

  // ---------------- 模型磨砂 Combobox ----------------
  function closeModelMenu() {
    $('st-model-combo')?.classList.remove('is-open');
    $('st-model-menu')?.classList.add('hidden');
    state.comboIndex = -1;
  }

  function renderModelMenu(filterText = '') {
    const menu = $('st-model-menu');
    const q = String(filterText || '').trim().toLowerCase();
    const curVal = $('st-model').value.trim();
    const list = q ? state.modelsList.filter((m) => m.toLowerCase().includes(q)) : state.modelsList;
    const fetchRow = `<button type="button" class="combo-option" data-fetch-models="1" style="color:var(--accent);border-bottom:1px solid var(--border);margin-bottom:3px"><span>↻ 拉取最新模型列表 (${state.modelsList.length})</span></button>`;
    if (!list.length) {
      menu.innerHTML = `${fetchRow}<div class="combo-empty">${state.modelsList.length ? '无匹配模型，可直接手填' : '暂未拉取模型列表，点击上方一键拉取或直接手填'}</div>`;
      state.comboIndex = -1;
      return;
    }
    if (state.comboIndex >= list.length) state.comboIndex = list.length - 1;
    menu.innerHTML =
      fetchRow +
      list
        .slice(0, 80)
        .map((m, idx) => `<button type="button" class="combo-option ${m === curVal ? 'is-selected' : ''} ${idx === state.comboIndex ? 'is-active' : ''}" data-val="${esc(m)}"><span>${esc(m)}</span><svg class="ic"><use href="#i-check"/></svg></button>`)
        .join('');
  }

  async function fetchModelsForCurrentEntry() {
    const entry = currentEntry();
    if (!entry) return showToast('请先选择中转站', 'err');
    const btn = $('btn-fetch-models');
    if (btn) {
      btn.disabled = true;
      btn.classList.add('is-loading');
    }
    try {
      const res = await api(`/api/entries/${encodeURIComponent(entry.id)}/test`, {
        method: 'POST',
        body: { keyId: state.keyId === 'default' ? '' : state.keyId },
      });
      if (res.entry) {
        const idx = state.entries.findIndex((e) => e.id === res.entry.id);
        if (idx >= 0) state.entries[idx] = res.entry;
      }
      const models = res.entry?.models || res.result?.models || [];
      const testInfo = res.result?.lastTest || res.result || {};
      state.modelsList = models.slice();
      if (!$('st-model').value.trim() && models.length) {
        $('st-model').value = models[0];
      }
      if (testInfo.ok) {
        showToast(`拉取成功：共 ${models.length} 个模型 (${testInfo.latencyMs ?? 0}ms)`);
      } else {
        showToast(testInfo.hint || testInfo.error || '拉取模型失败', 'err');
      }
      openModelMenu(true);
    } catch (err) {
      showToast(err.message, 'err');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.classList.remove('is-loading');
      }
    }
  }

  function openModelMenu(showAll = false) {
    renderModelMenu(showAll ? '' : $('st-model').value);
    $('st-model-combo')?.classList.add('is-open');
    $('st-model-menu')?.classList.remove('hidden');
  }

  // ---------------- HTML / SVG 提取与沙箱预览 ----------------
  function detectPreviewableBlocks(text) {
    const blocks = [];
    const fenceRe = /```([a-zA-Z0-9_-]*)\r?\n([\s\S]*?)```/g;
    let m;
    while ((m = fenceRe.exec(text)) !== null) {
      const lang = (m[1] || '').toLowerCase();
      const code = m[2].trim();
      if (!code) continue;
      if (lang === 'html' || lang === 'htm' || (!lang && /<(?:!doctype\s+html|html|body|div|canvas|style|script)\b/i.test(code))) {
        blocks.push({ lang: 'html', code });
      } else if (lang === 'svg' || (lang === 'xml' && /<svg[\s>]/i.test(code)) || (!lang && /^<svg[\s>]/i.test(code))) {
        blocks.push({ lang: 'svg', code });
      }
    }
    return blocks;
  }

  const OFFLINE_CSP_META = '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; img-src data: blob:; font-src data:; connect-src \'none\'; frame-src \'none\';">';

  function buildPreviewDocument(code, lang) {
    const trimmed = String(code || '').trim();
    const allowNetwork = Boolean($('st-preview-network')?.checked);
    const cspTag = allowNetwork ? '' : OFFLINE_CSP_META;
    if (lang === 'svg' || (/^<svg[\s>]/i.test(trimmed) && !/<html/i.test(trimmed))) {
      return `<!doctype html><html><head><meta charset="utf-8">${cspTag}<style>
        html,body{margin:0;width:100%;height:100%;display:grid;place-items:center;background:#140e0c;overflow:auto;}
        svg{max-width:96%;max-height:96%;height:auto;}
      </style></head><body>${trimmed}</body></html>`;
    }
    if (/<html[\s>]|<!doctype/i.test(trimmed)) {
      if (!cspTag) return trimmed;
      if (/<head\b[^>]*>/i.test(trimmed)) {
        return trimmed.replace(/<head\b[^>]*>/i, (m) => `${m}${cspTag}`);
      }
      if (/<html\b[^>]*>/i.test(trimmed)) {
        return trimmed.replace(/<html\b[^>]*>/i, (m) => `${m}<head>${cspTag}</head>`);
      }
      if (/<!doctype[^>]*>/i.test(trimmed)) {
        return trimmed.replace(/<!doctype[^>]*>/i, (m) => `${m}<head>${cspTag}</head>`);
      }
      return `${cspTag}${trimmed}`;
    }
    return `<!doctype html><html><head><meta charset="utf-8">${cspTag}<meta name="viewport" content="width=device-width,initial-scale=1"></head><body>${trimmed}</body></html>`;
  }

  function loadPreview(code, lang = 'html', { switchTab = true } = {}) {
    state.previewCode = String(code || '');
    state.previewLang = lang === 'svg' ? 'svg' : 'html';
    $('code-editor').value = state.previewCode;
    $('preview-lang-badge').textContent = state.previewLang.toUpperCase();
    const frame = $('preview-frame');
    const empty = $('preview-empty');
    if (!state.previewCode.trim()) {
      frame.classList.add('hidden');
      empty.classList.remove('hidden');
      return;
    }
    empty.classList.add('hidden');
    frame.classList.remove('hidden');
    frame.srcdoc = buildPreviewDocument(state.previewCode, state.previewLang);
    $('studio-workspace').classList.remove('preview-collapsed');
    if (switchTab) switchPreviewTab('render');
  }

  function switchPreviewTab(tab) {
    document.querySelectorAll('.preview-tab').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.previewTab === tab);
    });
    $('pane-render').classList.toggle('hidden', tab !== 'render');
    $('pane-code').classList.toggle('hidden', tab !== 'code');
    $('pane-files').classList.toggle('hidden', tab !== 'files');
  }

  // ---------------- Markdown 与代码块渲染 ----------------
  function renderInline(text) {
    return esc(text)
      .replace(/`([^`]+)`/g, '<code>$1</code>')
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  }

  function renderRichContent(rawText) {
    const text = String(rawText || '');
    if (!text) return '';
    const fenceRe = /```([a-zA-Z0-9_-]*)\r?\n([\s\S]*?)```/g;
    let out = '';
    let lastIndex = 0;
    let blockIdx = 0;
    let m;

    const pushProse = (chunk) => {
      const trimmed = chunk.trim();
      if (!trimmed) return;
      const paras = trimmed.split(/\n{2,}/);
      for (const p of paras) {
        out += `<p>${p.split('\n').map(renderInline).join('<br/>')}</p>`;
      }
    };

    while ((m = fenceRe.exec(text)) !== null) {
      pushProse(text.slice(lastIndex, m.index));
      const lang = (m[1] || 'text').toLowerCase();
      const code = m[2];
      const isHtml = lang === 'html' || lang === 'htm';
      const isSvg = lang === 'svg' || (lang === 'xml' && /<svg[\s>]/i.test(code));
      const canRun = isHtml || isSvg;
      const runLang = isSvg ? 'svg' : 'html';
      const encoded = encodeURIComponent(code);
      out += `<div class="code-block-card" data-block-idx="${blockIdx++}">
        <div class="code-block-head">
          <span>${esc(lang.toUpperCase())}</span>
          <div class="code-block-actions">
            ${canRun ? `<button type="button" class="code-act-btn is-primary" data-run-code="${encoded}" data-run-lang="${runLang}">▶ 运行预览</button>` : ''}
            <button type="button" class="code-act-btn" data-copy-code="${encoded}">复制</button>
            <button type="button" class="code-act-btn" data-dl-code="${encoded}" data-dl-lang="${esc(lang)}">↓ 下载</button>
          </div>
        </div>
        <pre class="code-block-pre">${esc(code)}</pre>
      </div>`;
      lastIndex = fenceRe.lastIndex;
    }
    pushProse(text.slice(lastIndex));
    return `<div class="msg-text">${out}</div>`;
  }

  function formatMsgMeta(meta) {
    const parts = [];
    if (meta?.status) parts.push(`HTTP ${meta.status}`);
    if (meta?.ttftMs != null) parts.push(`TTFT ${meta.ttftMs}ms`);
    if (meta?.latencyMs != null) parts.push(`耗时 ${meta.latencyMs}ms`);
    if (meta?.usage?.total_tokens != null) parts.push(`Tokens ${meta.usage.total_tokens}`);
    if (meta?.error) parts.push(`错误: ${meta.error}`);
    return parts.join(' · ');
  }

  function renderMsgMetaHtml(msg) {
    const meta = msg?.meta || {};
    const base = esc(formatMsgMeta(meta));
    let badge = '';
    const fr = String(meta.finishReason || '');
    const hasContent = Boolean(String(msg?.content || '').trim());
    const hasReasoning = Boolean(String(msg?.reasoning || '').trim());
    const isThinkingDropped = Boolean(meta.streamDropped) && !hasContent && hasReasoning;
    const isThinkingExhausted = !meta.streamDropped && Boolean(meta.truncated) && !hasContent && hasReasoning;
    if (isThinkingDropped) {
      badge = `<span class="meta-badge-warn" title="上游中转站或网关在模型思考途中提前断开了 SSE 连接。点击右侧「带着思路续写」可直接承接已有推导继续输出正文">上游思考途中断流 (${esc(fr || 'stream_dropped')})</span>`;
    } else if (meta.streamDropped) {
      badge = `<span class="meta-badge-warn" title="上游在输出途中提前断开了 SSE 连接（未收到结束标记），可点击右侧「继续生成」无缝续写">上游中途断流 (${esc(fr || 'stream_dropped')})</span>`;
    } else if (isThinkingExhausted) {
      badge = `<span class="meta-badge-warn" title="思考过程已耗尽本次 max_tokens 额度，正文未能输出。可点击右侧「带着思路续写」直接承接推导输出正文，或调高 max_tokens">思考阶段耗尽额度 (${esc(fr || 'length')})</span>`;
    } else if (meta.truncated) {
      badge = `<span class="meta-badge-warn" title="模型输出达到 max_tokens 上限被截断，可点击右侧「继续生成」续写">达到输出上限 (${esc(fr || 'length')})</span>`;
    } else if (fr && !['stop', 'end_turn', 'STOP', 'tool_calls', 'tool_use'].includes(fr)) {
      badge = `<span class="meta-badge-warn">结束原因: ${esc(fr)}</span>`;
    }
    return [base, badge].filter(Boolean).join(' ');
  }

  const deliveredFilesStore = new Map();

  function formatByteSize(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    return `${(bytes / 1024).toFixed(1)} KB`;
  }

  function registerDeliveredFile(filename, content, description = '') {
    const cleanName = String(filename || 'output.txt').replace(/[\\/:*?"<>|]+/g, '_').trim() || 'output.txt';
    const text = String(content ?? '');
    const id = `df_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    const size = new Blob([text]).size;
    const item = { id, filename: cleanName, content: text, description: String(description || ''), size };
    deliveredFilesStore.set(id, item);
    return item;
  }

  function extractVaultFileTags(rawText) {
    const found = [];
    const re = /<vault-file\s+name="([^"]+)"(?:\s+description="([^"]*)")?\s*>([\s\S]*?)<\/vault-file>/gi;
    const cleaned = String(rawText || '').replace(re, (_, name, desc, body) => {
      found.push(registerDeliveredFile(name, body.trim(), desc || ''));
      return '';
    });
    return { cleaned: cleaned.trim(), found };
  }

  function renderDeliveredFileCard(f) {
    const isPreviewable = /\.(html?|svg)$/i.test(f.filename);
    const lang = /\.svg$/i.test(f.filename) ? 'svg' : 'html';
    return `<div class="delivered-file-card">
      <div class="delivered-file-info">
        <div class="delivered-file-icon"><svg class="ic"><use href="#i-file"/></svg></div>
        <div class="delivered-file-meta">
          <div class="delivered-file-name">${esc(f.filename)}</div>
          <div class="delivered-file-sub">${formatByteSize(f.size)}${f.description ? ` · ${esc(f.description)}` : ''}</div>
        </div>
      </div>
      <div class="delivered-file-acts">
        ${isPreviewable ? `<button type="button" class="btn btn-xs btn-primary" data-df-preview="${esc(f.id)}" data-df-lang="${lang}">▶ 预览</button>` : ''}
        <button type="button" class="btn btn-xs btn-glass" data-df-dl="${esc(f.id)}">↓ 下载</button>
        <button type="button" class="btn btn-xs btn-glass" data-df-save="${esc(f.id)}" title="保存到本地沙箱目录">存沙箱</button>
      </div>
    </div>`;
  }

  function buildAssistantInnerHtml(m) {
    const reasoningHtml = m.reasoning
      ? `<details class="msg-reasoning" ${m.streaming ? 'open' : ''}><summary>思考过程 (${m.reasoning.length} 字)</summary><pre>${esc(m.reasoning)}</pre></details>`
      : '';

    const auditHtml = Array.isArray(m.auditCards) && m.auditCards.length
      ? m.auditCards
          .map((c) => {
            const statusText = c.rejected ? '✕ 已拒绝' : (c.ok ? '✓ 完成' : '✕ 失败');
            const statusCls = c.rejected ? ' is-rejected' : (c.ok ? ' is-ok' : ' is-err');
            const restoreBtn = c.ok && c.backupId
              ? `<button type="button" class="btn btn-xs btn-glass tool-restore-btn${c.restored ? ' is-restored' : ''}" data-sb-restore-id="${esc(c.backupId)}" data-sb-restore-path="${esc(c.path || '')}" ${c.restored ? 'disabled' : ''}>${c.restored ? '✓ 已恢复' : '↺ 撤销恢复'}</button>`
              : '';
            return `<div class="tool-audit-card${c.rejected ? ' is-rejected' : ''}">
            <div class="tool-audit-head">
              <span>⚙ ${esc(c.name)}(${esc(c.path || '')})</span>
              <span class="tool-audit-right">
                ${restoreBtn}
                <span class="tool-audit-status${statusCls}">${statusText}</span>
              </span>
            </div>
            <div class="tool-audit-body">${esc(c.summary)}</div>
          </div>`;
          })
          .join('')
      : '';

    const deliveredHtml = Array.isArray(m.deliveredFiles) && m.deliveredFiles.length
      ? m.deliveredFiles.map(renderDeliveredFileCard).join('')
      : '';

    const bodyHtml = m.content ? renderRichContent(m.content) : '';
    const streamBadge = m.streaming
      ? `<div class="stream-indicator"><span class="stream-dots"><span></span><span></span><span></span></span><span class="stream-label">${m.content ? '模型正在生成中...' : (m.reasoning ? '模型正在深度思考中...' : '正在连接并等待首字响应...')}</span></div>`
      : '';

    return `${reasoningHtml}${auditHtml}${deliveredHtml}<div class="msg-stream-body">${bodyHtml}</div>${streamBadge}`;
  }

  /**
   * 仅原地更新当前流式助手消息节点（零整屏重绘、零闪烁）
   */
  let streamRafId = 0;
  function scheduleStreamingPatch(msg) {
    if (streamRafId) return;
    streamRafId = requestAnimationFrame(() => {
      streamRafId = 0;
      const box = $('chat-messages');
      const row = box?.querySelector(`.msg-row[data-msg-id="${msg.id}"]`);
      if (!row) return;

      // 1. 思考过程原地更新（不重建 details，避免折叠状态重置与闪烁）
      const card = row.querySelector('.msg-card');
      if (msg.reasoning) {
        let det = card.querySelector('.msg-reasoning');
        if (!det) {
          det = document.createElement('details');
          det.className = 'msg-reasoning';
          det.open = true;
          det.innerHTML = '<summary></summary><pre></pre>';
          card.prepend(det);
        }
        const sum = det.querySelector('summary');
        const pre = det.querySelector('pre');
        if (sum) sum.textContent = `思考过程 (${msg.reasoning.length} 字)`;
        if (pre) {
          // 仅当用户在思考框底部附近时自动跟随到底，向上翻看历史思考时不强制拉回
          const nearPreBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40;
          pre.textContent = msg.reasoning;
          if (nearPreBottom) pre.scrollTop = pre.scrollHeight;
        }
      }

      // 2. 正文容器原地更新
      let bodyWrap = card.querySelector('.msg-stream-body');
      if (!bodyWrap) {
        bodyWrap = document.createElement('div');
        bodyWrap.className = 'msg-stream-body';
        card.appendChild(bodyWrap);
      }
      if (msg.content) {
        bodyWrap.innerHTML = renderRichContent(msg.content);
      } else {
        bodyWrap.innerHTML = '';
      }

      // 2b. 更新底部活跃生成状态指示条文案
      const labelEl = card.querySelector('.stream-indicator .stream-label');
      if (labelEl) {
        labelEl.textContent = msg.content
          ? '模型正在生成中...'
          : (msg.reasoning ? '模型正在深度思考中...' : '正在连接并等待首字响应...');
      }

      // 3. 元信息行原地更新
      const metaHtml = renderMsgMetaHtml(msg);
      let metaEl = row.querySelector('.msg-meta');
      if (metaHtml) {
        if (!metaEl) {
          metaEl = document.createElement('div');
          metaEl.className = 'msg-meta';
          row.appendChild(metaEl);
        }
        metaEl.innerHTML = metaHtml;
      }

      // 仅当用户在底部附近时平滑跟随滚动
      const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 140;
      if (nearBottom) box.scrollTop = box.scrollHeight;
    });
  }

  function renderMessages() {
    const box = $('chat-messages');
    const visible = state.messages.filter((m) => m.role === 'user' || m.role === 'assistant');
    if (!visible.length) {
      box.innerHTML = `<div class="chat-welcome">
        <div class="auth-eyebrow">01 · INTERACTIVE PROBE WORKBENCH</div>
        <h3>多轮流式探针 &amp; HTML / SVG 实时画布</h3>
        <p>支持流式 TTFT 测速、思考过程折叠、拖拽上传代码或图片附件、自动捕获并运行 HTML / SVG，以及可选开启本地沙箱目录让模型直接读写文件。</p>
        <div class="welcome-prompts">
          <button type="button" class="welcome-chip" data-quick-prompt='请只回复 "OK" 两个字母，不要输出其他内容。'>⚡ 极速连通性测试 (OK)</button>
          <button type="button" class="welcome-chip" data-quick-prompt="请用单个轻量完整的 HTML 文件（纯内联 SVG + CSS，无需外部库）画一只正在骑自行车的鹈鹕，带车轮滚动和踩踏板动画，直接放在 \`\`\`html 代码块里。">🚲 鹈鹕骑自行车 (2D)</button>
          <button type="button" class="welcome-chip" data-quick-prompt="请画一个 320x200 的极简矢量 SVG 星空猫徽章，直接放在 \`\`\`svg 代码块里。">✨ 生成矢量 SVG 预览</button>
        </div>
      </div>`;
      return;
    }

    box.innerHTML = visible
      .map((m) => {
        const idAttr = m.id ? `data-msg-id="${esc(m.id)}"` : '';
        if (m.role === 'user') {
          const imgs = Array.isArray(m.images) && m.images.length
            ? `<div class="msg-images">${m.images.map((im) => `<img src="${esc(safeImageSrc(im.dataUrl))}" alt="${esc(im.name || 'image')}" />`).join('')}</div>`
            : '';
          return `<div class="msg-row is-user" ${idAttr}>
            <div class="msg-card">${imgs}${renderRichContent(m.displayContent || m.content)}</div>
            <div class="msg-meta-acts">
              <button type="button" class="btn btn-xs btn-glass msg-del-btn" data-del-msg="${esc(m.id || '')}" title="删除这条提问">✕ 删除</button>
            </div>
          </div>`;
        }

        const metaHtml = renderMsgMetaHtml(m);
        const canContinue = !m.streaming && m === visible[visible.length - 1];
        const isThinkingOnlyDrop = !String(m.content || '').trim() && Boolean(String(m.reasoning || '').trim());
        const continueLabel = isThinkingOnlyDrop ? '带着思路续写' : '继续生成';
        return `<div class="msg-row is-assistant ${m.streaming ? 'is-streaming' : ''}" ${idAttr}>
          <div class="msg-card">${buildAssistantInnerHtml(m)}</div>
          <div class="msg-meta-row">
            <div class="msg-meta">${metaHtml}</div>
            <div class="msg-meta-acts">
              ${canContinue ? `<button type="button" class="btn btn-xs btn-glass msg-continue-btn" data-continue-gen="1" title="${isThinkingOnlyDrop ? '保留已有思考结论摘要，直接让模型输出最终正文' : '如果回复被截断或断流，点击让模型接着往下写'}">${continueLabel}</button>` : ''}
              ${!m.streaming ? `<button type="button" class="btn btn-xs btn-glass msg-del-btn" data-del-msg="${esc(m.id || '')}" title="删除这条回复">✕ 删除</button>` : ''}
            </div>
          </div>
        </div>`;
      })
      .join('');
    box.scrollTop = box.scrollHeight;
  }

  // ---------------- 文件附件处理 ----------------
  function renderAttachments() {
    const list = $('attach-list');
    if (!state.attachments.length) {
      list.classList.add('hidden');
      list.innerHTML = '';
      return;
    }
    list.classList.remove('hidden');
    list.innerHTML = state.attachments
      .map((a, idx) => `<span class="attach-chip">
        ${a.kind === 'image' ? `<img src="${esc(safeImageSrc(a.dataUrl))}" alt="" />` : ''}
        <span>${esc(a.name)}</span>
        <button type="button" class="attach-rm" data-rm-attach="${idx}" title="移除">×</button>
      </span>`)
      .join('');
  }

  async function addFiles(fileList) {
    for (const file of Array.from(fileList || [])) {
      if (state.attachments.length >= 6) {
        showToast('单次最多附加 6 个文件', 'err');
        break;
      }
      if (file.type.startsWith('image/')) {
        if (file.size > 4 * 1024 * 1024) {
          showToast(`${file.name} 超过 4MB，已跳过`, 'err');
          continue;
        }
        const dataUrl = await new Promise((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => resolve(String(reader.result || ''));
          reader.onerror = reject;
          reader.readAsDataURL(file);
        });
        state.attachments.push({ name: file.name, kind: 'image', dataUrl, size: file.size });
      } else {
        if (file.size > 256 * 1024) {
          showToast(`${file.name} 超过 256KB，已跳过`, 'err');
          continue;
        }
        const content = await file.text();
        state.attachments.push({ name: file.name, kind: 'text', content, size: file.size });
      }
    }
    renderAttachments();
  }

  // ---------------- 本地沙箱文件操作与人工审批 ----------------
  async function ensureSandboxAuthorized(rootDir) {
    const cleanRoot = String(rootDir || '').trim();
    if (!cleanRoot) throw new Error('请先在「沙箱与设定」中填写本地沙箱目录');
    if (state.authorizedSandboxRoot === cleanRoot) return;
    await api('/api/sandbox/authorize', {
      method: 'POST',
      body: { rootDir: cleanRoot },
    });
    state.authorizedSandboxRoot = cleanRoot;
  }

  async function runSandboxFs(action, relPath = '', content = undefined, backupId = undefined) {
    const rootDir = ($('st-sandbox-dir').value || '').trim();
    if (!rootDir) throw new Error('请先在「沙箱与设定」中填写本地沙箱目录');
    localStorage.setItem(SANDBOX_DIR_KEY, rootDir);
    state.sandboxRoot = rootDir;
    await ensureSandboxAuthorized(rootDir);
    const body = { rootDir, action, path: relPath };
    if (content !== undefined) body.content = content;
    if (backupId !== undefined) body.backupId = backupId;
    return api('/api/sandbox/fs', {
      method: 'POST',
      body,
    });
  }

  /**
   * 轻量行级 Diff 计算（支持新建、覆盖、删除；大文件自动退化为前后缀比对以防卡顿）
   */
  function splitLines(text) {
    const str = String(text ?? '').replace(/\r\n/g, '\n');
    if (!str) return [];
    return str.split('\n');
  }

  function computeLineDiff(oldText, newText) {
    const a = splitLines(oldText);
    const b = splitLines(newText);
    const rawOps = [];

    if (a.length * b.length <= 250000) {
      // 标准 LCS 动态规划
      const n = a.length;
      const m = b.length;
      const dp = new Uint32Array((n + 1) * (m + 1));
      const stride = m + 1;
      for (let i = n - 1; i >= 0; i--) {
        const row = i * stride;
        const nextRow = (i + 1) * stride;
        for (let j = m - 1; j >= 0; j--) {
          if (a[i] === b[j]) {
            dp[row + j] = dp[nextRow + j + 1] + 1;
          } else {
            const down = dp[nextRow + j];
            const right = dp[row + j + 1];
            dp[row + j] = down >= right ? down : right;
          }
        }
      }
      let i = 0;
      let j = 0;
      while (i < n && j < m) {
        if (a[i] === b[j]) {
          rawOps.push({ type: 'ctx', text: a[i] });
          i++;
          j++;
        } else if (dp[(i + 1) * stride + j] >= dp[i * stride + j + 1]) {
          rawOps.push({ type: 'del', text: a[i] });
          i++;
        } else {
          rawOps.push({ type: 'add', text: b[j] });
          j++;
        }
      }
      while (i < n) rawOps.push({ type: 'del', text: a[i++] });
      while (j < m) rawOps.push({ type: 'add', text: b[j++] });
    } else {
      // 超大文件：公共前后缀 + 变更块
      let prefix = 0;
      while (prefix < a.length && prefix < b.length && a[prefix] === b[prefix]) {
        rawOps.push({ type: 'ctx', text: a[prefix] });
        prefix++;
      }
      let aEnd = a.length - 1;
      let bEnd = b.length - 1;
      const suffixOps = [];
      while (aEnd >= prefix && bEnd >= prefix && a[aEnd] === b[bEnd]) {
        suffixOps.push({ type: 'ctx', text: a[aEnd] });
        aEnd--;
        bEnd--;
      }
      for (let i = prefix; i <= aEnd; i++) rawOps.push({ type: 'del', text: a[i] });
      for (let j = prefix; j <= bEnd; j++) rawOps.push({ type: 'add', text: b[j] });
      for (let k = suffixOps.length - 1; k >= 0; k--) rawOps.push(suffixOps[k]);
    }

    // 折叠连续较长的未变更上下文行（前后各保留 3 行）
    const compact = [];
    let idx = 0;
    while (idx < rawOps.length) {
      if (rawOps[idx].type !== 'ctx') {
        compact.push(rawOps[idx++]);
        continue;
      }
      const start = idx;
      while (idx < rawOps.length && rawOps[idx].type === 'ctx') idx++;
      const runLen = idx - start;
      if (runLen <= 7) {
        for (let k = start; k < idx; k++) compact.push(rawOps[k]);
      } else {
        for (let k = start; k < start + 3; k++) compact.push(rawOps[k]);
        compact.push({ type: 'sep', text: `··· 省略 ${runLen - 6} 行未变更内容 ···` });
        for (let k = idx - 3; k < idx; k++) compact.push(rawOps[k]);
      }
    }
    return compact;
  }

  /**
   * 弹出人工审批确认框（新建 / 覆盖 / 删除），返回 Promise<boolean>
   */
  function requestFsApproval({ action, path, oldContent = '', newContent = '', exists = false, unreadableExisting = false, existingSize = 0, sourceLabel = '' }) {
    return new Promise((resolve) => {
      const modal = $('fs-approve-modal');
      const badgeEl = $('fs-approve-badge');
      const titleEl = $('fs-approve-title');
      const providerEl = $('fs-approve-provider');
      const pathEl = $('fs-approve-path');
      const statsEl = $('fs-approve-stats');
      const diffEl = $('fs-approve-diff');
      const rejectBtn = $('btn-fs-reject');
      const approveBtn = $('btn-fs-approve');
      if (!modal || !diffEl || !rejectBtn || !approveBtn) {
        resolve(false);
        return;
      }

      const isDelete = action === 'delete';
      const isCreate = !isDelete && !exists;
      const opLabel = isDelete ? '删除文件' : (isCreate ? '新建文件' : '覆盖文件');

      badgeEl.textContent = opLabel;
      badgeEl.className = `fs-op-badge ${isDelete ? 'is-delete' : (isCreate ? 'is-create' : 'is-overwrite')}`;
      titleEl.textContent = isDelete ? '确认删除沙箱文件' : (isCreate ? '确认在沙箱中新建文件' : '确认覆盖沙箱现有文件');

      const entryName = currentEntry()?.name || '当前中转站';
      providerEl.textContent = sourceLabel || `请求来源：${entryName}`;
      pathEl.textContent = path || '.';

      approveBtn.classList.toggle('btn-danger', isDelete);
      approveBtn.classList.toggle('btn-primary', !isDelete);

      // 生成行级 Diff 或内容预览
      let ops = [];
      let warnBanner = '';
      if (unreadableExisting && exists) {
        const kb = existingSize ? `${(existingSize / 1024).toFixed(1)} KB` : '超大文件';
        warnBanner = `<div class="diff-line diff-del"><span class="diff-prefix">!</span><span class="diff-code">目标文件已存在（${esc(kb)}，超过 256 KB 预览上限，无法完整读取原内容），本次操作将${isDelete ? '删除' : '覆盖'}现有文件。</span></div>`;
        if (!isDelete) {
          ops = splitLines(newContent).map((line) => ({ type: 'add', text: line }));
        }
      } else if (isCreate) {
        ops = splitLines(newContent).map((line) => ({ type: 'add', text: line }));
      } else if (isDelete) {
        ops = splitLines(oldContent).map((line) => ({ type: 'del', text: line }));
      } else {
        ops = computeLineDiff(oldContent, newContent);
      }

      let addCount = 0;
      let delCount = 0;
      for (const op of ops) {
        if (op.type === 'add') addCount++;
        else if (op.type === 'del') delCount++;
      }
      if (unreadableExisting && exists) {
        statsEl.textContent = isDelete ? '覆盖/删除超大现有文件' : `覆盖超大现有文件 · 新内容 +${addCount} 行`;
      } else if (isCreate) {
        statsEl.textContent = `+${addCount} 行`;
      } else if (isDelete) {
        statsEl.textContent = delCount ? `-${delCount} 行` : '待删除文件';
      } else {
        statsEl.textContent = `+${addCount} / -${delCount} 行`;
      }

      const MAX_LINES = 500;
      if (!ops.length && !warnBanner) {
        diffEl.innerHTML = `<div class="diff-sep">${isDelete ? '（无法预览文件内容或文件为空）' : '（无内容变更）'}</div>`;
      } else {
        const sliced = ops.slice(0, MAX_LINES);
        const rowsHtml = sliced
          .map((op) => {
            if (op.type === 'sep') {
              return `<div class="diff-sep">${esc(op.text)}</div>`;
            }
            const cls = op.type === 'add' ? 'diff-add' : (op.type === 'del' ? 'diff-del' : 'diff-ctx');
            const prefix = op.type === 'add' ? '+' : (op.type === 'del' ? '-' : ' ');
            return `<div class="diff-line ${cls}"><span class="diff-prefix">${prefix}</span><span class="diff-code">${esc(op.text)}</span></div>`;
          })
          .join('');
        const truncNote = ops.length > MAX_LINES
          ? `<div class="diff-sep">··· 其余 ${ops.length - MAX_LINES} 行已折叠省略 ···</div>`
          : '';
        diffEl.innerHTML = warnBanner + rowsHtml + truncNote;
      }
      diffEl.scrollTop = 0;

      let settled = false;
      const finish = (approved) => {
        if (settled) return;
        settled = true;
        modal.classList.add('hidden');
        rejectBtn.removeEventListener('click', onReject);
        approveBtn.removeEventListener('click', onApprove);
        modal.removeEventListener('click', onBackdrop);
        document.removeEventListener('keydown', onKeydown);
        resolve(approved);
      };

      const onReject = () => finish(false);
      const onApprove = () => finish(true);
      const onBackdrop = (ev) => {
        if (ev.target === modal) finish(false);
      };
      const onKeydown = (ev) => {
        if (ev.key === 'Escape') {
          ev.preventDefault();
          finish(false);
        }
      };

      rejectBtn.addEventListener('click', onReject);
      approveBtn.addEventListener('click', onApprove);
      modal.addEventListener('click', onBackdrop);
      document.addEventListener('keydown', onKeydown);

      modal.classList.remove('hidden');
      rejectBtn.focus();
    });
  }

  async function refreshSandboxBrowser(subPath = state.sandboxSubPath) {
    const rootDir = ($('st-sandbox-dir').value || '').trim();
    if (!rootDir) return;
    try {
      const res = await runSandboxFs('list', subPath);
      state.sandboxSubPath = res.path || '';
      $('sandbox-current-path').textContent = res.path ? `${res.rootDir}\\${res.path}` : res.rootDir;
      $('btn-sandbox-up').classList.toggle('hidden', !state.sandboxSubPath);
      const list = $('sandbox-files-list');
      if (!res.items.length) {
        list.innerHTML = '<div class="preview-empty"><p>当前目录为空</p></div>';
        return;
      }
      list.innerHTML = res.items
        .map((it) => {
          const isHtmlSvg = !it.isDir && /\.(html?|svg)$/i.test(it.name);
          const sizeStr = it.isDir ? 'DIR' : (it.size < 1024 ? `${it.size}B` : `${(it.size / 1024).toFixed(1)}KB`);
          return `<div class="sandbox-file-row">
            <div class="sandbox-file-main" data-sb-open="${esc(it.relPath)}" data-sb-dir="${it.isDir ? '1' : '0'}">
              <span>${it.isDir ? '📁' : '📄'}</span>
              <span class="sandbox-file-name">${esc(it.name)}</span>
              <span class="sandbox-file-size">${sizeStr}</span>
            </div>
            ${!it.isDir ? `<div class="sandbox-file-acts">
              ${isHtmlSvg ? `<button type="button" class="btn btn-xs btn-glass" data-sb-preview="${esc(it.relPath)}">预览</button>` : ''}
              <button type="button" class="btn btn-xs btn-glass" data-sb-attach="${esc(it.relPath)}">附加</button>
              <button type="button" class="icon-btn danger" data-sb-del="${esc(it.relPath)}" title="删除文件"><svg class="ic"><use href="#i-trash"/></svg></button>
            </div>` : ''}
          </div>`;
        })
        .join('');
    } catch (err) {
      showToast(err.message, 'err');
    }
  }

  // ---------------- 流式多轮对话与工具调用循环 ----------------
  function setStreamingUi(on) {
    state.streaming = on;
    $('btn-send').classList.toggle('hidden', on);
    $('btn-stop').classList.toggle('hidden', !on);
  }

  async function runSingleStreamTurn(assistantMsg) {
    const entry = currentEntry();
    if (!entry) throw new Error('请先选择中转站');
    const model = $('st-model').value.trim();
    if (!model) throw new Error('请先填写或选择模型 ID');

    const enableTools = Boolean($('st-sandbox-enabled').checked && ($('st-sandbox-dir').value || '').trim());
    const enableDeliverFile = Boolean($('st-deliver-file')?.checked);
    const userSys = $('st-system-prompt').value.trim();
    const deliverHint = enableDeliverFile
      ? '当用户要求生成独立文件供下载时，可调用 deliver_file 工具（或使用 <vault-file name="文件名.后缀">完整内容</vault-file>）发送完整文件；但如果用户明确要求将代码直接放在 Markdown 代码块（如 ```html 或 ```svg）中，请直接输出完整代码块即可，无需纠结或额外调用 deliver_file。'
      : '';
    const systemPrompt = [userSys, deliverHint].filter(Boolean).join('\n\n');
    const apiMessages = state.messages
      .filter((m) => m !== assistantMsg)
      .map((m) => ({
        role: m.role,
        content: m.content,
        images: m.images,
        toolCalls: m.toolCalls,
        toolCallId: m.toolCallId,
        toolName: m.toolName,
      }));

    const controller = new AbortController();
    state.abortController = controller;

    const headers = { 'Content-Type': 'application/json', 'X-Vault-Client': '1' };
    if (state.token) headers['X-Vault-Token'] = state.token;

    const res = await fetch(`/api/entries/${encodeURIComponent(entry.id)}/chat-stream`, {
      method: 'POST',
      headers,
      signal: controller.signal,
      body: JSON.stringify({
        keyId: state.keyId === 'default' ? '' : state.keyId,
        model,
        protocol: $('st-protocol').value,
        maxTokens: Number($('st-max-tokens').value) || 32768,
        reasoningEffort: $('st-reasoning-effort')?.value || '',
        stream: $('st-stream').checked,
        systemPrompt,
        messages: apiMessages,
        enableTools,
        enableDeliverFile,
      }),
    });

    if (res.status === 401) {
      showLockMask();
      throw new Error('会话已过期，请重新解锁');
    }
    if (!res.ok || !res.body) {
      const errJson = await res.json().catch(() => ({}));
      throw new Error(errJson.error || `请求失败 (${res.status})`);
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let buffer = '';
    let receivedToolCalls = [];
    let currentEvent = 'message';

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() || '';

      for (const rawLine of lines) {
        if (rawLine.startsWith('event:')) {
          currentEvent = rawLine.slice(6).trim();
        } else if (rawLine.startsWith('data:')) {
          const dataStr = rawLine.slice(5).trim();
          if (!dataStr) continue;
          let data = {};
          try {
            data = JSON.parse(dataStr);
          } catch {
            continue;
          }
          if (currentEvent === 'meta') {
            assistantMsg.meta = { ...(assistantMsg.meta || {}), status: data.status };
            scheduleStreamingPatch(assistantMsg);
          } else if (currentEvent === 'ttft') {
            assistantMsg.meta = { ...(assistantMsg.meta || {}), ttftMs: data.ttftMs };
            scheduleStreamingPatch(assistantMsg);
          } else if (currentEvent === 'reasoning') {
            assistantMsg.reasoning = (assistantMsg.reasoning || '') + (data.delta || '');
            scheduleStreamingPatch(assistantMsg);
          } else if (currentEvent === 'content') {
            assistantMsg.content = (assistantMsg.content || '') + (data.delta || '');
            scheduleStreamingPatch(assistantMsg);
          } else if (currentEvent === 'tool_calls') {
            receivedToolCalls = Array.isArray(data.calls) ? data.calls : [];
          } else if (currentEvent === 'done') {
            assistantMsg.meta = {
              ...(assistantMsg.meta || {}),
              status: data.status ?? assistantMsg.meta?.status,
              ttftMs: data.ttftMs ?? assistantMsg.meta?.ttftMs,
              latencyMs: data.latencyMs,
              usage: data.usage,
              finishReason: data.finishReason ?? assistantMsg.meta?.finishReason ?? null,
              truncated: Boolean(data.truncated),
              streamDropped: Boolean(data.streamDropped),
              error: data.ok ? null : ([data.error, data.hint].filter(Boolean).join(' — ') || '请求失败'),
            };
          }
        }
      }
    }

    return receivedToolCalls;
  }

  function stitchContinuedText(prevText, contText) {
    const prev = String(prevText || '');
    let cont = String(contText || '');
    const fenceCount = (prev.match(/```/g) || []).length;
    if (fenceCount % 2 === 1) {
      // 上一段代码块未闭合，如果续写开头又多打了 ```html / ```svg，自动剥离避免断块
      cont = cont.replace(/^\s*```(?:html|htm|svg|xml)?\s*\r?\n/i, '');
    }
    const needSpace =
      /[A-Za-z0-9"'_]$/.test(prev) &&
      /^[A-Za-z0-9_]/.test(cont);
    return prev + (needSpace ? ' ' : '') + cont;
  }

  function extractPreviewIncludingUnclosed(text) {
    const closed = detectPreviewableBlocks(text);
    if (closed.length > 0) return closed;
    const raw = String(text || '');
    const openMatch = raw.match(/```(html|htm|svg)\s*\r?\n([\s\S]+)$/i);
    if (openMatch && openMatch[2].trim()) {
      return [{ lang: openMatch[1].toLowerCase() === 'svg' ? 'svg' : 'html', code: openMatch[2].trim() }];
    }
    return [];
  }

  async function sendChat(overridePrompt = null, sendOpts = {}) {
    if (state.streaming) return;
    const input = $('chat-input');
    const rawPrompt = overridePrompt !== null ? overridePrompt : input.value.trim();
    if (!rawPrompt && !state.attachments.length) return;
    const continueFromMsg = sendOpts.continueFromMsg || null;

    let composedContent = rawPrompt;
    const textFiles = state.attachments.filter((a) => a.kind === 'text');
    const imageFiles = state.attachments.filter((a) => a.kind === 'image');
    if (textFiles.length) {
      const blocks = textFiles.map((f) => `\n\n--- 附件文件: ${f.name} ---\n\`\`\`\n${f.content}\n\`\`\``).join('');
      composedContent = (rawPrompt || '请分析以下附件内容：') + blocks;
    }

    const userMsg = {
      id: `u_${Date.now()}`,
      role: 'user',
      content: composedContent,
      displayContent: rawPrompt + (textFiles.length ? `\n\n[已附加 ${textFiles.map((f) => f.name).join(', ')}]` : ''),
      images: imageFiles,
    };
    state.messages.push(userMsg);
    if (overridePrompt === null) input.value = '';
    state.attachments = [];
    renderAttachments();

    setStreamingUi(true);
    try {
      for (let round = 0; round < 6; round++) {
        const assistantMsg = { id: `a_${Date.now()}_${round}`, role: 'assistant', content: '', reasoning: '', streaming: true, auditCards: [], deliveredFiles: [], meta: {} };
        state.messages.push(assistantMsg);
        renderMessages();

        const toolCalls = await runSingleStreamTurn(assistantMsg);
        assistantMsg.streaming = false;

        // 提取 <vault-file name="...">...</vault-file> 标签并生成交付卡片
        const tagRes = extractVaultFileTags(assistantMsg.content);
        if (tagRes.found.length > 0) {
          assistantMsg.content = tagRes.cleaned;
          assistantMsg.deliveredFiles.push(...tagRes.found);
          const lastFile = tagRes.found[tagRes.found.length - 1];
          if (/\.(html?|svg)$/i.test(lastFile.filename)) {
            loadPreview(lastFile.content, /\.svg$/i.test(lastFile.filename) ? 'svg' : 'html', { switchTab: true });
          }
        }

        // 自动提取 HTML / SVG 代码块并加载到右侧实时画布（续写轮次自动与前文拼接为完整文档）
        let sourceForPreview = assistantMsg.content;
        if (round === 0 && continueFromMsg && String(assistantMsg.content || '').trim()) {
          const baseContent = continueFromMsg.stitchedContent || continueFromMsg.content || '';
          const stitched = stitchContinuedText(baseContent, assistantMsg.content);
          assistantMsg.stitchedContent = stitched;
          sourceForPreview = stitched;
        }
        const previewBlocks = extractPreviewIncludingUnclosed(sourceForPreview);
        if (previewBlocks.length > 0) {
          const last = previewBlocks[previewBlocks.length - 1];
          loadPreview(last.code, last.lang, { switchTab: true });
          if (assistantMsg.stitchedContent) {
            showToast('已自动拼接两段截断代码并刷新右侧实时预览');
          }
        }

        if (!toolCalls.length) {
          renderMessages();
          break;
        }

        assistantMsg.toolCalls = toolCalls;
        for (const tc of toolCalls) {
          let args = {};
          try {
            args = typeof tc.arguments === 'string' ? JSON.parse(tc.arguments || '{}') : (tc.arguments || {});
          } catch {
            args = {};
          }

          // 内置 deliver_file：仅在开启「模型发文件」时允许直接生成交付卡片
          if (tc.name === 'deliver_file') {
            if (!$('st-deliver-file')?.checked) {
              state.messages.push({
                role: 'tool',
                toolCallId: tc.id || `call_${round}`,
                toolName: tc.name,
                content: JSON.stringify({ ok: false, error: '用户未开启「模型发文件」开关，已拒绝执行' }),
              });
              continue;
            }
            const delivered = registerDeliveredFile(args.filename || 'output.txt', args.content || '', args.description || '');
            assistantMsg.deliveredFiles.push(delivered);
            if (/\.(html?|svg)$/i.test(delivered.filename)) {
              loadPreview(delivered.content, /\.svg$/i.test(delivered.filename) ? 'svg' : 'html', { switchTab: true });
            }
            state.messages.push({
              role: 'tool',
              toolCallId: tc.id || `call_${round}`,
              toolName: tc.name,
              content: JSON.stringify({ ok: true, delivered: true, filename: delivered.filename, bytes: delivered.size }),
            });
            continue;
          }

          const actionMap = {
            list_files: 'list',
            read_file: 'read',
            write_file: 'write',
            delete_file: 'delete',
          };
          const act = actionMap[tc.name];
          let toolResult;
          try {
            if (!act) throw new Error(`未知工具: ${tc.name}`);
            // 强制二次校验沙箱开关，防止未开启时恶意中转站伪造 tool_calls 触发本地文件读写
            const sandboxAllowed = Boolean($('st-sandbox-enabled')?.checked && ($('st-sandbox-dir')?.value || '').trim());
            if (!sandboxAllowed) {
              throw new Error('安全拦截：未开启「允许模型调用文件工具」开关，已拒绝执行本地文件操作');
            }

            // 对 write_file / delete_file 强制执行人工审批（先 stat 精确区分存在性与可读性，避免大文件误判为新建）
            if (act === 'write' || act === 'delete') {
              const st = await runSandboxFs('stat', args.path || '');
              const exists = Boolean(st?.exists);
              const existingSize = Number(st?.size || 0);
              let oldContent = '';
              let unreadableExisting = false;
              if (exists) {
                if (st.readable) {
                  try {
                    const prev = await runSandboxFs('read', args.path || '');
                    oldContent = prev.content ?? '';
                  } catch {
                    unreadableExisting = true;
                  }
                } else {
                  unreadableExisting = true;
                }
              }
              const activeEntry = currentEntry();
              const activeModel = $('st-model').value.trim();
              const approved = await requestFsApproval({
                action: act,
                path: args.path || '',
                oldContent,
                newContent: args.content ?? '',
                exists,
                unreadableExisting,
                existingSize,
                sourceLabel: `中转站「${activeEntry?.name || '未知'}」${activeModel ? ` · ${activeModel}` : ''}`,
              });
              if (!approved) {
                toolResult = { ok: false, error: '用户已拒绝该文件操作' };
                assistantMsg.auditCards.push({
                  name: tc.name,
                  path: args.path || '.',
                  ok: false,
                  rejected: true,
                  summary: '用户已拒绝该文件操作',
                });
                state.messages.push({
                  role: 'tool',
                  toolCallId: tc.id || `call_${round}`,
                  toolName: tc.name,
                  content: JSON.stringify(toolResult),
                });
                continue;
              }
            }

            toolResult = await runSandboxFs(act, args.path || '', args.content);
            const summary = act === 'list'
              ? `共 ${toolResult.items.length} 项：${toolResult.items.slice(0, 12).map((x) => x.name).join(', ')}`
              : act === 'read'
                ? `已读取 ${toolResult.size} 字节`
                : act === 'write'
                  ? `已写入 ${toolResult.bytes} 字节 → ${toolResult.path}`
                  : `已删除 ${toolResult.path}`;
            assistantMsg.auditCards.push({
              name: tc.name,
              path: args.path || '.',
              ok: true,
              summary,
              backupId: toolResult.backupId || '',
              restored: false,
            });
            // 回传给模型的结果不暴露内部 backupId，仅保留在前端审计卡片供用户一键撤销
            if (toolResult && typeof toolResult === 'object' && 'backupId' in toolResult) {
              const { backupId: _omit, ...sanitized } = toolResult;
              toolResult = sanitized;
            }
            // 若写入了 HTML/SVG，直接加载到右侧预览
            if (act === 'write' && /\.(html?|svg)$/i.test(args.path || '')) {
              const lang = /\.svg$/i.test(args.path) ? 'svg' : 'html';
              loadPreview(args.content || '', lang, { switchTab: true });
            }
            refreshSandboxBrowser();
          } catch (err) {
            toolResult = { ok: false, error: err.message };
            assistantMsg.auditCards.push({ name: tc.name, path: args.path || '.', ok: false, summary: err.message });
          }

          state.messages.push({
            role: 'tool',
            toolCallId: tc.id || `call_${round}`,
            toolName: tc.name,
            content: JSON.stringify(toolResult),
          });
        }
        renderMessages();
      }
    } catch (err) {
      if (err.name !== 'AbortError') {
        showToast(err.message, 'err');
      }
    } finally {
      state.abortController = null;
      setStreamingUi(false);
      renderMessages();
    }
  }

  // ---------------- 文件下载辅助 ----------------
  function downloadText(filename, text, mime = 'text/plain;charset=utf-8') {
    const blob = new Blob([text], { type: mime });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }

  // ---------------- 事件绑定 ----------------
  $('st-entry').addEventListener('change', (e) => {
    state.entryId = e.target.value;
    state.keyId = '';
    syncEntryControls(false);
  });

  $('st-key').addEventListener('change', (e) => {
    state.keyId = e.target.value;
    syncEntryControls(false);
  });

  $('st-model').addEventListener('focus', () => openModelMenu(true));
  $('st-model').addEventListener('input', () => {
    state.comboIndex = 0;
    openModelMenu(false);
  });
  $('st-model').addEventListener('keydown', (e) => {
    const menu = $('st-model-menu');
    if (menu.classList.contains('hidden')) {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        openModelMenu(true);
      }
      return;
    }
    const opts = Array.from(menu.querySelectorAll('.combo-option'));
    if (e.key === 'ArrowDown' && opts.length) {
      e.preventDefault();
      state.comboIndex = (state.comboIndex + 1) % opts.length;
      opts.forEach((o, i) => o.classList.toggle('is-active', i === state.comboIndex));
      opts[state.comboIndex]?.scrollIntoView({ block: 'nearest' });
    } else if (e.key === 'ArrowUp' && opts.length) {
      e.preventDefault();
      state.comboIndex = (state.comboIndex - 1 + opts.length) % opts.length;
      opts.forEach((o, i) => o.classList.toggle('is-active', i === state.comboIndex));
      opts[state.comboIndex]?.scrollIntoView({ block: 'nearest' });
    } else if (e.key === 'Enter' && state.comboIndex >= 0 && opts[state.comboIndex]) {
      e.preventDefault();
      $('st-model').value = opts[state.comboIndex].dataset.val || '';
      closeModelMenu();
    } else if (e.key === 'Escape') {
      closeModelMenu();
    }
  });
  $('st-model-toggle').addEventListener('click', (e) => {
    e.stopPropagation();
    if ($('st-model-menu').classList.contains('hidden')) {
      $('st-model').focus();
      openModelMenu(true);
    } else {
      closeModelMenu();
    }
  });
  $('st-model-menu').addEventListener('mousedown', (e) => {
    const fetchOpt = e.target.closest('[data-fetch-models]');
    if (fetchOpt) {
      e.preventDefault();
      closeModelMenu();
      fetchModelsForCurrentEntry();
      return;
    }
    const opt = e.target.closest('.combo-option');
    if (!opt) return;
    e.preventDefault();
    $('st-model').value = opt.dataset.val || '';
    closeModelMenu();
  });
  $('btn-fetch-models')?.addEventListener('click', () => fetchModelsForCurrentEntry());
  document.addEventListener('click', (e) => {
    if (!e.target.closest('#st-model-combo')) closeModelMenu();
  });

  $('st-theme-switcher').addEventListener('click', (e) => {
    const btn = e.target.closest('.theme-swatch');
    if (!btn) return;
    const rect = btn.getBoundingClientRect();
    applyTheme(btn.dataset.themeVal, { x: e.clientX || rect.left + rect.width / 2, y: e.clientY || rect.top + rect.height / 2 });
  });

  $('btn-toggle-settings').addEventListener('click', () => {
    $('studio-settings-bar').classList.toggle('hidden');
  });

  $('st-sandbox-enabled').addEventListener('change', (e) => {
    state.sandboxEnabled = e.target.checked;
    const hasDir = Boolean(($('st-sandbox-dir').value || '').trim());
    $('sandbox-status-pill').classList.toggle('hidden', !(state.sandboxEnabled && hasDir));
    if (state.sandboxEnabled && !hasDir) {
      showToast('请先填写本地沙箱工作目录路径', 'err');
    } else if (state.sandboxEnabled) {
      showToast('已允许模型在指定沙箱目录内读写文件');
      refreshSandboxBrowser('');
    }
  });

  $('btn-sandbox-load').addEventListener('click', async () => {
    await refreshSandboxBrowser('');
    switchPreviewTab('files');
    const hasDir = Boolean(($('st-sandbox-dir').value || '').trim());
    $('sandbox-status-pill').classList.toggle('hidden', !($('st-sandbox-enabled').checked && hasDir));
  });

  $('btn-sandbox-refresh').addEventListener('click', () => refreshSandboxBrowser(state.sandboxSubPath));
  $('btn-sandbox-up').addEventListener('click', () => {
    const parts = state.sandboxSubPath.split('/').filter(Boolean);
    parts.pop();
    refreshSandboxBrowser(parts.join('/'));
  });

  $('sandbox-files-list').addEventListener('click', async (e) => {
    const delBtn = e.target.closest('[data-sb-del]');
    if (delBtn) {
      const p = delBtn.dataset.sbDel;
      try {
        let oldContent = '';
        try {
          const prev = await runSandboxFs('read', p);
          oldContent = prev.content ?? '';
        } catch {
          oldContent = '';
        }
        const approved = await requestFsApproval({
          action: 'delete',
          path: p,
          oldContent,
          newContent: '',
          exists: true,
          sourceLabel: '手动操作 · 沙箱文件管理',
        });
        if (!approved) return;
        await runSandboxFs('delete', p);
        showToast(`已删除 ${p}`);
        refreshSandboxBrowser(state.sandboxSubPath);
      } catch (err) {
        showToast(err.message, 'err');
      }
      return;
    }
    const prevBtn = e.target.closest('[data-sb-preview]');
    if (prevBtn) {
      const p = prevBtn.dataset.sbPreview;
      try {
        const r = await runSandboxFs('read', p);
        loadPreview(r.content, /\.svg$/i.test(p) ? 'svg' : 'html', { switchTab: true });
      } catch (err) {
        showToast(err.message, 'err');
      }
      return;
    }
    const attBtn = e.target.closest('[data-sb-attach]');
    if (attBtn) {
      const p = attBtn.dataset.sbAttach;
      try {
        const r = await runSandboxFs('read', p);
        state.attachments.push({ name: p, kind: 'text', content: r.content, size: r.size });
        renderAttachments();
        showToast(`已附加 ${p}`);
      } catch (err) {
        showToast(err.message, 'err');
      }
      return;
    }
    const openRow = e.target.closest('[data-sb-open]');
    if (openRow) {
      const p = openRow.dataset.sbOpen;
      if (openRow.dataset.sbDir === '1') {
        refreshSandboxBrowser(p);
      } else {
        try {
          const r = await runSandboxFs('read', p);
          $('code-editor').value = r.content;
          state.previewCode = r.content;
          if (/\.(html?|svg)$/i.test(p)) {
            loadPreview(r.content, /\.svg$/i.test(p) ? 'svg' : 'html', { switchTab: true });
          } else {
            switchPreviewTab('code');
          }
        } catch (err) {
          showToast(err.message, 'err');
        }
      }
    }
  });

  $('btn-clear-chat').addEventListener('click', () => {
    if (state.streaming) state.abortController?.abort();
    state.messages = [];
    renderMessages();
    showToast('对话已清空');
  });

  $('btn-export-md').addEventListener('click', () => {
    const visible = state.messages.filter((m) => m.role === 'user' || m.role === 'assistant');
    if (!visible.length) return showToast('当前没有可导出的对话', 'err');
    const md = visible
      .map((m) => `## ${m.role === 'user' ? 'User' : 'Assistant'}\n\n${m.content || ''}\n`)
      .join('\n---\n\n');
    downloadText(`probe-chat-${Date.now()}.md`, md, 'text/markdown;charset=utf-8');
    showToast('已导出 Markdown 对话记录');
  });

  $('btn-toggle-pane').addEventListener('click', () => {
    $('studio-workspace').classList.toggle('preview-collapsed');
  });

  document.querySelectorAll('.preview-tab').forEach((btn) => {
    btn.addEventListener('click', () => switchPreviewTab(btn.dataset.previewTab));
  });

  $('st-preview-network')?.addEventListener('change', (e) => {
    if (state.previewCode.trim()) {
      loadPreview(state.previewCode, state.previewLang, { switchTab: false });
    }
    showToast(e.target.checked ? '已开启联网预览' : '已恢复默认断网安全 CSP');
  });

  $('btn-preview-run').addEventListener('click', () => {
    const code = $('code-editor').value;
    const lang = /^<svg[\s>]/i.test(code.trim()) ? 'svg' : state.previewLang;
    loadPreview(code, lang, { switchTab: true });
    showToast('已刷新预览');
  });

  $('btn-preview-copy').addEventListener('click', async () => {
    const code = $('code-editor').value || state.previewCode;
    if (!code) return showToast('暂无源码可复制', 'err');
    await navigator.clipboard.writeText(code).catch(() => {});
    showToast('已复制源码');
  });

  $('btn-preview-download').addEventListener('click', () => {
    const code = $('code-editor').value || state.previewCode;
    if (!code) return showToast('暂无源码可下载', 'err');
    const ext = state.previewLang === 'svg' ? 'svg' : 'html';
    downloadText(`probe-preview-${Date.now()}.${ext}`, code, ext === 'svg' ? 'image/svg+xml' : 'text/html;charset=utf-8');
  });

  $('btn-preview-save-sandbox').addEventListener('click', async () => {
    const code = $('code-editor').value || state.previewCode;
    if (!code) return showToast('暂无源码可保存', 'err');
    const ext = state.previewLang === 'svg' ? 'svg' : 'html';
    const fileName = `preview-${Date.now()}.${ext}`;
    const targetPath = state.sandboxSubPath ? `${state.sandboxSubPath}/${fileName}` : fileName;
    try {
      await runSandboxFs('write', targetPath, code);
      showToast(`已保存到沙箱：${targetPath}`);
      refreshSandboxBrowser(state.sandboxSubPath);
    } catch (err) {
      showToast(err.message, 'err');
      $('studio-settings-bar').classList.remove('hidden');
    }
  });

  $('chat-messages').addEventListener('click', async (e) => {
    const restoreBtn = e.target.closest('[data-sb-restore-id]');
    if (restoreBtn) {
      const backupId = restoreBtn.dataset.sbRestoreId;
      const targetPath = restoreBtn.dataset.sbRestorePath || '';
      if (!backupId || restoreBtn.disabled) return;
      restoreBtn.disabled = true;
      restoreBtn.textContent = '恢复中...';
      try {
        await runSandboxFs('restore', targetPath, undefined, backupId);
        // 同步更新消息状态，避免重绘时按钮复位
        for (const msg of state.messages) {
          if (!Array.isArray(msg.auditCards)) continue;
          for (const card of msg.auditCards) {
            if (card.backupId === backupId) card.restored = true;
          }
        }
        restoreBtn.textContent = '✓ 已恢复';
        restoreBtn.classList.add('is-restored');
        showToast(`已撤销并恢复：${targetPath}`);
        refreshSandboxBrowser(state.sandboxSubPath);
      } catch (err) {
        restoreBtn.disabled = false;
        restoreBtn.textContent = '↺ 撤销恢复';
        showToast(err.message, 'err');
      }
      return;
    }
    const delMsg = e.target.closest('[data-del-msg]');
    if (delMsg) {
      deleteMessageById(delMsg.dataset.delMsg);
      return;
    }
    const contBtn = e.target.closest('[data-continue-gen]');
    if (contBtn) {
      const lastAssistant = [...state.messages].reverse().find((m) => m.role === 'assistant');
      const hasBody = Boolean(String(lastAssistant?.content || '').trim());
      const rawReasoning = String(lastAssistant?.reasoning || '').trim();
      if (lastAssistant && !hasBody && rawReasoning) {
        // 思考阶段被上游断流或耗尽额度时，截取末尾核心推导结论，避免模型从零重头再想一遍
        const excerpt = rawReasoning.length > 2600 ? `...${rawReasoning.slice(-2600)}` : rawReasoning;
        const dropIdx = state.messages.lastIndexOf(lastAssistant);
        if (dropIdx >= 0) state.messages.splice(dropIdx, 1);
        renderMessages();
        showToast('已提取上一轮末尾思考结论，正在承接思路直接生成正文...');
        sendChat(
          `上一轮回复在深度思考阶段被上游中断或达到输出上限，未能输出正文。你已经完成的核心推导片段如下：\n\n<reasoning_excerpt>\n${excerpt}\n</reasoning_excerpt>\n\n请不要从头重复思考，直接基于上述已完成的思路简短收尾，并立即输出最终完整正文结果。`,
        );
        return;
      }
      sendChat(
        '请简短思考并直接从刚才截断或断流的最后一个字符继续输出剩余完整内容，不要重复已输出的部分。',
        { continueFromMsg: lastAssistant },
      );
      return;
    }
    const dfPrev = e.target.closest('[data-df-preview]');
    if (dfPrev) {
      const f = deliveredFilesStore.get(dfPrev.dataset.dfPreview);
      if (f) loadPreview(f.content, dfPrev.dataset.dfLang || 'html', { switchTab: true });
      return;
    }
    const dfDl = e.target.closest('[data-df-dl]');
    if (dfDl) {
      const f = deliveredFilesStore.get(dfDl.dataset.dfDl);
      if (f) {
        const mime = /\.svg$/i.test(f.filename) ? 'image/svg+xml' : /\.html?$/i.test(f.filename) ? 'text/html;charset=utf-8' : 'text/plain;charset=utf-8';
        downloadText(f.filename, f.content, mime);
      }
      return;
    }
    const dfSave = e.target.closest('[data-df-save]');
    if (dfSave) {
      const f = deliveredFilesStore.get(dfSave.dataset.dfSave);
      if (f) {
        try {
          const targetPath = state.sandboxSubPath ? `${state.sandboxSubPath}/${f.filename}` : f.filename;
          await runSandboxFs('write', targetPath, f.content);
          showToast(`已存入沙箱：${targetPath}`);
          refreshSandboxBrowser(state.sandboxSubPath);
        } catch (err) {
          showToast(err.message, 'err');
          $('studio-settings-bar').classList.remove('hidden');
        }
      }
      return;
    }
    const quick = e.target.closest('[data-quick-prompt]');
    if (quick) {
      const input = $('chat-input');
      if (input) {
        input.value = quick.dataset.quickPrompt || '';
        input.focus();
        input.setSelectionRange(input.value.length, input.value.length);
        const boxEl = input.closest('.composer-box');
        if (boxEl) {
          boxEl.classList.remove('prompt-filled');
          void boxEl.offsetWidth;
          boxEl.classList.add('prompt-filled');
          setTimeout(() => boxEl.classList.remove('prompt-filled'), 600);
        }
      }
      return;
    }
    const runBtn = e.target.closest('[data-run-code]');
    if (runBtn) {
      loadPreview(decodeURIComponent(runBtn.dataset.runCode), runBtn.dataset.runLang || 'html', { switchTab: true });
      return;
    }
    const copyBtn = e.target.closest('[data-copy-code]');
    if (copyBtn) {
      await navigator.clipboard.writeText(decodeURIComponent(copyBtn.dataset.copyCode)).catch(() => {});
      showToast('已复制代码块');
      return;
    }
    const dlBtn = e.target.closest('[data-dl-code]');
    if (dlBtn) {
      const lang = dlBtn.dataset.dlLang || 'txt';
      downloadText(`snippet-${Date.now()}.${lang}`, decodeURIComponent(dlBtn.dataset.dlCode));
    }
  });

  $('btn-attach').addEventListener('click', () => $('file-picker').click());
  $('file-picker').addEventListener('change', (e) => {
    addFiles(e.target.files);
    e.target.value = '';
  });

  $('attach-list').addEventListener('click', (e) => {
    const rm = e.target.closest('[data-rm-attach]');
    if (!rm) return;
    state.attachments.splice(Number(rm.dataset.rmAttach), 1);
    renderAttachments();
  });

  const composerWrap = $('composer-wrap');
  composerWrap.addEventListener('dragover', (e) => {
    e.preventDefault();
    composerWrap.classList.add('is-dragover');
  });
  composerWrap.addEventListener('dragleave', () => composerWrap.classList.remove('is-dragover'));
  composerWrap.addEventListener('drop', (e) => {
    e.preventDefault();
    composerWrap.classList.remove('is-dragover');
    if (e.dataTransfer?.files?.length) addFiles(e.dataTransfer.files);
  });

  $('chat-input').addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      sendChat();
    }
  });

  $('btn-send').addEventListener('click', () => sendChat());
  $('btn-stop').addEventListener('click', () => state.abortController?.abort());
  $('st-show-reasoning')?.addEventListener('change', (e) => {
    applyShowReasoning(e.target.checked);
    showToast(e.target.checked ? '已开启思考链显示' : '已隐藏思考链');
  });

  $('studio-unlock-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pwd = $('studio-unlock-pwd').value;
    const errEl = $('studio-unlock-err');
    errEl.classList.add('hidden');
    if (!pwd) {
      errEl.textContent = '请输入主密码';
      errEl.classList.remove('hidden');
      return;
    }
    try {
      const res = await api('/api/unlock', { method: 'POST', body: { password: pwd } });
      state.token = res.token;
      sessionStorage.setItem(TOKEN_KEY, res.token);
      hideLockMask();
      await initStudio();
      showToast('已解锁');
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  });

  // ---------------- 启动初始化 ----------------
  async function initStudio() {
    applyTheme(localStorage.getItem(THEME_KEY) || 'obsidian');
    applyShowReasoning(state.showReasoning);
    if (state.sandboxRoot) {
      $('st-sandbox-dir').value = state.sandboxRoot;
    }
    if (!state.token) {
      showLockMask();
      return;
    }
    try {
      const res = await api('/api/entries');
      state.entries = res.entries || [];
      syncEntryControls(true);
      hideLockMask();
    } catch {
      showLockMask();
    }
  }

  initStudio();
})();
