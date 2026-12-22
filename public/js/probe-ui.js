import {
  state,
  $,
  ic,
  esc,
  refreshSelect,
  protocolFromProvider,
  formatMoney,
  getEntryKeys,
  getActiveKeyObj,
  copyText,
  showToast,
  openModal,
  closeModal,
} from './state.js';
import { api } from './api.js';

const hooks = {
  getFilteredEntries: () => [],
  patchEntry: () => {},
  replaceLocalEntry: () => {},
  renderAlertStrip: () => {},
};

export function configureProbeHooks({
  getFilteredEntries,
  patchEntry,
  replaceLocalEntry,
  renderAlertStrip,
} = {}) {
  if (typeof getFilteredEntries === 'function') hooks.getFilteredEntries = getFilteredEntries;
  if (typeof patchEntry === 'function') hooks.patchEntry = patchEntry;
  if (typeof replaceLocalEntry === 'function') hooks.replaceLocalEntry = replaceLocalEntry;
  if (typeof renderAlertStrip === 'function') hooks.renderAlertStrip = renderAlertStrip;
}

// ---------------- 自定义余额接口表单辅助 ----------------
export const BALANCE_PRESETS = {
  'newapi-wallet': {
    url: '/api/user/self',
    method: 'GET',
    authType: 'custom',
    headers: 'Authorization: Bearer 请替换为系统访问令牌(AccessToken)\nNew-Api-User: 请替换为你的用户ID',
    remainingPath: 'data.quota',
    usedPath: 'data.used_quota',
    totalPath: '',
    divisor: 500000,
    currency: '$',
    scope: 'wallet',
  },
  deepseek: {
    url: '/user/balance',
    method: 'GET',
    authType: 'bearer',
    headers: '',
    remainingPath: 'balance_infos.0.total_balance',
    usedPath: '',
    totalPath: '',
    divisor: 1,
    currency: '¥',
    scope: 'wallet',
  },
  siliconflow: {
    url: '/v1/user/info',
    method: 'GET',
    authType: 'bearer',
    headers: '',
    remainingPath: 'data.totalBalance',
    usedPath: '',
    totalPath: '',
    divisor: 1,
    currency: '¥',
    scope: 'wallet',
  },
  openrouter: {
    url: '/api/v1/credits',
    method: 'GET',
    authType: 'bearer',
    headers: '',
    remainingPath: '',
    usedPath: 'data.total_usage',
    totalPath: 'data.total_credits',
    divisor: 1,
    currency: '$',
    scope: 'wallet',
  },
};

export function populateBalanceConfigForm(cfg = null) {
  $('bal-preset').value = '';
  refreshSelect($('bal-preset'));
  $('bal-url').value = cfg?.url || '';
  $('bal-method').value = cfg?.method === 'POST' ? 'POST' : 'GET';
  refreshSelect($('bal-method'));
  $('bal-auth').value = cfg?.authType || 'bearer';
  refreshSelect($('bal-auth'));
  $('bal-headers').value = cfg?.headers || '';
  $('bal-rem-path').value = cfg?.remainingPath || '';
  $('bal-used-path').value = cfg?.usedPath || '';
  $('bal-total-path').value = cfg?.totalPath || '';
  $('bal-divisor').value = cfg?.divisor != null ? String(cfg.divisor) : '1';
  $('bal-currency').value = cfg?.currency === '¥' ? '¥' : '$';
  refreshSelect($('bal-currency'));
  $('bal-scope').value = cfg?.scope === 'token' ? 'token' : 'wallet';
  refreshSelect($('bal-scope'));
  $('bal-preview-box').innerHTML = `<div class="bal-preview-placeholder">填写接口地址后点击「试跑预览」，即可直接查看返回的原始 JSON 并核对字段路径。<br><br>自定义请求头与 Access Token 同样以 AES-256-GCM 加密保存在本地。</div>`;
  updateBalanceHostWarning();
}

export function readBalanceConfigForm() {
  const url = $('bal-url').value.trim();
  if (!url) return null;
  const rawDiv = Number($('bal-divisor').value);
  return {
    url,
    method: $('bal-method').value === 'POST' ? 'POST' : 'GET',
    authType: $('bal-auth').value || 'bearer',
    headers: $('bal-headers').value.trim(),
    remainingPath: $('bal-rem-path').value.trim(),
    usedPath: $('bal-used-path').value.trim(),
    totalPath: $('bal-total-path').value.trim(),
    divisor: Number.isFinite(rawDiv) && rawDiv > 0 ? rawDiv : 1,
    currency: $('bal-currency').value || '$',
    scope: $('bal-scope').value === 'token' ? 'token' : 'wallet',
  };
}

export function updateBalanceHostWarning() {
  const balUrl = $('bal-url').value.trim();
  const baseUrl = $('entry-baseurl').value.trim();
  $('bal-config-badge').classList.toggle('hidden', !balUrl);
  const warnEl = $('bal-host-warn');
  if (!balUrl || balUrl.startsWith('/')) {
    warnEl.classList.add('hidden');
    return;
  }
  try {
    const bu = new URL(balUrl);
    const baseHost = baseUrl
      ? new URL(/^https?:\/\//i.test(baseUrl) ? baseUrl : `https://${baseUrl}`).hostname.toLowerCase()
      : '';
    const diffHost = Boolean(baseHost && bu.hostname.toLowerCase() !== baseHost);
    warnEl.classList.toggle('hidden', !diffHost);
  } catch {
    warnEl.classList.add('hidden');
  }
}

// ---------------- 模型列表弹窗 ----------------
export function openModelsModal(entry) {
  state.activeModelsEntryId = entry.id;
  $('models-modal-title').textContent = `${entry.name} · 可用模型`;
  $('models-filter').value = '';
  renderModelsList(entry, '');
  openModal('models-modal');
}

export function renderModelsList(entry, keyword) {
  const models = entry.models || [];
  const kw = keyword.trim().toLowerCase();
  const filtered = kw ? models.filter((m) => m.toLowerCase().includes(kw)) : models;
  $('models-count').textContent = `共 ${models.length} 个模型，显示 ${filtered.length} 个 · 点模型名复制，点「探针」直接测试`;
  $('models-list').innerHTML = filtered.length
    ? filtered
        .map(
          (m) =>
            `<div class="model-item"><button type="button" class="model-name-btn" data-copy-model="${esc(m)}">${esc(m)}</button><button type="button" class="model-ping-mini" data-ping-model="${esc(m)}">探针</button></div>`
        )
        .join('')
    : `<div class="muted-line">暂无匹配模型，请先点击「测速」拉取列表。</div>`;
}

// ---------------- 对话探针与模型 Combobox ----------------
let pingModelsList = [];
let pingComboIndex = -1;

export function closePingModelMenu() {
  const wrap = $('ping-model-combo');
  const menu = $('ping-model-menu');
  const input = $('ping-model');
  if (wrap) wrap.classList.remove('is-open');
  if (menu) menu.classList.add('hidden');
  if (input) input.setAttribute('aria-expanded', 'false');
  pingComboIndex = -1;
}

export function renderPingModelMenu(filterText = '') {
  const menu = $('ping-model-menu');
  const input = $('ping-model');
  if (!menu || !input) return;
  const q = String(filterText || '').trim().toLowerCase();
  const curVal = input.value.trim();
  const filtered = q ? pingModelsList.filter((m) => m.toLowerCase().includes(q)) : pingModelsList;

  if (!filtered.length) {
    menu.innerHTML = `<div class="combo-empty">${pingModelsList.length ? '无匹配模型，可直接手填回车使用' : '暂未拉取模型列表，可直接手填模型 ID'}</div>`;
    pingComboIndex = -1;
    return;
  }

  if (pingComboIndex >= filtered.length) pingComboIndex = filtered.length - 1;
  menu.innerHTML = filtered
    .slice(0, 80)
    .map((m, idx) => {
      const sel = m === curVal ? 'is-selected' : '';
      const act = idx === pingComboIndex ? 'is-active' : '';
      return `<button type="button" class="combo-option ${sel} ${act}" role="option" data-combo-val="${esc(m)}">
          <span>${esc(m)}</span>
          ${ic('check')}
        </button>`;
    })
    .join('');
}

export function openPingModelMenu(showAll = false) {
  const wrap = $('ping-model-combo');
  const menu = $('ping-model-menu');
  const input = $('ping-model');
  if (!wrap || !menu || !input) return;
  renderPingModelMenu(showAll ? '' : input.value);
  wrap.classList.add('is-open');
  menu.classList.remove('hidden');
  input.setAttribute('aria-expanded', 'true');
}

export function openPingModal(entry, presetModel = '', keyId = '') {
  const keys = getEntryKeys(entry);
  const activeKey = keyId ? keys.find((k) => k.id === keyId) || getActiveKeyObj(entry) : getActiveKeyObj(entry);
  $('ping-entry-id').value = entry.id;
  $('ping-key-id').value = activeKey.id === 'default' ? '' : activeKey.id;
  $('ping-modal-title').textContent = `对话探针 · ${entry.name}${keys.length > 1 ? ` [${activeKey.label}]` : ''}`;
  $('ping-protocol').value = protocolFromProvider(entry.providerType);
  refreshSelect($('ping-protocol'));
  const models = entry.models || [];
  pingModelsList = models.slice();
  $('ping-model').value = presetModel || entry.lastPing?.model || models[0] || '';
  closePingModelMenu();
  if (entry.lastPing && !presetModel) {
    renderPingResult(entry.lastPing);
  } else {
    $('ping-output').classList.add('hidden');
    $('ping-output').innerHTML = '';
  }
  openModal('ping-modal');
}

export function renderPingResult(r) {
  const out = $('ping-output');
  out.classList.remove('hidden');
  const badge = r.ok
    ? `<span class="badge badge-ok">HTTP ${esc(r.status)} · 正常</span>`
    : `<span class="badge badge-err">HTTP ${esc(r.status || 'ERR')} · 失败</span>`;
  const timing = [
    r.ttftMs != null ? `TTFT ${r.ttftMs}ms` : null,
    r.latencyMs != null ? `总耗时 ${r.latencyMs}ms` : null,
    r.model || null,
  ]
    .filter(Boolean)
    .join(' · ');
  const headers = Object.entries(r.headers || {});
  out.innerHTML = `
      <div class="probe-head">${badge}<span class="probe-timing">${esc(timing)}</span></div>
      ${r.hint ? `<div class="probe-hint">诊断：${esc(r.hint)}</div>` : ''}
      ${r.reply ? `<div><div class="probe-label">模型回复</div><pre class="probe-pre">${esc(r.reply)}</pre></div>` : ''}
      ${r.reasoning ? `<div><div class="probe-label">思考过程</div><pre class="probe-pre">${esc(r.reasoning)}</pre></div>` : ''}
      ${r.error ? `<div><div class="probe-label">原始错误</div><pre class="probe-pre">${esc(r.error)}</pre></div>` : ''}
      ${r.usage ? `<div class="probe-meta">Usage: ${esc(JSON.stringify(r.usage))}</div>` : ''}
      ${headers.length ? `<div class="probe-meta">${esc(headers.map(([k, v]) => `${k}=${v}`).join(' | '))}</div>` : ''}`;
}

export function openProbeStudioWindow(entryId = '', keyId = '', model = '') {
  const qs = new URLSearchParams();
  if (entryId) qs.set('entry', entryId);
  if (keyId && keyId !== 'default') qs.set('key', keyId);
  if (model) qs.set('model', model);
  const url = `/probe.html${qs.toString() ? `?${qs.toString()}` : ''}`;
  window.open(url, '_blank', 'width=1280,height=820');
}

// ---------------- 单站测速 / 查余额 ----------------
export async function runTestEntry(id, quiet = false, keyId = '') {
  const entry = state.entries.find((e) => e.id === id);
  const resolvedKeyId = keyId || (entry ? getActiveKeyObj(entry).id : '');
  const busyKeyToken = resolvedKeyId ? `${id}:${resolvedKeyId}` : '';
  const body = resolvedKeyId && resolvedKeyId !== 'default' ? { keyId: resolvedKeyId } : {};
  state.busyIds.add(id);
  if (busyKeyToken) state.busyKeyIds.add(busyKeyToken);
  hooks.patchEntry(id);
  try {
    const res = await api(`/api/entries/${encodeURIComponent(id)}/test`, { method: 'POST', body });
    state.busyIds.delete(id);
    if (busyKeyToken) state.busyKeyIds.delete(busyKeyToken);
    hooks.replaceLocalEntry(res.entry, { partial: true });
    const t = res.entry.lastTest;
    if (!quiet) {
      if (t?.ok) showToast(`${res.entry.name}：${t.latencyMs}ms，${t.modelCount} 个模型`);
      else showToast(`${res.entry.name} 连接失败：${t?.hint || t?.error || '未知错误'}`, 'err');
    }
    return Boolean(t?.ok);
  } catch (err) {
    if (!quiet) showToast(err.message, 'err');
    return false;
  } finally {
    state.busyIds.delete(id);
    if (busyKeyToken) state.busyKeyIds.delete(busyKeyToken);
    hooks.patchEntry(id);
  }
}

export async function runBalanceEntry(id, keyId = '') {
  const entry = state.entries.find((e) => e.id === id);
  const resolvedKeyId = keyId || (entry ? getActiveKeyObj(entry).id : '');
  const busyKeyToken = resolvedKeyId ? `${id}:${resolvedKeyId}` : '';
  const body = resolvedKeyId && resolvedKeyId !== 'default' ? { keyId: resolvedKeyId } : {};
  state.busyIds.add(id);
  if (busyKeyToken) state.busyKeyIds.add(busyKeyToken);
  hooks.patchEntry(id);
  try {
    const res = await api(`/api/entries/${encodeURIComponent(id)}/balance`, { method: 'POST', body });
    state.busyIds.delete(id);
    if (busyKeyToken) state.busyKeyIds.delete(busyKeyToken);
    hooks.replaceLocalEntry(res.entry, { partial: true });
    const b = res.balance;
    if (b?.ok) {
      const cur = b.currency || '$';
      const prefix = b.scope === 'wallet' ? '钱包剩余' : '剩余';
      showToast(
        `${res.entry.name}：${b.unlimited ? '无限额度' : `${prefix} ${formatMoney(b.remainingUsd ?? 0, cur)}`}`
      );
    } else showToast(b?.error || '余额查询失败', 'err');
  } catch (err) {
    showToast(err.message, 'err');
  } finally {
    state.busyIds.delete(id);
    if (busyKeyToken) state.busyKeyIds.delete(busyKeyToken);
    hooks.patchEntry(id);
  }
}

// ---------------- 并发批量队列（全部测速 / 全部查余额） ----------------
let activeBatch = null;

export async function runBatchQueue(label, list, workerFn, { concurrency = 3 } = {}) {
  if (!list.length) return showToast('当前列表为空', 'err');
  if (activeBatch) return showToast(`正在执行「${activeBatch.label}」，请先等待或取消`, 'err');

  const controller = { cancelled: false, label };
  activeBatch = controller;

  const pill = $('batch-pill');
  const pillText = $('batch-pill-text');
  const bar = $('batch-progress-bar');
  const fill = $('batch-progress-fill');
  const testAllBtn = $('btn-test-all');
  testAllBtn.disabled = true;
  pill.classList.remove('hidden');
  bar.classList.remove('hidden');
  fill.style.width = '4%';

  const total = list.length;
  let done = 0;
  let okCount = 0;
  let failCount = 0;
  let cursor = 0;

  const updateProgress = () => {
    const pct = total > 0 ? Math.max(4, Math.round((done / total) * 100)) : 100;
    fill.style.width = `${pct}%`;
    pillText.textContent = `${label} ${done} / ${total}${failCount ? ` · 失败 ${failCount}` : ''}`;
  };
  updateProgress();

  const runners = Array.from({ length: Math.min(concurrency, total) }, async () => {
    while (!controller.cancelled) {
      const idx = cursor++;
      if (idx >= total) break;
      const ok = await workerFn(list[idx]);
      done += 1;
      if (ok) okCount += 1;
      else failCount += 1;
      updateProgress();
    }
  });

  await Promise.all(runners);
  activeBatch = null;
  testAllBtn.disabled = false;
  pill.classList.add('hidden');
  setTimeout(() => {
    if (!activeBatch) {
      bar.classList.add('hidden');
      fill.style.width = '0%';
    }
  }, 350);

  hooks.renderAlertStrip();
  if (controller.cancelled) {
    showToast(`已取消${label}：完成 ${done} / ${total}（正常 ${okCount}）`);
  } else {
    showToast(`${label}完成：${okCount} / ${total} 个正常`, failCount === 0 ? 'ok' : 'err');
  }
}

export function runBatchBalance() {
  const list = hooks.getFilteredEntries();
  runBatchQueue(
    '查余额',
    list,
    async (item) => {
      const activeKey = getActiveKeyObj(item);
      const body = activeKey.id && activeKey.id !== 'default' ? { keyId: activeKey.id } : {};
      state.busyIds.add(item.id);
      hooks.patchEntry(item.id);
      try {
        const res = await api(`/api/entries/${encodeURIComponent(item.id)}/balance`, { method: 'POST', body });
        state.busyIds.delete(item.id);
        hooks.replaceLocalEntry(res.entry, { partial: true });
        return Boolean(res.balance?.ok);
      } catch {
        return false;
      } finally {
        state.busyIds.delete(item.id);
        hooks.patchEntry(item.id);
      }
    },
    { concurrency: 3 }
  );
}

// ---------------- 事件绑定 ----------------
export function bindProbeEvents() {
  $('btn-batch-cancel').addEventListener('click', () => {
    if (activeBatch) activeBatch.cancelled = true;
  });

  $('btn-test-all').addEventListener('click', () => {
    const list = hooks.getFilteredEntries();
    runBatchQueue(
      '测速',
      list,
      (item) => {
        const activeKey = getActiveKeyObj(item);
        return runTestEntry(item.id, true, activeKey.id);
      },
      { concurrency: 3 }
    );
  });

  // 自定义余额接口：模板填充、跨域名提示与实时 JSON 预览
  $('bal-preset').addEventListener('change', (e) => {
    const val = e.target.value;
    if (!val) return;
    if (val === 'clear') {
      populateBalanceConfigForm(null);
      showToast('已清空自定义余额配置，保存后恢复默认探测');
      return;
    }
    const preset = BALANCE_PRESETS[val];
    if (preset) {
      populateBalanceConfigForm(preset);
      showToast('已套用模板，可按需修改后点「试跑预览」验证');
    }
  });

  $('bal-url').addEventListener('input', updateBalanceHostWarning);
  $('entry-baseurl').addEventListener('input', updateBalanceHostWarning);

  $('btn-bal-preview').addEventListener('click', async () => {
    const balanceConfig = readBalanceConfigForm();
    if (!balanceConfig) return showToast('请先填写自定义余额接口地址', 'err');
    const baseUrl = $('entry-baseurl').value.trim();
    const firstKey = $('entry-keys-list').querySelector('.key-val-input')?.value.trim() || '';
    const btn = $('btn-bal-preview');
    const box = $('bal-preview-box');
    const prevHtml = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = `${ic('activity', 'spin')}测试中...`;
    try {
      const res = await api('/api/balance/preview', {
        method: 'POST',
        body: { baseUrl, apiKey: firstKey, balanceConfig },
      });
      const r = res.result || {};
      const cur = r.currency || '$';
      const summary = r.ok
        ? `<div class="bal-preview-ok">解析成功：${r.scope === 'wallet' ? '钱包' : 'Key'}剩余 <strong>${formatMoney(r.remainingUsd ?? 0, cur)}</strong>${r.usedUsd != null ? ` · 已用 ${formatMoney(r.usedUsd, cur)}` : ''}${r.matchedPath ? `（字段：<code>${esc(r.matchedPath)}</code>）` : ''}</div>`
        : `<div class="bal-preview-err">解析未成功：${esc(r.error || '未知错误')}</div>`;
      const meta = r.requestUrl
        ? `<div class="bal-preview-meta">${esc(r.requestUrl)}${r.status ? ` · HTTP ${r.status}` : ''}</div>`
        : '';
      const raw = r.rawJson ? `<pre class="bal-preview-raw">${esc(r.rawJson)}</pre>` : '';
      box.innerHTML = summary + meta + raw;
      box.classList.remove('hidden');
    } catch (err) {
      box.innerHTML = `<div class="bal-preview-err">${esc(err.message)}</div>`;
      box.classList.remove('hidden');
    } finally {
      btn.disabled = false;
      btn.innerHTML = prevHtml;
    }
  });

  // 模型弹窗
  $('models-filter').addEventListener('input', (e) => {
    const entry = state.entries.find((item) => item.id === state.activeModelsEntryId);
    if (entry) renderModelsList(entry, e.target.value);
  });

  $('models-copy-all').addEventListener('click', () => {
    const entry = state.entries.find((item) => item.id === state.activeModelsEntryId);
    if (entry && (entry.models || []).length) {
      copyText(entry.models.join('\n'), '全部模型', { sensitive: false });
    }
  });

  $('models-list').addEventListener('click', (e) => {
    const copyBtn = e.target.closest('[data-copy-model]');
    if (copyBtn) return copyText(copyBtn.dataset.copyModel, ` ${copyBtn.dataset.copyModel}`, { sensitive: false });
    const pingBtn = e.target.closest('[data-ping-model]');
    if (pingBtn) {
      const entry = state.entries.find((item) => item.id === state.activeModelsEntryId);
      if (entry) {
        closeModal('models-modal');
        openPingModal(entry, pingBtn.dataset.pingModel);
      }
    }
  });

  // 对话探针模型自定义磨砂 Combobox
  $('ping-model')?.addEventListener('focus', () => openPingModelMenu(true));
  $('ping-model')?.addEventListener('input', () => {
    pingComboIndex = 0;
    openPingModelMenu(false);
  });
  $('ping-model')?.addEventListener('keydown', (e) => {
    const menu = $('ping-model-menu');
    if (!menu || menu.classList.contains('hidden')) {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        openPingModelMenu(true);
      }
      return;
    }
    const opts = Array.from(menu.querySelectorAll('.combo-option'));
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (opts.length) {
        pingComboIndex = (pingComboIndex + 1) % opts.length;
        opts.forEach((o, i) => o.classList.toggle('is-active', i === pingComboIndex));
        opts[pingComboIndex]?.scrollIntoView({ block: 'nearest' });
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (opts.length) {
        pingComboIndex = (pingComboIndex - 1 + opts.length) % opts.length;
        opts.forEach((o, i) => o.classList.toggle('is-active', i === pingComboIndex));
        opts[pingComboIndex]?.scrollIntoView({ block: 'nearest' });
      }
    } else if (e.key === 'Enter' && pingComboIndex >= 0 && opts[pingComboIndex]) {
      e.preventDefault();
      $('ping-model').value = opts[pingComboIndex].dataset.comboVal || '';
      closePingModelMenu();
    } else if (e.key === 'Escape') {
      e.stopPropagation();
      closePingModelMenu();
    }
  });
  $('ping-model-toggle')?.addEventListener('click', (e) => {
    e.stopPropagation();
    const menu = $('ping-model-menu');
    if (menu && !menu.classList.contains('hidden')) {
      closePingModelMenu();
    } else {
      $('ping-model')?.focus();
      openPingModelMenu(true);
    }
  });
  $('ping-model-menu')?.addEventListener('mousedown', (e) => {
    const opt = e.target.closest('.combo-option');
    if (!opt) return;
    e.preventDefault();
    $('ping-model').value = opt.dataset.comboVal || '';
    closePingModelMenu();
  });
  document.addEventListener('click', (e) => {
    if (!e.target.closest('#ping-model-combo')) closePingModelMenu();
  });

  $('btn-ping-popout')?.addEventListener('click', () => {
    openProbeStudioWindow(
      $('ping-entry-id').value.trim(),
      $('ping-key-id').value.trim(),
      $('ping-model').value.trim()
    );
    closeModal('ping-modal');
  });

  // 对话探针
  $('ping-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    closePingModelMenu();
    const btn = $('ping-submit');
    btn.disabled = true;
    btn.innerHTML = `${ic('activity', 'spin')}探测中...`;
    try {
      const keyId = $('ping-key-id').value.trim();
      const body = {
        model: $('ping-model').value.trim(),
        protocol: $('ping-protocol').value,
        prompt: $('ping-prompt').value.trim(),
        maxTokens: Number($('ping-max-tokens').value) || 256,
        stream: $('ping-stream').checked,
      };
      if (keyId) body.keyId = keyId;
      const res = await api(`/api/entries/${encodeURIComponent($('ping-entry-id').value)}/ping`, {
        method: 'POST',
        body,
      });
      hooks.replaceLocalEntry(res.entry);
      renderPingResult(res.result);
      showToast(
        res.result.ok ? '探针响应正常' : `探针异常：${res.result.hint || res.result.error}`,
        res.result.ok ? 'ok' : 'err'
      );
    } catch (err) {
      showToast(err.message, 'err');
    } finally {
      btn.disabled = false;
      btn.innerHTML = `${ic('message')}发送探针`;
    }
  });
}
