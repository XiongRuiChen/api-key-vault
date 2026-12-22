import {
  VIEW_KEY,
  ALL,
  PINNED,
  DEFAULT_GROUP,
  REVEAL_AUTO_MASK_MS,
  state,
  $,
  ic,
  refreshSelect,
  esc,
  safeUrl,
  maskKey,
  toMaskedEntry,
  toMaskedEntries,
  hueOf,
  initialOf,
  providerLabel,
  expiryBadge,
  formatMoney,
  getEntryKeys,
  getActiveKeyObj,
  applyDensity,
  showToast,
  revealTimers,
  clearRevealTimer,
  clearEntryRevealSecrets,
  copyText,
  openModal,
  closeModal,
  confirmDialog,
} from './state.js';
import {
  api,
  fetchEntrySecret,
  resolvePlainKeyFromSecret,
  applyTheme,
  loadEntries,
} from './api.js';
import {
  populateBalanceConfigForm,
  readBalanceConfigForm,
  openModelsModal,
  openPingModal,
  openProbeStudioWindow,
  runTestEntry,
  runBalanceEntry,
  runBatchBalance,
} from './probe-ui.js';
import { openLanDropModal } from './lan-ui.js';

// ---------------- 预警判定 ----------------
function isEntryExpiring(entry) {
  if (!entry?.expiresAt) return false;
  const end = new Date(`${entry.expiresAt}T23:59:59`);
  if (Number.isNaN(end.getTime())) return false;
  const days = Math.ceil((end - Date.now()) / 86400000);
  return days <= 7;
}

function isEntryLowBalance(entry) {
  const b = entry?.lastBalance;
  if (!b || !b.ok || b.unlimited || typeof b.remainingUsd !== 'number') return false;
  const threshold = (b.currency || '$') === '¥' ? 5 : 1;
  return b.remainingUsd < threshold;
}

function isEntryFailed(entry) {
  return Boolean(entry?.lastTest && !entry.lastTest.ok);
}

// ---------------- 筛选与排序 ----------------
export function getFilteredEntries() {
  const kw = state.search.trim().toLowerCase();
  const list = state.entries.filter((item) => {
    if (state.group === PINNED && !item.pinned) return false;
    if (state.group !== ALL && state.group !== PINNED && (item.group || '默认') !== state.group) return false;
    if (state.tag && !(item.tags || []).includes(state.tag)) return false;
    if (state.alertFilter === 'expiring' && !isEntryExpiring(item)) return false;
    if (state.alertFilter === 'low-balance' && !isEntryLowBalance(item)) return false;
    if (state.alertFilter === 'failed' && !isEntryFailed(item)) return false;
    if (!kw) return true;
    const hay = [
      item.name,
      item.baseUrl,
      item.group,
      item.priceNote,
      item.notes,
      ...(item.tags || []),
      ...(item.models || []),
    ]
      .join(' ')
      .toLowerCase();
    return hay.includes(kw);
  });

  const sorted = [...list];
  if (state.sort === 'latency') {
    const lat = (e) => (e.lastTest?.ok ? e.lastTest.latencyMs ?? 1e9 : 1e9);
    sorted.sort((a, b) => lat(a) - lat(b));
  } else if (state.sort === 'balance') {
    const bal = (e) =>
      e.lastBalance?.ok ? (e.lastBalance.unlimited ? 1e9 : e.lastBalance.remainingUsd ?? -1) : -1;
    sorted.sort((a, b) => bal(b) - bal(a));
  } else if (state.sort === 'name') {
    sorted.sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'));
  } else {
    sorted.sort((a, b) => {
      if (Boolean(a.pinned) !== Boolean(b.pinned)) return a.pinned ? -1 : 1;
      return String(b.updatedAt || '').localeCompare(String(a.updatedAt || ''));
    });
  }
  return sorted;
}

// ---------------- 渲染：侧边栏 ----------------
function navItem({ label, count, icon, active, attrs }) {
  return `<button type="button" class="nav-item ${active ? 'active' : ''}" ${attrs}>
      ${ic(icon)}<span class="nav-label">${esc(label)}</span><span class="nav-count">${count}</span>
    </button>`;
}

function groupNavItem({ label, count, active }) {
  if (label === DEFAULT_GROUP) {
    return navItem({ label, count, icon: 'folder', active, attrs: `data-group="${esc(label)}"` });
  }
  return `<div class="nav-group-item ${active ? 'active' : ''}">
      <button type="button" class="nav-item ${active ? 'active' : ''}" data-group="${esc(label)}">
        ${ic('folder')}<span class="nav-label">${esc(label)}</span><span class="nav-count">${count}</span>
      </button>
      <div class="nav-group-actions">
        <button type="button" class="nav-action-btn" data-rename-group="${esc(label)}" title="重命名分组" aria-label="重命名分组">${ic('pencil')}</button>
        <button type="button" class="nav-action-btn danger" data-delete-group="${esc(label)}" title="删除分组" aria-label="删除分组">${ic('trash')}</button>
      </div>
    </div>`;
}

function getGroupSelectOptions(extra = '') {
  const set = new Set();
  for (const g of state.groups) {
    const name = String(g || '').trim();
    if (name && name !== ALL && name !== PINNED && name !== DEFAULT_GROUP) set.add(name);
  }
  for (const e of state.entries) {
    const name = String(e.group || '').trim();
    if (name && name !== ALL && name !== PINNED && name !== DEFAULT_GROUP) set.add(name);
  }
  if (extra && extra !== ALL && extra !== PINNED && extra !== DEFAULT_GROUP) set.add(extra);
  set.add(DEFAULT_GROUP);
  return Array.from(set);
}

export function populateGroupSelect(selectedValue = '') {
  const sel = $('entry-group');
  if (!sel) return;
  const options = getGroupSelectOptions(selectedValue);
  sel.innerHTML = options.map((g) => `<option value="${esc(g)}">${esc(g)}</option>`).join('');
  const target = selectedValue && options.includes(selectedValue) ? selectedValue : options[0] || DEFAULT_GROUP;
  sel.value = target;
  refreshSelect(sel);
}

export function renderSidebar() {
  const groupCounts = new Map();
  const tagCounts = new Map();
  for (const e of state.entries) {
    const g = e.group || DEFAULT_GROUP;
    groupCounts.set(g, (groupCounts.get(g) || 0) + 1);
    for (const t of e.tags || []) tagCounts.set(t, (tagCounts.get(t) || 0) + 1);
  }

  $('nav-main').innerHTML =
    navItem({
      label: '全部中转站',
      count: state.entries.length,
      icon: 'layers',
      active: state.group === ALL,
      attrs: `data-group="${ALL}"`,
    }) +
    navItem({
      label: '已置顶',
      count: state.entries.filter((e) => e.pinned).length,
      icon: 'star',
      active: state.group === PINNED,
      attrs: `data-group="${PINNED}"`,
    });

  const orderedGroups = [];
  const seenGroups = new Set();
  for (const g of state.groups) {
    const name = String(g || '').trim();
    if (!name || name === ALL || name === PINNED || seenGroups.has(name)) continue;
    seenGroups.add(name);
    orderedGroups.push(name);
  }
  for (const g of Array.from(groupCounts.keys()).sort((a, b) => groupCounts.get(b) - groupCounts.get(a))) {
    if (g === ALL || g === PINNED || seenGroups.has(g)) continue;
    seenGroups.add(g);
    orderedGroups.push(g);
  }

  // 若当前分组已不存在（例如被删除），回到全部
  if (state.group !== ALL && state.group !== PINNED && !seenGroups.has(state.group)) {
    state.group = ALL;
    $('nav-main').innerHTML =
      navItem({
        label: '全部中转站',
        count: state.entries.length,
        icon: 'layers',
        active: true,
        attrs: `data-group="${ALL}"`,
      }) +
      navItem({
        label: '已置顶',
        count: state.entries.filter((e) => e.pinned).length,
        icon: 'star',
        active: false,
        attrs: `data-group="${PINNED}"`,
      });
  }

  $('nav-groups').innerHTML = orderedGroups.length
    ? orderedGroups.map((g) => groupNavItem({ label: g, count: groupCounts.get(g) || 0, active: state.group === g })).join('')
    : `<div class="nav-empty">暂无分组</div>`;

  const tagSection = $('nav-tags-section');
  if (tagCounts.size === 0) {
    tagSection.classList.add('hidden');
    state.tag = '';
  } else {
    tagSection.classList.remove('hidden');
    if (state.tag && !tagCounts.has(state.tag)) state.tag = '';
    const tags = Array.from(tagCounts.entries()).sort((a, b) => b[1] - a[1]);
    $('nav-tags').innerHTML = tags
      .map(
        ([t, c]) =>
          `<button type="button" class="tag-pill ${state.tag === t ? 'active' : ''}" data-tag="${esc(t)}">#${esc(t)}<small>${c}</small></button>`
      )
      .join('');
  }
  $('tag-clear').classList.toggle('hidden', !state.tag);

  if (!$('entry-modal').classList.contains('hidden')) {
    populateGroupSelect($('entry-group').value);
  }
}

// ---------------- 预警横条（到期 / 低余额 $1·¥5 / 测速失败） ----------------
export function renderAlertStrip() {
  const strip = $('alert-strip');
  const itemsBox = $('alert-strip-items');
  if (!strip || !itemsBox) return;

  const expiringCount = state.entries.filter(isEntryExpiring).length;
  const lowBalCount = state.entries.filter(isEntryLowBalance).length;
  const failedCount = state.entries.filter(isEntryFailed).length;

  if (
    (state.alertFilter === 'expiring' && !expiringCount) ||
    (state.alertFilter === 'low-balance' && !lowBalCount) ||
    (state.alertFilter === 'failed' && !failedCount)
  ) {
    state.alertFilter = '';
  }

  const pills = [];
  if (expiringCount > 0) {
    pills.push(
      `<button type="button" class="alert-pill tone-warn ${state.alertFilter === 'expiring' ? 'active' : ''}" data-alert-filter="expiring"><span class="dot"></span>${expiringCount} 个站点即将到期或已过期</button>`
    );
  }
  if (lowBalCount > 0) {
    pills.push(
      `<button type="button" class="alert-pill tone-warn ${state.alertFilter === 'low-balance' ? 'active' : ''}" data-alert-filter="low-balance"><span class="dot"></span>${lowBalCount} 个站点低余额（&lt; $1 / ¥5）</button>`
    );
  }
  if (failedCount > 0) {
    pills.push(
      `<button type="button" class="alert-pill tone-err ${state.alertFilter === 'failed' ? 'active' : ''}" data-alert-filter="failed"><span class="dot"></span>${failedCount} 个站点最近测速异常</button>`
    );
  }

  if (!pills.length || (state.alertDismissed && !state.alertFilter)) {
    strip.classList.add('hidden');
    itemsBox.innerHTML = '';
    return;
  }

  itemsBox.innerHTML = pills.join('');
  strip.classList.remove('hidden');
}

// ---------------- 渲染：统计与标题 ----------------
export function renderStats() {
  const entries = state.entries;
  const sumsByCur = new Map();
  let balanceSites = 0;
  const allModels = new Set();
  for (const e of entries) {
    if (e.lastBalance?.ok) {
      balanceSites += 1;
      if (!e.lastBalance.unlimited && typeof e.lastBalance.remainingUsd === 'number') {
        const cur = e.lastBalance.currency || '$';
        sumsByCur.set(cur, (sumsByCur.get(cur) || 0) + e.lastBalance.remainingUsd);
      }
    }
    for (const m of e.models || []) allModels.add(m);
  }
  const statBalanceText = sumsByCur.size
    ? Array.from(sumsByCur.entries())
        .map(([cur, val]) => formatMoney(val, cur))
        .join(' + ')
    : '$0.00';
  $('stat-total').textContent = String(entries.length);
  $('stat-pinned').textContent = `${entries.filter((e) => e.pinned).length} 个已置顶`;
  $('stat-healthy').textContent = String(entries.filter((e) => e.lastTest?.ok).length);
  $('stat-tested').textContent = `${entries.filter((e) => e.lastTest).length} 个已检测`;
  $('stat-balance').textContent = statBalanceText;
  $('stat-balance-sub').textContent = `${balanceSites} 个站点已查到额度`;
  $('stat-models').textContent = String(allModels.size);
}

function renderHeading(count) {
  const base = state.group === ALL ? '全部中转站' : state.group;
  $('page-title').textContent = state.tag ? `${base} · #${state.tag}` : base;
  $('page-sub').textContent = state.search.trim() ? `搜索到 ${count} 个中转站` : `${count} 个中转站`;
}

// ---------------- 渲染：卡片与手风琴 ----------------
function testChip(entry) {
  const t = entry.lastTest;
  const modelCount = (entry.models || []).length;
  if (!t) return `<span class="metric-chip"><span class="dot"></span>未测速</span>`;
  if (t.ok) {
    return `<span class="metric-chip clickable" data-action="models" data-id="${esc(entry.id)}" title="查看可用模型">
        <span class="dot dot-ok"></span>${esc(t.latencyMs)}ms · ${modelCount} 模型</span>`;
  }
  return `<span class="metric-chip" title="${esc(t.hint || t.error || '')}"><span class="dot dot-err"></span>连接失败 ${esc(t.status || '')}</span>`;
}

function balanceChip(entry, activeKey = null) {
  const keys = getEntryKeys(entry);
  const b = keys.length > 1 && activeKey?.lastBalance ? activeKey.lastBalance : entry.lastBalance;
  if (!b) return `<span class="metric-chip"><span class="dot"></span>余额未查</span>`;
  if (!b.ok) return `<span class="metric-chip" title="${esc(b.error || '')}"><span class="dot dot-warn"></span>余额不可查</span>`;
  if (b.unlimited) return `<span class="metric-chip"><span class="dot dot-ok"></span>无限额度</span>`;
  const cur = b.currency || '$';
  const prefix = b.scope === 'wallet' ? '钱包 ' : '';
  const rem = typeof b.remainingUsd === 'number' ? formatMoney(b.remainingUsd, cur) : '未知';
  const tot = typeof b.totalUsd === 'number' ? ` / ${formatMoney(b.totalUsd, cur)}` : '';
  const usedTip =
    b.usedUsd != null
      ? `已用 ${formatMoney(b.usedUsd, cur)}`
      : b.scope === 'wallet'
        ? '账号钱包余额'
        : 'Key 额度';
  return `<span class="metric-chip" title="${esc(`${usedTip}${b.source ? ` · ${b.source}` : ''}`)}"><span class="dot dot-ok"></span>${esc(prefix)}${esc(rem)}${esc(tot)}</span>`;
}

function pingChip(entry) {
  const p = entry.lastPing;
  if (!p) return '';
  if (p.ok) {
    const ttft = p.ttftMs != null ? `TTFT ${esc(p.ttftMs)}ms · ` : '';
    return `<span class="metric-chip clickable" data-action="ping" data-id="${esc(entry.id)}" title="${esc(p.model)}：${esc(p.reply || '')}">
        <span class="dot dot-ok"></span>${ttft}${esc(p.latencyMs)}ms</span>`;
  }
  return `<span class="metric-chip clickable" data-action="ping" data-id="${esc(entry.id)}" title="${esc(p.hint || p.error || '')}">
      <span class="dot dot-err"></span>探针异常</span>`;
}

function balanceBadge(bal) {
  if (!bal) return '';
  if (bal.ok) {
    const cur = bal.currency || '$';
    const txt = bal.unlimited
      ? '无限'
      : typeof bal.remainingUsd === 'number'
        ? formatMoney(bal.remainingUsd, cur)
        : '已查';
    return `<span class="key-bal-badge" title="${esc(bal.scope === 'wallet' ? '账号钱包余额' : '此 Key 剩余额度')}">${esc(txt)}</span>`;
  }
  return `<span class="key-bal-badge err" title="${esc(bal.error || '不可查')}">不可查</span>`;
}

function cardMetricsStrip(entry, activeKey = null) {
  const id = esc(entry.id);
  const t = entry.lastTest;
  const latText = !t ? '未测速' : t.ok ? `${t.latencyMs}ms` : `失败 ${t.status || ''}`;
  const latCls = !t ? 'is-muted' : t.ok ? (t.latencyMs <= 800 ? 'is-ok' : 'is-warn') : 'is-err';

  const keys = getEntryKeys(entry);
  const b = keys.length > 1 && activeKey?.lastBalance ? activeKey.lastBalance : entry.lastBalance;
  const balLabel = b?.scope === 'wallet' ? '钱包余额' : '余额额度';
  let balText = '未查';
  let balCls = 'is-muted';
  let meterHtml = '';
  if (b) {
    if (!b.ok) {
      balText = '不可查';
      balCls = 'is-warn';
    } else if (b.unlimited) {
      balText = '无限';
      balCls = 'is-ok';
    } else if (typeof b.remainingUsd === 'number') {
      const cur = b.currency || '$';
      const threshold = cur === '¥' ? 5 : 1;
      balText = formatMoney(b.remainingUsd, cur);
      balCls = b.remainingUsd < threshold ? 'is-warn' : 'is-ok';
      if (typeof b.totalUsd === 'number' && b.totalUsd > 0) {
        const pct = Math.max(0, Math.min(100, Math.round((b.remainingUsd / b.totalUsd) * 100)));
        const mCls = pct <= 15 ? 'is-err' : pct <= 35 ? 'is-warn' : '';
        meterHtml = `<div class="bal-meter"><div class="bal-meter-fill ${mCls}" style="width:${pct}%"></div></div>`;
      }
    }
  }

  const modelCount = (entry.models || []).length;
  const modelText = modelCount > 0 ? `${modelCount} 个` : '暂无';
  const modelCls = modelCount > 0 ? '' : 'is-muted';

  return `
      <div class="card-metrics-strip">
        <div class="cms-cell" title="${esc(t?.hint || t?.error || '最近一次连通性延迟')}">
          <span class="cms-label">延迟</span>
          <span class="cms-val ${latCls}">${esc(latText)}</span>
        </div>
        <div class="cms-cell" title="${esc(b?.error || (b?.usedUsd != null ? `已用 ${formatMoney(b.usedUsd, b.currency || '$')}` : balLabel))}">
          <span class="cms-label">${esc(balLabel)}</span>
          <span class="cms-val ${balCls}">${esc(balText)}</span>
          ${meterHtml}
        </div>
        <div class="cms-cell ${modelCount > 0 ? 'clickable' : ''}" ${modelCount > 0 ? `data-action="models" data-id="${id}"` : ''} title="${modelCount > 0 ? '点击查看全部模型' : '测速后自动拉取模型'}">
          <span class="cms-label">模型</span>
          <span class="cms-val ${modelCls}">${esc(modelText)}</span>
        </div>
      </div>`;
}

function cardHtml(entry, index) {
  const id = esc(entry.id);
  const keys = getEntryKeys(entry);
  const activeKey = getActiveKeyObj(entry);
  const busy = state.busyIds.has(entry.id);
  const status = entry.lastTest ? (entry.lastTest.ok ? 'st-ok' : 'st-err') : '';
  const site = safeUrl(entry.siteUrl);
  const tags = entry.tags || [];

  let keysHtml = '';
  if (keys.length <= 1) {
    const k = keys[0];
    const revealKey = `${entry.id}:${k.id}`;
    const revealed = state.revealedIds.has(revealKey) && state.revealedSecrets.has(revealKey);
    const displayKey = revealed
      ? state.revealedSecrets.get(revealKey)
      : entry.secretMasked
        ? k.key
        : maskKey(k.key);
    keysHtml = `
        <div class="kv-row">
          <span class="kv-label">KEY</span>
          <span class="kv-val">${esc(displayKey)}</span>
          <button type="button" class="icon-btn" data-action="toggle-key" data-id="${id}" data-key-id="${esc(k.id)}" title="${revealed ? '隐藏' : '显示明文'}">${ic(revealed ? 'eye-off' : 'eye')}</button>
          <button type="button" class="icon-btn" data-action="copy-key" data-id="${id}" data-key-id="${esc(k.id)}" title="复制 API Key">${ic('copy')}</button>
        </div>`;
  } else {
    keysHtml = keys
      .map((k) => {
        const isActive = k.id === activeKey.id;
        const revealKey = `${entry.id}:${k.id}`;
        const revealed = state.revealedIds.has(revealKey) && state.revealedSecrets.has(revealKey);
        const displayKey = revealed
          ? state.revealedSecrets.get(revealKey)
          : entry.secretMasked
            ? k.key
            : maskKey(k.key);
        const balBadge = balanceBadge(k.lastBalance);
        return `
            <div class="kv-row kv-key-row ${isActive ? 'is-active' : ''}">
              <button type="button" class="key-select-badge ${isActive ? 'active' : ''}" data-action="select-key" data-id="${id}" data-key-id="${esc(k.id)}" title="点击选中此 Key 进行测速/探针/查余额">${esc(k.label || 'Key')}</button>
              <span class="kv-val">${esc(displayKey)}</span>
              ${balBadge}
              <button type="button" class="icon-btn" data-action="toggle-key" data-id="${id}" data-key-id="${esc(k.id)}" title="${revealed ? '隐藏' : '显示明文'}">${ic(revealed ? 'eye-off' : 'eye')}</button>
              <button type="button" class="icon-btn" data-action="copy-key" data-id="${id}" data-key-id="${esc(k.id)}" title="复制此 Key">${ic('copy')}</button>
            </div>`;
      })
      .join('');
  }

  return `
    <article class="glass entry-card ${status} ${entry.pinned ? 'pinned' : ''}" data-entry-id="${id}" style="animation-delay:${Math.min(index, 12) * 28}ms">
      <div class="card-head">
        <div class="avatar" style="--h:${hueOf(entry.name)}">${esc(initialOf(entry.name))}</div>
        <div class="card-title-wrap">
          <div class="card-name" title="${esc(entry.name)}">${esc(entry.name)}</div>
          <div class="card-sub">
            <span class="badge badge-accent">${esc(providerLabel(entry.providerType))}</span>
            <span class="badge">${esc(entry.group || DEFAULT_GROUP)}</span>
            ${entry.priceNote ? `<span class="badge">${esc(entry.priceNote)}</span>` : ''}
            ${expiryBadge(entry.expiresAt)}
          </div>
        </div>
        <button type="button" class="icon-btn pin-btn ${entry.pinned ? 'active' : ''}" data-action="pin" data-id="${id}" title="${entry.pinned ? '取消置顶' : '置顶'}">${ic('star')}</button>
      </div>

      <div class="kv-box">
        <div class="kv-row">
          <span class="kv-label">URL</span>
          <span class="kv-val" title="${esc(entry.baseUrl)}">${esc(entry.baseUrl)}</span>
          <button type="button" class="icon-btn" data-action="copy-url" data-id="${id}" title="复制 Base URL">${ic('copy')}</button>
        </div>
        ${keysHtml}
      </div>

      ${cardMetricsStrip(entry, activeKey)}
      ${entry.lastPing ? `<div class="metrics-row">${pingChip(entry)}</div>` : ''}

      ${tags.length ? `<div class="card-tags">${tags.map((t) => `<button type="button" class="tag-chip" data-tag-click="${esc(t)}">#${esc(t)}</button>`).join('')}</div>` : ''}
      ${entry.notes ? `<div class="card-notes">${esc(entry.notes)}</div>` : ''}

      <div class="card-actions">
        <div class="action-main">
          <button type="button" class="btn btn-sm btn-glass" data-action="test" data-id="${id}" ${busy ? 'disabled' : ''}>${ic(busy ? 'activity' : 'zap', busy ? 'spin' : '')}${busy ? '检测中' : '测速'}</button>
          <button type="button" class="btn btn-sm btn-glass" data-action="ping" data-id="${id}">${ic('message')}探针</button>
          <button type="button" class="btn btn-sm btn-glass" data-action="balance" data-id="${id}" ${busy ? 'disabled' : ''}>${ic('wallet')}余额</button>
        </div>
        <div class="action-icons">
          <button type="button" class="icon-btn" data-action="env" data-id="${id}" title="复制环境变量">${ic('terminal')}</button>
          ${site ? `<a class="icon-btn" href="${esc(site)}" target="_blank" rel="noopener noreferrer" title="打开控制台">${ic('external')}</a>` : ''}
          <button type="button" class="icon-btn" data-action="clone" data-id="${id}" title="克隆（同站点新 Key）">${ic('duplicate')}</button>
          <button type="button" class="icon-btn" data-action="edit" data-id="${id}" title="编辑">${ic('pencil')}</button>
          <button type="button" class="icon-btn danger" data-action="delete" data-id="${id}" title="删除">${ic('trash')}</button>
        </div>
      </div>
    </article>`;
}

export function syncViewSwitcher() {
  document.querySelectorAll('#view-switcher .view-btn').forEach((btn) => {
    const active = btn.dataset.view === state.view;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
  });
}

export function setView(view) {
  state.view = view === 'cards' ? 'cards' : 'grouped';
  localStorage.setItem(VIEW_KEY, state.view);
  syncViewSwitcher();
  renderCards({ animate: true });
}

function siteAccordionHtml(entry, index) {
  const id = esc(entry.id);
  const keys = getEntryKeys(entry);
  const isExpanded = state.expandedSiteIds.has(entry.id);
  const isInlineAdding = state.inlineAddSiteIds.has(entry.id);
  const status = entry.lastTest ? (entry.lastTest.ok ? 'st-ok' : 'st-err') : '';
  const site = safeUrl(entry.siteUrl);
  const tags = entry.tags || [];

  let bodyHtml = '';
  if (isExpanded) {
    const keysListHtml = keys
      .map((k) => {
        const revealKey = `${entry.id}:${k.id}`;
        const revealed = state.revealedIds.has(revealKey) && state.revealedSecrets.has(revealKey);
        const displayKey = revealed
          ? state.revealedSecrets.get(revealKey)
          : entry.secretMasked
            ? k.key
            : maskKey(k.key);
        const keyBusy = state.busyKeyIds.has(`${entry.id}:${k.id}`);
        const balBadge = balanceBadge(k.lastBalance);
        return `
            <div class="site-key-row">
              <span class="site-key-label" title="${esc(k.note || k.label)}">${esc(k.label || 'Key')}</span>
              <div class="site-key-secret">
                <span class="site-key-val">${esc(displayKey)}</span>
                <button type="button" class="icon-btn" data-action="toggle-key" data-id="${id}" data-key-id="${esc(k.id)}" title="${revealed ? '隐藏' : '显示明文'}">${ic(revealed ? 'eye-off' : 'eye')}</button>
                <button type="button" class="icon-btn" data-action="copy-key" data-id="${id}" data-key-id="${esc(k.id)}" title="复制此 Key">${ic('copy')}</button>
              </div>
              ${balBadge}
              <div class="site-key-actions">
                <button type="button" class="btn btn-xs btn-glass" data-action="test" data-id="${id}" data-key-id="${esc(k.id)}" ${keyBusy ? 'disabled' : ''}>${ic(keyBusy ? 'activity' : 'zap', keyBusy ? 'spin' : '')}${keyBusy ? '测速中' : '测速'}</button>
                <button type="button" class="btn btn-xs btn-glass" data-action="ping" data-id="${id}" data-key-id="${esc(k.id)}">${ic('message')}探针</button>
                <button type="button" class="btn btn-xs btn-glass" data-action="balance" data-id="${id}" data-key-id="${esc(k.id)}" ${keyBusy ? 'disabled' : ''}>${ic('wallet')}余额</button>
                <button type="button" class="btn btn-xs btn-glass" data-action="env" data-id="${id}" data-key-id="${esc(k.id)}">${ic('terminal')}环境变量</button>
              </div>
            </div>`;
      })
      .join('');

    const metaLeftHtml =
      tags.length || entry.notes
        ? `<div class="site-acc-meta-left">
            ${tags.length ? `<div class="card-tags">${tags.map((t) => `<button type="button" class="tag-chip" data-tag-click="${esc(t)}">#${esc(t)}</button>`).join('')}</div>` : ''}
            ${entry.notes ? `<div class="site-acc-notes">${esc(entry.notes)}</div>` : ''}
          </div>`
        : '';

    const addKeyHtml = isInlineAdding
      ? `<form class="inline-key-form" data-inline-key-form="${id}" autocomplete="off">
            <input type="text" class="inline-key-label-input" name="label" autocomplete="one-time-code" spellcheck="false" data-lpignore="true" data-form-type="other" placeholder="标签（如 Cursor 专用）" />
            <input type="text" class="mono inline-key-val-input" name="key" autocomplete="one-time-code" spellcheck="false" data-lpignore="true" data-form-type="other" placeholder="sk-xxxxxxxxxxxxxxxx" required />
            <div class="inline-key-form-actions">
              <button type="submit" class="btn btn-sm btn-primary">保存</button>
              <button type="button" class="btn btn-sm btn-glass" data-action="cancel-inline-add" data-id="${id}">取消</button>
            </div>
          </form>`
      : `<button type="button" class="btn-add-inline-key" data-action="open-inline-add" data-id="${id}">${ic('plus')}为此中转站添加新 Key</button>`;

    bodyHtml = `
        <div class="site-acc-body">
          <div class="site-acc-meta">
            ${metaLeftHtml}
            <div class="site-acc-meta-actions">
              ${site ? `<a class="btn btn-xs btn-glass" href="${esc(site)}" target="_blank" rel="noopener noreferrer">${ic('external')}打开控制台</a>` : ''}
              <button type="button" class="btn btn-xs btn-glass" data-action="clone" data-id="${id}">${ic('duplicate')}克隆站点</button>
              <button type="button" class="btn btn-xs btn-glass" data-action="edit" data-id="${id}">${ic('pencil')}编辑站点</button>
            </div>
          </div>
          <div class="site-keys-list">${keysListHtml}</div>
          <div class="site-add-key-wrap">${addKeyHtml}</div>
        </div>`;
  }

  return `
      <article class="glass site-acc-item ${status} ${entry.pinned ? 'pinned' : ''} ${isExpanded ? 'is-expanded' : ''}" data-entry-id="${id}" style="animation-delay:${Math.min(index, 12) * 24}ms">
        <div class="site-acc-head" data-toggle-site="${id}" aria-expanded="${isExpanded ? 'true' : 'false'}">
          <span class="site-acc-chevron" aria-hidden="true">${ic('chevron-right')}</span>
          <div class="avatar avatar-sm" style="--h:${hueOf(entry.name)}">${esc(initialOf(entry.name))}</div>
          <div class="site-acc-main">
            <span class="site-acc-name" title="${esc(entry.name)}">${esc(entry.name)}</span>
            <div class="site-acc-badges">
              <span class="badge badge-soft-keys">${keys.length} 个 Key</span>
              <span class="badge badge-accent">${esc(providerLabel(entry.providerType))}</span>
              <span class="badge">${esc(entry.group || DEFAULT_GROUP)}</span>
              ${entry.priceNote ? `<span class="badge">${esc(entry.priceNote)}</span>` : ''}
              ${expiryBadge(entry.expiresAt)}
            </div>
          </div>
          <div class="site-acc-url-box" title="${esc(entry.baseUrl)}">
            <span class="site-acc-url">${esc(entry.baseUrl)}</span>
            <button type="button" class="icon-btn" data-action="copy-url" data-id="${id}" title="复制 Base URL">${ic('copy')}</button>
          </div>
          <div class="site-acc-right">
            <div class="site-acc-chips">
              ${testChip(entry)}
              ${balanceChip(entry)}
            </div>
            <div class="site-acc-ops">
              <button type="button" class="icon-btn pin-btn ${entry.pinned ? 'active' : ''}" data-action="pin" data-id="${id}" title="${entry.pinned ? '取消置顶' : '置顶'}">${ic('star')}</button>
              <button type="button" class="icon-btn" data-action="edit" data-id="${id}" title="编辑">${ic('pencil')}</button>
              <button type="button" class="icon-btn danger" data-action="delete" data-id="${id}" title="删除">${ic('trash')}</button>
            </div>
          </div>
        </div>
        ${bodyHtml}
      </article>`;
}

let enterAnimTimer = 0;

function triggerEnteringAnimation(container) {
  if (!container) return;
  clearTimeout(enterAnimTimer);
  container.classList.remove('is-entering');
  void container.offsetWidth;
  container.classList.add('is-entering');
  enterAnimTimer = setTimeout(() => container.classList.remove('is-entering'), 550);
}

function syncAccordionToolbar() {
  if (state.view !== 'grouped') return;
  const list = getFilteredEntries();
  if (!list.length) return;
  const totalKeys = list.reduce((sum, e) => sum + getEntryKeys(e).length, 0);
  $('accordion-summary').textContent = `${list.length} 个中转站 · 共 ${totalKeys} 个 Key`;
  const allExpanded = list.every((e) => state.expandedSiteIds.has(e.id));
  const toggleAllBtn = $('btn-toggle-all-sites');
  toggleAllBtn.classList.toggle('is-all-expanded', allExpanded);
  toggleAllBtn.querySelector('span').textContent = allExpanded ? '全部收起' : '全部展开';
}

/**
 * 单卡局部刷新：仅替换单个中转站节点，避免整屏重绘、闪烁与滚动位置丢失
 * @param {string} id
 */
export function patchEntry(id) {
  const entry = state.entries.find((e) => e.id === id);
  if (!entry) return renderCards();
  const container = state.view === 'grouped' ? $('sites-accordion') : $('cards-grid');
  if (!container || container.classList.contains('hidden')) return renderCards();
  const existing = container.querySelector(`article[data-entry-id="${CSS.escape(id)}"]`);
  if (!existing) return renderCards();
  const wasExpanded = existing.classList.contains('is-expanded');
  const html = state.view === 'grouped' ? siteAccordionHtml(entry, 0) : cardHtml(entry, 0);
  const tpl = document.createElement('template');
  tpl.innerHTML = html.trim();
  const nextNode = tpl.content.firstElementChild;
  if (nextNode) {
    const isExpanded = nextNode.classList.contains('is-expanded');
    if (wasExpanded === isExpanded) {
      nextNode.classList.add('just-patched');
      setTimeout(() => nextNode.classList.remove('just-patched'), 760);
    }
    existing.replaceWith(nextNode);
    syncAccordionToolbar();
  }
}

export function renderCards({ animate = false } = {}) {
  const list = getFilteredEntries();
  renderHeading(list.length);
  const grid = $('cards-grid');
  const acc = $('sites-accordion');
  const toolbar = $('accordion-toolbar');
  const empty = $('empty-state');
  if (list.length === 0) {
    grid.innerHTML = '';
    acc.innerHTML = '';
    grid.classList.add('hidden');
    acc.classList.add('hidden');
    toolbar.classList.add('hidden');
    empty.classList.remove('hidden');
    const hasAny = state.entries.length > 0;
    $('empty-title').textContent = hasAny ? '没有匹配的中转站' : '还没有中转站记录';
    $('empty-desc').textContent = hasAny
      ? '换个关键词，或在左侧切换分组 / 清除标签筛选。'
      : '点击「新增中转站」，把网址和 API Key 安全存进来。';
    $('empty-add').classList.toggle('hidden', hasAny);
    return;
  }
  empty.classList.add('hidden');

  if (state.view === 'grouped') {
    grid.innerHTML = '';
    grid.classList.add('hidden');
    toolbar.classList.remove('hidden');
    acc.classList.remove('hidden');

    acc.innerHTML = list.map(siteAccordionHtml).join('');
    syncAccordionToolbar();
    if (animate) triggerEnteringAnimation(acc);
    return;
  }

  acc.innerHTML = '';
  acc.classList.add('hidden');
  toolbar.classList.add('hidden');
  grid.classList.remove('hidden');
  grid.innerHTML = list.map(cardHtml).join('');
  if (animate) triggerEnteringAnimation(grid);
}

export function renderAll({ animate = false } = {}) {
  renderSidebar();
  renderStats();
  renderAlertStrip();
  renderCards({ animate });
}

export function replaceLocalEntry(updated, { partial = false } = {}) {
  const maskedUpdated = toMaskedEntry(updated);
  const idx = state.entries.findIndex((e) => e.id === maskedUpdated.id);
  const existed = idx >= 0;
  if (existed) state.entries[idx] = maskedUpdated;
  else state.entries.unshift(maskedUpdated);

  if (partial && existed && state.sort !== 'latency' && state.sort !== 'balance') {
    renderSidebar();
    renderStats();
    patchEntry(maskedUpdated.id);
    return;
  }
  renderAll();
}

// ---------------- 站点编辑弹窗与多 Key 编辑器 ----------------
function createKeyEditorRow(item = {}) {
  const row = document.createElement('div');
  row.className = 'key-edit-row';
  row.draggable = true;
  if (item.id && item.id !== 'default') row.dataset.keyId = item.id;
  if (item.note) row.dataset.keyNote = item.note;
  row.innerHTML = `
      <span class="key-drag-handle" title="拖拽调整顺序" aria-hidden="true">⋮⋮</span>
      <span class="key-primary-tag hidden">主力</span>
      <input type="text" class="key-label-input" autocomplete="one-time-code" spellcheck="false" data-lpignore="true" data-form-type="other" placeholder="标签（如 主力）" value="${esc(item.label || '')}" />
      <input type="text" class="mono key-val-input" autocomplete="one-time-code" spellcheck="false" data-lpignore="true" data-form-type="other" placeholder="sk-xxxxxxxxxxxxxxxx" value="${esc(item.key || '')}" required />
      <button type="button" class="icon-btn danger key-remove-btn" title="删除此 Key" aria-label="删除此 Key">${ic('trash')}</button>
    `;
  return row;
}

function syncKeyRemoveButtons() {
  const rows = $('entry-keys-list').querySelectorAll('.key-edit-row');
  const single = rows.length <= 1;
  rows.forEach((row, idx) => {
    const btn = row.querySelector('.key-remove-btn');
    if (btn) btn.disabled = single;
    const tag = row.querySelector('.key-primary-tag');
    if (tag) tag.classList.toggle('hidden', idx !== 0);
  });
  const countEl = $('entry-tab-keys-count');
  if (countEl) countEl.textContent = String(rows.length);
}

export function switchEntryTab(tabName) {
  const target = tabName || 'basic';
  document.querySelectorAll('#entry-tabs .seg-tab').forEach((btn) => {
    const active = btn.dataset.entryTab === target;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  document.querySelectorAll('.entry-tab-panel').forEach((panel) => {
    panel.classList.toggle('hidden', panel.dataset.entryPanel !== target);
  });
  const scrollBox = document.querySelector('#entry-form .entry-tab-scroll');
  if (scrollBox) scrollBox.scrollTop = 0;
}

function clearEntryTabErrors() {
  document.querySelectorAll('[data-tab-err]').forEach((dot) => dot.classList.add('hidden'));
}

function markEntryTabError(tabName) {
  clearEntryTabErrors();
  const dot = document.querySelector(`[data-tab-err="${tabName}"]`);
  if (dot) dot.classList.remove('hidden');
  switchEntryTab(tabName);
}

function renderKeyEditorRows(keys) {
  const list = $('entry-keys-list');
  list.innerHTML = '';
  const items = keys && keys.length ? keys : [{ label: '主力', key: '' }];
  items.forEach((item) => list.appendChild(createKeyEditorRow(item)));
  syncKeyRemoveButtons();
}

export async function openEntryModal(entry = null, isClone = false) {
  let editorKeys = [{ label: '主力', key: '' }];
  if (entry && !isClone) {
    try {
      const secret = await fetchEntrySecret(entry.id);
      const secretById = new Map((secret.keys || []).map((k) => [k.id, k.key]));
      const maskedKeys = getEntryKeys(entry);
      editorKeys = maskedKeys.map((k, idx) => ({
        ...k,
        key: secretById.get(k.id) || secret.keys?.[idx]?.key || (idx === 0 ? secret.apiKey : '') || '',
      }));
    } catch (err) {
      showToast(err.message || '拉取站点明文 Key 失败', 'err');
      return;
    }
  }

  $('entry-id').value = entry && !isClone ? entry.id : '';
  $('entry-modal-title').textContent = entry ? (isClone ? '克隆中转站（填写新 Key）' : '编辑中转站') : '新增中转站';
  $('entry-name').value = entry ? (isClone ? `${entry.name} (备用)` : entry.name) : '';
  $('entry-provider').value = entry?.providerType || 'new-api';
  refreshSelect($('entry-provider'));
  $('entry-baseurl').value = entry?.baseUrl || '';

  renderKeyEditorRows(editorKeys);

  const defaultGroup =
    state.group !== ALL && state.group !== PINNED ? state.group : state.groups[0] || DEFAULT_GROUP;
  populateGroupSelect(entry?.group || defaultGroup);
  $('entry-tags').value = (entry?.tags || []).join(', ');
  $('entry-price').value = entry?.priceNote || '';
  $('entry-expires').value = entry?.expiresAt || '';
  $('entry-siteurl').value = entry?.siteUrl || '';
  $('entry-notes').value = entry?.notes || '';
  populateBalanceConfigForm(entry?.balanceConfig || null);
  clearEntryTabErrors();
  switchEntryTab(isClone ? 'keys' : 'basic');
  openModal('entry-modal');
  setTimeout(() => {
    const target = isClone ? $('entry-keys-list').querySelector('.key-val-input') : $('entry-name');
    target?.focus();
  }, 40);
}

function openGroupModal({ oldName = '', fromEntryModal = false } = {}) {
  state.groupModalTargetSelect = Boolean(fromEntryModal);
  $('group-old-name').value = oldName;
  $('group-modal-title').textContent = oldName ? '重命名分组' : '新建分组';
  $('group-submit-btn').textContent = oldName ? '保存' : '创建';
  $('group-name-input').value = oldName;
  openModal('group-modal');
  setTimeout(() => {
    $('group-name-input').focus();
    $('group-name-input').select();
  }, 40);
}

async function openEnvModal(entry, activeKey = null) {
  const keys = getEntryKeys(entry);
  const k = activeKey || getActiveKeyObj(entry);
  let apiKeyVal = '';
  try {
    const secret = await fetchEntrySecret(entry.id);
    apiKeyVal = resolvePlainKeyFromSecret(secret, k?.id);
  } catch (err) {
    showToast(err.message || '拉取明文 Key 失败', 'err');
    return;
  }
  $('env-modal-title').textContent = `环境变量 · ${entry.name}${keys.length > 1 ? ` [${k.label}]` : ''}`;
  const prefix =
    entry.providerType === 'anthropic' ? 'ANTHROPIC' : entry.providerType === 'gemini' ? 'GEMINI' : 'OPENAI';
  const urlKey = prefix === 'GEMINI' ? 'GEMINI_API_BASE_URL' : `${prefix}_BASE_URL`;
  const keyKey = `${prefix}_API_KEY`;
  $('env-dotenv').value = `${urlKey}=${entry.baseUrl}\n${keyKey}=${apiKeyVal}`;
  $('env-ps').value = `$env:${urlKey}="${entry.baseUrl}"\n$env:${keyKey}="${apiKeyVal}"`;
  $('env-bash').value = `export ${urlKey}="${entry.baseUrl}"\nexport ${keyKey}="${apiKeyVal}"`;
  openModal('env-modal');
}

// ---------------- 备份导入导出 ----------------
function triggerJsonDownload(data, filename) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

async function downloadEncryptedBackup() {
  try {
    const res = await api('/api/backup/export?mode=encrypted');
    const dateStr = new Date().toISOString().slice(0, 10).replace(/-/g, '');
    const filename = `api-key-vault-${dateStr}.enc.json`;
    triggerJsonDownload(res.data, filename);
    showToast(`已导出 ${filename}`);
  } catch (err) {
    showToast(err.message, 'err');
  }
}

function openPlainExportModal() {
  $('plain-export-form').reset();
  $('plain-export-error').classList.add('hidden');
  openModal('plain-export-modal');
  setTimeout(() => $('plain-export-password').focus(), 40);
}

// ---------------- Command Palette（Ctrl+K） ----------------
let paletteItems = [];
let paletteIdx = 0;

function fuzzyScore(query, target) {
  const q = String(query || '').trim().toLowerCase();
  const t = String(target || '').toLowerCase();
  if (!q) return 1;
  const direct = t.indexOf(q);
  if (direct >= 0) return 100 - Math.min(direct, 50) + (direct === 0 ? 30 : 0);
  let qi = 0;
  let score = 0;
  let streak = 0;
  for (let ti = 0; ti < t.length && qi < q.length; ti += 1) {
    if (t[ti] === q[qi]) {
      qi += 1;
      streak += 1;
      score += 10 + streak * 4;
    } else {
      streak = 0;
    }
  }
  return qi === q.length ? score : 0;
}

function getPaletteCommands() {
  return [
    {
      id: 'cmd-probe-studio',
      section: '快捷命令',
      icon: 'external',
      title: '打开独立探针窗口 (Probe Studio)',
      sub: '多轮流式对话 · HTML/SVG 实时画布 · 沙箱文件工具',
      hint: '新窗口',
      run: () => openProbeStudioWindow(state.entries[0]?.id || '', '', ''),
    },
    {
      id: 'cmd-lan-drop',
      section: '快捷命令',
      icon: 'radio',
      title: '打开局域网密传 (LAN Drop)',
      sub: '手机/局域网电脑扫码端到端加密互传 API Key 与文件',
      hint: '安全',
      run: () => openLanDropModal(),
    },
    {
      id: 'cmd-add',
      section: '快捷命令',
      icon: 'plus',
      title: '新增中转站',
      sub: '创建新的中转站与 API Key',
      hint: '命令',
      run: () => openEntryModal(null),
    },
    {
      id: 'cmd-test-all',
      section: '快捷命令',
      icon: 'zap',
      title: '全部测速（3 并发）',
      sub: '检测当前列表所有中转站延迟并拉取模型',
      hint: '命令',
      run: () => $('btn-test-all').click(),
    },
    {
      id: 'cmd-bal-all',
      section: '快捷命令',
      icon: 'wallet',
      title: '全部查余额（3 并发）',
      sub: '刷新当前列表所有站点余额 / 账号钱包',
      hint: '命令',
      run: () => runBatchBalance(),
    },
    {
      id: 'cmd-merge',
      section: '快捷命令',
      icon: 'layers',
      title: '按同站合并 Key',
      sub: '预览并无损归并相同 Base URL 的记录',
      hint: '命令',
      run: () => $('btn-merge-sites').click(),
    },
    {
      id: 'cmd-export-enc',
      section: '快捷命令',
      icon: 'archive',
      title: '导出加密备份 (.enc.json)',
      sub: '下载本地加密备份文件',
      hint: '命令',
      run: () => downloadEncryptedBackup(),
    },
    {
      id: 'cmd-density',
      section: '快捷操作',
      icon: 'density',
      title:
        document.documentElement.getAttribute('data-density') === 'compact'
          ? '切换为舒适密度'
          : '切换为紧凑密度',
      sub: '调整卡片、列表与统计栏间距，提升单屏信息量',
      hint: '界面',
      run: () => {
        const cur = document.documentElement.getAttribute('data-density');
        applyDensity(cur === 'compact' ? 'comfortable' : 'compact', true);
      },
    },
    {
      id: 'cmd-theme-obsidian',
      section: '切换主题',
      icon: 'sparkle',
      title: '主题：静奢暗金 (Atelier)',
      sub: '深意式浓缩黑 · 香槟古铜高定皮肤',
      hint: '主题',
      run: () => applyTheme('obsidian', { x: window.innerWidth / 2, y: 80 }),
    },
    {
      id: 'cmd-theme-porcelain',
      section: '切换主题',
      icon: 'sparkle',
      title: '主题：暖象牙 (Ivory)',
      sub: '暖象牙石材 · 深棕墨色画册皮肤',
      hint: '主题',
      run: () => applyTheme('porcelain', { x: window.innerWidth / 2, y: 80 }),
    },
    {
      id: 'cmd-theme-gpt',
      section: '切换主题',
      icon: 'sparkle',
      title: '主题：极简石墨 (Graphite)',
      sub: '克制中性深灰建筑皮肤',
      hint: '主题',
      run: () => applyTheme('gpt', { x: window.innerWidth / 2, y: 80 }),
    },
    {
      id: 'cmd-theme-aurora',
      section: '切换主题',
      icon: 'sparkle',
      title: '主题：静奢深青 (Abyss)',
      sub: '深青墨色微光皮肤',
      hint: '主题',
      run: () => applyTheme('aurora', { x: window.innerWidth / 2, y: 80 }),
    },
    {
      id: 'cmd-lock',
      section: '安全',
      icon: 'lock',
      title: '立即上锁保险库',
      sub: '清空内存密钥并返回解锁页',
      hint: '安全',
      run: () => $('btn-lock').click(),
    },
  ];
}

function buildPaletteItems(rawQuery) {
  const q = String(rawQuery || '').trim();
  const isCmdMode = q.startsWith('>');
  const kw = isCmdMode ? q.slice(1).trim() : q;
  const results = [];

  if (isCmdMode) {
    return getPaletteCommands()
      .map((c) => ({ ...c, _score: fuzzyScore(kw, `${c.title} ${c.sub}`) }))
      .filter((c) => c._score > 0)
      .sort((a, b) => b._score - a._score);
  }

  // 1. 匹配中转站（回车复制主力 Key）
  const entryMatches = state.entries
    .map((entry) => {
      const hay = `${entry.name} ${entry.baseUrl} ${entry.group || ''} ${(entry.tags || []).join(' ')}`;
      return { entry, score: fuzzyScore(kw, hay) };
    })
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, kw ? 8 : 6);

  for (const { entry } of entryMatches) {
    const activeKey = getActiveKeyObj(entry);
    results.push({
      id: `entry:${entry.id}`,
      section: '中转站（回车复制 Key）',
      icon: 'server',
      title: entry.name,
      sub: `${entry.baseUrl} · ${activeKey.label}`,
      hint: '复制 Key',
      entry,
      keyObj: activeKey,
      run: async () => {
        try {
          const secret = await fetchEntrySecret(entry.id);
          const plainKey = resolvePlainKeyFromSecret(secret, activeKey.id);
          await copyText(plainKey, ` ${entry.name} Key`, { sensitive: true });
        } catch (err) {
          showToast(err.message || '复制 Key 失败', 'err');
        }
      },
      runProbe: () => openPingModal(entry, '', activeKey.id),
    });
  }

  // 2. 匹配模型（仅在输入关键字时反查拥有该模型的中转站）
  if (kw.length >= 2) {
    const modelHits = [];
    for (const entry of state.entries) {
      for (const m of entry.models || []) {
        const s = fuzzyScore(kw, m);
        if (s > 0) modelHits.push({ entry, model: m, score: s });
      }
    }
    modelHits.sort((a, b) => b.score - a.score);
    for (const hit of modelHits.slice(0, 8)) {
      const activeKey = getActiveKeyObj(hit.entry);
      results.push({
        id: `model:${hit.entry.id}:${hit.model}`,
        section: '模型反查（Enter 复制 Key · Ctrl+Enter 发探针）',
        icon: 'cpu',
        title: hit.model,
        sub: `${hit.entry.name} · ${hit.entry.baseUrl}`,
        hint: '复制 / 探针',
        entry: hit.entry,
        model: hit.model,
        keyObj: activeKey,
        run: async () => {
          try {
            const secret = await fetchEntrySecret(hit.entry.id);
            const plainKey = resolvePlainKeyFromSecret(secret, activeKey.id);
            await copyText(plainKey, ` ${hit.entry.name} Key`, { sensitive: true });
          } catch (err) {
            showToast(err.message || '复制 Key 失败', 'err');
          }
        },
        runProbe: () => openPingModal(hit.entry, hit.model, activeKey.id),
      });
    }
  }

  // 3. 顺带匹配常用命令
  const cmdMatches = getPaletteCommands()
    .map((c) => ({ ...c, _score: kw ? fuzzyScore(kw, `${c.title} ${c.sub}`) : 1 }))
    .filter((c) => c._score > 0)
    .sort((a, b) => b._score - a._score)
    .slice(0, kw ? 4 : 5);
  results.push(...cmdMatches);
  return results;
}

function renderPalette() {
  const listEl = $('palette-list');
  paletteItems = buildPaletteItems($('palette-input').value);
  if (paletteIdx >= paletteItems.length) paletteIdx = Math.max(0, paletteItems.length - 1);

  if (!paletteItems.length) {
    listEl.innerHTML = `<div class="palette-empty">未找到匹配的站点、模型或命令</div>`;
    return;
  }

  let lastSection = '';
  const html = [];
  paletteItems.forEach((item, idx) => {
    if (item.section !== lastSection) {
      lastSection = item.section;
      html.push(`<div class="palette-section-label">${esc(item.section)}</div>`);
    }
    html.push(`
        <button type="button" class="palette-item ${idx === paletteIdx ? 'is-selected' : ''}" role="option" aria-selected="${idx === paletteIdx}" data-palette-idx="${idx}">
          <span class="palette-item-icon">${ic(item.icon)}</span>
          <span class="palette-item-body">
            <div class="palette-item-title">${esc(item.title)}</div>
            <div class="palette-item-sub">${esc(item.sub || '')}</div>
          </span>
          <span class="palette-item-hint">${esc(item.hint || '')}</span>
        </button>`);
  });
  listEl.innerHTML = html.join('');
  listEl.querySelector('.palette-item.is-selected')?.scrollIntoView({ block: 'nearest' });
}

export function openPalette(initialText = '') {
  if ($('main-screen').classList.contains('hidden')) return;
  $('palette-input').value = initialText;
  paletteIdx = 0;
  openModal('palette-modal');
  renderPalette();
  setTimeout(() => $('palette-input').focus(), 20);
}

function executePaletteItem(idx, { probe = false } = {}) {
  const item = paletteItems[idx];
  if (!item) return;
  closeModal('palette-modal');
  if (probe && typeof item.runProbe === 'function') {
    item.runProbe();
  } else if (typeof item.run === 'function') {
    item.run();
  }
}

// ---------------- 事件绑定 ----------------
export function bindVaultEvents() {
  $('btn-add').addEventListener('click', () => openEntryModal(null));
  $('empty-add').addEventListener('click', () => openEntryModal(null));
  $('btn-backup').addEventListener('click', () => openModal('backup-modal'));

  // 预警横条点击筛选与关闭
  $('alert-strip-items').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-alert-filter]');
    if (!btn) return;
    const next = btn.dataset.alertFilter;
    state.alertFilter = state.alertFilter === next ? '' : next;
    renderAlertStrip();
    renderCards({ animate: true });
  });

  $('btn-alert-dismiss').addEventListener('click', () => {
    state.alertFilter = '';
    state.alertDismissed = true;
    renderAlertStrip();
    renderCards();
  });

  $('search-input').addEventListener('input', (e) => {
    state.search = e.target.value;
    renderCards();
  });

  $('sort-select').addEventListener('change', (e) => {
    state.sort = e.target.value;
    renderCards();
  });

  $('view-switcher').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-view]');
    if (!btn || btn.dataset.view === state.view) return;
    setView(btn.dataset.view);
  });

  $('btn-toggle-all-sites').addEventListener('click', () => {
    const list = getFilteredEntries();
    if (!list.length) return;
    const allExpanded = list.every((e) => state.expandedSiteIds.has(e.id));
    if (allExpanded) list.forEach((e) => state.expandedSiteIds.delete(e.id));
    else list.forEach((e) => state.expandedSiteIds.add(e.id));
    renderCards();
  });

  // 按同站合并 Key
  $('btn-merge-sites').addEventListener('click', async () => {
    const btn = $('btn-merge-sites');
    document.body.classList.remove('sidebar-open');
    btn.disabled = true;
    try {
      const res = await api('/api/entries/merge-preview', { method: 'POST' });
      if (!res.groupCount) {
        showToast('当前没有重复 Base URL 的中转站，已经很整齐啦');
        return;
      }
      $('merge-modal-sub').textContent = `发现 ${res.groupCount} 组相同 Base URL（共 ${res.totalRecords} 条记录），合并后将无损保留全部 API Key`;
      $('merge-plan-list').innerHTML = (res.plan || [])
        .map(
          (item) => `
          <div class="merge-plan-item">
            <div class="merge-plan-top">
              <span class="merge-plan-url">${esc(item.baseUrl)}</span>
              <span class="badge badge-accent">${item.count} 条记录归并</span>
            </div>
            <div class="merge-plan-sources">
              <span class="merge-plan-label">合并前：</span>
              ${(item.names || []).map((n) => `<span class="merge-plan-source-tag">${esc(n)}</span>`).join('')}
            </div>
            <div class="merge-plan-target">
              ${ic('check')}
              <span>合并后保留为「${esc(item.primaryName)}」+ 全部 Key</span>
            </div>
          </div>`
        )
        .join('');
      openModal('merge-modal');
    } catch (err) {
      showToast(err.message, 'err');
    } finally {
      btn.disabled = false;
    }
  });

  $('btn-confirm-merge').addEventListener('click', async () => {
    const btn = $('btn-confirm-merge');
    const prevHtml = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = `${ic('activity', 'spin')}合并中...`;
    try {
      const res = await api('/api/entries/merge-by-site', { method: 'POST' });
      state.entries = toMaskedEntries(res.entries || []);
      if (Array.isArray(res.groups)) state.groups = res.groups;
      const validIds = new Set(state.entries.map((e) => e.id));
      for (const id of Array.from(state.expandedSiteIds)) {
        if (!validIds.has(id)) state.expandedSiteIds.delete(id);
      }
      for (const id of Array.from(state.inlineAddSiteIds)) {
        if (!validIds.has(id)) state.inlineAddSiteIds.delete(id);
      }
      for (const id of Array.from(state.activeKeyByEntryId.keys())) {
        if (!validIds.has(id)) state.activeKeyByEntryId.delete(id);
      }
      renderAll();
      closeModal('merge-modal');
      showToast(`已完成合并：归并 ${res.mergedGroups} 组中转站，精简 ${res.removedCount} 条重复记录`);
    } catch (err) {
      showToast(err.message, 'err');
    } finally {
      btn.disabled = false;
      btn.innerHTML = prevHtml;
    }
  });

  // 侧边栏：分组与标签
  function onNavClick(e) {
    const groupBtn = e.target.closest('[data-group]');
    if (groupBtn) {
      state.group = groupBtn.dataset.group;
      document.body.classList.remove('sidebar-open');
      renderSidebar();
      renderCards();
    }
  }
  $('nav-main').addEventListener('click', onNavClick);
  $('nav-groups').addEventListener('click', async (e) => {
    const renameBtn = e.target.closest('[data-rename-group]');
    if (renameBtn) {
      e.stopPropagation();
      return openGroupModal({ oldName: renameBtn.dataset.renameGroup, fromEntryModal: false });
    }
    const delBtn = e.target.closest('[data-delete-group]');
    if (delBtn) {
      e.stopPropagation();
      const name = delBtn.dataset.deleteGroup;
      const ok = await confirmDialog({
        title: `删除分组「${name}」`,
        message: '删除后，该分组下的中转站会自动移回「默认」，不会丢失任何 API Key。',
        danger: true,
        confirmText: '删除分组',
        armedText: '再点一次确认删除',
      });
      if (!ok) return;
      try {
        const res = await api(`/api/groups/${encodeURIComponent(name)}`, { method: 'DELETE' });
        state.groups = Array.isArray(res.groups) ? res.groups : state.groups.filter((g) => g !== name);
        if (Array.isArray(res.entries)) state.entries = toMaskedEntries(res.entries);
        if (state.group === name) state.group = ALL;
        renderAll();
        showToast(`已删除分组「${name}」`);
      } catch (err) {
        showToast(err.message, 'err');
      }
      return;
    }
    onNavClick(e);
  });

  $('btn-add-group').addEventListener('click', () => openGroupModal({ oldName: '', fromEntryModal: false }));
  $('btn-entry-add-group').addEventListener('click', () => openGroupModal({ oldName: '', fromEntryModal: true }));

  $('group-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const oldName = $('group-old-name').value.trim();
    const name = $('group-name-input').value.trim();
    if (!name) return showToast('请输入分组名称', 'err');
    if (name === ALL || name === PINNED || name === DEFAULT_GROUP) {
      return showToast(`不能使用保留名称「${name}」`, 'err');
    }

    try {
      if (oldName) {
        if (name === oldName) return closeModal('group-modal');
        const res = await api(`/api/groups/${encodeURIComponent(oldName)}`, {
          method: 'PUT',
          body: { name },
        });
        state.groups = Array.isArray(res.groups)
          ? res.groups
          : state.groups.map((g) => (g === oldName ? name : g));
        if (Array.isArray(res.entries)) state.entries = toMaskedEntries(res.entries);
        if (state.group === oldName) state.group = name;
        renderAll();
        closeModal('group-modal');
        showToast(`已重命名为「${name}」`);
      } else {
        const res = await api('/api/groups', {
          method: 'POST',
          body: { name },
        });
        state.groups = Array.isArray(res.groups) ? res.groups : Array.from(new Set([...state.groups, name]));
        const shouldSelectInEntry = state.groupModalTargetSelect;
        renderAll();
        if (shouldSelectInEntry && !$('entry-modal').classList.contains('hidden')) {
          populateGroupSelect(name);
        }
        closeModal('group-modal');
        showToast(`已创建分组「${name}」`);
      }
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  $('nav-tags').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-tag]');
    if (!btn) return;
    state.tag = state.tag === btn.dataset.tag ? '' : btn.dataset.tag;
    renderSidebar();
    renderCards();
  });

  $('tag-clear').addEventListener('click', () => {
    state.tag = '';
    renderSidebar();
    renderCards();
  });

  $('sidebar-toggle').addEventListener('click', () => document.body.classList.toggle('sidebar-open'));
  $('sidebar-backdrop').addEventListener('click', () => document.body.classList.remove('sidebar-open'));

  // 卡片与手风琴集合操作
  async function handleEntryContainerClick(e) {
    const tagEl = e.target.closest('[data-tag-click]');
    if (tagEl) {
      const t = tagEl.dataset.tagClick;
      state.tag = state.tag === t ? '' : t;
      renderSidebar();
      renderCards();
      return;
    }

    const actionEl = e.target.closest('[data-action]');
    if (actionEl) {
      e.stopPropagation();
      const { action, id, keyId } = actionEl.dataset;
      const entry = state.entries.find((item) => item.id === id);
      if (!entry) return;
      const keys = getEntryKeys(entry);
      const targetKey = keyId ? keys.find((k) => k.id === keyId) || getActiveKeyObj(entry) : getActiveKeyObj(entry);

      switch (action) {
        case 'select-key':
          state.activeKeyByEntryId.set(id, targetKey.id);
          return patchEntry(id);
        case 'open-inline-add':
          state.expandedSiteIds.add(id);
          state.inlineAddSiteIds.add(id);
          patchEntry(id);
          requestAnimationFrame(() => {
            const form = $('sites-accordion').querySelector(`[data-inline-key-form="${CSS.escape(id)}"]`);
            form?.querySelector('.inline-key-label-input')?.focus();
          });
          return;
        case 'cancel-inline-add':
          state.inlineAddSiteIds.delete(id);
          return patchEntry(id);
        case 'copy-url':
          return copyText(entry.baseUrl, ' Base URL', { sensitive: false });
        case 'copy-key':
          try {
            const secret = await fetchEntrySecret(id);
            const plainKey = resolvePlainKeyFromSecret(secret, targetKey.id);
            await copyText(plainKey, keys.length > 1 ? ` ${targetKey.label} Key` : ' API Key', { sensitive: true });
          } catch (err) {
            showToast(err.message || '复制 Key 失败', 'err');
          }
          return;
        case 'toggle-key': {
          const revealKey = `${id}:${targetKey.id}`;
          if (state.revealedIds.has(revealKey)) {
            state.revealedIds.delete(revealKey);
            state.revealedSecrets.delete(revealKey);
            clearRevealTimer(revealKey);
          } else {
            try {
              const secret = await fetchEntrySecret(id);
              const plainKey = resolvePlainKeyFromSecret(secret, targetKey.id);
              state.revealedIds.add(revealKey);
              state.revealedSecrets.set(revealKey, plainKey);
              clearRevealTimer(revealKey);
              const timerId = setTimeout(() => {
                revealTimers.delete(revealKey);
                state.revealedSecrets.delete(revealKey);
                if (state.revealedIds.delete(revealKey)) {
                  patchEntry(id);
                }
              }, REVEAL_AUTO_MASK_MS);
              revealTimers.set(revealKey, timerId);
            } catch (err) {
              showToast(err.message || '获取明文 Key 失败', 'err');
              return;
            }
          }
          return patchEntry(id);
        }
        case 'pin':
          try {
            const res = await api(`/api/entries/${encodeURIComponent(id)}`, {
              method: 'PUT',
              body: { pinned: !entry.pinned },
            });
            replaceLocalEntry(res.entry);
          } catch (err) {
            showToast(err.message, 'err');
          }
          return;
        case 'test':
          return runTestEntry(id, false, targetKey.id);
        case 'balance':
          return runBalanceEntry(id, targetKey.id);
        case 'models':
          return openModelsModal(entry);
        case 'ping':
          return openPingModal(entry, '', targetKey.id);
        case 'env':
          return openEnvModal(entry, targetKey);
        case 'clone':
          return openEntryModal(entry, true);
        case 'edit':
          return openEntryModal(entry, false);
        case 'delete': {
          const ok = await confirmDialog({
            title: `删除中转站「${entry.name}」`,
            message: '删除后该站点及其下全部 API Key 将从保险库中移除，此操作不可撤销。',
            danger: true,
            confirmText: '确认删除',
            armedText: '再点一次彻底删除',
          });
          if (!ok) return;
          try {
            await api(`/api/entries/${encodeURIComponent(id)}`, { method: 'DELETE' });
            clearEntryRevealSecrets(id);
            state.entries = state.entries.filter((item) => item.id !== id);
            state.activeKeyByEntryId.delete(id);
            state.expandedSiteIds.delete(id);
            state.inlineAddSiteIds.delete(id);
            renderAll();
            showToast(`已删除「${entry.name}」`);
          } catch (err) {
            showToast(err.message, 'err');
          }
          return;
        }
        default:
          return;
      }
    }

    const headEl = e.target.closest('[data-toggle-site]');
    if (headEl) {
      if (e.target.closest('button, a, input')) return;
      const id = headEl.dataset.toggleSite;
      if (state.expandedSiteIds.has(id)) state.expandedSiteIds.delete(id);
      else state.expandedSiteIds.add(id);
      patchEntry(id);
    }
  }

  $('cards-grid').addEventListener('click', handleEntryContainerClick);
  $('sites-accordion').addEventListener('click', handleEntryContainerClick);

  // 手风琴行内新增 Key
  $('sites-accordion').addEventListener('submit', async (e) => {
    const form = e.target.closest('[data-inline-key-form]');
    if (!form) return;
    e.preventDefault();
    const id = form.dataset.inlineKeyForm;
    const labelInput = form.querySelector('.inline-key-label-input');
    const keyInput = form.querySelector('.inline-key-val-input');
    const submitBtn = form.querySelector('button[type="submit"]');
    const label = labelInput.value.trim();
    const key = keyInput.value.trim();
    if (!key) {
      keyInput.focus();
      return showToast('请输入 API Key', 'err');
    }

    submitBtn.disabled = true;
    try {
      const res = await api(`/api/entries/${encodeURIComponent(id)}/keys`, {
        method: 'POST',
        body: { label, key, note: '' },
      });
      state.inlineAddSiteIds.delete(id);
      state.expandedSiteIds.add(id);
      replaceLocalEntry(res.entry);
      showToast('已添加新 Key');
    } catch (err) {
      showToast(err.message, 'err');
      submitBtn.disabled = false;
    }
  });

  // 多 Key 编辑器行操作
  $('btn-add-key').addEventListener('click', () => {
    const list = $('entry-keys-list');
    const row = createKeyEditorRow({ label: '', key: '' });
    list.appendChild(row);
    syncKeyRemoveButtons();
    row.querySelector('.key-label-input')?.focus();
  });

  $('entry-keys-list').addEventListener('click', (e) => {
    const removeBtn = e.target.closest('.key-remove-btn');
    if (!removeBtn) return;
    const rows = $('entry-keys-list').querySelectorAll('.key-edit-row');
    if (rows.length <= 1) return;
    removeBtn.closest('.key-edit-row')?.remove();
    syncKeyRemoveButtons();
  });

  // 编辑弹窗 Tab 切换与多 Key 拖拽排序
  $('entry-tabs').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-entry-tab]');
    if (!btn) return;
    switchEntryTab(btn.dataset.entryTab);
  });

  let draggingKeyRow = null;
  $('entry-keys-list').addEventListener('dragstart', (e) => {
    const row = e.target.closest('.key-edit-row');
    if (!row) return;
    draggingKeyRow = row;
    row.classList.add('is-dragging');
    e.dataTransfer.effectAllowed = 'move';
  });

  $('entry-keys-list').addEventListener('dragover', (e) => {
    if (!draggingKeyRow) return;
    e.preventDefault();
    const targetRow = e.target.closest('.key-edit-row');
    if (!targetRow || targetRow === draggingKeyRow) return;
    const rect = targetRow.getBoundingClientRect();
    const after = e.clientY > rect.top + rect.height / 2;
    targetRow.parentNode.insertBefore(draggingKeyRow, after ? targetRow.nextSibling : targetRow);
  });

  $('entry-keys-list').addEventListener('dragend', () => {
    if (draggingKeyRow) {
      draggingKeyRow.classList.remove('is-dragging');
      draggingKeyRow = null;
      syncKeyRemoveButtons();
    }
  });

  // 新增 / 编辑（含跨 Tab 自动校验与聚焦）
  $('entry-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearEntryTabErrors();
    const id = $('entry-id').value.trim();
    const nameVal = $('entry-name').value.trim();
    const baseUrlVal = $('entry-baseurl').value.trim();
    const siteRaw = $('entry-siteurl').value.trim();

    if (!nameVal) {
      markEntryTabError('basic');
      $('entry-name').focus();
      return showToast('请填写站点名称', 'err');
    }
    if (!baseUrlVal) {
      markEntryTabError('basic');
      $('entry-baseurl').focus();
      return showToast('请填写 Base URL', 'err');
    }
    if (siteRaw && !safeUrl(siteRaw)) {
      markEntryTabError('basic');
      $('entry-siteurl').focus();
      return showToast('控制台网址仅支持 http:// 或 https://', 'err');
    }

    const keys = Array.from($('entry-keys-list').querySelectorAll('.key-edit-row'))
      .map((row, idx) => {
        const label = row.querySelector('.key-label-input').value.trim() || (idx === 0 ? '主力' : `Key ${idx + 1}`);
        const key = row.querySelector('.key-val-input').value.trim();
        const note = row.dataset.keyNote || '';
        const existingId = row.dataset.keyId || '';
        return existingId ? { id: existingId, label, key, note } : { label, key, note };
      })
      .filter((k) => k.key);

    if (!keys.length) {
      markEntryTabError('keys');
      $('entry-keys-list').querySelector('.key-val-input')?.focus();
      return showToast('请填写至少一个 API Key', 'err');
    }

    const groupVal = $('entry-group').value.trim() || DEFAULT_GROUP;
    const balanceConfig = readBalanceConfigForm();
    const payload = {
      name: $('entry-name').value.trim(),
      providerType: $('entry-provider').value,
      baseUrl: $('entry-baseurl').value.trim(),
      apiKey: keys[0].key,
      keys,
      group: groupVal,
      tags: $('entry-tags').value.trim(),
      priceNote: $('entry-price').value.trim(),
      expiresAt: $('entry-expires').value.trim(),
      siteUrl: siteRaw,
      notes: $('entry-notes').value.trim(),
      balanceConfig,
    };
    try {
      const res = id
        ? await api(`/api/entries/${encodeURIComponent(id)}`, { method: 'PUT', body: payload })
        : await api('/api/entries', { method: 'POST', body: payload });
      if (Array.isArray(res.groups)) state.groups = res.groups;
      else if (groupVal !== DEFAULT_GROUP && !state.groups.includes(groupVal)) state.groups.push(groupVal);
      replaceLocalEntry(res.entry);
      closeModal('entry-modal');
      showToast(id ? '已更新' : '已加密保存');
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  // 备份导出与导入
  $('btn-export-enc').addEventListener('click', downloadEncryptedBackup);
  $('btn-export-plain').addEventListener('click', openPlainExportModal);

  $('plain-export-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pwdInput = $('plain-export-password');
    const errEl = $('plain-export-error');
    const submitBtn = $('plain-export-submit');
    const password = pwdInput.value;
    errEl.classList.add('hidden');

    if (!password) {
      errEl.textContent = '请输入当前主密码';
      errEl.classList.remove('hidden');
      pwdInput.focus();
      return;
    }

    submitBtn.disabled = true;
    try {
      const res = await api('/api/backup/export', {
        method: 'POST',
        body: { mode: 'plain', password },
      });
      const dateStr = new Date().toISOString().slice(0, 10).replace(/-/g, '');
      const filename = `api-key-vault-plain-${dateStr}.json`;
      triggerJsonDownload(res.data, filename);
      $('plain-export-form').reset();
      closeModal('plain-export-modal');
      showToast(`已导出 ${filename}，请注意妥善保管`);
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
      pwdInput.select();
    } finally {
      submitBtn.disabled = false;
    }
  });

  $('import-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const file = $('import-file').files?.[0];
    if (!file) return showToast('请选择备份文件', 'err');
    const masterPassword = String($('import-master-password')?.value || '');
    if (!masterPassword) {
      $('import-master-password')?.focus();
      return showToast('请输入当前主密码以授权导入', 'err');
    }
    const mode = $('import-mode').value;
    if (mode === 'replace') {
      const confirmed = await confirmDialog({
        title: '覆盖当前全部记录',
        message: '「覆盖」模式将清空并替换保险库中现有的全部站点与 API Key，此操作不可撤销。确定要继续吗？',
        danger: true,
        confirmText: '确认覆盖导入',
        armedText: '再点一次确认覆盖',
      });
      if (!confirmed) return;
    }
    try {
      const data = JSON.parse(await file.text());
      const res = await api('/api/backup/import', {
        method: 'POST',
        body: {
          data,
          mode,
          password: masterPassword,
          backupPassword: $('import-password').value,
        },
      });
      state.entries = toMaskedEntries(res.entries || []);
      if (Array.isArray(res.groups)) state.groups = res.groups;
      else await loadEntries();
      renderAll();
      closeModal('backup-modal');
      $('import-form').reset();
      refreshSelect($('import-mode'));
      showToast(`导入成功：新增 ${res.summary.imported} 条，共 ${res.summary.total} 条`);
    } catch (err) {
      showToast(`导入失败：${err.message}`, 'err');
    }
  });

  // Command Palette 事件
  $('btn-open-palette').addEventListener('click', () => openPalette(''));
  $('palette-input').addEventListener('input', () => {
    paletteIdx = 0;
    renderPalette();
  });

  $('palette-input').addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (paletteItems.length) {
        paletteIdx = (paletteIdx + 1) % paletteItems.length;
        renderPalette();
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (paletteItems.length) {
        paletteIdx = (paletteIdx - 1 + paletteItems.length) % paletteItems.length;
        renderPalette();
      }
    } else if (e.key === 'Enter') {
      e.preventDefault();
      executePaletteItem(paletteIdx, { probe: e.ctrlKey || e.metaKey });
    }
  });

  $('palette-list').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-palette-idx]');
    if (!btn) return;
    executePaletteItem(Number(btn.dataset.paletteIdx), { probe: e.ctrlKey || e.metaKey });
  });
}
