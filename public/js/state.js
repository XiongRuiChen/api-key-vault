export const TOKEN_KEY = 'api_key_vault_session_token';
export const THEME_KEY = 'api_key_vault_theme';
export const VIEW_KEY = 'api_key_vault_view';
export const DENSITY_KEY = 'api_key_vault_density';
export const THEME_COLORS = {
  obsidian: '#140e0c',
  porcelain: '#f5f1ea',
  gpt: '#141414',
  aurora: '#071318',
};
export const ALL = '全部';
export const PINNED = '已置顶';
export const DEFAULT_GROUP = '默认';
export const NO_BACKDROP_CLOSE_MODALS = new Set([
  'entry-modal',
  'password-modal',
  'backup-modal',
  'group-modal',
  'merge-modal',
  'plain-export-modal',
  'confirm-modal',
]);
export const NO_ESC_CLOSE_MODALS = new Set([
  'entry-modal',
  'password-modal',
  'plain-export-modal',
]);

export const CLIPBOARD_CLEAR_DELAY_MS = 30 * 1000;
export const REVEAL_AUTO_MASK_MS = 30 * 1000;

export const state = {
  initialized: false,
  token: sessionStorage.getItem(TOKEN_KEY) || '',
  entries: [],
  groups: [],
  search: '',
  group: ALL,
  tag: '',
  alertFilter: '',
  alertDismissed: false,
  sort: 'pinned-updated',
  view: localStorage.getItem(VIEW_KEY) === 'cards' ? 'cards' : 'grouped',
  expandedSiteIds: new Set(),
  expandedInitialized: false,
  inlineAddSiteIds: new Set(),
  revealedIds: new Set(),
  revealedSecrets: new Map(),
  activeKeyByEntryId: new Map(),
  busyIds: new Set(),
  busyKeyIds: new Set(),
  activeModelsEntryId: null,
  groupModalTargetSelect: false,
  idleMinutes: 15,
  minPasswordLength: 8,
  lastTouchAt: 0,
};

export const $ = (id) => document.getElementById(id);
export const ic = (name, cls = '') => `<svg class="ic ${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;

// ---------------- 自定义磨砂下拉框 ----------------
const selectWidgets = new WeakMap();
let activeSelectEl = null;

export function isSelectOpen() {
  return Boolean(activeSelectEl);
}

export function closeAllSelects() {
  if (!activeSelectEl) return;
  const widget = selectWidgets.get(activeSelectEl);
  if (widget) {
    widget.menu.classList.remove('open');
    widget.menu.classList.add('hidden');
    widget.trigger.classList.remove('open');
    widget.trigger.setAttribute('aria-expanded', 'false');
  }
  activeSelectEl = null;
}

function positionSelectMenu(trigger, menu) {
  const tRect = trigger.getBoundingClientRect();
  menu.classList.remove('hidden');
  menu.style.visibility = 'hidden';
  menu.style.top = '0px';
  menu.style.left = '0px';

  const minW = Math.max(tRect.width, 168);
  menu.style.minWidth = `${minW}px`;
  menu.style.maxWidth = `${Math.min(360, window.innerWidth - 16)}px`;

  const menuHeight = Math.min(menu.scrollHeight || 200, 264);
  const menuWidth = Math.max(minW, menu.offsetWidth);
  const spaceBelow = window.innerHeight - tRect.bottom - 10;
  const spaceAbove = tRect.top - 10;

  let placement = 'bottom';
  let top = tRect.bottom + 6;
  if (spaceBelow < menuHeight && spaceAbove > spaceBelow) {
    placement = 'top';
    top = Math.max(8, tRect.top - menuHeight - 6);
  } else {
    top = Math.min(top, Math.max(8, window.innerHeight - menuHeight - 8));
  }
  const left = Math.min(Math.max(8, tRect.left), Math.max(8, window.innerWidth - menuWidth - 8));

  menu.dataset.placement = placement;
  menu.style.top = `${top}px`;
  menu.style.left = `${left}px`;
  menu.style.visibility = '';
  requestAnimationFrame(() => {
    if (activeSelectEl) menu.classList.add('open');
  });
}

function syncSelectOptions(selectEl, widget) {
  const { trigger, menu, labelEl } = widget;
  const opts = Array.from(selectEl.options);
  const selected = opts.find((o) => o.value === selectEl.value) || opts[0];
  labelEl.textContent = selected ? selected.textContent : '';
  trigger.disabled = selectEl.disabled;

  menu.innerHTML = opts
    .map((opt) => {
      const isSel = opt.value === selectEl.value;
      return `<button type="button" class="glass-select-option ${isSel ? 'is-selected' : ''}" role="option" aria-selected="${isSel}" data-value="${esc(opt.value)}" ${opt.disabled ? 'disabled' : ''}>
          <span class="glass-select-option-text">${esc(opt.textContent)}</span>
          ${ic('check', 'glass-select-check')}
        </button>`;
    })
    .join('');
}

function openSelectMenu(selectEl) {
  const widget = selectWidgets.get(selectEl);
  if (!widget || selectEl.disabled) return;
  if (activeSelectEl === selectEl) {
    closeAllSelects();
    return;
  }
  closeAllSelects();
  syncSelectOptions(selectEl, widget);
  activeSelectEl = selectEl;
  widget.trigger.classList.add('open');
  widget.trigger.setAttribute('aria-expanded', 'true');
  positionSelectMenu(widget.trigger, widget.menu);
}

function enhanceOneSelect(selectEl) {
  if (!selectEl || selectWidgets.has(selectEl)) return;
  selectEl.classList.add('glass-select-native');
  selectEl.tabIndex = -1;

  const trigger = document.createElement('button');
  trigger.type = 'button';
  trigger.className = 'glass-select-trigger';
  trigger.setAttribute('aria-haspopup', 'listbox');
  trigger.setAttribute('aria-expanded', 'false');
  if (selectEl.id) trigger.dataset.forSelect = selectEl.id;

  const labelEl = document.createElement('span');
  labelEl.className = 'glass-select-label';
  trigger.appendChild(labelEl);
  trigger.insertAdjacentHTML('beforeend', ic('chevron-down', 'glass-select-chevron'));

  selectEl.insertAdjacentElement('afterend', trigger);

  const menu = document.createElement('div');
  menu.className = 'glass-select-menu hidden';
  menu.setAttribute('role', 'listbox');
  document.body.appendChild(menu);

  const widget = { trigger, menu, labelEl };
  selectWidgets.set(selectEl, widget);
  syncSelectOptions(selectEl, widget);

  trigger.addEventListener('click', (e) => {
    e.preventDefault();
    e.stopPropagation();
    openSelectMenu(selectEl);
  });

  trigger.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      openSelectMenu(selectEl);
    }
  });

  menu.addEventListener('click', (e) => {
    const optBtn = e.target.closest('.glass-select-option');
    if (!optBtn || optBtn.disabled) return;
    const val = optBtn.dataset.value;
    const changed = selectEl.value !== val;
    selectEl.value = val;
    syncSelectOptions(selectEl, widget);
    closeAllSelects();
    trigger.focus();
    if (changed) selectEl.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

export function refreshSelect(selectEl) {
  if (!selectEl) return;
  if (!selectWidgets.has(selectEl)) enhanceOneSelect(selectEl);
  const widget = selectWidgets.get(selectEl);
  if (widget) syncSelectOptions(selectEl, widget);
}

export function enhanceSelects(root = document) {
  root.querySelectorAll('select').forEach((sel) => enhanceOneSelect(sel));
}

export function initSelectEvents() {
  document.addEventListener('pointerdown', (e) => {
    if (!activeSelectEl) return;
    const widget = selectWidgets.get(activeSelectEl);
    if (!widget) return;
    if (widget.trigger.contains(e.target) || widget.menu.contains(e.target)) return;
    closeAllSelects();
  });

  window.addEventListener('resize', closeAllSelects);
  document.addEventListener(
    'scroll',
    (e) => {
      if (!activeSelectEl) return;
      const widget = selectWidgets.get(activeSelectEl);
      if (widget && widget.menu.contains(e.target)) return;
      closeAllSelects();
    },
    true
  );
}

// ---------------- 工具函数 ----------------
export function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// 仅放行 http/https 链接，防止 javascript: 等协议注入
export function safeUrl(raw) {
  try {
    const u = new URL(String(raw || ''));
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : '';
  } catch {
    return '';
  }
}

export function maskKey(key) {
  const s = String(key || '');
  if (!s) return '';
  if (s.length <= 10) return '••••••••';
  return `${s.slice(0, 4)}••••••••${s.slice(-4)}`;
}

export function toMaskedEntry(entry) {
  if (!entry || typeof entry !== 'object') return entry;
  if (entry.secretMasked) return entry;
  return {
    ...entry,
    apiKey: maskKey(entry.apiKey),
    keys: Array.isArray(entry.keys)
      ? entry.keys.map((k) => ({ ...k, key: maskKey(k?.key) }))
      : entry.keys,
    secretMasked: true,
  };
}

export function toMaskedEntries(list) {
  return Array.isArray(list) ? list.map(toMaskedEntry) : [];
}

export function hueOf(text) {
  let h = 0;
  for (const ch of String(text)) h = (h * 31 + ch.codePointAt(0)) % 360;
  return h;
}

export function initialOf(name) {
  const s = String(name || '?').trim();
  return s ? Array.from(s)[0].toUpperCase() : '?';
}

export function providerLabel(type) {
  const map = {
    'new-api': 'New-API',
    openai: 'OpenAI',
    anthropic: 'Anthropic',
    gemini: 'Gemini',
    custom: '自定义',
  };
  return map[type] || type || 'OpenAI';
}

export function protocolFromProvider(type) {
  if (type === 'anthropic') return 'anthropic';
  if (type === 'gemini') return 'gemini';
  return 'openai';
}

export function expiryBadge(expiresAt) {
  if (!expiresAt) return '';
  const end = new Date(`${expiresAt}T23:59:59`);
  if (Number.isNaN(end.getTime())) return '';
  const days = Math.ceil((end - Date.now()) / 86400000);
  if (days < 0) return `<span class="badge badge-err">已过期</span>`;
  if (days <= 7) return `<span class="badge badge-warn">${days} 天后到期</span>`;
  return `<span class="badge">${esc(expiresAt)} 到期</span>`;
}

export function formatMoney(amount, currency = '$') {
  const cur = currency || '$';
  return `${cur}${Number(amount).toFixed(2)}`;
}

// ---------------- 多 Key 辅助 ----------------
export function getEntryKeys(entry) {
  if (Array.isArray(entry?.keys) && entry.keys.length > 0) {
    return entry.keys.map((k, idx) => ({
      id: k.id || `k_${idx}`,
      label: k.label || (idx === 0 ? '主力' : `Key ${idx + 1}`),
      key: k.key || '',
      note: k.note || '',
      lastBalance: k.lastBalance || null,
    }));
  }
  return [
    {
      id: 'default',
      label: '默认',
      key: entry?.apiKey || '',
      note: '',
      lastBalance: entry?.lastBalance || null,
    },
  ];
}

export function getActiveKeyObj(entry) {
  const keys = getEntryKeys(entry);
  const activeId = state.activeKeyByEntryId.get(entry.id);
  return keys.find((k) => k.id === activeId) || keys[0];
}

// ---------------- 密码强度 ----------------
export function evaluatePasswordStrength(pwd) {
  const s = String(pwd || '');
  if (!s) {
    return { level: 0, cls: '', label: '', tip: '建议使用 12 位以上随机口令或密码短语' };
  }
  let score = 0;
  if (s.length >= 8) score += 1;
  if (s.length >= 12) score += 1;
  if (s.length >= 16) score += 1;
  const classes = [/[a-z]/.test(s), /[A-Z]/.test(s), /\d/.test(s), /[^A-Za-z0-9]/.test(s)].filter(Boolean).length;
  if (classes >= 2) score += 1;
  if (classes >= 3) score += 1;
  if (classes === 4 && s.length >= 12) score += 1;
  // 惩罚纯重复或常见弱序列
  if (/^(.)\1+$/.test(s) || /^(0123456789|12345678|password|qwerty|admin)/i.test(s)) {
    score = Math.min(score, 1);
  }

  if (s.length < state.minPasswordLength || score <= 1) {
    return { level: 1, cls: 'lv-weak', label: '较弱', tip: 'AES-256 的安全性依赖强主密码，建议 12 位以上并混合字符' };
  }
  if (score <= 3) {
    return { level: 2, cls: 'lv-fair', label: '一般', tip: '可增加长度至 12 位以上或加入大小写与符号进一步增强' };
  }
  if (score <= 4) {
    return { level: 3, cls: 'lv-good', label: '较强', tip: '强度不错，请妥善牢记（主密码无法找回）' };
  }
  return { level: 4, cls: 'lv-strong', label: '极强', tip: '高强度主密码，抗离线暴力破解能力优秀' };
}

export function renderPasswordStrength(containerId, pwd) {
  const el = $(containerId);
  if (!el) return;
  const info = evaluatePasswordStrength(pwd);
  const bars = [1, 2, 3, 4]
    .map((i) => `<span class="pwd-bar ${i <= info.level ? 'on' : ''}"></span>`)
    .join('');
  el.className = `pwd-strength ${info.cls}`.trim();
  el.innerHTML = `
      <div class="pwd-strength-top">
        <div class="pwd-bars">${bars}</div>
        ${info.label ? `<span class="pwd-strength-label">${info.label}</span>` : ''}
      </div>
      <div class="pwd-strength-tip">${esc(info.tip)}</div>`;
}

// ---------------- 显示密度（舒适 / 紧凑） ----------------
export function applyDensity(density, announce = false) {
  const target = density === 'compact' ? 'compact' : 'comfortable';
  document.documentElement.setAttribute('data-density', target);
  localStorage.setItem(DENSITY_KEY, target);
  const btn = $('btn-density');
  const label = $('btn-density-label');
  if (btn) {
    btn.classList.toggle('is-compact', target === 'compact');
    btn.setAttribute('aria-pressed', String(target === 'compact'));
    btn.title = target === 'compact' ? '当前：紧凑密度（点击切换舒适）' : '当前：舒适密度（点击切换紧凑）';
  }
  if (label) {
    label.textContent = target === 'compact' ? '紧凑' : '舒适';
  }
  if (announce) {
    showToast(target === 'compact' ? '已切换为紧凑密度' : '已切换为舒适密度');
  }
}

// ---------------- Toast ----------------
export function showToast(message, type = 'ok') {
  const box = $('toast-container');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  box.appendChild(el);
  setTimeout(() => {
    el.classList.add('leaving');
    setTimeout(() => el.remove(), 260);
  }, 3200);
}

// ---------------- 剪贴板自动清理 & 明文自动遮罩计时器 ----------------
let clipboardClearTimer = null;
let lastCopiedSensitiveText = '';
export const revealTimers = new Map();

export function clearRevealTimer(revealKey) {
  const timerId = revealTimers.get(revealKey);
  if (timerId) {
    clearTimeout(timerId);
    revealTimers.delete(revealKey);
  }
}

export function clearAllRevealTimers() {
  for (const timerId of revealTimers.values()) {
    clearTimeout(timerId);
  }
  revealTimers.clear();
}

export function clearEntryRevealSecrets(entryId) {
  const prefix = `${entryId}:`;
  for (const rk of Array.from(state.revealedIds)) {
    if (rk.startsWith(prefix)) {
      state.revealedIds.delete(rk);
      state.revealedSecrets.delete(rk);
      clearRevealTimer(rk);
    }
  }
  for (const rk of Array.from(state.revealedSecrets.keys())) {
    if (rk.startsWith(prefix)) {
      state.revealedSecrets.delete(rk);
    }
  }
}

async function clearClipboardIfMatching(expectedText) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.readText === 'function') {
      const current = await navigator.clipboard.readText();
      if (current !== expectedText) return;
    }
  } catch {
    // 无读取权限或失焦时尽力覆盖清空剪贴板
  }
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText('');
    }
  } catch {
    // 后台页面受浏览器剪贴板策略限制时静默忽略
  }
}

export async function copyText(text, label = '内容', options = {}) {
  const rawText = String(text ?? '');
  const sensitive = options && options.sensitive !== undefined ? Boolean(options.sensitive) : true;
  try {
    await navigator.clipboard.writeText(rawText);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = rawText;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
  if (sensitive && rawText) {
    if (clipboardClearTimer) clearTimeout(clipboardClearTimer);
    lastCopiedSensitiveText = rawText;
    clipboardClearTimer = setTimeout(() => {
      const expected = lastCopiedSensitiveText;
      lastCopiedSensitiveText = '';
      clipboardClearTimer = null;
      clearClipboardIfMatching(expected);
    }, CLIPBOARD_CLEAR_DELAY_MS);
    showToast(`已复制${label}（30 秒后自动清空剪贴板）`);
  } else {
    showToast(`已复制${label}`);
  }
}

// ---------------- 弹窗与通用确认框 ----------------
let onCloseModalHook = null;

export function setOnCloseModal(fn) {
  onCloseModalHook = typeof fn === 'function' ? fn : null;
}

export function openModal(id) {
  closeAllSelects();
  $(id).classList.remove('hidden');
}

export function closeModal(id) {
  closeAllSelects();
  $(id).classList.add('hidden');
  if (id === 'env-modal') {
    if ($('env-dotenv')) $('env-dotenv').value = '';
    if ($('env-ps')) $('env-ps').value = '';
    if ($('env-bash')) $('env-bash').value = '';
  }
  if (id === 'entry-modal') {
    if ($('entry-keys-list')) $('entry-keys-list').innerHTML = '';
  }
  if (onCloseModalHook) {
    onCloseModalHook(id);
  }
}

let confirmResolver = null;
let confirmArmed = false;

export function settleConfirm(result) {
  const fn = confirmResolver;
  confirmResolver = null;
  confirmArmed = false;
  $('confirm-modal-ok').classList.remove('is-armed');
  closeModal('confirm-modal');
  if (fn) fn(result);
}

/**
 * 磨砂玻璃确认框（替代原生 confirm；危险操作默认启用二次点击防误删）
 */
export function confirmDialog({
  title = '请确认',
  message = '',
  danger = true,
  confirmText = '确定',
  armedText = '再次点击以确认',
  doubleCheck = true,
} = {}) {
  if (confirmResolver) settleConfirm(false);
  $('confirm-modal-title').textContent = title;
  $('confirm-modal-msg').textContent = message;
  const okBtn = $('confirm-modal-ok');
  okBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';
  okBtn.textContent = confirmText;
  okBtn.dataset.armedText = armedText;
  okBtn.dataset.doubleCheck = danger && doubleCheck ? '1' : '0';
  confirmArmed = false;
  openModal('confirm-modal');
  setTimeout(() => $('confirm-modal-cancel').focus(), 40);
  return new Promise((resolve) => {
    confirmResolver = resolve;
  });
}

export function initConfirmModalEvents() {
  $('confirm-modal-cancel').addEventListener('click', () => settleConfirm(false));
  $('confirm-modal-x').addEventListener('click', () => settleConfirm(false));
  $('confirm-modal-ok').addEventListener('click', () => {
    const okBtn = $('confirm-modal-ok');
    if (okBtn.dataset.doubleCheck === '1' && !confirmArmed) {
      confirmArmed = true;
      okBtn.textContent = okBtn.dataset.armedText || '再次点击以确认';
      okBtn.classList.add('is-armed');
      return;
    }
    settleConfirm(true);
  });
}

export function shakeModal(backdropEl) {
  const modal = backdropEl?.querySelector('.modal');
  if (!modal) return;
  modal.classList.remove('modal-shake');
  void modal.offsetWidth;
  modal.classList.add('modal-shake');
  setTimeout(() => modal.classList.remove('modal-shake'), 320);
}
