(() => {
  const TOKEN_KEY = 'api_key_vault_session_token';
  const THEME_KEY = 'api_key_vault_theme';
  const VIEW_KEY = 'api_key_vault_view';
  const DENSITY_KEY = 'api_key_vault_density';
  const THEME_COLORS = {
    obsidian: '#140e0c',
    porcelain: '#f5f1ea',
    gpt: '#141414',
    aurora: '#071318',
  };
  const ALL = '全部';
  const PINNED = '已置顶';
  const DEFAULT_GROUP = '默认';
  const NO_BACKDROP_CLOSE_MODALS = new Set(['entry-modal', 'password-modal', 'backup-modal', 'group-modal', 'merge-modal', 'plain-export-modal', 'confirm-modal']);
  const NO_ESC_CLOSE_MODALS = new Set(['entry-modal', 'password-modal', 'plain-export-modal']);

  const state = {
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

  const $ = (id) => document.getElementById(id);
  const ic = (name, cls = '') => `<svg class="ic ${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;

  // ---------------- 自定义磨砂下拉框 ----------------
  const selectWidgets = new WeakMap();
  let activeSelectEl = null;

  function closeAllSelects() {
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

  function refreshSelect(selectEl) {
    if (!selectEl) return;
    if (!selectWidgets.has(selectEl)) enhanceOneSelect(selectEl);
    const widget = selectWidgets.get(selectEl);
    if (widget) syncSelectOptions(selectEl, widget);
  }

  function enhanceSelects(root = document) {
    root.querySelectorAll('select').forEach((sel) => enhanceOneSelect(sel));
  }

  document.addEventListener('pointerdown', (e) => {
    if (!activeSelectEl) return;
    const widget = selectWidgets.get(activeSelectEl);
    if (!widget) return;
    if (widget.trigger.contains(e.target) || widget.menu.contains(e.target)) return;
    closeAllSelects();
  });

  window.addEventListener('resize', closeAllSelects);
  document.addEventListener('scroll', (e) => {
    if (!activeSelectEl) return;
    const widget = selectWidgets.get(activeSelectEl);
    if (widget && widget.menu.contains(e.target)) return;
    closeAllSelects();
  }, true);

  // ---------------- 工具函数 ----------------
  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  // 仅放行 http/https 链接，防止 javascript: 等协议注入
  function safeUrl(raw) {
    try {
      const u = new URL(String(raw || ''));
      return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : '';
    } catch {
      return '';
    }
  }

  function maskKey(key) {
    const s = String(key || '');
    if (!s) return '';
    if (s.length <= 10) return '••••••••';
    return `${s.slice(0, 4)}••••••••${s.slice(-4)}`;
  }

  function toMaskedEntry(entry) {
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

  function toMaskedEntries(list) {
    return Array.isArray(list) ? list.map(toMaskedEntry) : [];
  }

  function clearEntryRevealSecrets(entryId) {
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

  async function fetchEntrySecret(id) {
    const res = await api(`/api/entries/${encodeURIComponent(id)}/secret`);
    return {
      id: res.id || id,
      apiKey: res.apiKey || '',
      keys: Array.isArray(res.keys) ? res.keys : [],
    };
  }

  function resolvePlainKeyFromSecret(secret, keyId = '') {
    const keys = Array.isArray(secret?.keys) ? secret.keys : [];
    if (keyId && keyId !== 'default') {
      const matched = keys.find((k) => k.id === keyId);
      if (matched && matched.key) return matched.key;
    }
    return keys[0]?.key || secret?.apiKey || '';
  }

  function hueOf(text) {
    let h = 0;
    for (const ch of String(text)) h = (h * 31 + ch.codePointAt(0)) % 360;
    return h;
  }

  function initialOf(name) {
    const s = String(name || '?').trim();
    return s ? Array.from(s)[0].toUpperCase() : '?';
  }

  function providerLabel(type) {
    const map = {
      'new-api': 'New-API',
      openai: 'OpenAI',
      anthropic: 'Anthropic',
      gemini: 'Gemini',
      custom: '自定义',
    };
    return map[type] || type || 'OpenAI';
  }

  function protocolFromProvider(type) {
    if (type === 'anthropic') return 'anthropic';
    if (type === 'gemini') return 'gemini';
    return 'openai';
  }

  function expiryBadge(expiresAt) {
    if (!expiresAt) return '';
    const end = new Date(`${expiresAt}T23:59:59`);
    if (Number.isNaN(end.getTime())) return '';
    const days = Math.ceil((end - Date.now()) / 86400000);
    if (days < 0) return `<span class="badge badge-err">已过期</span>`;
    if (days <= 7) return `<span class="badge badge-warn">${days} 天后到期</span>`;
    return `<span class="badge">${esc(expiresAt)} 到期</span>`;
  }

  // ---------------- 主题（支持 View Transitions 径向扩散） ----------------
  function commitTheme(target) {
    document.documentElement.setAttribute('data-theme', target);
    localStorage.setItem(THEME_KEY, target);
    // 重建 theme-color 标签以触发 Edge/Chrome 标题栏实时重绘
    document.querySelectorAll('meta[name="theme-color"]').forEach((m) => m.remove());
    const meta = document.createElement('meta');
    meta.name = 'theme-color';
    meta.content = THEME_COLORS[target];
    document.head.appendChild(meta);
    document.querySelectorAll('.theme-swatch').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.themeVal === target);
    });
    // 通知桌面启动器同步原生标题栏主题色
    fetch('/api/ui/theme', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Vault-Client': '1' },
      body: JSON.stringify({ theme: target }),
    }).catch(() => {});
    // 同步局域网密传内嵌面板主题（严格限定目标 origin，禁止使用通配符 '*'）
    const lanFrame = $('lan-drop-iframe');
    if (lanFrame && lanFrame.contentWindow) {
      let targetOrigin = '';
      const rawLanUrl = (typeof lanDropState !== 'undefined' && lanDropState?.url) || lanFrame.getAttribute('src') || '';
      if (rawLanUrl && /^https?:\/\//i.test(rawLanUrl)) {
        try {
          targetOrigin = new URL(rawLanUrl).origin;
        } catch {}
      }
      if (targetOrigin) {
        lanFrame.contentWindow.postMessage({ type: 'akv-theme', theme: target }, targetOrigin);
      }
    }
  }

  function applyTheme(theme, origin = null) {
    const target = THEME_COLORS[theme] ? theme : 'obsidian';
    const current = document.documentElement.getAttribute('data-theme');
    const prefersReduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const canTransition = origin && current !== target && typeof document.startViewTransition === 'function' && !prefersReduced;

    if (!canTransition) {
      commitTheme(target);
      return;
    }

    const x = typeof origin.x === 'number' ? origin.x : window.innerWidth / 2;
    const y = typeof origin.y === 'number' ? origin.y : window.innerHeight / 2;
    const endRadius = Math.hypot(
      Math.max(x, window.innerWidth - x),
      Math.max(y, window.innerHeight - y)
    );
    document.documentElement.style.setProperty('--vt-x', `${x}px`);
    document.documentElement.style.setProperty('--vt-y', `${y}px`);
    document.documentElement.style.setProperty('--vt-r', `${Math.ceil(endRadius)}px`);

    try {
      const vt = document.startViewTransition(() => commitTheme(target));
      vt.finished.catch(() => {});
    } catch {
      commitTheme(target);
    }
  }

  // ---------------- 显示密度（舒适 / 紧凑） ----------------
  function applyDensity(density, announce = false) {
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
  function showToast(message, type = 'ok') {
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

  const CLIPBOARD_CLEAR_DELAY_MS = 30 * 1000;
  const REVEAL_AUTO_MASK_MS = 30 * 1000;
  let clipboardClearTimer = null;
  let lastCopiedSensitiveText = '';
  const revealTimers = new Map();

  function clearRevealTimer(revealKey) {
    const timerId = revealTimers.get(revealKey);
    if (timerId) {
      clearTimeout(timerId);
      revealTimers.delete(revealKey);
    }
  }

  function clearAllRevealTimers() {
    for (const timerId of revealTimers.values()) {
      clearTimeout(timerId);
    }
    revealTimers.clear();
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

  async function copyText(text, label = '内容', options = {}) {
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

  // ---------------- API ----------------
  const NO_LOCK_REDIRECT = new Set(['/api/status', '/api/unlock', '/api/setup', '/api/password']);

  async function api(path, options = {}) {
    // X-Vault-Client 用于服务端区分同源前端与跨站请求
    const headers = { 'X-Vault-Client': '1', ...(options.headers || {}) };
    if (state.token) headers['X-Vault-Token'] = state.token;
    let body = options.body;
    if (body !== undefined && typeof body !== 'string') {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(body);
    }

    const res = await fetch(path, { ...options, headers, body });
    const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
    if (res.status === 401 && !NO_LOCK_REDIRECT.has(path)) {
      handleLocked('会话已失效，请重新解锁');
      throw new Error(data.error || '会话已锁定');
    }
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || `请求失败 (${res.status})`);
    }
    return data;
  }

  // ---------------- 认证流转 ----------------
  async function bootstrap() {
    applyTheme(localStorage.getItem(THEME_KEY) || 'obsidian');
    applyDensity(localStorage.getItem(DENSITY_KEY) || 'comfortable');
    try {
      const status = await api('/api/status');
      state.initialized = status.initialized;
      state.idleMinutes = status.idleMinutes ?? 15;
      state.minPasswordLength = status.minPasswordLength ?? 8;
      updateIdleHint();
      if (status.unlocked) {
        showMain();
        await loadEntries();
      } else {
        showAuthScreen();
      }
    } catch (err) {
      $('auth-desc').textContent = `无法连接本地服务：${err.message}`;
    }
  }

  function updateIdleHint() {
    const hint = $('idle-hint');
    hint.querySelector('span').textContent =
      state.idleMinutes > 0 ? `闲置 ${state.idleMinutes} 分钟自动上锁` : '已关闭闲置自动上锁';
    $('pwd-new-label').textContent = `新主密码（至少 ${state.minPasswordLength} 位）`;
  }

  function evaluatePasswordStrength(pwd) {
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

  function renderPasswordStrength(containerId, pwd) {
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

  function showAuthScreen() {
    $('main-screen').classList.add('hidden');
    $('auth-screen').classList.remove('hidden');
    document.body.classList.remove('sidebar-open');
    $('auth-error').classList.add('hidden');
    $('auth-password').value = '';
    $('auth-password-confirm').value = '';

    if (state.initialized) {
      $('auth-title').textContent = '欢迎回来';
      $('auth-desc').textContent = '保险库已加密锁定，输入主密码解锁。';
      $('auth-confirm-wrap').classList.add('hidden');
      $('auth-pwd-strength').classList.add('hidden');
      $('auth-submit').textContent = '解锁保险库';
      $('auth-password').placeholder = '请输入主密码';
    } else {
      $('auth-title').textContent = '创建加密保险库';
      $('auth-desc').textContent = '首次使用请设置强主密码，建议使用 12 位以上随机口令或密码短语。主密码无法找回，请牢记。';
      $('auth-confirm-wrap').classList.remove('hidden');
      $('auth-pwd-strength').classList.remove('hidden');
      renderPasswordStrength('auth-pwd-strength', '');
      $('auth-submit').textContent = '创建并进入';
      $('auth-password').placeholder = `至少 ${state.minPasswordLength} 位，推荐 12 位以上`;
    }
    setTimeout(() => $('auth-password').focus(), 50);
  }

  function showMain() {
    $('auth-screen').classList.add('hidden');
    $('main-screen').classList.remove('hidden');
  }

  function handleLocked(message) {
    const wasUnlocked = !$('main-screen').classList.contains('hidden');
    state.token = '';
    state.entries = [];
    state.groups = [];
    state.expandedSiteIds.clear();
    state.expandedInitialized = false;
    state.inlineAddSiteIds.clear();
    clearAllRevealTimers();
    state.revealedIds.clear();
    state.revealedSecrets.clear();
    state.activeKeyByEntryId.clear();
    state.busyIds.clear();
    state.busyKeyIds.clear();

    // 清理所有可能残留密钥、环境变量或密码的 DOM 输入框与容器
    [
      'env-dotenv',
      'env-ps',
      'env-bash',
      'pwd-current',
      'pwd-new',
      'pwd-confirm',
      'plain-export-password',
      'lan-sync-password',
      'lan-push-password',
      'import-password',
      'import-master-password',
      'unlock-password',
      'auth-password',
      'auth-password-confirm',
    ].forEach((id) => {
      const el = $(id);
      if (el) el.value = '';
    });
    if ($('entry-keys-list')) $('entry-keys-list').innerHTML = '';
    if ($('lan-push-pw-box')) $('lan-push-pw-box').classList.add('hidden');
    if ($('lan-push-pw-err')) {
      $('lan-push-pw-err').textContent = '';
      $('lan-push-pw-err').classList.add('hidden');
    }

    // 停止局域网密传轮询并清零前端内存中的敏感状态与 iframe
    if (typeof stopLanDropPolling === 'function') stopLanDropPolling();
    if (typeof lanDropState !== 'undefined' && lanDropState) {
      lanDropState = {
        running: false,
        mhf: 'scrypt',
        mhfParams: null,
        tlsEnabled: false,
        certFingerprint: null,
        port: null,
        ip: null,
        bindIp: null,
        ips: [],
        pin: null,
        roomKeyHex: null,
        sessionSalt: null,
        url: null,
        urlWithPin: null,
        devices: [],
        pendingSync: null,
        pinAutoRotatedCount: 0,
        globalFailCount: 0,
        globalFailThreshold: 12,
      };
      lanDropIframeKey = '';
      lanDropLastQrUrl = '';
      lanDropLastIpKey = '';
      lanDropLastDevicesKey = '';
      lanSyncHistory = [];
      lanActiveRollbackId = '';
    }
    const lanFrame = $('lan-drop-iframe');
    if (lanFrame) lanFrame.src = 'about:blank';

    closeAllSelects();
    sessionStorage.removeItem(TOKEN_KEY);
    document.querySelectorAll('.modal-backdrop').forEach((m) => m.classList.add('hidden'));
    showAuthScreen();
    if (wasUnlocked && message) showToast(message, 'err');
  }

  async function loadEntries() {
    const res = await api('/api/entries?masked=1');
    state.entries = toMaskedEntries(res.entries || []);
    state.groups = Array.isArray(res.groups) ? res.groups : [];
    if (!state.expandedInitialized) {
      state.expandedSiteIds.clear();
      if (state.entries.length > 0 && state.entries.length <= 3) {
        state.entries.forEach((e) => state.expandedSiteIds.add(e.id));
      }
      state.expandedInitialized = true;
    }
    renderAll({ animate: true });
  }

  // 与服务端同步锁定状态（闲置超时由服务端判定）
  async function syncLockState() {
    if ($('main-screen').classList.contains('hidden') || !state.token) return;
    try {
      const status = await api('/api/status');
      if (!status.unlocked) handleLocked('闲置超时，保险库已自动上锁');
    } catch {
      // 服务不可达时不打断用户
    }
  }

  // 用户有交互时续期会话（节流 60 秒）
  function touchSession() {
    if ($('main-screen').classList.contains('hidden') || !state.token) return;
    const now = Date.now();
    if (now - state.lastTouchAt < 60 * 1000) return;
    state.lastTouchAt = now;
    api('/api/session/touch', { method: 'POST' }).catch(() => {});
  }

  // ---------------- 筛选与排序 ----------------
  function getFilteredEntries() {
    const kw = state.search.trim().toLowerCase();
    const list = state.entries.filter((item) => {
      if (state.group === PINNED && !item.pinned) return false;
      if (state.group !== ALL && state.group !== PINNED && (item.group || '默认') !== state.group) return false;
      if (state.tag && !(item.tags || []).includes(state.tag)) return false;
      if (state.alertFilter === 'expiring' && !isEntryExpiring(item)) return false;
      if (state.alertFilter === 'low-balance' && !isEntryLowBalance(item)) return false;
      if (state.alertFilter === 'failed' && !isEntryFailed(item)) return false;
      if (!kw) return true;
      const hay = [item.name, item.baseUrl, item.group, item.priceNote, item.notes, ...(item.tags || []), ...(item.models || [])]
        .join(' ')
        .toLowerCase();
      return hay.includes(kw);
    });

    const sorted = [...list];
    if (state.sort === 'latency') {
      const lat = (e) => (e.lastTest?.ok ? e.lastTest.latencyMs ?? 1e9 : 1e9);
      sorted.sort((a, b) => lat(a) - lat(b));
    } else if (state.sort === 'balance') {
      const bal = (e) => (e.lastBalance?.ok ? (e.lastBalance.unlimited ? 1e9 : e.lastBalance.remainingUsd ?? -1) : -1);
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

  function populateGroupSelect(selectedValue = '') {
    const sel = $('entry-group');
    if (!sel) return;
    const options = getGroupSelectOptions(selectedValue);
    sel.innerHTML = options.map((g) => `<option value="${esc(g)}">${esc(g)}</option>`).join('');
    const target = selectedValue && options.includes(selectedValue) ? selectedValue : options[0] || DEFAULT_GROUP;
    sel.value = target;
    refreshSelect(sel);
  }

  function renderSidebar() {
    const groupCounts = new Map();
    const tagCounts = new Map();
    for (const e of state.entries) {
      const g = e.group || DEFAULT_GROUP;
      groupCounts.set(g, (groupCounts.get(g) || 0) + 1);
      for (const t of e.tags || []) tagCounts.set(t, (tagCounts.get(t) || 0) + 1);
    }

    $('nav-main').innerHTML =
      navItem({ label: '全部中转站', count: state.entries.length, icon: 'layers', active: state.group === ALL, attrs: `data-group="${ALL}"` }) +
      navItem({ label: '已置顶', count: state.entries.filter((e) => e.pinned).length, icon: 'star', active: state.group === PINNED, attrs: `data-group="${PINNED}"` });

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
        navItem({ label: '全部中转站', count: state.entries.length, icon: 'layers', active: true, attrs: `data-group="${ALL}"` }) +
        navItem({ label: '已置顶', count: state.entries.filter((e) => e.pinned).length, icon: 'star', active: false, attrs: `data-group="${PINNED}"` });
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
        .map(([t, c]) => `<button type="button" class="tag-pill ${state.tag === t ? 'active' : ''}" data-tag="${esc(t)}">#${esc(t)}<small>${c}</small></button>`)
        .join('');
    }
    $('tag-clear').classList.toggle('hidden', !state.tag);

    if (!$('entry-modal').classList.contains('hidden')) {
      populateGroupSelect($('entry-group').value);
    }
  }

  // ---------------- 预警横条（到期 / 低余额 $1·¥5 / 测速失败） ----------------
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

  function renderAlertStrip() {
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
      pills.push(`<button type="button" class="alert-pill tone-warn ${state.alertFilter === 'expiring' ? 'active' : ''}" data-alert-filter="expiring"><span class="dot"></span>${expiringCount} 个站点即将到期或已过期</button>`);
    }
    if (lowBalCount > 0) {
      pills.push(`<button type="button" class="alert-pill tone-warn ${state.alertFilter === 'low-balance' ? 'active' : ''}" data-alert-filter="low-balance"><span class="dot"></span>${lowBalCount} 个站点低余额（&lt; $1 / ¥5）</button>`);
    }
    if (failedCount > 0) {
      pills.push(`<button type="button" class="alert-pill tone-err ${state.alertFilter === 'failed' ? 'active' : ''}" data-alert-filter="failed"><span class="dot"></span>${failedCount} 个站点最近测速异常</button>`);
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
  function formatMoney(amount, currency = '$') {
    const cur = currency || '$';
    return `${cur}${Number(amount).toFixed(2)}`;
  }

  function renderStats() {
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
      ? Array.from(sumsByCur.entries()).map(([cur, val]) => formatMoney(val, cur)).join(' + ')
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

  // ---------------- 多 Key 辅助 ----------------
  function getEntryKeys(entry) {
    if (Array.isArray(entry?.keys) && entry.keys.length > 0) {
      return entry.keys.map((k, idx) => ({
        id: k.id || `k_${idx}`,
        label: k.label || (idx === 0 ? '主力' : `Key ${idx + 1}`),
        key: k.key || '',
        note: k.note || '',
        lastBalance: k.lastBalance || null,
      }));
    }
    return [{
      id: 'default',
      label: '默认',
      key: entry?.apiKey || '',
      note: '',
      lastBalance: entry?.lastBalance || null,
    }];
  }

  function getActiveKeyObj(entry) {
    const keys = getEntryKeys(entry);
    const activeId = state.activeKeyByEntryId.get(entry.id);
    return keys.find((k) => k.id === activeId) || keys[0];
  }

  // ---------------- 渲染：卡片 ----------------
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
    const b = (keys.length > 1 && activeKey?.lastBalance) ? activeKey.lastBalance : entry.lastBalance;
    if (!b) return `<span class="metric-chip"><span class="dot"></span>余额未查</span>`;
    if (!b.ok) return `<span class="metric-chip" title="${esc(b.error || '')}"><span class="dot dot-warn"></span>余额不可查</span>`;
    if (b.unlimited) return `<span class="metric-chip"><span class="dot dot-ok"></span>无限额度</span>`;
    const cur = b.currency || '$';
    const prefix = b.scope === 'wallet' ? '钱包 ' : '';
    const rem = typeof b.remainingUsd === 'number' ? formatMoney(b.remainingUsd, cur) : '未知';
    const tot = typeof b.totalUsd === 'number' ? ` / ${formatMoney(b.totalUsd, cur)}` : '';
    const usedTip = b.usedUsd != null ? `已用 ${formatMoney(b.usedUsd, cur)}` : (b.scope === 'wallet' ? '账号钱包余额' : 'Key 额度');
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
      const txt = bal.unlimited ? '无限' : (typeof bal.remainingUsd === 'number' ? formatMoney(bal.remainingUsd, cur) : '已查');
      return `<span class="key-bal-badge" title="${esc(bal.scope === 'wallet' ? '账号钱包余额' : '此 Key 剩余额度')}">${esc(txt)}</span>`;
    }
    return `<span class="key-bal-badge err" title="${esc(bal.error || '不可查')}">不可查</span>`;
  }

  function cardMetricsStrip(entry, activeKey = null) {
    const id = esc(entry.id);
    const t = entry.lastTest;
    const latText = !t ? '未测速' : (t.ok ? `${t.latencyMs}ms` : `失败 ${t.status || ''}`);
    const latCls = !t ? 'is-muted' : (t.ok ? (t.latencyMs <= 800 ? 'is-ok' : 'is-warn') : 'is-err');

    const keys = getEntryKeys(entry);
    const b = (keys.length > 1 && activeKey?.lastBalance) ? activeKey.lastBalance : entry.lastBalance;
    let balLabel = b?.scope === 'wallet' ? '钱包余额' : '余额额度';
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
          const mCls = pct <= 15 ? 'is-err' : (pct <= 35 ? 'is-warn' : '');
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
      const displayKey = revealed ? state.revealedSecrets.get(revealKey) : (entry.secretMasked ? k.key : maskKey(k.key));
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
          const displayKey = revealed ? state.revealedSecrets.get(revealKey) : (entry.secretMasked ? k.key : maskKey(k.key));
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

  function syncViewSwitcher() {
    document.querySelectorAll('#view-switcher .view-btn').forEach((btn) => {
      const active = btn.dataset.view === state.view;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
  }

  function setView(view) {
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
          const displayKey = revealed ? state.revealedSecrets.get(revealKey) : (entry.secretMasked ? k.key : maskKey(k.key));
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

      const metaLeftHtml = (tags.length || entry.notes)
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
  function patchEntry(id) {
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

  function renderCards({ animate = false } = {}) {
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

  function renderAll({ animate = false } = {}) {
    renderSidebar();
    renderStats();
    renderAlertStrip();
    renderCards({ animate });
  }

  // ---------------- 弹窗 ----------------
  function openModal(id) {
    closeAllSelects();
    $(id).classList.remove('hidden');
  }

  function closeModal(id) {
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
    if (id === 'lan-drop-modal') {
      stopLanDropPolling();
    }
  }

  let confirmResolver = null;
  let confirmArmed = false;

  function settleConfirm(result) {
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
  function confirmDialog({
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

  function shakeModal(backdropEl) {
    const modal = backdropEl?.querySelector('.modal');
    if (!modal) return;
    modal.classList.remove('modal-shake');
    void modal.offsetWidth;
    modal.classList.add('modal-shake');
    setTimeout(() => modal.classList.remove('modal-shake'), 320);
  }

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

  function switchEntryTab(tabName) {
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

  // ---------------- 自定义余额接口表单辅助 ----------------
  const BALANCE_PRESETS = {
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

  function populateBalanceConfigForm(cfg = null) {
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

  function readBalanceConfigForm() {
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

  function updateBalanceHostWarning() {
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
      const baseHost = baseUrl ? new URL(/^https?:\/\//i.test(baseUrl) ? baseUrl : `https://${baseUrl}`).hostname.toLowerCase() : '';
      const diffHost = Boolean(baseHost && bu.hostname.toLowerCase() !== baseHost);
      warnEl.classList.toggle('hidden', !diffHost);
    } catch {
      warnEl.classList.add('hidden');
    }
  }

  async function openEntryModal(entry = null, isClone = false) {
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

    const defaultGroup = state.group !== ALL && state.group !== PINNED ? state.group : (state.groups[0] || DEFAULT_GROUP);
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

  function openModelsModal(entry) {
    state.activeModelsEntryId = entry.id;
    $('models-modal-title').textContent = `${entry.name} · 可用模型`;
    $('models-filter').value = '';
    renderModelsList(entry, '');
    openModal('models-modal');
  }

  function renderModelsList(entry, keyword) {
    const models = entry.models || [];
    const kw = keyword.trim().toLowerCase();
    const filtered = kw ? models.filter((m) => m.toLowerCase().includes(kw)) : models;
    $('models-count').textContent = `共 ${models.length} 个模型，显示 ${filtered.length} 个 · 点模型名复制，点「探针」直接测试`;
    $('models-list').innerHTML = filtered.length
      ? filtered
          .map((m) => `<div class="model-item"><button type="button" class="model-name-btn" data-copy-model="${esc(m)}">${esc(m)}</button><button type="button" class="model-ping-mini" data-ping-model="${esc(m)}">探针</button></div>`)
          .join('')
      : `<div class="muted-line">暂无匹配模型，请先点击「测速」拉取列表。</div>`;
  }

  let pingModelsList = [];
  let pingComboIndex = -1;

  function closePingModelMenu() {
    const wrap = $('ping-model-combo');
    const menu = $('ping-model-menu');
    const input = $('ping-model');
    if (wrap) wrap.classList.remove('is-open');
    if (menu) menu.classList.add('hidden');
    if (input) input.setAttribute('aria-expanded', 'false');
    pingComboIndex = -1;
  }

  function renderPingModelMenu(filterText = '') {
    const menu = $('ping-model-menu');
    const input = $('ping-model');
    if (!menu || !input) return;
    const q = String(filterText || '').trim().toLowerCase();
    const curVal = input.value.trim();
    const filtered = q
      ? pingModelsList.filter((m) => m.toLowerCase().includes(q))
      : pingModelsList;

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

  function openPingModelMenu(showAll = false) {
    const wrap = $('ping-model-combo');
    const menu = $('ping-model-menu');
    const input = $('ping-model');
    if (!wrap || !menu || !input) return;
    renderPingModelMenu(showAll ? '' : input.value);
    wrap.classList.add('is-open');
    menu.classList.remove('hidden');
    input.setAttribute('aria-expanded', 'true');
  }

  function openPingModal(entry, presetModel = '', keyId = '') {
    const keys = getEntryKeys(entry);
    const activeKey = keyId ? (keys.find((k) => k.id === keyId) || getActiveKeyObj(entry)) : getActiveKeyObj(entry);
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

  function renderPingResult(r) {
    const out = $('ping-output');
    out.classList.remove('hidden');
    const badge = r.ok
      ? `<span class="badge badge-ok">HTTP ${esc(r.status)} · 正常</span>`
      : `<span class="badge badge-err">HTTP ${esc(r.status || 'ERR')} · 失败</span>`;
    const timing = [
      r.ttftMs != null ? `TTFT ${r.ttftMs}ms` : null,
      r.latencyMs != null ? `总耗时 ${r.latencyMs}ms` : null,
      r.model || null,
    ].filter(Boolean).join(' · ');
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
    const prefix = entry.providerType === 'anthropic' ? 'ANTHROPIC' : entry.providerType === 'gemini' ? 'GEMINI' : 'OPENAI';
    const urlKey = prefix === 'GEMINI' ? 'GEMINI_API_BASE_URL' : `${prefix}_BASE_URL`;
    const keyKey = `${prefix}_API_KEY`;
    $('env-dotenv').value = `${urlKey}=${entry.baseUrl}\n${keyKey}=${apiKeyVal}`;
    $('env-ps').value = `$env:${urlKey}="${entry.baseUrl}"\n$env:${keyKey}="${apiKeyVal}"`;
    $('env-bash').value = `export ${urlKey}="${entry.baseUrl}"\nexport ${keyKey}="${apiKeyVal}"`;
    openModal('env-modal');
  }

  // ---------------- 业务操作 ----------------
  function replaceLocalEntry(updated, { partial = false } = {}) {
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

  async function runTestEntry(id, quiet = false, keyId = '') {
    const entry = state.entries.find((e) => e.id === id);
    const resolvedKeyId = keyId || (entry ? getActiveKeyObj(entry).id : '');
    const busyKeyToken = resolvedKeyId ? `${id}:${resolvedKeyId}` : '';
    const body = resolvedKeyId && resolvedKeyId !== 'default' ? { keyId: resolvedKeyId } : {};
    state.busyIds.add(id);
    if (busyKeyToken) state.busyKeyIds.add(busyKeyToken);
    patchEntry(id);
    try {
      const res = await api(`/api/entries/${encodeURIComponent(id)}/test`, { method: 'POST', body });
      state.busyIds.delete(id);
      if (busyKeyToken) state.busyKeyIds.delete(busyKeyToken);
      replaceLocalEntry(res.entry, { partial: true });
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
      patchEntry(id);
    }
  }

  async function runBalanceEntry(id, keyId = '') {
    const entry = state.entries.find((e) => e.id === id);
    const resolvedKeyId = keyId || (entry ? getActiveKeyObj(entry).id : '');
    const busyKeyToken = resolvedKeyId ? `${id}:${resolvedKeyId}` : '';
    const body = resolvedKeyId && resolvedKeyId !== 'default' ? { keyId: resolvedKeyId } : {};
    state.busyIds.add(id);
    if (busyKeyToken) state.busyKeyIds.add(busyKeyToken);
    patchEntry(id);
    try {
      const res = await api(`/api/entries/${encodeURIComponent(id)}/balance`, { method: 'POST', body });
      state.busyIds.delete(id);
      if (busyKeyToken) state.busyKeyIds.delete(busyKeyToken);
      replaceLocalEntry(res.entry, { partial: true });
      const b = res.balance;
      if (b?.ok) {
        const cur = b.currency || '$';
        const prefix = b.scope === 'wallet' ? '钱包剩余' : '剩余';
        showToast(`${res.entry.name}：${b.unlimited ? '无限额度' : `${prefix} ${formatMoney(b.remainingUsd ?? 0, cur)}`}`);
      } else showToast(b?.error || '余额查询失败', 'err');
    } catch (err) {
      showToast(err.message, 'err');
    } finally {
      state.busyIds.delete(id);
      if (busyKeyToken) state.busyKeyIds.delete(busyKeyToken);
      patchEntry(id);
    }
  }

  function shakeAuthCard() {
    const form = $('auth-form');
    if (!form) return;
    form.classList.remove('auth-shake');
    void form.offsetWidth;
    form.classList.add('auth-shake');
    setTimeout(() => form.classList.remove('auth-shake'), 380);
  }

  // ---------------- 事件绑定 ----------------
  $('auth-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const password = $('auth-password').value;
    const errEl = $('auth-error');
    const submitBtn = $('auth-submit');
    errEl.classList.add('hidden');

    if (!password) {
      errEl.textContent = '请输入主密码后再解锁';
      errEl.classList.remove('hidden');
      shakeAuthCard();
      $('auth-password').focus();
      return;
    }

    if (!state.initialized) {
      if (password.length < state.minPasswordLength) {
        errEl.textContent = `主密码长度至少为 ${state.minPasswordLength} 位`;
        errEl.classList.remove('hidden');
        shakeAuthCard();
        $('auth-password').focus();
        return;
      }
      if (password !== $('auth-password-confirm').value) {
        errEl.textContent = '两次输入的密码不一致';
        errEl.classList.remove('hidden');
        shakeAuthCard();
        $('auth-password-confirm').focus();
        return;
      }
    }

    submitBtn.disabled = true;
    try {
      const endpoint = state.initialized ? '/api/unlock' : '/api/setup';
      const res = await api(endpoint, { method: 'POST', body: { password } });
      state.initialized = true;
      state.token = res.token;
      state.lastTouchAt = Date.now();
      sessionStorage.setItem(TOKEN_KEY, res.token);
      showMain();
      await loadEntries();
      showToast(endpoint === '/api/setup' ? '保险库已创建并加密' : '解锁成功');
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
      shakeAuthCard();
      $('auth-password').select();
    } finally {
      submitBtn.disabled = false;
    }
  });

  function bindThemeSwitcher(el) {
    el?.addEventListener('click', (e) => {
      const btn = e.target.closest('.theme-swatch');
      if (!btn) return;
      const rect = btn.getBoundingClientRect();
      const x = e.clientX || rect.left + rect.width / 2;
      const y = e.clientY || rect.top + rect.height / 2;
      applyTheme(btn.dataset.themeVal, { x, y });
    });
  }
  bindThemeSwitcher($('theme-switcher'));
  bindThemeSwitcher($('auth-theme-switcher'));

  $('btn-auth-eye')?.addEventListener('click', () => {
    const input = $('auth-password');
    const btn = $('btn-auth-eye');
    if (!input || !btn) return;
    const showing = input.type === 'text';
    input.type = showing ? 'password' : 'text';
    btn.innerHTML = ic(showing ? 'eye' : 'eye-off');
    input.focus();
  });

  $('btn-density')?.addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-density');
    applyDensity(cur === 'compact' ? 'comfortable' : 'compact', true);
  });

  $('btn-add').addEventListener('click', () => openEntryModal(null));
  $('empty-add').addEventListener('click', () => openEntryModal(null));
  $('btn-backup').addEventListener('click', () => openModal('backup-modal'));
  $('btn-password').addEventListener('click', () => {
    $('password-form').reset();
    renderPasswordStrength('pwd-new-strength', '');
    openModal('password-modal');
  });

  $('auth-password').addEventListener('input', (e) => {
    $('auth-error')?.classList.add('hidden');
    if (!state.initialized) {
      renderPasswordStrength('auth-pwd-strength', e.target.value);
    }
  });

  $('pwd-new').addEventListener('input', (e) => {
    renderPasswordStrength('pwd-new-strength', e.target.value);
  });

  $('btn-lock').addEventListener('click', async () => {
    try {
      await api('/api/lock', { method: 'POST' });
    } catch {
      // 网络异常时也在前端锁定
    }
    handleLocked();
    showToast('保险库已上锁');
  });

  // ---------------- 并发批量队列（全部测速 / 全部查余额） ----------------
  let activeBatch = null;

  async function runBatchQueue(label, list, workerFn, { concurrency = 3 } = {}) {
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

    renderAlertStrip();
    if (controller.cancelled) {
      showToast(`已取消${label}：完成 ${done} / ${total}（正常 ${okCount}）`);
    } else {
      showToast(`${label}完成：${okCount} / ${total} 个正常`, failCount === 0 ? 'ok' : 'err');
    }
  }

  $('btn-batch-cancel').addEventListener('click', () => {
    if (activeBatch) activeBatch.cancelled = true;
  });

  $('btn-test-all').addEventListener('click', () => {
    const list = getFilteredEntries();
    runBatchQueue('测速', list, (item) => {
      const activeKey = getActiveKeyObj(item);
      return runTestEntry(item.id, true, activeKey.id);
    }, { concurrency: 3 });
  });

  function runBatchBalance() {
    const list = getFilteredEntries();
    runBatchQueue('查余额', list, async (item) => {
      const activeKey = getActiveKeyObj(item);
      const body = activeKey.id && activeKey.id !== 'default' ? { keyId: activeKey.id } : {};
      state.busyIds.add(item.id);
      patchEntry(item.id);
      try {
        const res = await api(`/api/entries/${encodeURIComponent(item.id)}/balance`, { method: 'POST', body });
        state.busyIds.delete(item.id);
        replaceLocalEntry(res.entry, { partial: true });
        return Boolean(res.balance?.ok);
      } catch {
        return false;
      } finally {
        state.busyIds.delete(item.id);
        patchEntry(item.id);
      }
    }, { concurrency: 3 });
  }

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
        .map((item) => `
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
          </div>`)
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
        state.groups = Array.isArray(res.groups) ? res.groups : state.groups.map((g) => (g === oldName ? name : g));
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
      const targetKey = keyId ? (keys.find((k) => k.id === keyId) || getActiveKeyObj(entry)) : getActiveKeyObj(entry);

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
            const res = await api(`/api/entries/${encodeURIComponent(id)}`, { method: 'PUT', body: { pinned: !entry.pinned } });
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
      const meta = r.requestUrl ? `<div class="bal-preview-meta">${esc(r.requestUrl)}${r.status ? ` · HTTP ${r.status}` : ''}</div>` : '';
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
    if (entry && (entry.models || []).length) copyText(entry.models.join('\n'), '全部模型', { sensitive: false });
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

  function openProbeStudioWindow(entryId = '', keyId = '', model = '') {
    const qs = new URLSearchParams();
    if (entryId) qs.set('entry', entryId);
    if (keyId && keyId !== 'default') qs.set('key', keyId);
    if (model) qs.set('model', model);
    const url = `/probe.html${qs.toString() ? `?${qs.toString()}` : ''}`;
    window.open(url, '_blank', 'width=1280,height=820');
  }

  $('btn-ping-popout')?.addEventListener('click', () => {
    openProbeStudioWindow(
      $('ping-entry-id').value.trim(),
      $('ping-key-id').value.trim(),
      $('ping-model').value.trim(),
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
      replaceLocalEntry(res.entry);
      renderPingResult(res.result);
      showToast(res.result.ok ? '探针响应正常' : `探针异常：${res.result.hint || res.result.error}`, res.result.ok ? 'ok' : 'err');
    } catch (err) {
      showToast(err.message, 'err');
    } finally {
      btn.disabled = false;
      btn.innerHTML = `${ic('message')}发送探针`;
    }
  });

  // 备份导出（加密备份直接导出；明文备份必须二次输入主密码校验）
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

  // 修改主密码
  $('password-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const newPassword = $('pwd-new').value;
    if (newPassword.length < state.minPasswordLength) return showToast(`新主密码至少 ${state.minPasswordLength} 位`, 'err');
    if (newPassword !== $('pwd-confirm').value) return showToast('两次输入的新密码不一致', 'err');
    try {
      const res = await api('/api/password', { method: 'POST', body: { currentPassword: $('pwd-current').value, newPassword } });
      if (res && res.token) {
        state.token = res.token;
        sessionStorage.setItem(TOKEN_KEY, res.token);
      }
      $('password-form')?.reset();
      renderPasswordStrength('pwd-new-strength', '');
      closeModal('password-modal');
      showToast('主密码已修改，保险库已重新加密');
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  // 通用：关闭弹窗（区分表单类弹窗防误触与浏览类弹窗拖选保护）、复制按钮
  let backdropMouseDownTarget = null;
  document.addEventListener('mousedown', (e) => {
    backdropMouseDownTarget = e.target;
  });

  document.addEventListener('click', (e) => {
    const closeBtn = e.target.closest('[data-close-modal]');
    if (closeBtn) {
      backdropMouseDownTarget = null;
      return closeModal(closeBtn.dataset.closeModal);
    }
    if (e.target.classList.contains('modal-backdrop')) {
      const sameTarget = backdropMouseDownTarget === e.target;
      backdropMouseDownTarget = null;
      if (!sameTarget) return;
      if (NO_BACKDROP_CLOSE_MODALS.has(e.target.id)) {
        return shakeModal(e.target);
      }
      return closeModal(e.target.id);
    }
    backdropMouseDownTarget = null;
    const copyBtn = e.target.closest('[data-copy-target]');
    if (copyBtn) {
      const target = $(copyBtn.dataset.copyTarget);
      if (target) copyText(target.value, '环境变量');
    }
  });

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
      { id: 'cmd-probe-studio', section: '快捷命令', icon: 'external', title: '打开独立探针窗口 (Probe Studio)', sub: '多轮流式对话 · HTML/SVG 实时画布 · 沙箱文件工具', hint: '新窗口', run: () => openProbeStudioWindow(state.entries[0]?.id || '', '', '') },
      { id: 'cmd-lan-drop', section: '快捷命令', icon: 'radio', title: '打开局域网密传 (LAN Drop)', sub: '手机/局域网电脑扫码端到端加密互传 API Key 与文件', hint: '安全', run: () => openLanDropModal() },
      { id: 'cmd-add', section: '快捷命令', icon: 'plus', title: '新增中转站', sub: '创建新的中转站与 API Key', hint: '命令', run: () => openEntryModal(null) },
      { id: 'cmd-test-all', section: '快捷命令', icon: 'zap', title: '全部测速（3 并发）', sub: '检测当前列表所有中转站延迟并拉取模型', hint: '命令', run: () => $('btn-test-all').click() },
      { id: 'cmd-bal-all', section: '快捷命令', icon: 'wallet', title: '全部查余额（3 并发）', sub: '刷新当前列表所有站点余额 / 账号钱包', hint: '命令', run: () => runBatchBalance() },
      { id: 'cmd-merge', section: '快捷命令', icon: 'layers', title: '按同站合并 Key', sub: '预览并无损归并相同 Base URL 的记录', hint: '命令', run: () => $('btn-merge-sites').click() },
      { id: 'cmd-export-enc', section: '快捷命令', icon: 'archive', title: '导出加密备份 (.enc.json)', sub: '下载本地加密备份文件', hint: '命令', run: () => downloadEncryptedBackup() },
      { id: 'cmd-density', section: '快捷操作', icon: 'density', title: document.documentElement.getAttribute('data-density') === 'compact' ? '切换为舒适密度' : '切换为紧凑密度', sub: '调整卡片、列表与统计栏间距，提升单屏信息量', hint: '界面', run: () => {
        const cur = document.documentElement.getAttribute('data-density');
        applyDensity(cur === 'compact' ? 'comfortable' : 'compact', true);
      } },
      { id: 'cmd-theme-obsidian', section: '切换主题', icon: 'sparkle', title: '主题：静奢暗金 (Atelier)', sub: '深意式浓缩黑 · 香槟古铜高定皮肤', hint: '主题', run: () => applyTheme('obsidian', { x: window.innerWidth / 2, y: 80 }) },
      { id: 'cmd-theme-porcelain', section: '切换主题', icon: 'sparkle', title: '主题：暖象牙 (Ivory)', sub: '暖象牙石材 · 深棕墨色画册皮肤', hint: '主题', run: () => applyTheme('porcelain', { x: window.innerWidth / 2, y: 80 }) },
      { id: 'cmd-theme-gpt', section: '切换主题', icon: 'sparkle', title: '主题：极简石墨 (Graphite)', sub: '克制中性深灰建筑皮肤', hint: '主题', run: () => applyTheme('gpt', { x: window.innerWidth / 2, y: 80 }) },
      { id: 'cmd-theme-aurora', section: '切换主题', icon: 'sparkle', title: '主题：静奢深青 (Abyss)', sub: '深青墨色微光皮肤', hint: '主题', run: () => applyTheme('aurora', { x: window.innerWidth / 2, y: 80 }) },
      { id: 'cmd-lock', section: '安全', icon: 'lock', title: '立即上锁保险库', sub: '清空内存密钥并返回解锁页', hint: '安全', run: () => $('btn-lock').click() },
    ];
  }

  function buildPaletteItems(rawQuery) {
    const q = String(rawQuery || '').trim();
    const isCmdMode = q.startsWith('>');
    const kw = isCmdMode ? q.slice(1).trim() : q;
    const results = [];

    if (isCmdMode) {
      const cmds = getPaletteCommands()
        .map((c) => ({ ...c, _score: fuzzyScore(kw, `${c.title} ${c.sub}`) }))
        .filter((c) => c._score > 0)
        .sort((a, b) => b._score - a._score);
      return cmds;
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

  function openPalette(initialText = '') {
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

  // Ctrl/Cmd+K 打开 Command Palette，Esc 关闭弹窗或下拉菜单
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && !$('main-screen').classList.contains('hidden')) {
      e.preventDefault();
      if (!$('palette-modal').classList.contains('hidden')) {
        closeModal('palette-modal');
      } else {
        openPalette('');
      }
      return;
    }
    if (e.key === 'Escape') {
      if (activeSelectEl) {
        e.preventDefault();
        closeAllSelects();
        return;
      }
      const open = Array.from(document.querySelectorAll('.modal-backdrop:not(.hidden)')).pop();
      if (open) {
        if (open.id === 'confirm-modal') return settleConfirm(false);
        if (NO_ESC_CLOSE_MODALS.has(open.id)) return;
        closeModal(open.id);
      } else {
        document.body.classList.remove('sidebar-open');
      }
    }
  });

  // ---------------- 局域网密传 (LAN Drop) 控制台 ----------------
  let lanDropState = {
    running: false,
    mhf: 'scrypt',
    mhfParams: null,
    tlsEnabled: false,
    certFingerprint: null,
    port: null,
    ip: null,
    bindIp: null,
    ips: [],
    pin: null,
    sessionSalt: null,
    url: null,
    urlWithPin: null,
    devices: [],
    pendingSync: null,
    pinAutoRotatedCount: 0,
    globalFailCount: 0,
    globalFailThreshold: 12,
  };
  let lanDropIframeKey = '';
  let lanDropLastQrUrl = '';
  let lanDropLastIpKey = '';
  let lanDropLastDevicesKey = '';
  let lanDropPollTimer = null;
  let lanSyncBusy = false;
  let lanRebindBusy = false;
  let lanTlsBusy = false;
  let lanDesiredTls = false;
  let lanForceEmbedTls = false;
  let lastKnownAutoRotateCount = null;
  let lanRollbackBusy = false;
  let lanSyncHistory = [];
  let lanActiveRollbackId = '';

  function formatLanTime(val) {
    if (!val) return '-';
    const d = typeof val === 'number' ? new Date(val) : new Date(String(val));
    if (Number.isNaN(d.getTime())) return '-';
    const pad = (n) => String(n).padStart(2, '0');
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  // 渲染已配对设备列表
  function renderLanDevices(devices, force = false) {
    const listEl = $('lan-devices-list');
    const countEl = $('lan-devices-count');
    const list = Array.isArray(devices) ? devices : [];
    const activeCount = list.filter((d) => !d.revoked).length;
    if (countEl) {
      countEl.textContent = list.length > activeCount ? `${activeCount}/${list.length}` : String(list.length);
    }
    if (!listEl) return;

    const nextKey = list
      .map((d) => `${d.sessionId}|${d.deviceName}|${d.ip}|${d.connectedAt}|${d.revoked ? 1 : 0}`)
      .join(';');
    if (!force && nextKey === lanDropLastDevicesKey && listEl.innerHTML) return;
    lanDropLastDevicesKey = nextKey;

    if (!list.length) {
      listEl.innerHTML = '<div class="lan-subcard-empty">暂无已配对设备</div>';
      return;
    }

    listEl.innerHTML = list
      .map((dev) => {
        const revoked = Boolean(dev.revoked);
        const name = dev.deviceName || '未命名设备';
        const statusCls = revoked ? 'is-revoked' : 'is-online';
        const statusText = revoked ? '已吊销' : '在线';
        const revokeBtn = revoked
          ? ''
          : `<button type="button" class="btn btn-xs btn-glass lan-device-revoke-btn" data-session-id="${esc(dev.sessionId)}">吊销</button>`;
        return `<div class="lan-device-item${revoked ? ' is-revoked' : ''}">
          <div class="lan-device-row">
            <span class="lan-device-name" title="${esc(name)}">${esc(name)}</span>
            <span class="lan-device-status ${statusCls}">${statusText}</span>
            ${revokeBtn}
          </div>
          <div class="lan-device-meta mono">
            <span>${esc(dev.ip || '-')}</span>
            <span>${esc(formatLanTime(dev.connectedAt))}</span>
          </div>
        </div>`;
      })
      .join('');
  }

  // 渲染同步历史与一键回滚列表
  function renderLanSyncHistory() {
    const listEl = $('lan-history-list');
    const countEl = $('lan-history-count');
    const list = Array.isArray(lanSyncHistory) ? lanSyncHistory : [];
    if (countEl) countEl.textContent = String(list.length);
    if (!listEl) return;

    if (!list.length) {
      listEl.innerHTML = '<div class="lan-subcard-empty">暂无同步快照（仅保留最近 5 次变更）</div>';
      return;
    }

    listEl.innerHTML = list
      .map((snap) => {
        const s = snap.summary || {};
        const added = Number(s.added ?? 0);
        const updated = Number(s.updated ?? 0);
        const deleted = Number(s.deleted ?? 0);
        const source = snap.source || 'LAN 同步';
        const isConfirming = lanActiveRollbackId === snap.id;
        const confirmBar = isConfirming
          ? `<div class="lan-rollback-bar">
              <input type="password" class="lan-sync-pw-input lan-rollback-pw-input" autocomplete="off" data-lpignore="true" data-form-type="other" placeholder="输入电脑端主密码确认回滚" />
              <div class="lan-sync-pw-err lan-rollback-pw-err hidden" role="alert"></div>
              <div class="lan-rollback-actions">
                <button type="button" class="btn btn-xs btn-danger lan-rollback-confirm-btn" data-snapshot-id="${esc(snap.id)}">确认回滚</button>
                <button type="button" class="btn btn-xs btn-glass lan-rollback-cancel-btn">取消</button>
              </div>
            </div>`
          : '';
        return `<div class="lan-history-item" data-snapshot-id="${esc(snap.id)}">
          <div class="lan-history-row">
            <span class="lan-history-source" title="${esc(source)}">${esc(source)}</span>
            <button type="button" class="btn btn-xs btn-glass lan-rollback-toggle-btn" data-snapshot-id="${esc(snap.id)}">${isConfirming ? '收起' : '回滚'}</button>
          </div>
          <div class="lan-history-meta mono">
            <span>${esc(formatLanTime(snap.createdAt))} · 原 ${Number(snap.entryCount ?? 0)} 站</span>
            <span class="lan-history-diff">
              <span class="lan-diff-add">+${added}</span>
              <span class="lan-diff-upd">~${updated}</span>
              <span class="lan-diff-del">-${deleted}</span>
            </span>
          </div>
          ${confirmBar}
        </div>`;
      })
      .join('');
  }

  async function refreshLanDevices() {
    if (!state.token || !lanDropState.running) return;
    try {
      const res = await api('/api/lan-drop/devices');
      lanDropState.devices = Array.isArray(res?.devices) ? res.devices : [];
      renderLanDevices(lanDropState.devices, true);
    } catch {
      // 忽略瞬断
    }
  }

  async function refreshLanSyncHistory() {
    if (!state.token) return;
    try {
      const res = await api('/api/lan-drop/sync/history');
      lanSyncHistory = Array.isArray(res?.history) ? res.history : [];
      if (lanActiveRollbackId && !lanSyncHistory.some((item) => item.id === lanActiveRollbackId)) {
        lanActiveRollbackId = '';
      }
      renderLanSyncHistory();
    } catch {
      // 忽略未解锁或网络瞬断
    }
  }

  // 判断局域网密传弹窗当前是否打开
  function isLanDropModalOpen() {
    const modal = $('lan-drop-modal');
    return Boolean(modal && !modal.classList.contains('hidden'));
  }

  // 启动状态轮询（每 3 秒检查待审批同步与在线状态）
  function startLanDropPolling() {
    if (lanDropPollTimer) return;
    lanDropPollTimer = setInterval(() => {
      if (!isLanDropModalOpen() || !lanDropState.running) {
        stopLanDropPolling();
        return;
      }
      refreshLanDropStatus();
    }, 3000);
  }

  // 停止状态轮询
  function stopLanDropPolling() {
    if (lanDropPollTimer) {
      clearInterval(lanDropPollTimer);
      lanDropPollTimer = null;
    }
  }

  // 渲染手机端双向同步审批卡片
  function renderLanSyncCard() {
    const card = $('lan-sync-card');
    const deviceEl = $('lan-sync-device');
    const pwInput = $('lan-sync-password');
    const pwErr = $('lan-sync-pw-err');
    if (!card) return;
    const pending = lanDropState.running ? lanDropState.pendingSync : null;
    const hasPending = Boolean(pending && (pending.id || pending.deviceName));
    card.classList.toggle('hidden', !hasPending);
    if (hasPending && deviceEl) {
      const countText = pending.summary && typeof pending.summary.entryCount === 'number'
        ? ` · 携带 ${pending.summary.entryCount} 站`
        : '';
      deviceEl.textContent = (pending.deviceName || '未知移动设备') + countText;
    } else {
      if (pwInput) pwInput.value = '';
      if (pwErr) {
        pwErr.textContent = '';
        pwErr.classList.add('hidden');
      }
    }
  }

  function renderLanDropQr() {
    const qrBox = $('lan-qr-box');
    const urlInput = $('lan-url-input');
    if (!qrBox || !urlInput) return;
    if (!lanDropState.running || !lanDropState.url) {
      lanDropLastQrUrl = '';
      qrBox.innerHTML = '';
      urlInput.value = '';
      return;
    }
    const withPin = Boolean($('lan-qr-with-pin')?.checked);
    const targetUrl = withPin && lanDropState.urlWithPin ? lanDropState.urlWithPin : lanDropState.url;
    urlInput.value = targetUrl;
    if (targetUrl === lanDropLastQrUrl && qrBox.innerHTML) return;
    lanDropLastQrUrl = targetUrl;
    if (window.QrLite && typeof window.QrLite.toSvg === 'function') {
      try {
        qrBox.innerHTML = window.QrLite.toSvg(targetUrl, { size: 164, margin: 2, dark: '#140e0c', light: '#ffffff' });
      } catch {
        qrBox.innerHTML = '<span style="font-size:11px;color:#666">二维码生成失败</span>';
      }
    }
  }

  function renderLanDropUi(data) {
    const prevSelectedIp = $('lan-ip-select')?.value || '';
    lanDropState = data || { running: false };
    const running = Boolean(lanDropState.running);
    const tlsActive = running && Boolean(lanDropState.tlsEnabled) && Boolean(lanDropState.certFingerprint);
    const mhfName = String(lanDropState.mhf || 'scrypt');
    const dot = $('lan-drop-dot');
    const badge = $('lan-status-badge');
    const protoBadge = $('lan-proto-badge');
    const tlsBadge = $('lan-tls-badge');
    const tlsToggle = $('lan-tls-toggle');
    const certCard = $('lan-cert-card');
    const certFpEl = $('lan-cert-fp');
    const failTelemetryEl = $('lan-fail-telemetry');
    const bindBadge = $('lan-bind-badge');
    const toggleBtn = $('btn-lan-toggle');
    const runCtrl = $('lan-running-controls');
    const idleBox = $('lan-idle-placeholder');
    const tlsEmbedNotice = $('lan-tls-embed-notice');
    const tlsEmbedFp = $('lan-tls-embed-fp');
    const iframe = $('lan-drop-iframe');
    const sel = $('lan-ip-select');

    dot?.classList.toggle('hidden', !running);
    if (badge) {
      const schemeTag = tlsActive ? 'HTTPS' : '端口';
      badge.textContent = running ? `运行中 · ${schemeTag} ${lanDropState.port}` : '未开启';
      badge.classList.toggle('is-live', running);
    }

    if (protoBadge) {
      protoBadge.textContent = `SPAKE2 · ${mhfName}`;
      const mp = lanDropState.mhfParams;
      const paramDesc = mhfName === 'scrypt' && mp
        ? `N=${mp.N ?? 16384}, r=${mp.r ?? 8}, p=${mp.p ?? 1}`
        : (mp && mp.iterations ? `iterations=${mp.iterations}` : '');
      protoBadge.title = `RFC 9382 SPAKE2 (P-256) · ${mhfName}${paramDesc ? ` (${paramDesc})` : ''} · 防重放`;
    }

    if (tlsBadge) {
      tlsBadge.classList.toggle('hidden', !tlsActive);
    }

    // 运行中与服务端实际 TLS 状态同步；停止时保留用户预选的开关状态
    if (running) {
      lanDesiredTls = Boolean(lanDropState.tlsEnabled);
    }
    if (tlsToggle && !lanTlsBusy) {
      tlsToggle.checked = Boolean(lanDesiredTls);
    }

    if (certCard && certFpEl) {
      certCard.classList.toggle('hidden', !tlsActive);
      certFpEl.textContent = tlsActive ? String(lanDropState.certFingerprint) : '-';
    }

    // 跨 IP 暴力猜解遥测与自动轮换检测
    const globalFailCount = Number(lanDropState.globalFailCount || 0);
    const globalFailThreshold = Number(lanDropState.globalFailThreshold || 12);
    const autoRotateCount = Number(lanDropState.pinAutoRotatedCount || 0);
    if (running) {
      if (lastKnownAutoRotateCount !== null && autoRotateCount > lastKnownAutoRotateCount) {
        showToast('检测到跨 IP 连续配对失败，已自动轮换配对 PIN 与会话盐', 'warn');
        lanDropLastQrUrl = '';
      }
      lastKnownAutoRotateCount = autoRotateCount;
    } else {
      lastKnownAutoRotateCount = null;
    }

    if (failTelemetryEl) {
      if (running && (globalFailCount > 0 || autoRotateCount > 0)) {
        const parts = [];
        if (globalFailCount > 0) {
          parts.push(`跨 IP 配对失败: ${globalFailCount}/${globalFailThreshold}`);
        }
        if (autoRotateCount > 0) {
          parts.push(`已自动轮换 PIN ${autoRotateCount} 次`);
        }
        failTelemetryEl.textContent = parts.join(' · ');
        failTelemetryEl.classList.toggle(
          'is-critical',
          globalFailCount >= Math.max(1, globalFailThreshold - 3) || (globalFailCount === 0 && autoRotateCount > 0)
        );
        failTelemetryEl.classList.remove('hidden');
      } else {
        failTelemetryEl.textContent = '';
        failTelemetryEl.classList.add('hidden');
      }
    }

    const activeBindIp = lanDropState.bindIp || lanDropState.ip || '';
    if (bindBadge) {
      if (running && activeBindIp) {
        bindBadge.textContent = `单网卡绑定: ${activeBindIp}`;
        bindBadge.classList.remove('hidden');
      } else {
        bindBadge.classList.add('hidden');
      }
    }

    if (toggleBtn) {
      toggleBtn.textContent = running ? '停止局域网密传并清零内存' : '开启局域网密传';
      toggleBtn.classList.toggle('btn-danger', running);
      toggleBtn.classList.toggle('btn-primary', !running);
    }
    runCtrl?.classList.toggle('hidden', !running);
    idleBox?.classList.toggle('hidden', running);
    const showTlsNotice = running && tlsActive && !lanForceEmbedTls;
    tlsEmbedNotice?.classList.toggle('hidden', !showTlsNotice);
    if (tlsEmbedFp && showTlsNotice) {
      tlsEmbedFp.textContent = `SHA-256: ${lanDropState.certFingerprint}`;
    }
    iframe?.classList.toggle('hidden', !running || showTlsNotice);

    // 无论运行与否均填充可用单网卡列表，支持启动前预选与运行中热重绑
    if (sel && Array.isArray(lanDropState.ips)) {
      const hasPrev = !running && prevSelectedIp && lanDropState.ips.some((i) => i.ip === prevSelectedIp);
      const selectedVal = hasPrev ? prevSelectedIp : (activeBindIp || lanDropState.ips[0]?.ip || '');
      const nextIpKey = `${selectedVal}|${lanDropState.ips.map((i) => `${i.ip}:${i.name}`).join(',')}`;
      if (nextIpKey !== lanDropLastIpKey) {
        lanDropLastIpKey = nextIpKey;
        if (lanDropState.ips.length) {
          sel.innerHTML = lanDropState.ips
            .map((item) => `<option value="${esc(item.ip)}"${item.ip === selectedVal ? ' selected' : ''}>${esc(item.ip)} (${esc(item.name)})</option>`)
            .join('');
          sel.disabled = false;
        } else {
          sel.innerHTML = '<option value="">未检测到局域网网卡</option>';
          sel.disabled = true;
        }
        refreshSelect(sel);
      }
    }

    if (running) {
      if ($('lan-pin-code')) $('lan-pin-code').textContent = lanDropState.pin || '------';
      if ($('lan-client-stat')) $('lan-client-stat').textContent = `在线设备: ${lanDropState.connectedClients ?? 0} · 暂存: ${lanDropState.messageCount ?? 0}`;
      renderLanDropQr();
      renderLanSyncCard();
      renderLanDevices(lanDropState.devices || []);

      const lanHost = activeBindIp || '127.0.0.1';
      const scheme = lanDropState.tlsEnabled ? 'https' : 'http';
      const fpHash = tlsActive ? `&fp=${encodeURIComponent(lanDropState.certFingerprint)}` : '';
      const nextIframeKey = `${scheme}:${lanHost}:${lanDropState.port}:${lanDropState.pin}:${lanDropState.certFingerprint || ''}`;
      if (iframe && !showTlsNotice && nextIframeKey !== lanDropIframeKey) {
        lanDropIframeKey = nextIframeKey;
        const theme = document.documentElement.getAttribute('data-theme') || 'obsidian';
        iframe.src = `${scheme}://${lanHost}:${lanDropState.port}/?embed=1&theme=${encodeURIComponent(theme)}#pin=${encodeURIComponent(lanDropState.pin || '')}${fpHash}`;
      } else if (iframe && showTlsNotice && lanDropIframeKey) {
        lanDropIframeKey = '';
        iframe.src = 'about:blank';
      }
      if (isLanDropModalOpen()) {
        startLanDropPolling();
      }
    } else {
      lanDropIframeKey = '';
      lanForceEmbedTls = false;
      lanDropLastQrUrl = '';
      lanDropLastDevicesKey = '';
      stopLanDropPolling();
      renderLanSyncCard();
      renderLanDevices([], true);
      tlsEmbedNotice?.classList.add('hidden');
      if (iframe) iframe.src = 'about:blank';
    }
  }

  async function refreshLanDropStatus() {
    if (!state.token) return;
    try {
      const res = await api('/api/lan-drop/status');
      renderLanDropUi(res);
    } catch {
      // 忽略未解锁或网络瞬断
    }
  }

  async function openLanDropModal() {
    document.body.classList.remove('sidebar-open');
    openModal('lan-drop-modal');
    await Promise.all([refreshLanDropStatus(), refreshLanSyncHistory()]);
  }

  // 批准手机端双向加密同步请求（需二次校验电脑端主密码）
  async function handleLanSyncApprove() {
    if (lanSyncBusy) return;
    const approveBtn = $('btn-lan-sync-approve');
    const rejectBtn = $('btn-lan-sync-reject');
    const pwInput = $('lan-sync-password');
    const pwErr = $('lan-sync-pw-err');
    const password = String(pwInput?.value || '');

    if (pwErr) {
      pwErr.textContent = '';
      pwErr.classList.add('hidden');
    }

    if (!password) {
      if (pwErr) {
        pwErr.textContent = '请先输入电脑端主密码以授权手机数据写入合并';
        pwErr.classList.remove('hidden');
      }
      pwInput?.focus();
      return;
    }

    const origText = approveBtn?.textContent || '验密并双向合并';
    lanSyncBusy = true;
    if (approveBtn) {
      approveBtn.disabled = true;
      approveBtn.textContent = '验密合并中...';
    }
    if (rejectBtn) rejectBtn.disabled = true;

    try {
      if (!window.LanCrypto || typeof window.LanCrypto.decryptWithRawKey !== 'function') {
        throw new Error('端到端加密模块未加载，请刷新页面重试');
      }
      if (!lanDropState.roomKeyHex && (!lanDropState.pin || !lanDropState.sessionSalt)) {
        throw new Error('当前密传会话缺少加密密钥，请重新开启');
      }

      // 1. 拉取待审批密文信封
      const pendingRes = await api('/api/lan-drop/sync/pending');
      const pending = pendingRes?.pendingSync || (pendingRes?.envelope ? pendingRes : (pendingRes?.sync || pendingRes?.pending || null));
      if (!pending || !pending.id || !pending.envelope) {
        throw new Error('同步请求已过期或不存在');
      }

      // 2. 在浏览器本地优先使用 v2 256-bit roomKey 解密手机端密文（兼容 v1 信封回退）
      const isLegacyV1Envelope = Number(pending.envelope?.v) === 1;
      const remotePayload = isLegacyV1Envelope && typeof window.LanCrypto.decryptPayload === 'function'
        ? await window.LanCrypto.decryptPayload(pending.envelope, lanDropState.pin, lanDropState.sessionSalt)
        : window.LanCrypto.decryptWithRawKey(lanDropState.roomKeyHex, pending.envelope);
      const remoteEntries = Array.isArray(remotePayload?.entries) ? remotePayload.entries : [];
      const remoteGroups = Array.isArray(remotePayload?.groups) ? remotePayload.groups : [];
      const remoteDeletedIds = remotePayload?.deletedIds && typeof remotePayload.deletedIds === 'object'
        ? remotePayload.deletedIds
        : {};

      // 3. 提交桌面后端校验电脑端主密码并执行双向无损合并持久化
      const applyRes = await api('/api/lan-drop/sync/apply', {
        method: 'POST',
        body: {
          entries: remoteEntries,
          groups: remoteGroups,
          deletedIds: remoteDeletedIds,
          password,
        },
      });

      // 4. 在浏览器本地使用 v2 roomKey 加密合并后的完整快照，回传给手机端
      const snapSource = applyRes?.snapshot || {};
      const mergedSnapshot = {
        entries: Array.isArray(snapSource.entries) ? snapSource.entries : (Array.isArray(applyRes?.entries) ? applyRes.entries : []),
        groups: Array.isArray(snapSource.groups) ? snapSource.groups : (Array.isArray(applyRes?.groups) ? applyRes.groups : state.groups),
        syncedAt: Date.now(),
      };
      const mergedEnvelope = isLegacyV1Envelope && typeof window.LanCrypto.encryptPayload === 'function'
        ? await window.LanCrypto.encryptPayload(mergedSnapshot, lanDropState.pin, lanDropState.sessionSalt)
        : window.LanCrypto.encryptWithRawKey(lanDropState.roomKeyHex, mergedSnapshot);

      // 5. 发布加密后的合并结果供手机端拉取
      await api('/api/lan-drop/sync/publish', {
        method: 'POST',
        body: { id: pending.id, envelope: mergedEnvelope },
      });

      // 6. 刷新桌面端保险库列表、同步历史并隐藏同步卡片
      if (Array.isArray(applyRes?.entriesList)) state.entries = toMaskedEntries(applyRes.entriesList);
      if (Array.isArray(applyRes?.groups)) state.groups = applyRes.groups;
      renderAll();

      if (Array.isArray(applyRes?.history)) {
        lanSyncHistory = applyRes.history;
        renderLanSyncHistory();
      } else {
        refreshLanSyncHistory();
      }

      if (pwInput) pwInput.value = '';
      lanDropState.pendingSync = null;
      renderLanSyncCard();

      const stats = applyRes?.stats || applyRes || {};
      const addedSites = Number(stats.addedSites ?? stats.addedEntries ?? stats.added ?? 0);
      const updatedSites = Number(stats.updated ?? 0);
      const deletedSites = Number(stats.deleted ?? 0);
      const mergedKeys = Number(stats.mergedKeys ?? stats.addedKeys ?? stats.updatedKeys ?? 0);
      showToast(`双向加密同步完成（新增 ${addedSites} · 更新 ${updatedSites} · 删除 ${deletedSites} · 合并 ${mergedKeys} Key）`);
      refreshLanDropStatus();
    } catch (err) {
      const msg = err.message || '双向加密同步失败';
      if (/主密码|密码错误/.test(msg) && pwErr) {
        pwErr.textContent = msg;
        pwErr.classList.remove('hidden');
        pwInput?.focus();
        pwInput?.select();
      } else {
        showToast(msg, 'err');
      }
      refreshLanDropStatus();
    } finally {
      lanSyncBusy = false;
      if (approveBtn) {
        approveBtn.disabled = false;
        approveBtn.textContent = origText;
      }
      if (rejectBtn) rejectBtn.disabled = false;
    }
  }

  $('btn-lan-sync-approve')?.addEventListener('click', handleLanSyncApprove);
  $('lan-sync-password')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      handleLanSyncApprove();
    }
  });

  // 桌面端主动加密推送保险库快照至手机端（需二次验密）
  let lanPushBusy = false;

  function hideLanPushPasswordBox() {
    const box = $('lan-push-pw-box');
    const input = $('lan-push-password');
    const errEl = $('lan-push-pw-err');
    if (input) input.value = '';
    if (errEl) {
      errEl.textContent = '';
      errEl.classList.add('hidden');
    }
    if (box) box.classList.add('hidden');
  }

  async function executeLanSyncPush() {
    if (lanPushBusy) return;
    if (!lanDropState.running || !lanDropState.roomKeyHex) {
      return showToast('请先开启局域网密传服务', 'err');
    }
    if (!window.LanCrypto || typeof window.LanCrypto.encryptWithRawKey !== 'function') {
      return showToast('端到端加密模块未加载，请刷新页面重试', 'err');
    }
    const pwInput = $('lan-push-password');
    const pwErr = $('lan-push-pw-err');
    const confirmBtn = $('btn-lan-sync-push-confirm');
    const cancelBtn = $('btn-lan-sync-push-cancel');
    const password = String(pwInput?.value || '');
    if (pwErr) {
      pwErr.textContent = '';
      pwErr.classList.add('hidden');
    }
    if (!password) {
      if (pwErr) {
        pwErr.textContent = '请输入电脑端主密码以授权推送';
        pwErr.classList.remove('hidden');
      }
      pwInput?.focus();
      return;
    }

    lanPushBusy = true;
    if (confirmBtn) {
      confirmBtn.disabled = true;
      confirmBtn.textContent = '加密推送中...';
    }
    if (cancelBtn) cancelBtn.disabled = true;
    try {
      const entryCount = (state.entries || []).length;
      await api('/api/lan-drop/sync/push', {
        method: 'POST',
        body: { entryCount, password },
      });
      hideLanPushPasswordBox();
      showToast(`已加密推送 ${entryCount} 个站点，请在手机「同步密传」页点击接收合并`);
    } catch (err) {
      const msg = err.message || '推送同步快照失败';
      if (/主密码|密码错误/.test(msg) && pwErr) {
        pwErr.textContent = msg;
        pwErr.classList.remove('hidden');
        pwInput?.focus();
        pwInput?.select();
      } else {
        showToast(msg, 'err');
      }
    } finally {
      lanPushBusy = false;
      if (confirmBtn) {
        confirmBtn.disabled = false;
        confirmBtn.textContent = '验密并推送';
      }
      if (cancelBtn) cancelBtn.disabled = false;
    }
  }

  $('btn-lan-sync-push')?.addEventListener('click', () => {
    if (!lanDropState.running || !lanDropState.roomKeyHex) {
      return showToast('请先开启局域网密传服务', 'err');
    }
    const box = $('lan-push-pw-box');
    if (box) {
      box.classList.remove('hidden');
      $('lan-push-password')?.focus();
    }
  });

  $('btn-lan-sync-push-confirm')?.addEventListener('click', executeLanSyncPush);
  $('btn-lan-sync-push-cancel')?.addEventListener('click', hideLanPushPasswordBox);
  $('lan-push-password')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      executeLanSyncPush();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      hideLanPushPasswordBox();
    }
  });

  // 拒绝手机端同步请求
  $('btn-lan-sync-reject')?.addEventListener('click', async () => {
    if (lanSyncBusy) return;
    const approveBtn = $('btn-lan-sync-approve');
    const rejectBtn = $('btn-lan-sync-reject');
    lanSyncBusy = true;
    if (approveBtn) approveBtn.disabled = true;
    if (rejectBtn) rejectBtn.disabled = true;

    try {
      const id = lanDropState.pendingSync?.id;
      await api('/api/lan-drop/sync/reject', {
        method: 'POST',
        body: { id },
      });
      lanDropState.pendingSync = null;
      renderLanSyncCard();
      showToast('已拒绝手机端同步请求');
      refreshLanDropStatus();
    } catch (err) {
      showToast(err.message || '拒绝同步请求失败', 'err');
    } finally {
      lanSyncBusy = false;
      if (approveBtn) approveBtn.disabled = false;
      if (rejectBtn) rejectBtn.disabled = false;
    }
  });

  $('btn-lan-drop')?.addEventListener('click', () => openLanDropModal());

  $('btn-lan-toggle')?.addEventListener('click', async () => {
    const btn = $('btn-lan-toggle');
    btn.disabled = true;
    try {
      if (lanDropState.running) {
        const res = await api('/api/lan-drop/stop', { method: 'POST', body: {} });
        renderLanDropUi(res);
        showToast('已停止局域网密传并清零全部内存密文');
      } else {
        const selectedIp = String($('lan-ip-select')?.value || lanDropState.ip || '').trim();
        const startPayload = { tls: Boolean(lanDesiredTls) };
        if (selectedIp) startPayload.ip = selectedIp;
        const res = await api('/api/lan-drop/start', {
          method: 'POST',
          body: startPayload,
        });
        lastKnownAutoRotateCount = Number(res?.pinAutoRotatedCount || 0);
        renderLanDropUi(res);
        const tlsNote = res.tlsEnabled ? ' · HTTPS 自签 TLS' : '';
        showToast(`局域网密传已开启（单网卡 ${res.bindIp || res.ip || ''}${tlsNote} · 配对码 ${res.pin}）`);
      }
    } catch (err) {
      showToast(err.message || '操作失败', 'err');
    } finally {
      btn.disabled = false;
    }
  });

  $('lan-tls-toggle')?.addEventListener('change', async (e) => {
    const checkbox = e.target;
    const nextTls = Boolean(checkbox.checked);
    if (!lanDropState.running) {
      lanDesiredTls = nextTls;
      return;
    }
    if (lanTlsBusy) {
      checkbox.checked = Boolean(lanDropState.tlsEnabled);
      return;
    }
    lanTlsBusy = true;
    checkbox.disabled = true;
    try {
      const res = await api('/api/lan-drop/tls', {
        method: 'POST',
        body: { enabled: nextTls },
      });
      lanDesiredTls = Boolean(res.tlsEnabled);
      lanDropLastQrUrl = '';
      renderLanDropUi(res);
      showToast(res.tlsEnabled ? '已启用本地自签 HTTPS（TLS），请核对 SHA-256 证书指纹' : '已切换回局域网 HTTP 模式');
    } catch (err) {
      checkbox.checked = Boolean(lanDropState.tlsEnabled);
      lanDesiredTls = Boolean(lanDropState.tlsEnabled);
      showToast(err.message || '切换 HTTPS（TLS）模式失败', 'err');
    } finally {
      lanTlsBusy = false;
      checkbox.disabled = false;
    }
  });

  $('btn-lan-copy-fp')?.addEventListener('click', async () => {
    const fp = String(lanDropState.certFingerprint || '').trim();
    if (!fp) return;
    await copyText(fp, 'SHA-256 证书指纹', { sensitive: false });
  });

  $('btn-lan-open-https')?.addEventListener('click', () => {
    const targetUrl = lanDropState.urlWithPin || lanDropState.url;
    if (!targetUrl) return;
    window.open(targetUrl, '_blank', 'noopener,noreferrer');
  });

  $('btn-lan-force-embed')?.addEventListener('click', () => {
    lanForceEmbedTls = true;
    lanDropIframeKey = '';
    renderLanDropUi(lanDropState);
  });

  $('lan-ip-select')?.addEventListener('change', async (e) => {
    const sel = e.target;
    const newIp = String(sel.value || '').trim();
    if (!newIp) return;
    if (!lanDropState.running) {
      lanDropState.ip = newIp;
      return;
    }
    const prevIp = lanDropState.bindIp || lanDropState.ip || '';
    if (lanRebindBusy || newIp === prevIp) return;
    lanRebindBusy = true;
    sel.disabled = true;
    refreshSelect(sel);
    try {
      const res = await api('/api/lan-drop/rebind', {
        method: 'POST',
        body: { ip: newIp, tls: Boolean(lanDesiredTls) },
      });
      renderLanDropUi(res);
      showToast(`已重绑至单网卡 ${res.bindIp || newIp}`);
    } catch (err) {
      if (prevIp) {
        sel.value = prevIp;
        lanDropLastIpKey = '';
      }
      showToast(err.message || '切换网卡失败', 'err');
    } finally {
      lanRebindBusy = false;
      sel.disabled = false;
      refreshSelect(sel);
    }
  });

  $('btn-lan-devices-refresh')?.addEventListener('click', () => refreshLanDevices());

  $('lan-devices-list')?.addEventListener('click', async (e) => {
    const btn = e.target.closest('.lan-device-revoke-btn');
    if (!btn || btn.disabled) return;
    const sessionId = String(btn.dataset.sessionId || '').trim();
    if (!sessionId) return;
    btn.disabled = true;
    btn.textContent = '吊销中...';
    try {
      const res = await api('/api/lan-drop/devices/revoke', {
        method: 'POST',
        body: { sessionId },
      });
      if (Array.isArray(res?.devices)) {
        lanDropState.devices = res.devices;
        renderLanDevices(lanDropState.devices, true);
      }
      showToast('已吊销该设备会话并断开连接');
      refreshLanDropStatus();
    } catch (err) {
      btn.disabled = false;
      btn.textContent = '吊销';
      showToast(err.message || '吊销设备失败', 'err');
    }
  });

  $('btn-lan-history-refresh')?.addEventListener('click', () => refreshLanSyncHistory());

  async function handleLanRollbackConfirm(snapshotId, itemEl) {
    if (lanRollbackBusy || !snapshotId || !itemEl) return;
    const pwInput = itemEl.querySelector('.lan-rollback-pw-input');
    const pwErr = itemEl.querySelector('.lan-rollback-pw-err');
    const confirmBtn = itemEl.querySelector('.lan-rollback-confirm-btn');
    const cancelBtn = itemEl.querySelector('.lan-rollback-cancel-btn');
    const password = String(pwInput?.value || '');

    if (pwErr) {
      pwErr.textContent = '';
      pwErr.classList.add('hidden');
    }
    if (!password) {
      if (pwErr) {
        pwErr.textContent = '请输入电脑端主密码以确认回滚';
        pwErr.classList.remove('hidden');
      }
      pwInput?.focus();
      return;
    }

    lanRollbackBusy = true;
    if (confirmBtn) {
      confirmBtn.disabled = true;
      confirmBtn.textContent = '回滚中...';
    }
    if (cancelBtn) cancelBtn.disabled = true;

    try {
      const res = await api('/api/lan-drop/sync/rollback', {
        method: 'POST',
        body: { snapshotId, password },
      });
      if (Array.isArray(res?.entries)) state.entries = toMaskedEntries(res.entries);
      if (Array.isArray(res?.groups)) state.groups = res.groups;
      renderAll();

      lanActiveRollbackId = '';
      if (Array.isArray(res?.history)) {
        lanSyncHistory = res.history;
        renderLanSyncHistory();
      } else {
        await refreshLanSyncHistory();
      }
      showToast(`已回滚至同步前快照（当前 ${res?.entryCount ?? state.entries.length} 站）`);
    } catch (err) {
      const msg = err.message || '回滚同步快照失败';
      if (/主密码|密码错误/.test(msg) && pwErr) {
        pwErr.textContent = msg;
        pwErr.classList.remove('hidden');
        pwInput?.focus();
        pwInput?.select();
      } else {
        showToast(msg, 'err');
      }
    } finally {
      lanRollbackBusy = false;
      if (confirmBtn) {
        confirmBtn.disabled = false;
        confirmBtn.textContent = '确认回滚';
      }
      if (cancelBtn) cancelBtn.disabled = false;
    }
  }

  $('lan-history-list')?.addEventListener('click', (e) => {
    const toggleBtn = e.target.closest('.lan-rollback-toggle-btn');
    if (toggleBtn) {
      const snapId = String(toggleBtn.dataset.snapshotId || '');
      lanActiveRollbackId = lanActiveRollbackId === snapId ? '' : snapId;
      renderLanSyncHistory();
      if (lanActiveRollbackId) {
        const input = $('lan-history-list')?.querySelector('.lan-rollback-pw-input');
        input?.focus();
      }
      return;
    }

    const cancelBtn = e.target.closest('.lan-rollback-cancel-btn');
    if (cancelBtn) {
      lanActiveRollbackId = '';
      renderLanSyncHistory();
      return;
    }

    const confirmBtn = e.target.closest('.lan-rollback-confirm-btn');
    if (confirmBtn) {
      const snapId = String(confirmBtn.dataset.snapshotId || '');
      const itemEl = confirmBtn.closest('.lan-history-item');
      handleLanRollbackConfirm(snapId, itemEl);
    }
  });

  $('lan-history-list')?.addEventListener('keydown', (e) => {
    if (!e.target.classList?.contains('lan-rollback-pw-input')) return;
    if (e.key === 'Enter') {
      e.preventDefault();
      const itemEl = e.target.closest('.lan-history-item');
      const snapId = String(itemEl?.dataset.snapshotId || '');
      handleLanRollbackConfirm(snapId, itemEl);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      lanActiveRollbackId = '';
      renderLanSyncHistory();
    }
  });

  $('lan-qr-with-pin')?.addEventListener('change', () => renderLanDropQr());

  $('btn-lan-copy-url')?.addEventListener('click', async () => {
    const val = $('lan-url-input')?.value;
    if (!val) return;
    await copyText(val, '局域网链接', { sensitive: false });
  });

  $('btn-lan-rotate')?.addEventListener('click', async () => {
    try {
      const res = await api('/api/lan-drop/rotate-pin', { method: 'POST', body: {} });
      renderLanDropUi(res);
      showToast(`已生成新配对码：${res.pin}`);
    } catch (err) {
      showToast(err.message || '刷新配对码失败', 'err');
    }
  });

  $('btn-lan-clear')?.addEventListener('click', async () => {
    try {
      const res = await api('/api/lan-drop/clear', { method: 'POST', body: {} });
      renderLanDropUi(res);
      showToast('已清空所有暂存密文');
    } catch (err) {
      showToast(err.message || '清空失败', 'err');
    }
  });

  // 接收来自局域网密传 iframe 的「一键存入保险库」请求
  window.addEventListener('message', (event) => {
    const data = event?.data;
    if (!data || data.type !== 'akv-lan-import') return;
    const lanFrame = $('lan-drop-iframe');
    if (!lanFrame || !lanFrame.contentWindow || event.source !== lanFrame.contentWindow) return;
    const lanHost = lanDropState.bindIp || lanDropState.ip || '127.0.0.1';
    const allowedOrigins = new Set([
      `http://${lanHost}:${lanDropState.port}`,
      `https://${lanHost}:${lanDropState.port}`,
      `http://127.0.0.1:${lanDropState.port}`,
      `https://127.0.0.1:${lanDropState.port}`,
    ]);
    if (!lanDropState.running || !allowedOrigins.has(event.origin)) return;
    closeModal('lan-drop-modal');
    openEntryModal(null, false);
    const detectedUrl = String(data.detectedUrl || '').trim();
    const detectedKey = String(data.detectedKey || '').trim();
    const rawText = String(data.text || '').trim();
    if (detectedUrl) {
      $('entry-baseurl').value = detectedUrl;
      try {
        const host = new URL(detectedUrl).hostname.replace(/^api\./i, '');
        if (host && !$('entry-name').value) $('entry-name').value = host;
      } catch {}
    }
    const firstKeyInput = $('entry-keys-list')?.querySelector('.key-val-input');
    if (firstKeyInput) {
      firstKeyInput.value = detectedKey || (rawText.length <= 256 && !rawText.includes('\n') ? rawText : '');
    }
    if (rawText && (!detectedKey || rawText !== detectedKey)) {
      const notesEl = $('entry-notes');
      if (notesEl) notesEl.value = rawText;
    }
    if (detectedKey && !detectedUrl) {
      switchEntryTab('keys');
    }
    showToast('已从局域网密传预填字段，核对后点击保存即可加密入库');
  });

  // 会话续期与锁定同步
  ['pointerdown', 'keydown', 'wheel'].forEach((evt) => document.addEventListener(evt, touchSession, { passive: true }));
  setInterval(syncLockState, 30 * 1000);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) syncLockState();
  });

  syncViewSwitcher();
  enhanceSelects();
  bootstrap();
})();
