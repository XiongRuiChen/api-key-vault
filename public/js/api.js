import {
  TOKEN_KEY,
  THEME_KEY,
  DENSITY_KEY,
  THEME_COLORS,
  state,
  $,
  ic,
  closeAllSelects,
  toMaskedEntries,
  clearAllRevealTimers,
  renderPasswordStrength,
  applyDensity,
  showToast,
  openModal,
  closeModal,
} from './state.js';

const hooks = {
  onRenderAll: null,
  onLanDropReset: null,
  getLanDropUrl: null,
};

export function configureApiHooks({ onRenderAll, onLanDropReset, getLanDropUrl } = {}) {
  if (typeof onRenderAll === 'function') hooks.onRenderAll = onRenderAll;
  if (typeof onLanDropReset === 'function') hooks.onLanDropReset = onLanDropReset;
  if (typeof getLanDropUrl === 'function') hooks.getLanDropUrl = getLanDropUrl;
}

// ---------------- 主题（支持 View Transitions 径向扩散） ----------------
export function commitTheme(target) {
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
    const rawLanUrl = (hooks.getLanDropUrl ? hooks.getLanDropUrl() : '') || lanFrame.getAttribute('src') || '';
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

export function applyTheme(theme, origin = null) {
  const target = THEME_COLORS[theme] ? theme : 'obsidian';
  const current = document.documentElement.getAttribute('data-theme');
  const prefersReduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const canTransition =
    origin && current !== target && typeof document.startViewTransition === 'function' && !prefersReduced;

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

// ---------------- API 封装 ----------------
const NO_LOCK_REDIRECT = new Set(['/api/status', '/api/unlock', '/api/setup', '/api/password']);

export async function api(path, options = {}) {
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

export async function fetchEntrySecret(id) {
  const res = await api(`/api/entries/${encodeURIComponent(id)}/secret`);
  return {
    id: res.id || id,
    apiKey: res.apiKey || '',
    keys: Array.isArray(res.keys) ? res.keys : [],
  };
}

export function resolvePlainKeyFromSecret(secret, keyId = '') {
  const keys = Array.isArray(secret?.keys) ? secret.keys : [];
  if (keyId && keyId !== 'default') {
    const matched = keys.find((k) => k.id === keyId);
    if (matched && matched.key) return matched.key;
  }
  return keys[0]?.key || secret?.apiKey || '';
}

// ---------------- 认证流转 ----------------
export function updateIdleHint() {
  const hint = $('idle-hint');
  hint.querySelector('span').textContent =
    state.idleMinutes > 0 ? `闲置 ${state.idleMinutes} 分钟自动上锁` : '已关闭闲置自动上锁';
  $('pwd-new-label').textContent = `新主密码（至少 ${state.minPasswordLength} 位）`;
}

export function showAuthScreen() {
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

export function showMain() {
  $('auth-screen').classList.add('hidden');
  $('main-screen').classList.remove('hidden');
}

function shakeAuthCard() {
  const form = $('auth-form');
  if (!form) return;
  form.classList.remove('auth-shake');
  void form.offsetWidth;
  form.classList.add('auth-shake');
  setTimeout(() => form.classList.remove('auth-shake'), 380);
}

export function handleLocked(message) {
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
  if (hooks.onLanDropReset) {
    hooks.onLanDropReset();
  }
  const lanFrame = $('lan-drop-iframe');
  if (lanFrame) lanFrame.src = 'about:blank';

  closeAllSelects();
  sessionStorage.removeItem(TOKEN_KEY);
  document.querySelectorAll('.modal-backdrop').forEach((m) => m.classList.add('hidden'));
  showAuthScreen();
  if (wasUnlocked && message) showToast(message, 'err');
}

export async function loadEntries() {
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
  if (hooks.onRenderAll) {
    hooks.onRenderAll({ animate: true });
  }
}

// 与服务端同步锁定状态（闲置超时由服务端判定）
export async function syncLockState() {
  if ($('main-screen').classList.contains('hidden') || !state.token) return;
  try {
    const status = await api('/api/status');
    if (!status.unlocked) handleLocked('闲置超时，保险库已自动上锁');
  } catch {
    // 服务不可达时不打断用户
  }
}

// 用户有交互时续期会话（节流 60 秒）
export function touchSession() {
  if ($('main-screen').classList.contains('hidden') || !state.token) return;
  const now = Date.now();
  if (now - state.lastTouchAt < 60 * 1000) return;
  state.lastTouchAt = now;
  api('/api/session/touch', { method: 'POST' }).catch(() => {});
}

export async function bootstrap() {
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

export function bindAuthEvents() {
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

  // 修改主密码
  $('password-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const newPassword = $('pwd-new').value;
    if (newPassword.length < state.minPasswordLength) {
      return showToast(`新主密码至少 ${state.minPasswordLength} 位`, 'err');
    }
    if (newPassword !== $('pwd-confirm').value) {
      return showToast('两次输入的新密码不一致', 'err');
    }
    try {
      const res = await api('/api/password', {
        method: 'POST',
        body: { currentPassword: $('pwd-current').value, newPassword },
      });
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

  // 会话续期与锁定同步
  ['pointerdown', 'keydown', 'wheel'].forEach((evt) =>
    document.addEventListener(evt, touchSession, { passive: true })
  );
  setInterval(syncLockState, 30 * 1000);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) syncLockState();
  });
}
