/* =========================================================
   API Key Vault · 局域网加密快传前端逻辑（v2）
   依赖全局 window.LanCrypto（SPAKE2 P-256 + HMAC 防重放 + AES-256-GCM）
   ========================================================= */
(function () {
  'use strict';

  var THEME_COLORS = {
    obsidian: '#140e0c',
    porcelain: '#f5f1ea',
    gpt: '#141414',
    aurora: '#071318'
  };

  var STORAGE_THEME_KEY = 'api_key_vault_theme';
  var STORAGE_SENDER_KEY = 'akv_lan_sender';
  var DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024;

  /* 立即同步应用主题与嵌入模式（无内联脚本，兼容严格 CSP） */
  (function initThemeAndEmbed() {
    var params = new URLSearchParams(window.location.search);
    var queryTheme = params.get('theme');
    var storedTheme = '';
    try {
      storedTheme = localStorage.getItem(STORAGE_THEME_KEY) || '';
    } catch (_) {}
    var activeTheme = THEME_COLORS[queryTheme] ? queryTheme : (THEME_COLORS[storedTheme] ? storedTheme : 'obsidian');
    document.documentElement.setAttribute('data-theme', activeTheme);
    var metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) metaTheme.setAttribute('content', THEME_COLORS[activeTheme]);
    if (params.get('embed') === '1') {
      document.documentElement.setAttribute('data-embed', '1');
    }
  })();

  var KEY_REGEX = /(?:sk-[a-zA-Z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|ak-[a-zA-Z0-9_-]{12,}|ghp_[a-zA-Z0-9]{20,})/;
  var URL_REGEX = /https?:\/\/[^\s"'<>]+/i;
  var SAFE_IMAGE_TYPES = {
    'image/png': true,
    'image/jpeg': true,
    'image/jpg': true,
    'image/gif': true,
    'image/webp': true,
    'image/bmp': true,
    'image/avif': true
  };

  var isEmbedded = window.parent !== window;

  /* 立即从 URL Hash 提取扫码带来的 PIN 与可选证书指纹 fp，并擦除历史记录 */
  var initialHashParams = extractAndStripHashParams();
  var autoPinFromHash = initialHashParams.pin;
  var hashFpFromUrl = initialHashParams.fp;

  /* 运行时内存态（会话密钥与 256-bit 房间密钥绝不写入持久化存储） */
  var state = {
    sessionSalt: '',
    mhf: 'scrypt',
    mhfParams: null,
    tlsEnabled: false,
    certFingerprint: '',
    hostDeviceName: '',
    maxFileBytes: DEFAULT_MAX_FILE_BYTES,
    defaultTtlSeconds: 600,
    sessionId: '',
    authKeyHex: '',
    roomKeyBytes: null,
    sender: loadInitialSender(),
    authenticated: false,
    isShutdown: false,
    eventSource: null,
    sseReconnectTimer: null,
    countdownTimer: null,
    pendingAttachment: null,
    /* 服务端未解密密文列表：id -> messageMeta */
    serverMessages: new Map(),
    /* 本地已解密缓存：id -> decryptedEntry */
    decryptedCache: new Map(),
    /* 已创建的 Blob URL 集合，便于清屏或退出时回收内存 */
    objectUrls: new Set(),
    /* 正在解密中的消息 ID 集合 */
    decryptingIds: new Set()
  };

  /* DOM 引用缓存 */
  var dom = {
    securityNotice: document.getElementById('security-notice'),
    securityMhfText: document.getElementById('security-mhf-text'),
    securityTlsBadge: document.getElementById('security-tls-badge'),
    securityBoundaryNote: document.getElementById('security-boundary-note'),
    securityFpBox: document.getElementById('security-fp-box'),
    securityFpStatus: document.getElementById('security-fp-status'),
    securityFpValue: document.getElementById('security-fp-value'),

    unlockView: document.getElementById('unlock-view'),
    workspaceView: document.getElementById('workspace-view'),
    infoBanner: document.getElementById('info-banner'),
    infoBannerText: document.getElementById('info-banner-text'),
    btnRetryInfo: document.getElementById('btn-retry-info'),
    unlockForm: document.getElementById('unlock-form'),
    pinInput: document.getElementById('pin-input'),
    senderInput: document.getElementById('sender-input'),
    unlockError: document.getElementById('unlock-error'),
    btnUnlock: document.getElementById('btn-unlock'),
    btnUnlockLabel: document.getElementById('btn-unlock-label'),
    btnDisconnect: document.getElementById('btn-disconnect'),
    btnLockInline: document.getElementById('btn-lock-inline'),
    themeDots: document.getElementById('theme-dots'),

    connDot: document.getElementById('conn-dot'),
    connLabel: document.getElementById('conn-label'),
    workspaceSender: document.getElementById('workspace-sender'),
    shutdownBanner: document.getElementById('shutdown-banner'),
    pinRotatedBanner: document.getElementById('pin-rotated-banner'),
    pinRotatedBannerText: document.getElementById('pin-rotated-banner-text'),
    btnRepairRotated: document.getElementById('btn-repair-rotated'),

    maxSizeBadge: document.getElementById('max-size-badge'),
    composerForm: document.getElementById('composer-form'),
    dropZone: document.getElementById('drop-zone'),
    msgInput: document.getElementById('msg-input'),
    fileInput: document.getElementById('file-input'),
    btnPickFile: document.getElementById('btn-pick-file'),
    attachmentPreview: document.getElementById('attachment-preview'),
    attachmentThumbWrap: document.getElementById('attachment-thumb-wrap'),
    attachmentThumb: document.getElementById('attachment-thumb'),
    attachmentName: document.getElementById('attachment-name'),
    attachmentSize: document.getElementById('attachment-size'),
    btnRemoveAttachment: document.getElementById('btn-remove-attachment'),
    burnCheck: document.getElementById('burn-check'),
    ttlSelect: document.getElementById('ttl-select'),
    btnSend: document.getElementById('btn-send'),

    inboxCount: document.getElementById('inbox-count'),
    btnClearLocal: document.getElementById('btn-clear-local'),
    inboxList: document.getElementById('inbox-list'),
    toastContainer: document.getElementById('toast-container')
  };

  /* =========================================================
     工具函数
     ========================================================= */

  function esc(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function extractAndStripHashParams() {
    var rawHash = window.location.hash || '';
    if (!rawHash || rawHash === '#') return { pin: '', fp: '' };
    var params = new URLSearchParams(rawHash.slice(1));
    var rawPin = params.get('pin') || '';
    var rawFp = params.get('fp') || '';
    var pin = /^[0-9A-Za-z_-]{4,16}$/.test(rawPin) ? rawPin : '';
    var fp = rawFp.trim();
    if (pin || fp) {
      try {
        window.history.replaceState(null, '', window.location.pathname + window.location.search);
      } catch (_) {}
    }
    return { pin: pin, fp: fp };
  }

  function normalizeFingerprint(fp) {
    return String(fp || '').replace(/[^0-9a-f]/gi, '').toUpperCase();
  }

  function renderSecurityNotice() {
    var mhfLabel = state.mhf === 'pbkdf2-sha256' ? 'pbkdf2-sha256' : (state.mhf || 'scrypt');
    if (dom.securityMhfText) {
      dom.securityMhfText.textContent = 'RFC 9382 SPAKE2 · ' + mhfLabel;
    }

    var isHttps = window.location.protocol === 'https:';
    var serverFp = String(state.certFingerprint || '').trim();
    var normHashFp = normalizeFingerprint(hashFpFromUrl);
    var normServerFp = normalizeFingerprint(serverFp);
    var hasHashFp = normHashFp.length > 0;
    var fpMatched = Boolean(isHttps && hasHashFp && normServerFp && normHashFp === normServerFp);
    var fpMismatched = Boolean(hasHashFp && (!isHttps || !normServerFp || normHashFp !== normServerFp));

    if (dom.securityNotice) {
      dom.securityNotice.classList.toggle('is-tls', isHttps && !fpMismatched);
      dom.securityNotice.classList.toggle('is-fp-mismatch', fpMismatched);
    }

    if (dom.securityTlsBadge) {
      dom.securityTlsBadge.classList.toggle('hidden', !isHttps);
    }

    if (dom.securityBoundaryNote) {
      if (fpMismatched) {
        dom.securityBoundaryNote.textContent =
          '安全警告：二维码携带的证书指纹与当前连接不一致（或连接被降级为 HTTP），可能存在中间人篡改，请立即核对桌面端 SHA-256 证书指纹！';
      } else if (isHttps) {
        dom.securityBoundaryNote.textContent =
          '本地自签 HTTPS 已启用（浏览器 JS 无法直接读取底层 TLS 证书，请在浏览器地址栏证书详情中核对 SHA-256 指纹与桌面端一致；高敏传输推荐使用支持原生证书指纹锁定的 Android 客户端）。';
      } else {
        dom.securityBoundaryNote.textContent =
          '浏览器端脚本通过局域网 HTTP 加载（可防被动监听；传输高敏主密钥建议优先使用内置离线资源的 Android 原生客户端，或在桌面端开启本地自签 HTTPS）。';
      }
    }

    if (dom.securityFpBox && dom.securityFpValue && dom.securityFpStatus) {
      var showFpBox = (isHttps && Boolean(serverFp)) || fpMismatched;
      dom.securityFpBox.classList.toggle('hidden', !showFpBox);
      dom.securityFpBox.classList.toggle('is-mismatch', fpMismatched);
      if (showFpBox) {
        dom.securityFpValue.textContent = serverFp || '未检测到服务端 TLS 证书指纹';
        if (hasHashFp) {
          dom.securityFpStatus.classList.remove('hidden', 'is-match', 'is-mismatch');
          if (fpMatched) {
            dom.securityFpStatus.textContent = '二维码证书指纹一致';
            dom.securityFpStatus.classList.add('is-match');
          } else {
            dom.securityFpStatus.textContent = '二维码证书指纹不一致';
            dom.securityFpStatus.classList.add('is-mismatch');
          }
        } else {
          dom.securityFpStatus.classList.add('hidden');
        }
      }
    }

    return { isHttps: isHttps, isFpMismatch: fpMismatched };
  }

  function detectDefaultSender() {
    var ua = navigator.userAgent || '';
    return /Android|iPhone|iPad|iPod|Mobile/i.test(ua) ? '手机' : '电脑';
  }

  function loadInitialSender() {
    try {
      var saved = localStorage.getItem(STORAGE_SENDER_KEY);
      if (saved && saved.trim()) return saved.trim().slice(0, 24);
    } catch (_) {}
    return detectDefaultSender();
  }

  function saveSender(name) {
    var clean = String(name || '').trim().slice(0, 24) || detectDefaultSender();
    state.sender = clean;
    if (dom.senderInput && dom.senderInput.value !== clean) dom.senderInput.value = clean;
    if (dom.workspaceSender && dom.workspaceSender.value !== clean) dom.workspaceSender.value = clean;
    try {
      localStorage.setItem(STORAGE_SENDER_KEY, clean);
    } catch (_) {}
  }

  function applyTheme(theme, persist) {
    if (!THEME_COLORS[theme]) return;
    document.documentElement.setAttribute('data-theme', theme);
    var metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) metaTheme.setAttribute('content', THEME_COLORS[theme]);
    if (persist) {
      try {
        localStorage.setItem(STORAGE_THEME_KEY, theme);
      } catch (_) {}
    }
    syncThemeDots(theme);
  }

  function syncThemeDots(activeTheme) {
    if (!dom.themeDots) return;
    var dots = dom.themeDots.querySelectorAll('[data-set-theme]');
    for (var i = 0; i < dots.length; i++) {
      var dot = dots[i];
      dot.classList.toggle('is-active', dot.getAttribute('data-set-theme') === activeTheme);
    }
  }

  function formatBytes(bytes) {
    var num = Number(bytes) || 0;
    if (num < 1024) return num + ' B';
    if (num < 1024 * 1024) return (num / 1024).toFixed(1) + ' KB';
    return (num / (1024 * 1024)).toFixed(2) + ' MB';
  }

  function parseTimestamp(value) {
    if (typeof value === 'number' && Number.isFinite(value)) {
      return value < 1e12 ? value * 1000 : value;
    }
    if (typeof value === 'string' && value) {
      var parsed = Date.parse(value);
      if (!Number.isNaN(parsed)) return parsed;
    }
    return Date.now();
  }

  function formatClockTime(ts) {
    var d = new Date(parseTimestamp(ts));
    var hh = String(d.getHours()).padStart(2, '0');
    var mm = String(d.getMinutes()).padStart(2, '0');
    var ss = String(d.getSeconds()).padStart(2, '0');
    return hh + ':' + mm + ':' + ss;
  }

  function formatCountdown(msRemaining) {
    var sec = Math.max(0, Math.ceil(msRemaining / 1000));
    var m = Math.floor(sec / 60);
    var s = sec % 60;
    return String(m).padStart(2, '0') + ':' + String(s).padStart(2, '0');
  }

  function resolveExpiresAt(msg) {
    if (msg && msg.expiresAt != null) return parseTimestamp(msg.expiresAt);
    var created = parseTimestamp(msg && msg.createdAt);
    var ttl = Number(msg && msg.ttlSeconds) || 600;
    return created + ttl * 1000;
  }

  function maskKeyPreview(key) {
    if (!key) return '';
    if (key.length <= 14) return key;
    return key.slice(0, 7) + '…' + key.slice(-4);
  }

  function detectCredentials(text) {
    var raw = String(text || '');
    var keyMatch = raw.match(KEY_REGEX);
    var urlMatch = raw.match(URL_REGEX);
    var detectedUrl = urlMatch ? urlMatch[0].replace(/[),.;]+$/, '') : '';
    return {
      detectedKey: keyMatch ? keyMatch[0] : '',
      detectedUrl: detectedUrl
    };
  }

  function showToast(message, type) {
    if (!dom.toastContainer) return;
    var el = document.createElement('div');
    el.className = 'toast' + (type === 'ok' ? ' is-ok' : (type === 'err' ? ' is-err' : ''));
    el.textContent = message;
    dom.toastContainer.appendChild(el);
    window.setTimeout(function () {
      if (el.parentNode) el.parentNode.removeChild(el);
    }, 2600);
  }

  /* 兼容局域网非 HTTPS 页面的剪贴板复制 */
  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_) {}
    }
    var helper = document.createElement('textarea');
    helper.value = text;
    helper.setAttribute('readonly', '');
    helper.style.position = 'fixed';
    helper.style.top = '-9999px';
    helper.style.left = '-9999px';
    document.body.appendChild(helper);
    helper.focus();
    helper.select();
    var ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (_) {
      ok = false;
    }
    document.body.removeChild(helper);
    return ok;
  }

  /* 将 Base64 字符串安全转换为 Blob 对象 URL */
  function base64ToBlobUrl(dataBase64, mimeType) {
    var clean = String(dataBase64 || '');
    var commaIdx = clean.indexOf(',');
    if (clean.indexOf('data:') === 0 && commaIdx !== -1) {
      clean = clean.slice(commaIdx + 1);
    }
    var binary = window.atob(clean);
    var len = binary.length;
    var bytes = new Uint8Array(len);
    for (var i = 0; i < len; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    var blob = new Blob([bytes], { type: mimeType || 'application/octet-stream' });
    var url = URL.createObjectURL(blob);
    state.objectUrls.add(url);
    return url;
  }

  function revokeAllObjectUrls() {
    state.objectUrls.forEach(function (url) {
      try {
        URL.revokeObjectURL(url);
      } catch (_) {}
    });
    state.objectUrls.clear();
  }

  function triggerDownload(url, filename) {
    var a = document.createElement('a');
    a.href = url;
    a.download = filename || 'attachment';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  }

  function showUnlockError(msg) {
    if (!dom.unlockError) return;
    if (!msg) {
      dom.unlockError.textContent = '';
      dom.unlockError.classList.add('hidden');
      return;
    }
    dom.unlockError.textContent = msg;
    dom.unlockError.classList.remove('hidden');
  }

  function setInfoBanner(text, isError, showRetry) {
    if (!dom.infoBanner) return;
    if (!text) {
      dom.infoBanner.classList.add('hidden');
      return;
    }
    dom.infoBannerText.textContent = text;
    dom.infoBanner.classList.toggle('is-error', Boolean(isError));
    dom.btnRetryInfo.classList.toggle('hidden', !showRetry);
    dom.infoBanner.classList.remove('hidden');
  }

  function setConnectionStatus(mode, text) {
    dom.connDot.classList.remove('is-connected', 'is-connecting', 'is-offline');
    if (mode === 'connected') {
      dom.connDot.classList.add('is-connected');
    } else if (mode === 'offline') {
      dom.connDot.classList.add('is-offline');
    } else {
      dom.connDot.classList.add('is-connecting');
    }
    dom.connLabel.textContent = text;
  }

  /* =========================================================
     API 通信层（v2 SPAKE2 + HMAC/Nonce 防重放）
     ========================================================= */

  function clearSessionKeys() {
    if (state.roomKeyBytes instanceof Uint8Array) {
      state.roomKeyBytes.fill(0);
    }
    state.roomKeyBytes = null;
    state.authKeyHex = '';
    state.sessionId = '';
  }

  async function signedFetch(pathWithQuery, options) {
    if (!state.sessionId || !state.authKeyHex) {
      throw new Error('尚未建立有效配对会话');
    }
    var opts = options || {};
    var method = String(opts.method || 'GET').toUpperCase();
    var bodyStr = opts.body != null ? String(opts.body) : '';
    var ts = String(Date.now());
    var nonce = window.LanCrypto.bytesToHex(window.LanCrypto.randomBytes(16));
    var sig = window.LanCrypto.signLanRequest(state.authKeyHex, method, pathWithQuery, ts, nonce, bodyStr);

    var headers = {};
    if (opts.headers && typeof opts.headers === 'object') {
      var keys = Object.keys(opts.headers);
      for (var i = 0; i < keys.length; i++) {
        headers[keys[i]] = opts.headers[keys[i]];
      }
    }
    headers['X-Lan-Session'] = state.sessionId;
    headers['X-Lan-Ts'] = ts;
    headers['X-Lan-Nonce'] = nonce;
    headers['X-Lan-Sig'] = sig;

    var fetchOpts = {
      method: method,
      headers: headers,
      cache: opts.cache || 'no-store'
    };
    if (method !== 'GET' && method !== 'HEAD' && opts.body !== undefined) {
      fetchOpts.body = bodyStr;
    }

    var res = await fetch(pathWithQuery, fetchOpts);
    if (res.status === 401) {
      lockSession('会话已失效或已被桌面端吊销，请重新配对', true);
    }
    return res;
  }

  function applyLanInfo(data) {
    state.sessionSalt = String(data.sessionSalt || '');
    state.mhf = String(data.mhf || 'scrypt');
    state.mhfParams = data.mhfParams && typeof data.mhfParams === 'object' ? data.mhfParams : null;
    state.tlsEnabled = Boolean(data.tlsEnabled);
    state.certFingerprint = typeof data.certFingerprint === 'string' ? data.certFingerprint.trim() : '';
    state.hostDeviceName = String(data.deviceName || '');
    state.maxFileBytes = Number(data.maxFileBytes) || DEFAULT_MAX_FILE_BYTES;
    state.defaultTtlSeconds = Number(data.ttlSeconds) || 600;
    dom.maxSizeBadge.textContent = '最大 ' + formatBytes(state.maxFileBytes);
    return renderSecurityNotice();
  }

  async function refreshLanSessionMeta() {
    try {
      var res = await fetch('/api/lan/info', { cache: 'no-store' });
      if (!res.ok) return;
      var data = await res.json().catch(function () { return null; });
      if (data && data.ok && data.sessionSalt) {
        applyLanInfo(data);
      }
    } catch (_) {}
  }

  async function fetchLanInfo() {
    setInfoBanner('正在连接局域网服务…', false, false);
    dom.btnUnlock.disabled = true;
    try {
      var res = await fetch('/api/lan/info', { cache: 'no-store' });
      if (!res.ok) {
        throw new Error('服务响应异常（HTTP ' + res.status + '）');
      }
      var data = await res.json();
      if (!data || !data.ok || !data.sessionSalt) {
        throw new Error('未获取到有效的局域网会话参数');
      }
      var secCheck = applyLanInfo(data);
      setInfoBanner('', false, false);
      dom.btnUnlock.disabled = false;

      /* 若扫码链接携带 PIN，核对证书指纹无异常后立即自动执行 SPAKE2 配对 */
      if (autoPinFromHash) {
        var pinToUse = autoPinFromHash;
        autoPinFromHash = '';
        if (secCheck.isFpMismatch) {
          showUnlockError('警告：二维码证书指纹与当前服务不一致，已中止自动配对，请先核对桌面端 SHA-256 证书指纹。');
          showToast('二维码证书指纹不一致，已中止自动配对', 'err');
        } else {
          dom.pinInput.value = pinToUse;
          await authenticateWithPin(pinToUse);
        }
      } else {
        dom.pinInput.focus();
      }
    } catch (err) {
      setInfoBanner(err.message || '无法连接局域网快传服务，请确认与主机在同一 Wi-Fi', true, true);
      dom.btnUnlock.disabled = true;
    }
  }

  function handlePinAutoRotatedFailure(serverErr) {
    var msg =
      (serverErr && String(serverErr)) ||
      '桌面端检测到连续配对失败，已自动轮换 6 位配对码与会话盐，请重新扫码或输入桌面端的新 6 位配对码';
    showUnlockError(msg);
    showToast('桌面端已自动轮换配对码，请重新扫码或输入新 6 位 PIN', 'err');
    dom.pinInput.value = '';
    dom.pinInput.focus();
    refreshLanSessionMeta();
  }

  async function authenticateWithPin(rawPin) {
    var pin = String(rawPin || '').trim();
    if (!pin) {
      showUnlockError('请输入 6 位动态配对码');
      return;
    }
    if (!state.sessionSalt) {
      showUnlockError('会话盐值尚未就绪，请点击重试连接');
      return;
    }
    if (
      !window.LanCrypto ||
      (typeof window.LanCrypto.spake2ClientInitAsync !== 'function' &&
        typeof window.LanCrypto.spake2ClientInit !== 'function') ||
      typeof window.LanCrypto.spake2ClientFinish !== 'function' ||
      typeof window.LanCrypto.encryptWithRawKey !== 'function' ||
      typeof window.LanCrypto.decryptWithRawKey !== 'function' ||
      typeof window.LanCrypto.signLanRequest !== 'function'
    ) {
      showUnlockError('加密模块未加载完成，请刷新页面重试');
      return;
    }

    showUnlockError('');
    saveSender(dom.senderInput.value);
    dom.btnUnlock.disabled = true;
    if (dom.btnUnlockLabel) {
      dom.btnUnlockLabel.textContent = '正在执行 SPAKE2 安全配对…';
    }

    try {
      /* 1. SPAKE2 客户端异步初始化（默认 scrypt 非阻塞派生标量 w），生成盲化公钥 pA */
      var activeMhf = state.mhf || 'scrypt';
      var initOpts = { mhf: activeMhf };
      if (state.mhfParams) {
        initOpts.mhfParams = state.mhfParams;
      }
      var clientState =
        typeof window.LanCrypto.spake2ClientInitAsync === 'function'
          ? await window.LanCrypto.spake2ClientInitAsync(pin, state.sessionSalt, initOpts)
          : window.LanCrypto.spake2ClientInit(pin, state.sessionSalt, initOpts);

      /* 2. 发送 pA 与协商的 MHF 至服务端开启握手 */
      var startRes = await fetch('/api/lan/pair/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          deviceName: state.sender,
          pA: clientState.pAHex,
          mhf: activeMhf
        }),
        cache: 'no-store'
      });

      var startData = await startRes.json().catch(function () { return null; });
      if (startRes.status === 429) {
        if (startData && startData.pinRotated) {
          handlePinAutoRotatedFailure(startData.error);
        } else {
          showUnlockError((startData && startData.error) || '配对失败次数过多，已临时限流，请稍后再试');
        }
        return;
      }
      if (!startRes.ok || !startData || !startData.ok || !startData.pairId || !startData.pB) {
        throw new Error((startData && startData.error) || 'SPAKE2 握手初始化失败（HTTP ' + startRes.status + '）');
      }

      var activeSalt = String(startData.sessionSalt || state.sessionSalt);
      state.sessionSalt = activeSalt;

      /* 3. 计算共享点与客户端确认标签 cA（cA 先行提交，服务端限流核验 cA 后再返回 cB） */
      var finished;
      try {
        finished = window.LanCrypto.spake2ClientFinish(
          clientState,
          activeSalt,
          startData.pB,
          startData.cB || null,
          { deferServerConfirm: !startData.cB }
        );
      } catch (_) {
        showUnlockError('配对码错误，请核对主机端显示的 6 位数字');
        dom.pinInput.focus();
        dom.pinInput.select();
        return;
      }

      /* 4. 提交客户端确认标签 cA 完成配对，并核验服务端确认标签 cB 后再解包房间密钥 */
      var finishRes = await fetch('/api/lan/pair/finish', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          pairId: startData.pairId,
          cA: finished.cAHex
        }),
        cache: 'no-store'
      });

      var finishData = await finishRes.json().catch(function () { return null; });
      if (finishRes.status === 401) {
        showUnlockError('配对码错误或握手已超时，请重新输入');
        dom.pinInput.focus();
        dom.pinInput.select();
        return;
      }
      if (finishRes.status === 429) {
        if (finishData && finishData.pinRotated) {
          handlePinAutoRotatedFailure(finishData.error);
        } else {
          showUnlockError((finishData && finishData.error) || '配对失败次数过多，已临时限流，请稍后再试');
        }
        return;
      }
      if (!finishRes.ok || !finishData || !finishData.ok || !finishData.sessionId || !finishData.wrappedRoomKey) {
        throw new Error((finishData && finishData.error) || '配对确认失败（HTTP ' + finishRes.status + '）');
      }

      /* 4b. 校验服务端确认标签 cB（防中间人伪造服务端） */
      var serverCB = finishData.cB || startData.cB || '';
      if (typeof window.LanCrypto.spake2VerifyServerConfirm === 'function') {
        try {
          window.LanCrypto.spake2VerifyServerConfirm(finished.expectedCBHex, serverCB);
        } catch (_) {
          showUnlockError('服务端密钥确认失败，请重新核对配对码');
          dom.pinInput.focus();
          dom.pinInput.select();
          return;
        }
      }

      /* 5. 使用一次性 wrapKey 解包 256-bit 房间密钥并立即擦除临时 wrapKey */
      var wrapKeyBytes = window.LanCrypto.hexToBytes(finished.wrapKeyHex);
      var unwrapped;
      try {
        unwrapped = window.LanCrypto.decryptWithRawKey(wrapKeyBytes, finishData.wrappedRoomKey);
      } finally {
        wrapKeyBytes.fill(0);
      }
      if (!unwrapped || typeof unwrapped.roomKeyHex !== 'string' || unwrapped.roomKeyHex.length !== 64) {
        throw new Error('房间加密密钥解包失败，请重试配对');
      }
      var roomKeyBytes = window.LanCrypto.hexToBytes(unwrapped.roomKeyHex);

      /* 6. 写入纯内存会话态（PIN 绝不留存） */
      clearSessionKeys();
      state.sessionId = String(finishData.sessionId);
      state.authKeyHex = String(finished.authKeyHex);
      state.roomKeyBytes = roomKeyBytes;
      state.authenticated = true;
      state.isShutdown = false;

      /* 7. 拉取初始消息元数据列表并建立 SSE 通道 */
      var msgRes = await signedFetch('/api/lan/messages', { method: 'GET' });
      if (msgRes.status === 401) {
        return;
      }
      var msgData = await msgRes.json().catch(function () { return null; });
      if (msgRes.ok && msgData && msgData.ok && Array.isArray(msgData.messages)) {
        replaceServerMessages(msgData.messages);
      } else {
        replaceServerMessages([]);
      }

      enterWorkspace();
      connectEventStream();
    } catch (err) {
      showUnlockError(err.message || '连接失败，请检查局域网状态');
    } finally {
      dom.btnUnlock.disabled = false;
      if (dom.btnUnlockLabel) {
        dom.btnUnlockLabel.textContent = '验证并建立加密连接';
      }
    }
  }

  function enterWorkspace() {
    dom.unlockView.classList.add('hidden');
    dom.workspaceView.classList.remove('hidden');
    dom.btnDisconnect.classList.remove('hidden');
    dom.shutdownBanner.classList.add('hidden');
    if (dom.pinRotatedBanner) dom.pinRotatedBanner.classList.add('hidden');
    dom.workspaceSender.value = state.sender;
    setComposerDisabled(false);
    renderInbox();
    startCountdownTicker();
  }

  function lockSession(noticeText, showAsError) {
    closeEventStream();
    stopCountdownTicker();
    revokeAllObjectUrls();
    clearSessionKeys();
    state.authenticated = false;
    state.isShutdown = false;
    state.serverMessages.clear();
    state.decryptedCache.clear();
    state.decryptingIds.clear();
    clearPendingAttachment();
    dom.msgInput.value = '';
    dom.pinInput.value = '';

    dom.workspaceView.classList.add('hidden');
    dom.btnDisconnect.classList.add('hidden');
    if (dom.pinRotatedBanner) dom.pinRotatedBanner.classList.add('hidden');
    dom.unlockView.classList.remove('hidden');
    if (showAsError && noticeText) {
      showUnlockError(noticeText);
      showToast(noticeText, 'err');
    } else {
      showUnlockError('');
      if (noticeText) showToast(noticeText);
    }
    dom.pinInput.focus();
  }

  function setComposerDisabled(disabled) {
    dom.msgInput.disabled = disabled;
    dom.btnPickFile.disabled = disabled;
    dom.burnCheck.disabled = disabled;
    dom.ttlSelect.disabled = disabled;
    dom.btnSend.disabled = disabled;
  }

  /* =========================================================
     SSE 实时事件流（一次性票据鉴权）
     ========================================================= */

  function clearSseReconnectTimer() {
    if (state.sseReconnectTimer) {
      window.clearTimeout(state.sseReconnectTimer);
      state.sseReconnectTimer = null;
    }
  }

  function closeEventStream() {
    clearSseReconnectTimer();
    if (state.eventSource) {
      try {
        state.eventSource.close();
      } catch (_) {}
      state.eventSource = null;
    }
  }

  function scheduleSseReconnect() {
    clearSseReconnectTimer();
    if (state.isShutdown || !state.authenticated || !state.sessionId || !state.authKeyHex) return;
    state.sseReconnectTimer = window.setTimeout(function () {
      state.sseReconnectTimer = null;
      connectEventStream();
    }, 2500);
  }

  async function connectEventStream() {
    closeEventStream();
    if (!state.authenticated || !state.sessionId || !state.authKeyHex || state.isShutdown) return;

    setConnectionStatus('connecting', '正在建立实时加密通道…');

    var ticket = '';
    try {
      var ticketRes = await signedFetch('/api/lan/sse-ticket', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}'
      });
      if (ticketRes.status === 401 || !state.authenticated) return;
      var ticketData = await ticketRes.json().catch(function () { return null; });
      if (!ticketRes.ok || !ticketData || !ticketData.ok || !ticketData.ticket) {
        throw new Error((ticketData && ticketData.error) || '获取实时通道票据失败');
      }
      ticket = String(ticketData.ticket);
    } catch (_) {
      if (state.isShutdown || !state.authenticated) return;
      setConnectionStatus('connecting', '连接波动，正在重新获取通道票据…');
      scheduleSseReconnect();
      return;
    }

    if (!state.authenticated || state.isShutdown) return;

    var url = '/api/lan/events?ticket=' + encodeURIComponent(ticket);
    var es = new EventSource(url);
    state.eventSource = es;

    es.onopen = function () {
      if (!state.isShutdown) {
        setConnectionStatus('connected', '已加密连接 · SPAKE2 + AES-256-GCM');
      }
    };

    es.onerror = function () {
      if (state.eventSource !== es) return;
      try {
        es.close();
      } catch (_) {}
      state.eventSource = null;
      if (state.isShutdown || !state.authenticated) return;
      setConnectionStatus('connecting', '连接波动，正在自动重连…');
      scheduleSseReconnect();
    };

    es.addEventListener('snapshot', function (ev) {
      var payload = safeJsonParse(ev.data);
      if (payload && Array.isArray(payload.messages)) {
        replaceServerMessages(payload.messages);
        renderInbox();
      }
      setConnectionStatus('connected', '已加密连接 · SPAKE2 + AES-256-GCM');
    });

    es.addEventListener('new_message', function (ev) {
      var payload = safeJsonParse(ev.data);
      var msg = payload && (payload.message || payload);
      if (msg && msg.id) {
        state.serverMessages.set(msg.id, msg);
        renderInbox();
      }
    });

    es.addEventListener('deleted', function (ev) {
      var payload = safeJsonParse(ev.data);
      if (payload && payload.id) {
        state.serverMessages.delete(payload.id);
        var cached = state.decryptedCache.get(payload.id);
        if (cached) {
          cached.burnedOnServer = true;
        }
        renderInbox();
      }
    });

    es.addEventListener('cleared', function () {
      state.serverMessages.clear();
      state.decryptedCache.forEach(function (entry) {
        entry.burnedOnServer = true;
      });
      renderInbox();
    });

    es.addEventListener('revoked', function () {
      lockSession('会话已失效或已被桌面端吊销，请重新配对', true);
    });

    es.addEventListener('pin_auto_rotated', function () {
      var msg = '桌面端检测到跨 IP 连续配对失败，已自动轮换 6 位配对码与会话盐，如需重新接入请重新扫码或输入新的 6 位配对码。';
      showToast('桌面端已自动轮换配对码，请重新扫码或输入新 PIN', 'err');
      if (dom.pinRotatedBanner && dom.pinRotatedBannerText) {
        dom.pinRotatedBannerText.textContent = msg;
        dom.pinRotatedBanner.classList.remove('hidden');
      }
      refreshLanSessionMeta();
    });

    es.addEventListener('shutdown', function (ev) {
      var payload = safeJsonParse(ev.data);
      if (payload && payload.reason === 'pin_rotated') {
        lockSession('主机端已刷新配对码，请重新配对', true);
        return;
      }
      state.isShutdown = true;
      closeEventStream();
      setConnectionStatus('offline', '主机已关闭快传服务');
      dom.shutdownBanner.classList.remove('hidden');
      setComposerDisabled(true);
      showToast('主机端已关闭局域网快传服务', 'err');
    });
  }

  function safeJsonParse(text) {
    try {
      return JSON.parse(text);
    } catch (_) {
      return null;
    }
  }

  function replaceServerMessages(list) {
    state.serverMessages.clear();
    for (var i = 0; i < list.length; i++) {
      var item = list[i];
      if (item && item.id) {
        state.serverMessages.set(item.id, item);
      }
    }
  }

  /* =========================================================
     附件读取与加密发送
     ========================================================= */

  function clearPendingAttachment() {
    state.pendingAttachment = null;
    dom.fileInput.value = '';
    dom.attachmentPreview.classList.add('hidden');
    dom.attachmentThumbWrap.classList.add('hidden');
    dom.attachmentThumb.removeAttribute('src');
    dom.attachmentName.textContent = '';
    dom.attachmentSize.textContent = '';
  }

  function handleSelectedFile(file) {
    if (!file) return;
    if (file.size > state.maxFileBytes) {
      showToast('附件体积超过上限（最大 ' + formatBytes(state.maxFileBytes) + '）', 'err');
      return;
    }
    var reader = new FileReader();
    reader.onload = function () {
      var dataUrl = String(reader.result || '');
      var commaIdx = dataUrl.indexOf(',');
      var dataBase64 = commaIdx !== -1 ? dataUrl.slice(commaIdx + 1) : dataUrl;
      var mimeType = file.type || 'application/octet-stream';
      state.pendingAttachment = {
        name: file.name || 'attachment',
        type: mimeType,
        size: file.size,
        dataBase64: dataBase64
      };
      dom.attachmentName.textContent = state.pendingAttachment.name;
      dom.attachmentSize.textContent = formatBytes(state.pendingAttachment.size);
      if (SAFE_IMAGE_TYPES[mimeType]) {
        dom.attachmentThumb.src = dataUrl;
        dom.attachmentThumbWrap.classList.remove('hidden');
      } else {
        dom.attachmentThumbWrap.classList.add('hidden');
        dom.attachmentThumb.removeAttribute('src');
      }
      dom.attachmentPreview.classList.remove('hidden');
    };
    reader.onerror = function () {
      showToast('读取附件失败，请重试', 'err');
    };
    reader.readAsDataURL(file);
  }

  async function handleSendMessage(ev) {
    ev.preventDefault();
    if (!state.authenticated || state.isShutdown) return;

    var text = dom.msgInput.value || '';
    var hasText = text.trim().length > 0;
    var hasAttachment = Boolean(state.pendingAttachment);
    if (!hasText && !hasAttachment) {
      showToast('请输入内容或添加一个附件', 'err');
      dom.msgInput.focus();
      return;
    }

    saveSender(dom.workspaceSender.value);
    var burnAfterRead = Boolean(dom.burnCheck.checked);
    var ttlSeconds = Number(dom.ttlSelect.value) || 600;

    dom.btnSend.disabled = true;
    try {
      var payload = {
        text: text,
        attachment: state.pendingAttachment ? {
          name: state.pendingAttachment.name,
          type: state.pendingAttachment.type,
          size: state.pendingAttachment.size,
          dataBase64: state.pendingAttachment.dataBase64
        } : null,
        sentAt: Date.now()
      };

      var envelope = window.LanCrypto.encryptWithRawKey(state.roomKeyBytes, payload);
      var res = await signedFetch('/api/lan/messages', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          envelope: envelope,
          sender: state.sender,
          burnAfterRead: burnAfterRead,
          ttlSeconds: ttlSeconds,
          hasAttachment: hasAttachment
        })
      });

      if (res.status === 401) {
        return;
      }
      var data = await res.json().catch(function () { return null; });
      if (!res.ok || !data || !data.ok) {
        throw new Error((data && data.error) || '发送失败（HTTP ' + res.status + '）');
      }

      if (data.message && data.message.id) {
        state.serverMessages.set(data.message.id, data.message);
        renderInbox();
      }

      dom.msgInput.value = '';
      clearPendingAttachment();
      showToast('已端到端加密发送', 'ok');
    } catch (err) {
      showToast(err.message || '加密发送失败', 'err');
    } finally {
      if (!state.isShutdown) dom.btnSend.disabled = false;
    }
  }

  /* =========================================================
     消息解密与销毁
     ========================================================= */

  async function consumeAndDecrypt(id) {
    if (!state.authenticated || state.decryptingIds.has(id)) return;
    state.decryptingIds.add(id);
    renderInbox();

    try {
      var res = await signedFetch('/api/lan/messages/' + encodeURIComponent(id) + '/consume', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}'
      });

      if (res.status === 401) {
        return;
      }
      var data = await res.json().catch(function () { return null; });
      if (res.status === 404) {
        state.serverMessages.delete(id);
        showToast('该消息已被阅后即焚或已过期', 'err');
        return;
      }
      if (!res.ok || !data || !data.ok || !data.envelope) {
        throw new Error((data && data.error) || '获取密文失败');
      }

      var decrypted = window.LanCrypto.decryptWithRawKey(state.roomKeyBytes, data.envelope);
      var meta = data.message || state.serverMessages.get(id) || { id: id };
      var plainText = typeof decrypted.text === 'string' ? decrypted.text : '';
      var detected = detectCredentials(plainText);

      var attachmentObj = null;
      if (decrypted.attachment && decrypted.attachment.dataBase64) {
        var attMime = String(decrypted.attachment.type || 'application/octet-stream');
        var blobUrl = base64ToBlobUrl(decrypted.attachment.dataBase64, attMime);
        attachmentObj = {
          name: String(decrypted.attachment.name || 'attachment'),
          type: attMime,
          size: Number(decrypted.attachment.size) || 0,
          isImage: Boolean(SAFE_IMAGE_TYPES[attMime]),
          blobUrl: blobUrl
        };
      }

      var burnFlag = Boolean(meta.burnAfterRead);
      state.decryptedCache.set(id, {
        id: id,
        sender: meta.sender || '未知设备',
        createdAt: parseTimestamp(meta.createdAt || decrypted.sentAt),
        burnAfterRead: burnFlag,
        burnedOnServer: burnFlag,
        text: plainText,
        attachment: attachmentObj,
        detectedKey: detected.detectedKey,
        detectedUrl: detected.detectedUrl,
        importedToVault: false
      });

      if (burnFlag) {
        state.serverMessages.delete(id);
      }
      showToast(burnFlag ? '解密成功，服务端已销毁密文' : '解密成功', 'ok');
    } catch (err) {
      showToast(err.message || '解密失败，请核对密钥或密文完整性', 'err');
    } finally {
      state.decryptingIds.delete(id);
      renderInbox();
    }
  }

  async function deleteServerMessage(id) {
    if (!state.authenticated) return;
    try {
      var res = await signedFetch('/api/lan/messages/' + encodeURIComponent(id), {
        method: 'DELETE'
      });
      if (res.status === 401) {
        return;
      }
      state.serverMessages.delete(id);
      var cached = state.decryptedCache.get(id);
      if (cached) cached.burnedOnServer = true;
      renderInbox();
      showToast('已销毁密文', 'ok');
    } catch (_) {
      showToast('销毁请求失败', 'err');
    }
  }

  function clearLocalDecrypted() {
    revokeAllObjectUrls();
    state.decryptedCache.clear();
    renderInbox();
    showToast('已清空本页解密记录');
  }

  /* =========================================================
     收件箱渲染与倒计时
     ========================================================= */

  function getMergedDisplayItems() {
    var items = [];
    var seen = new Set();

    state.decryptedCache.forEach(function (entry, id) {
      seen.add(id);
      items.push({
        kind: 'decrypted',
        id: id,
        sortTime: entry.createdAt,
        entry: entry,
        serverMeta: state.serverMessages.get(id) || null
      });
    });

    var now = Date.now();
    state.serverMessages.forEach(function (meta, id) {
      if (seen.has(id)) return;
      var expiresAt = resolveExpiresAt(meta);
      if (expiresAt <= now) return;
      items.push({
        kind: 'sealed',
        id: id,
        sortTime: parseTimestamp(meta.createdAt),
        meta: meta,
        expiresAt: expiresAt
      });
    });

    items.sort(function (a, b) {
      return b.sortTime - a.sortTime;
    });
    return items;
  }

  function renderInbox() {
    var items = getMergedDisplayItems();
    dom.inboxCount.textContent = String(items.length);
    dom.btnClearLocal.classList.toggle('hidden', state.decryptedCache.size === 0);

    if (items.length === 0) {
      dom.inboxList.innerHTML =
        '<div class="empty-state">' +
          '<div class="empty-icon"><svg class="ic" aria-hidden="true"><use href="#i-lock"/></svg></div>' +
          '<div class="empty-title">暂无加密消息</div>' +
          '<div class="empty-desc">在手机或电脑端发送内容后，这里将实时同步密文卡片。</div>' +
        '</div>';
      return;
    }

    var now = Date.now();
    var htmlParts = [];
    for (var i = 0; i < items.length; i++) {
      var item = items[i];
      if (item.kind === 'sealed') {
        htmlParts.push(renderSealedCard(item.meta, item.expiresAt, now));
      } else {
        htmlParts.push(renderDecryptedCard(item.entry, item.serverMeta, now));
      }
    }
    dom.inboxList.innerHTML = htmlParts.join('');
  }

  function renderSealedCard(meta, expiresAt, now) {
    var id = esc(meta.id);
    var sender = esc(meta.sender || '未知设备');
    var timeStr = esc(formatClockTime(meta.createdAt));
    var remainStr = esc(formatCountdown(expiresAt - now));
    var isBusy = state.decryptingIds.has(meta.id);

    var badges = [];
    badges.push(
      '<span class="badge mono" data-ttl-id="' + id + '" data-expires-at="' + expiresAt + '">' +
        '<svg class="ic" aria-hidden="true"><use href="#i-clock"/></svg>' +
        '<span>剩余 ' + remainStr + '</span>' +
      '</span>'
    );
    if (meta.burnAfterRead) {
      badges.push(
        '<span class="badge badge-warn">' +
          '<svg class="ic" aria-hidden="true"><use href="#i-flame"/></svg>' +
          '<span>阅后即焚</span>' +
        '</span>'
      );
    }
    if (meta.hasAttachment) {
      badges.push(
        '<span class="badge badge-accent">' +
          '<svg class="ic" aria-hidden="true"><use href="#i-paperclip"/></svg>' +
          '<span>含附件</span>' +
        '</span>'
      );
    }

    return (
      '<article class="msg-card" data-msg-id="' + id + '">' +
        '<div class="msg-head">' +
          '<div class="msg-meta">' +
            '<span class="msg-sender">' + sender + '</span>' +
            '<span class="msg-time mono">' + timeStr + '</span>' +
          '</div>' +
          '<div class="msg-badges">' + badges.join('') + '</div>' +
        '</div>' +
        '<div class="sealed-body">' +
          '<div class="sealed-hint">' +
            '<svg class="ic" aria-hidden="true"><use href="#i-lock"/></svg>' +
            '<span>密文已就绪，点击在本地解密查看</span>' +
          '</div>' +
          '<div class="sealed-actions">' +
            '<button type="button" class="btn btn-primary btn-sm" data-action="decrypt" data-id="' + id + '"' + (isBusy ? ' disabled' : '') + '>' +
              '<svg class="ic" aria-hidden="true"><use href="#i-unlock"/></svg>' +
              '<span>' + (isBusy ? '解密中…' : '解密查看') + '</span>' +
            '</button>' +
            '<button type="button" class="btn btn-danger-ghost btn-sm" data-action="delete" data-id="' + id + '">' +
              '<svg class="ic" aria-hidden="true"><use href="#i-trash"/></svg>' +
              '<span>销毁</span>' +
            '</button>' +
          '</div>' +
        '</div>' +
      '</article>'
    );
  }

  function renderDecryptedCard(entry, serverMeta, now) {
    var id = esc(entry.id);
    var sender = esc(entry.sender || '未知设备');
    var timeStr = esc(formatClockTime(entry.createdAt));

    var badges = ['<span class="badge badge-ok"><svg class="ic" aria-hidden="true"><use href="#i-check"/></svg><span>已本地解密</span></span>'];
    if (entry.burnedOnServer) {
      badges.push('<span class="badge badge-burned">服务端已焚毁</span>');
    } else if (serverMeta) {
      var exp = resolveExpiresAt(serverMeta);
      badges.push(
        '<span class="badge mono" data-ttl-id="' + id + '" data-expires-at="' + exp + '">' +
          '<svg class="ic" aria-hidden="true"><use href="#i-clock"/></svg>' +
          '<span>剩余 ' + esc(formatCountdown(exp - now)) + '</span>' +
        '</span>'
      );
    }

    var textHtml = '';
    if (entry.text) {
      textHtml = '<pre class="decrypted-box">' + esc(entry.text) + '</pre>';
    }

    var detectedHtml = '';
    if (entry.detectedKey || entry.detectedUrl) {
      var chips = [];
      if (entry.detectedKey) {
        chips.push(
          '<span class="detected-chip mono">' +
            '<svg class="ic" aria-hidden="true"><use href="#i-key"/></svg>' +
            '<span>识别密钥 ' + esc(maskKeyPreview(entry.detectedKey)) + '</span>' +
          '</span>'
        );
      }
      if (entry.detectedUrl) {
        chips.push(
          '<span class="detected-chip mono">' +
            '<span>接口 ' + esc(entry.detectedUrl) + '</span>' +
          '</span>'
        );
      }
      detectedHtml = '<div class="detected-bar">' + chips.join('') + '</div>';
    }

    var attHtml = '';
    if (entry.attachment) {
      var att = entry.attachment;
      if (att.isImage) {
        attHtml =
          '<div class="decrypted-image-wrap">' +
            '<img class="decrypted-image" src="' + esc(att.blobUrl) + '" alt="' + esc(att.name) + '" />' +
          '</div>';
      } else {
        attHtml =
          '<div class="decrypted-file-card">' +
            '<div class="file-icon-box"><svg class="ic" aria-hidden="true"><use href="#i-file"/></svg></div>' +
            '<div class="file-info">' +
              '<div class="file-name">' + esc(att.name) + '</div>' +
              '<div class="file-sub mono">' + esc(formatBytes(att.size)) + ' · ' + esc(att.type) + '</div>' +
            '</div>' +
          '</div>';
      }
    }

    var actions = [];
    if (entry.text) {
      actions.push(
        '<button type="button" class="btn btn-secondary btn-sm" data-action="copy" data-id="' + id + '">' +
          '<svg class="ic" aria-hidden="true"><use href="#i-copy"/></svg>' +
          '<span>复制文本</span>' +
        '</button>'
      );
    }
    if (entry.attachment) {
      actions.push(
        '<button type="button" class="btn btn-secondary btn-sm" data-action="download" data-id="' + id + '">' +
          '<svg class="ic" aria-hidden="true"><use href="#i-download"/></svg>' +
          '<span>' + (entry.attachment.isImage ? '下载图片' : '下载文件') + '</span>' +
        '</button>'
      );
    }
    if (isEmbedded) {
      var hasDetected = Boolean(entry.detectedKey || entry.detectedUrl);
      var vaultBtnClass = hasDetected ? 'btn btn-vault-highlight btn-sm' : 'btn btn-accent btn-sm';
      actions.push(
        '<button type="button" class="' + vaultBtnClass + '" data-action="import-vault" data-id="' + id + '">' +
          '<svg class="ic" aria-hidden="true"><use href="#i-vault"/></svg>' +
          '<span>' + (entry.importedToVault ? '已发送至保险库' : '一键存入保险库') + '</span>' +
        '</button>'
      );
    }
    if (!entry.burnedOnServer && serverMeta) {
      actions.push(
        '<button type="button" class="btn btn-danger-ghost btn-sm" data-action="delete" data-id="' + id + '">' +
          '<svg class="ic" aria-hidden="true"><use href="#i-trash"/></svg>' +
          '<span>销毁服务端副本</span>' +
        '</button>'
      );
    }

    return (
      '<article class="msg-card is-decrypted" data-msg-id="' + id + '">' +
        '<div class="msg-head">' +
          '<div class="msg-meta">' +
            '<span class="msg-sender">' + sender + '</span>' +
            '<span class="msg-time mono">' + timeStr + '</span>' +
          '</div>' +
          '<div class="msg-badges">' + badges.join('') + '</div>' +
        '</div>' +
        textHtml +
        detectedHtml +
        attHtml +
        '<div class="msg-actions">' + actions.join('') + '</div>' +
      '</article>'
    );
  }

  function startCountdownTicker() {
    stopCountdownTicker();
    state.countdownTimer = window.setInterval(function () {
      var now = Date.now();
      var needsFullRender = false;
      var nodes = dom.inboxList.querySelectorAll('[data-expires-at]');
      for (var i = 0; i < nodes.length; i++) {
        var el = nodes[i];
        var exp = Number(el.getAttribute('data-expires-at')) || 0;
        var remain = exp - now;
        if (remain <= 0) {
          var expiredId = el.getAttribute('data-ttl-id');
          if (expiredId) {
            state.serverMessages.delete(expiredId);
            var cached = state.decryptedCache.get(expiredId);
            if (cached) cached.burnedOnServer = true;
          }
          needsFullRender = true;
        } else {
          var span = el.querySelector('span');
          if (span) span.textContent = '剩余 ' + formatCountdown(remain);
        }
      }
      if (needsFullRender) {
        renderInbox();
      }
    }, 1000);
  }

  function stopCountdownTicker() {
    if (state.countdownTimer) {
      window.clearInterval(state.countdownTimer);
      state.countdownTimer = null;
    }
  }

  /* =========================================================
     事件绑定
     ========================================================= */

  function bindEvents() {
    /* 主题切换圆点与父窗口主题同步 */
    syncThemeDots(document.documentElement.getAttribute('data-theme') || 'obsidian');
    if (dom.themeDots) {
      dom.themeDots.addEventListener('click', function (ev) {
        var btn = ev.target.closest('[data-set-theme]');
        if (!btn) return;
        applyTheme(btn.getAttribute('data-set-theme'), true);
      });
    }

    window.addEventListener('message', function (ev) {
      if (!ev.data || typeof ev.data !== 'object') return;
      if (ev.data.type === 'akv-theme' && THEME_COLORS[ev.data.theme]) {
        applyTheme(ev.data.theme, false);
      }
    });

    /* 解锁表单 */
    dom.senderInput.value = state.sender;
    dom.workspaceSender.value = state.sender;

    dom.pinInput.addEventListener('input', function () {
      var digits = dom.pinInput.value.replace(/\D/g, '').slice(0, 6);
      if (dom.pinInput.value !== digits) dom.pinInput.value = digits;
    });

    dom.unlockForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      authenticateWithPin(dom.pinInput.value);
    });

    dom.btnRetryInfo.addEventListener('click', function () {
      fetchLanInfo();
    });

    /* 锁定 / 断开连接 */
    dom.btnDisconnect.addEventListener('click', function () {
      lockSession('已锁定会话并清除内存密钥');
    });
    dom.btnLockInline.addEventListener('click', function () {
      lockSession('已锁定会话并清除内存密钥');
    });
    if (dom.btnRepairRotated) {
      dom.btnRepairRotated.addEventListener('click', function () {
        lockSession('桌面端已自动轮换 6 位配对码，请重新扫码或输入桌面端的新 6 位配对码', true);
        refreshLanSessionMeta();
      });
    }

    /* 昵称变更持久化 */
    dom.workspaceSender.addEventListener('change', function () {
      saveSender(dom.workspaceSender.value);
    });

    /* 发送表单与快捷键 */
    dom.composerForm.addEventListener('submit', handleSendMessage);
    dom.msgInput.addEventListener('keydown', function (ev) {
      if ((ev.ctrlKey || ev.metaKey) && ev.key === 'Enter') {
        ev.preventDefault();
        handleSendMessage(ev);
      }
    });

    /* 支持在输入框直接粘贴图片附件 */
    dom.msgInput.addEventListener('paste', function (ev) {
      var clipboard = ev.clipboardData;
      if (!clipboard || !clipboard.items) return;
      for (var i = 0; i < clipboard.items.length; i++) {
        var item = clipboard.items[i];
        if (item.kind === 'file') {
          var file = item.getAsFile();
          if (file) {
            handleSelectedFile(file);
            break;
          }
        }
      }
    });

    /* 文件选择与拖拽上传 */
    dom.btnPickFile.addEventListener('click', function () {
      dom.fileInput.click();
    });

    dom.fileInput.addEventListener('change', function () {
      if (dom.fileInput.files && dom.fileInput.files[0]) {
        handleSelectedFile(dom.fileInput.files[0]);
      }
    });

    dom.btnRemoveAttachment.addEventListener('click', clearPendingAttachment);

    var dragDepth = 0;
    dom.dropZone.addEventListener('dragenter', function (ev) {
      ev.preventDefault();
      dragDepth++;
      dom.dropZone.classList.add('is-dragover');
    });
    dom.dropZone.addEventListener('dragover', function (ev) {
      ev.preventDefault();
    });
    dom.dropZone.addEventListener('dragleave', function (ev) {
      ev.preventDefault();
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) dom.dropZone.classList.remove('is-dragover');
    });
    dom.dropZone.addEventListener('drop', function (ev) {
      ev.preventDefault();
      dragDepth = 0;
      dom.dropZone.classList.remove('is-dragover');
      if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0]) {
        handleSelectedFile(ev.dataTransfer.files[0]);
      }
    });

    /* 清屏按钮 */
    dom.btnClearLocal.addEventListener('click', clearLocalDecrypted);

    /* 收件箱卡片事件委托 */
    dom.inboxList.addEventListener('click', async function (ev) {
      var btn = ev.target.closest('[data-action]');
      if (!btn) return;
      var action = btn.getAttribute('data-action');
      var id = btn.getAttribute('data-id');
      if (!id) return;

      if (action === 'decrypt') {
        await consumeAndDecrypt(id);
        return;
      }
      if (action === 'delete') {
        await deleteServerMessage(id);
        return;
      }

      var entry = state.decryptedCache.get(id);
      if (!entry) return;

      if (action === 'copy') {
        var ok = await copyText(entry.text || '');
        showToast(ok ? '已复制明文到剪贴板' : '复制失败，请手动选中复制', ok ? 'ok' : 'err');
        return;
      }
      if (action === 'download' && entry.attachment) {
        triggerDownload(entry.attachment.blobUrl, entry.attachment.name);
        return;
      }
      if (action === 'import-vault' && isEmbedded) {
        var targetOrigin = '';
        try {
          if (document.referrer) {
            var refUrl = new URL(document.referrer);
            if (
              (refUrl.protocol === 'http:' || refUrl.protocol === 'https:') &&
              (refUrl.hostname === '127.0.0.1' || refUrl.hostname === 'localhost')
            ) {
              targetOrigin = refUrl.origin;
            }
          }
        } catch (_) {}
        if (!targetOrigin) {
          showToast('当前宿主来源不在本机保险库白名单内，已拒绝传输明文密钥', 'err');
          return;
        }
        window.parent.postMessage({
          type: 'akv-lan-import',
          text: entry.text || '',
          detectedKey: entry.detectedKey || '',
          detectedUrl: entry.detectedUrl || ''
        }, targetOrigin);
        entry.importedToVault = true;
        renderInbox();
        showToast('已发送到保险库新建表单', 'ok');
      }
    });

    window.addEventListener('beforeunload', function () {
      closeEventStream();
      clearSessionKeys();
      revokeAllObjectUrls();
    });
  }

  /* 启动初始化 */
  bindEvents();
  fetchLanInfo();
})();
