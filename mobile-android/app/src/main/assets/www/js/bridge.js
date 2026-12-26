/* =========================================================
   API Key Vault · Android 移动端基础桥接、状态、DOM 与通用工具
   全中文注释，英文变量名，零外部依赖 ES Module
   ========================================================= */

export const DEFAULT_GROUPS = ['主力', '备用', '公益白嫖', '官转高稳', '测试观察'];
export const AUTO_LOCK_MS = 5 * 60 * 1000; // 5 分钟无操作自动锁定
export const STORAGE_VAULT_KEY = 'akv_mobile_vault_enc';
export const STORAGE_THEME_KEY = 'api_key_vault_theme';
export const STORAGE_CLIP_TTL_KEY = 'akv_mobile_clip_ttl';
export const STORAGE_LAN_URL_KEY = 'akv_mobile_lan_url';
export const LEGACY_STORAGE_LAN_URL_KEY = 'akv_mobile_last_lan_url';
export const WEB_FALLBACK_SALT = 'akv-mobile-web-fallback-v1';

export const THEMES = {
  obsidian: { bg: '#140e0c', isLight: false },
  porcelain: { bg: '#f5f1ea', isLight: true },
  gpt: { bg: '#141414', isLight: false },
  aurora: { bg: '#071318', isLight: false }
};

export const TAB_TITLES = {
  vault: '保险库',
  sync: '同步与密传',
  probe: '迷你探针',
  settings: '设置'
};

export const KEY_REGEX = /(?:sk-[a-zA-Z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|ak-[a-zA-Z0-9_-]{12,}|ghp_[a-zA-Z0-9]{20,})/;
export const URL_REGEX = /https?:\/\/[^\s"'<>]+/i;

// 跨模块编排钩子（由入口 app.js 统一注册，避免模块间循环依赖）
export const appHooks = {
  renderAll: function () {},
  switchTab: function () {},
  openProbeForKey: function () {},
  openEntryModal: function () {},
  testSiteSpeedAndModels: function () {},
  checkSiteBalance: function () {},
  onLockVault: function () {}
};

// ==================== 原生桥接异步回调调度表 ====================
let httpReqSeq = 0;
const pendingHttpMap = new Map();
let pendingQrResolver = null;
let pendingBiometricResolver = null;
let pendingFileImportResolver = null;
let pendingFileExportResolver = null;

// 原生 HTTP 请求完成回调
window.__onNativeHttpResult = function (requestId, resJsonStr) {
  const entry = pendingHttpMap.get(String(requestId));
  if (!entry) return;
  pendingHttpMap.delete(String(requestId));
  clearTimeout(entry.timer);
  try {
    const parsed = typeof resJsonStr === 'string' ? JSON.parse(resJsonStr) : resJsonStr;
    if (parsed && typeof parsed === 'object') {
      const ms = parsed.latencyMs != null ? parsed.latencyMs : (parsed.durationMs != null ? parsed.durationMs : 0);
      parsed.latencyMs = Number(ms) || 0;
      parsed.durationMs = parsed.latencyMs;
    }
    entry.resolve(parsed || { ok: false, status: 0, latencyMs: 0, headers: {}, body: '', error: '空响应' });
  } catch (err) {
    entry.resolve({ ok: false, status: 0, latencyMs: 0, headers: {}, body: '', error: '解析原生响应失败: ' + err.message });
  }
};

// 原生扫码完成回调（兼容原生 JSON 包装 { ok, data, error } 与纯文本）
window.__onNativeQrResult = function (text) {
  if (!pendingQrResolver) return;
  const resolve = pendingQrResolver;
  pendingQrResolver = null;
  if (typeof text !== 'string') {
    resolve('');
    return;
  }
  const trimmed = text.trim();
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && ('ok' in parsed)) {
        if (parsed.ok && typeof parsed.data === 'string') {
          resolve(parsed.data);
        } else {
          resolve('');
        }
        return;
      }
    } catch (_) {}
  }
  resolve(trimmed);
};

// 原生生物识别结果回调
window.__onNativeBiometricResult = function (jsonStr) {
  if (!pendingBiometricResolver) return;
  const resolve = pendingBiometricResolver;
  pendingBiometricResolver = null;
  try {
    const parsed = typeof jsonStr === 'string' ? JSON.parse(jsonStr) : jsonStr;
    resolve(parsed || { ok: false, error: '生物识别返回为空' });
  } catch (_) {
    resolve({ ok: false, error: '生物识别结果解析失败' });
  }
};

// 原生文件导出结果回调（SAF 导出完成/取消）
window.__onNativeFileExport = function (jsonStr) {
  if (!pendingFileExportResolver) return;
  const resolve = pendingFileExportResolver;
  pendingFileExportResolver = null;
  try {
    const parsed = typeof jsonStr === 'string' ? JSON.parse(jsonStr) : jsonStr;
    resolve(parsed || { ok: false, error: '导出返回为空' });
  } catch (_) {
    resolve({ ok: false, error: '导出结果解析失败' });
  }
};

// 原生文件导入结果回调（兼容原生 JSON 包装 { ok, filename, data, error } 与纯文本）
window.__onNativeFileImport = function (contentStr) {
  if (!pendingFileImportResolver) return;
  const resolve = pendingFileImportResolver;
  pendingFileImportResolver = null;
  if (typeof contentStr !== 'string') {
    resolve('');
    return;
  }
  const trimmed = contentStr.trim();
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && ('ok' in parsed) && ('data' in parsed)) {
        resolve(parsed.ok && typeof parsed.data === 'string' ? parsed.data : '');
        return;
      }
    } catch (_) {}
  }
  resolve(contentStr);
};

// ==================== 原生桥接封装（带浏览器降级） ====================
export const bridge = {
  isNative: function () {
    try {
      return Boolean(window.VaultNative && typeof window.VaultNative.isNative === 'function' && window.VaultNative.isNative());
    } catch (_) {
      return false;
    }
  },

  getDeviceInfo: function () {
    if (this.isNative() && typeof window.VaultNative.getDeviceInfo === 'function') {
      try {
        const raw = window.VaultNative.getDeviceInfo();
        const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
        const info = Object.assign({
          platform: 'android',
          model: 'Android',
          sdkInt: 0,
          appVersion: '1.0.0',
          biometricAvailable: false,
          biometricEnabled: false,
          hasBiometricKey: false,
          supportsStrongKeystore: false,
          biometricMode: 'none'
        }, parsed || {});
        const enrolled = Boolean(info.hasBiometricKey || info.biometricEnabled);
        info.hasBiometricKey = enrolled;
        info.biometricEnabled = enrolled;
        info.supportsStrongKeystore = Boolean(info.supportsStrongKeystore);
        if (!info.biometricMode) {
          info.biometricMode = info.biometricAvailable
            ? (info.supportsStrongKeystore ? 'strong_keystore' : 'app_fallback')
            : 'none';
        }
        return info;
      } catch (_) {}
    }
    return {
      platform: 'web-preview',
      model: 'Browser',
      sdkInt: 0,
      appVersion: '1.0.0-web',
      biometricAvailable: false,
      biometricEnabled: false,
      hasBiometricKey: false,
      supportsStrongKeystore: false,
      biometricMode: 'none'
    };
  },

  loadVaultFile: function () {
    if (this.isNative() && typeof window.VaultNative.loadVaultFile === 'function') {
      try {
        const content = window.VaultNative.loadVaultFile();
        return content && String(content).trim() ? String(content) : '';
      } catch (_) {
        return '';
      }
    }
    try {
      return localStorage.getItem(STORAGE_VAULT_KEY) || '';
    } catch (_) {
      return '';
    }
  },

  saveVaultFile: function (jsonStr) {
    if (this.isNative() && typeof window.VaultNative.saveVaultFile === 'function') {
      try {
        return Boolean(window.VaultNative.saveVaultFile(String(jsonStr)));
      } catch (_) {
        return false;
      }
    }
    try {
      localStorage.setItem(STORAGE_VAULT_KEY, String(jsonStr));
      return true;
    } catch (_) {
      return false;
    }
  },

  hasNativeVaultSession: function () {
    return Boolean(
      this.isNative() &&
      typeof window.VaultNative.unlockVaultSession === 'function' &&
      typeof window.VaultNative.saveVaultSession === 'function' &&
      typeof window.VaultNative.lockVaultSession === 'function'
    );
  },

  unlockVaultSession: function (envelopeJsonStr, password) {
    if (!this.hasNativeVaultSession()) {
      return { ok: false, error: '当前环境不支持原生会话解锁' };
    }
    try {
      const raw = window.VaultNative.unlockVaultSession(String(envelopeJsonStr), String(password));
      const res = typeof raw === 'string' ? JSON.parse(raw) : raw;
      if (!res || !res.ok) {
        return { ok: false, error: (res && res.error) || '主密码错误或文件已损坏' };
      }
      const plainStr = typeof res.data === 'string' ? res.data : JSON.stringify(res.data);
      return { ok: true, data: plainStr };
    } catch (err) {
      return { ok: false, error: '原生会话解锁异常: ' + err.message };
    }
  },

  setupVaultSession: function (plainJsonStr, password) {
    if (!this.isNative() || typeof window.VaultNative.setupVaultSession !== 'function') {
      return { ok: false, error: '当前环境不支持原生会话初始化' };
    }
    try {
      const raw = window.VaultNative.setupVaultSession(String(plainJsonStr), String(password));
      const res = typeof raw === 'string' ? JSON.parse(raw) : raw;
      if (!res || !res.ok) {
        return { ok: false, error: (res && res.error) || '创建加密保险库失败' };
      }
      const outStr = res.data == null ? '' : (typeof res.data === 'string' ? res.data : JSON.stringify(res.data));
      return { ok: true, data: outStr };
    } catch (err) {
      return { ok: false, error: '原生会话初始化异常: ' + err.message };
    }
  },

  saveVaultSession: function (plainJsonStr) {
    if (!this.hasNativeVaultSession()) {
      return { ok: false, error: '当前环境不支持原生会话保存' };
    }
    try {
      const raw = window.VaultNative.saveVaultSession(String(plainJsonStr));
      const res = typeof raw === 'string' ? JSON.parse(raw) : raw;
      if (!res || !res.ok) {
        return { ok: false, error: (res && res.error) || '保存加密保险库失败' };
      }
      const outStr = res.data == null ? '' : (typeof res.data === 'string' ? res.data : JSON.stringify(res.data));
      return { ok: true, data: outStr };
    } catch (err) {
      return { ok: false, error: '原生会话保存异常: ' + err.message };
    }
  },

  changePasswordSession: function (curPw, newPw, plainJsonStr) {
    if (!this.isNative() || typeof window.VaultNative.changePasswordSession !== 'function') {
      return { ok: false, error: '当前环境不支持原生会话改密' };
    }
    try {
      const raw = window.VaultNative.changePasswordSession(String(curPw), String(newPw), String(plainJsonStr));
      const res = typeof raw === 'string' ? JSON.parse(raw) : raw;
      if (!res || !res.ok) {
        return { ok: false, error: (res && res.error) || '更改主密码失败' };
      }
      const outStr = res.data == null ? '' : (typeof res.data === 'string' ? res.data : JSON.stringify(res.data));
      return { ok: true, data: outStr };
    } catch (err) {
      return { ok: false, error: '原生会话改密异常: ' + err.message };
    }
  },

  lockVaultSession: function () {
    if (this.isNative() && typeof window.VaultNative.lockVaultSession === 'function') {
      try {
        window.VaultNative.lockVaultSession();
      } catch (_) {}
    }
  },

  encryptVault: async function (plainJsonStr, password) {
    if (this.isNative() && typeof window.VaultNative.encryptVault === 'function') {
      try {
        const raw = window.VaultNative.encryptVault(String(plainJsonStr), String(password));
        const res = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (!res || !res.ok) {
          return { ok: false, error: (res && res.error) || '原生加密失败' };
        }
        const outStr = typeof res.data === 'string' ? res.data : JSON.stringify(res.data);
        return { ok: true, data: outStr };
      } catch (err) {
        return { ok: false, error: '原生加密异常: ' + err.message };
      }
    }
    // 浏览器测试降级：使用 LanCrypto AES-256-GCM 加密
    try {
      const obj = JSON.parse(plainJsonStr);
      const envelope = await window.LanCrypto.encryptPayload(obj, password, WEB_FALLBACK_SALT);
      return { ok: true, data: JSON.stringify(envelope) };
    } catch (err) {
      return { ok: false, error: err.message || '加密失败' };
    }
  },

  decryptVault: async function (envelopeJsonStr, password) {
    if (this.isNative() && typeof window.VaultNative.decryptVault === 'function') {
      try {
        const raw = window.VaultNative.decryptVault(String(envelopeJsonStr), String(password));
        const res = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (!res || !res.ok) {
          return { ok: false, error: (res && res.error) || '主密码错误或文件已损坏' };
        }
        const plainStr = typeof res.data === 'string' ? res.data : JSON.stringify(res.data);
        return { ok: true, data: plainStr };
      } catch (err) {
        return { ok: false, error: '原生解密异常: ' + err.message };
      }
    }
    try {
      const env = JSON.parse(envelopeJsonStr);
      const plainObj = await window.LanCrypto.decryptPayload(env, password, WEB_FALLBACK_SALT);
      return { ok: true, data: JSON.stringify(plainObj) };
    } catch (_) {
      return { ok: false, error: '主密码错误或密文损坏' };
    }
  },

  copySensitive: async function (text, clearAfterSec) {
    const sec = Number(clearAfterSec) || 30;
    if (this.isNative() && typeof window.VaultNative.copySensitive === 'function') {
      try {
        window.VaultNative.copySensitive(String(text), sec);
        startClipboardCountdown(sec);
        return true;
      } catch (_) {}
    }
    let copied = false;
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(String(text));
        copied = true;
      } catch (_) {}
    }
    if (!copied) {
      const ta = document.createElement('textarea');
      ta.value = String(text);
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-9999px';
      document.body.appendChild(ta);
      ta.select();
      try {
        copied = document.execCommand('copy');
      } catch (_) {}
      document.body.removeChild(ta);
    }
    if (copied) {
      startClipboardCountdown(sec);
    }
    return copied;
  },

  openExternalUrl: function (url) {
    const clean = String(url || '').trim();
    if (!/^https?:\/\//i.test(clean)) return false;
    if (this.isNative() && typeof window.VaultNative.openExternalUrl === 'function') {
      try {
        return Boolean(window.VaultNative.openExternalUrl(clean));
      } catch (_) {
        return false;
      }
    }
    try {
      window.open(clean, '_blank', 'noopener,noreferrer');
      return true;
    } catch (_) {
      return false;
    }
  },

  saveToDownloads: function (filename, mimeType, base64Data) {
    const name = String(filename || 'attachment.bin');
    const mime = String(mimeType || 'application/octet-stream');
    const b64 = String(base64Data || '');
    if (this.isNative() && typeof window.VaultNative.saveToDownloads === 'function') {
      try {
        const raw = window.VaultNative.saveToDownloads(name, mime, b64);
        return JSON.parse(raw);
      } catch (err) {
        return { ok: false, error: err.message || '保存失败' };
      }
    }
    // 浏览器降级下载
    try {
      const pure = b64.indexOf('base64,') >= 0 ? b64.split('base64,')[1] : b64;
      const bin = atob(pure);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const blob = new Blob([bytes], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
      return { ok: true, savedPath: 'Download/APIKEYVAULT/' + name, size: bytes.length };
    } catch (err) {
      return { ok: false, error: err.message || '浏览器保存失败' };
    }
  },

  _execHttpRequest: function (opts, transport) {
    const url = String(opts.url || '');
    const method = String(opts.method || 'GET').toUpperCase();
    const headers = opts.headers || {};
    const body = opts.body != null ? (typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body)) : '';
    const timeoutMs = Number(opts.timeoutMs) || 20000;
    const allowInsecureHttp = Boolean(opts.allowInsecureHttp);
    const pinnedCertSha256 = typeof opts.pinnedCertSha256 === 'string' ? opts.pinnedCertSha256.trim() : '';

    let nativeFn = null;
    if (this.isNative()) {
      if (transport === 'lan') {
        if (typeof window.VaultNative.lanHttpRequest === 'function') {
          nativeFn = function (p) { return window.VaultNative.lanHttpRequest(p); };
        } else if (typeof window.VaultNative.nativeHttpRequest === 'function') {
          nativeFn = function (p) { return window.VaultNative.nativeHttpRequest(p); };
        } else if (typeof window.VaultNative.httpRequest === 'function') {
          nativeFn = function (p) { return window.VaultNative.httpRequest(p); };
        }
      } else {
        if (typeof window.VaultNative.httpRequest === 'function') {
          nativeFn = function (p) { return window.VaultNative.httpRequest(p); };
        } else if (typeof window.VaultNative.nativeHttpRequest === 'function') {
          nativeFn = function (p) { return window.VaultNative.nativeHttpRequest(p); };
        }
      }
    }

    if (nativeFn) {
      const requestId = 'req_' + (++httpReqSeq) + '_' + Date.now();
      return new Promise(function (resolve) {
        const timer = setTimeout(function () {
          pendingHttpMap.delete(requestId);
          resolve({ ok: false, status: 0, latencyMs: timeoutMs, headers: {}, body: '', error: '请求超时' });
        }, timeoutMs + 2000);

        const record = { resolve: resolve, timer: timer };
        pendingHttpMap.set(requestId, record);

        try {
          const payloadObj = {
            requestId: requestId,
            url: url,
            method: method,
            headers: headers,
            body: body,
            timeoutMs: timeoutMs
          };
          if (allowInsecureHttp) {
            payloadObj.allowInsecureHttp = true;
          }
          if (pinnedCertSha256 && /^https:\/\//i.test(url)) {
            payloadObj.pinnedCertSha256 = pinnedCertSha256;
          }
          const payload = JSON.stringify(payloadObj);
          const returnedId = nativeFn(payload);
          if (typeof returnedId === 'string' && returnedId && returnedId !== requestId) {
            pendingHttpMap.delete(requestId);
            pendingHttpMap.set(returnedId, record);
          }
        } catch (err) {
          clearTimeout(timer);
          pendingHttpMap.delete(requestId);
          resolve({ ok: false, status: 0, latencyMs: 0, headers: {}, body: '', error: '调用原生网络失败: ' + err.message });
        }
      });
    }

    // 浏览器降级 fetch
    const controller = new AbortController();
    const startedAt = performance.now();
    const fetchTimer = setTimeout(function () { controller.abort(); }, timeoutMs);
    const fetchOpts = { method: method, headers: headers, signal: controller.signal };
    if (method !== 'GET' && method !== 'HEAD' && body) {
      fetchOpts.body = body;
    }

    return fetch(url, fetchOpts)
      .then(function (res) {
        return res.text().then(function (text) {
          clearTimeout(fetchTimer);
          const outHeaders = {};
          res.headers.forEach(function (v, k) { outHeaders[k.toLowerCase()] = v; });
          return {
            ok: res.ok,
            status: res.status,
            latencyMs: Math.round(performance.now() - startedAt),
            headers: outHeaders,
            body: text,
            error: res.ok ? '' : ('HTTP ' + res.status)
          };
        });
      })
      .catch(function (err) {
        clearTimeout(fetchTimer);
        return {
          ok: false,
          status: 0,
          latencyMs: Math.round(performance.now() - startedAt),
          headers: {},
          body: '',
          error: err && err.name === 'AbortError' ? '请求超时' : (err ? err.message : '网络请求失败')
        };
      });
  },

  httpRequest: function (opts) {
    return this._execHttpRequest(opts, 'default');
  },

  lanHttpRequest: function (opts) {
    return this._execHttpRequest(opts, 'lan');
  },

  startQrScan: function () {
    if (this.isNative() && typeof window.VaultNative.startQrScan === 'function') {
      return new Promise(function (resolve) {
        pendingQrResolver = resolve;
        try {
          window.VaultNative.startQrScan();
        } catch (_) {
          pendingQrResolver = null;
          resolve('');
        }
      });
    }
    showToast('扫码功能需在 Android 客户端内使用', 'err');
    return Promise.resolve('');
  },

  enableBiometric: function (masterPassword, allowFallback) {
    if (this.isNative() && typeof window.VaultNative.enableBiometric === 'function') {
      return new Promise(function (resolve) {
        pendingBiometricResolver = resolve;
        try {
          let ret;
          try {
            ret = window.VaultNative.enableBiometric(String(masterPassword), Boolean(allowFallback));
          } catch (_) {
            ret = window.VaultNative.enableBiometric(String(masterPassword));
          }
          if (typeof ret === 'string' && ret.trim().startsWith('{')) {
            pendingBiometricResolver = null;
            resolve(JSON.parse(ret));
          }
        } catch (err) {
          pendingBiometricResolver = null;
          resolve({ ok: false, error: err.message || '启用生物识别失败' });
        }
      });
    }
    return Promise.resolve({ ok: false, error: '当前环境不支持硬件生物识别' });
  },

  unlockWithBiometric: function () {
    if (this.isNative() && typeof window.VaultNative.unlockWithBiometric === 'function') {
      return new Promise(function (resolve) {
        pendingBiometricResolver = resolve;
        try {
          window.VaultNative.unlockWithBiometric();
        } catch (err) {
          pendingBiometricResolver = null;
          resolve({ ok: false, error: err.message || '调用生物识别失败' });
        }
      });
    }
    return Promise.resolve({ ok: false, error: '当前环境不支持硬件生物识别' });
  },

  clearBiometric: function () {
    if (this.isNative() && typeof window.VaultNative.clearBiometric === 'function') {
      try {
        window.VaultNative.clearBiometric();
        return true;
      } catch (_) {}
    }
    return true;
  },

  setStatusBarTheme: function (bgHex, isLight) {
    if (this.isNative() && typeof window.VaultNative.setStatusBarTheme === 'function') {
      try {
        window.VaultNative.setStatusBarTheme(String(bgHex), Boolean(isLight));
      } catch (_) {}
    }
  },

  exportFile: function (filename, contentStr) {
    if (this.isNative() && typeof window.VaultNative.exportFile === 'function') {
      return new Promise(function (resolve) {
        pendingFileExportResolver = resolve;
        try {
          window.VaultNative.exportFile(String(filename), String(contentStr));
        } catch (err) {
          pendingFileExportResolver = null;
          resolve({ ok: false, error: (err && err.message) || '调用原生导出失败' });
        }
      });
    }
    try {
      const blob = new Blob([contentStr], { type: 'application/json;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
      return Promise.resolve({ ok: true, filename: filename });
    } catch (err) {
      return Promise.resolve({ ok: false, error: (err && err.message) || '导出失败' });
    }
  },

  importFile: function () {
    if (this.isNative() && typeof window.VaultNative.importFile === 'function') {
      return new Promise(function (resolve) {
        pendingFileImportResolver = resolve;
        try {
          window.VaultNative.importFile();
        } catch (_) {
          pendingFileImportResolver = null;
          resolve('');
        }
      });
    }
    return new Promise(function (resolve) {
      const input = dom.browserFileInput;
      if (!input) return resolve('');
      input.value = '';
      input.onchange = function () {
        const file = input.files && input.files[0];
        if (!file) return resolve('');
        const reader = new FileReader();
        reader.onload = function () { resolve(String(reader.result || '')); };
        reader.onerror = function () { resolve(''); };
        reader.readAsText(file, 'utf-8');
      };
      input.click();
    });
  }
};

// ==================== 全局应用状态 ====================
export const state = {
  deviceInfo: bridge.getDeviceInfo(),
  theme: loadSavedTheme(),
  clipboardTtl: loadSavedClipboardTtl(),
  unlocked: false,
  masterPassword: '',
  unlockFailCount: 0,
  unlockLockUntil: 0,
  lastEnvelopeJson: '',
  vault: { version: 1, groups: DEFAULT_GROUPS.slice(), entries: [] },
  activeTab: 'vault',
  searchQuery: '',
  selectedGroup: '全部',
  expandedIds: new Set(),
  lastActivityAt: Date.now(),
  clipboardTimer: null,
  clipboardRemaining: 0,
  confirmCallback: null,
  confirmCancelCallback: null,
  syncSnapshots: [],
  lan: {
    paired: false,
    baseUrl: '',
    pinnedCertSha256: '',
    tlsEnabled: false,
    mhf: '',
    mhfParams: null,
    sessionSalt: '',
    sessionId: '',
    authKeyHex: '',
    roomKeyBytes: null,
    messages: [],
    decryptedMap: new Map(),
    pollTimer: null,
    syncActive: false,
    syncCancelled: false,
    syncProposalId: ''
  },
  probeLastReply: '',
  probeLastReasoning: ''
};

// ==================== DOM 引用缓存 ====================
export const dom = {
  authView: document.getElementById('auth-view'),
  authSubtitle: document.getElementById('auth-subtitle'),
  setupForm: document.getElementById('setup-form'),
  setupPassword: document.getElementById('setup-password'),
  setupPasswordConfirm: document.getElementById('setup-password-confirm'),
  setupStrengthBars: document.getElementById('setup-strength-bars'),
  setupStrengthLabel: document.getElementById('setup-strength-label'),
  setupError: document.getElementById('setup-error'),
  btnSetupSubmit: document.getElementById('btn-setup-submit'),
  btnSetupImport: document.getElementById('btn-setup-import'),

  unlockForm: document.getElementById('unlock-form'),
  unlockPassword: document.getElementById('unlock-password'),
  unlockError: document.getElementById('unlock-error'),
  btnUnlockSubmit: document.getElementById('btn-unlock-submit'),
  btnBiometricUnlock: document.getElementById('btn-biometric-unlock'),
  btnUnlockImport: document.getElementById('btn-unlock-import'),

  appShell: document.getElementById('app-shell'),
  topBarTitle: document.getElementById('top-bar-title'),
  vaultCountPill: document.getElementById('vault-count-pill'),
  btnTopLock: document.getElementById('btn-top-lock'),

  vaultSearch: document.getElementById('vault-search'),
  btnSearchClear: document.getElementById('btn-search-clear'),
  groupFilterBar: document.getElementById('group-filter-bar'),
  vaultList: document.getElementById('vault-list'),
  vaultEmpty: document.getElementById('vault-empty'),
  btnFabAdd: document.getElementById('btn-fab-add'),

  lanPairCard: document.getElementById('lan-pair-card'),
  lanConnectedWrap: document.getElementById('lan-connected-wrap'),
  btnScanQr: document.getElementById('btn-scan-qr'),
  lanConnectForm: document.getElementById('lan-connect-form'),
  lanUrlInput: document.getElementById('lan-url-input'),
  lanFpField: document.getElementById('lan-fp-field'),
  lanFpInput: document.getElementById('lan-fp-input'),
  lanFpStatusPill: document.getElementById('lan-fp-status-pill'),
  lanFpHint: document.getElementById('lan-fp-hint'),
  lanPinInput: document.getElementById('lan-pin-input'),
  lanConnectError: document.getElementById('lan-connect-error'),
  btnLanConnect: document.getElementById('btn-lan-connect'),
  lanConnectedUrl: document.getElementById('lan-connected-url'),
  lanSecurityBadges: document.getElementById('lan-security-badges'),
  lanProtoBadge: document.getElementById('lan-proto-badge'),
  lanTlsBadge: document.getElementById('lan-tls-badge'),
  lanFpPreview: document.getElementById('lan-fp-preview'),
  btnLanDisconnect: document.getElementById('btn-lan-disconnect'),
  syncStatusBadge: document.getElementById('sync-status-badge'),
  desktopPushBox: document.getElementById('desktop-push-box'),
  desktopPushSub: document.getElementById('desktop-push-sub'),
  btnAcceptDesktopPush: document.getElementById('btn-accept-desktop-push'),
  syncProgressBox: document.getElementById('sync-progress-box'),
  syncProgressTitle: document.getElementById('sync-progress-title'),
  syncProgressSub: document.getElementById('sync-progress-sub'),
  btnSyncCancel: document.getElementById('btn-sync-cancel'),
  btnStartSync: document.getElementById('btn-start-sync'),
  syncUndoBox: document.getElementById('sync-undo-box'),
  syncUndoMeta: document.getElementById('sync-undo-meta'),
  btnSyncHistory: document.getElementById('btn-sync-history'),
  btnUndoLastSync: document.getElementById('btn-undo-last-sync'),
  btnLanRefresh: document.getElementById('btn-lan-refresh'),
  lanSendForm: document.getElementById('lan-send-form'),
  lanMsgInput: document.getElementById('lan-msg-input'),
  lanBurnToggle: document.getElementById('lan-burn-toggle'),
  lanTtlSelect: document.getElementById('lan-ttl-select'),
  btnLanSend: document.getElementById('btn-lan-send'),
  lanInboxCount: document.getElementById('lan-inbox-count'),
  lanInboxList: document.getElementById('lan-inbox-list'),

  probeForm: document.getElementById('probe-form'),
  probeSiteSelect: document.getElementById('probe-site-select'),
  probeHttpRiskBadge: document.getElementById('probe-http-risk-badge'),
  probeKeySelect: document.getElementById('probe-key-select'),
  probeProtocolSelect: document.getElementById('probe-protocol-select'),
  probeModelInput: document.getElementById('probe-model-input'),
  btnProbeModelPicker: document.getElementById('btn-probe-model-picker'),
  btnProbeFetchModels: document.getElementById('btn-probe-fetch-models'),
  probePromptInput: document.getElementById('probe-prompt-input'),
  btnProbeSend: document.getElementById('btn-probe-send'),
  probeResultCard: document.getElementById('probe-result-card'),
  probeStatusBadge: document.getElementById('probe-status-badge'),
  probeLatencyBadge: document.getElementById('probe-latency-badge'),
  btnProbeCopy: document.getElementById('btn-probe-copy'),
  probeTokensBar: document.getElementById('probe-tokens-bar'),
  probeHintBox: document.getElementById('probe-hint-box'),
  probeReplyText: document.getElementById('probe-reply-text'),

  themeSwatchGrid: document.getElementById('theme-swatch-grid'),
  biometricToggle: document.getElementById('biometric-toggle'),
  biometricModeBadge: document.getElementById('biometric-mode-badge'),
  biometricSettingDesc: document.getElementById('biometric-setting-desc'),
  clipboardTtlGroup: document.getElementById('clipboard-ttl-group'),
  btnChangePassword: document.getElementById('btn-change-password'),
  changePasswordModal: document.getElementById('change-password-modal'),
  btnCloseCpModal: document.getElementById('btn-close-cp-modal'),
  btnCpCancel: document.getElementById('btn-cp-cancel'),
  changePasswordForm: document.getElementById('change-password-form'),
  cpCurrent: document.getElementById('cp-current'),
  cpNew: document.getElementById('cp-new'),
  cpConfirm: document.getElementById('cp-confirm'),
  cpStrengthBars: document.getElementById('cp-strength-bars'),
  cpStrengthLabel: document.getElementById('cp-strength-label'),
  cpError: document.getElementById('cp-error'),
  btnCpSubmit: document.getElementById('btn-cp-submit'),
  btnExportVault: document.getElementById('btn-export-vault'),
  btnImportVault: document.getElementById('btn-import-vault'),
  btnSettingsLock: document.getElementById('btn-settings-lock'),
  infoPlatform: document.getElementById('info-platform'),
  infoModel: document.getElementById('info-model'),
  infoVersion: document.getElementById('info-version'),
  infoStats: document.getElementById('info-stats'),

  entryModal: document.getElementById('entry-modal'),
  entryModalTitle: document.getElementById('entry-modal-title'),
  btnCloseEntryModal: document.getElementById('btn-close-entry-modal'),
  btnCancelEntry: document.getElementById('btn-cancel-entry'),
  entryForm: document.getElementById('entry-form'),
  entryId: document.getElementById('entry-id'),
  entryName: document.getElementById('entry-name'),
  entryBaseUrl: document.getElementById('entry-baseurl'),
  entryProvider: document.getElementById('entry-provider'),
  entryGroup: document.getElementById('entry-group'),
  btnEntryGroupPicker: document.getElementById('btn-entry-group-picker'),
  entryKeysEditor: document.getElementById('entry-keys-editor'),
  btnAddKeyRow: document.getElementById('btn-add-key-row'),
  entryTags: document.getElementById('entry-tags'),
  entrySiteUrl: document.getElementById('entry-siteurl'),
  entryNotes: document.getElementById('entry-notes'),
  entryPinned: document.getElementById('entry-pinned'),

  confirmModal: document.getElementById('confirm-modal'),
  confirmTitle: document.getElementById('confirm-title'),
  confirmMessage: document.getElementById('confirm-message'),
  btnConfirmCancel: document.getElementById('btn-confirm-cancel'),
  btnConfirmOk: document.getElementById('btn-confirm-ok'),

  importVerifyModal: document.getElementById('import-verify-modal'),
  importVerifyForm: document.getElementById('import-verify-form'),
  importVerifyPassword: document.getElementById('import-verify-password'),
  importVerifyError: document.getElementById('import-verify-error'),
  btnImportVerifyCancel: document.getElementById('btn-import-verify-cancel'),
  btnImportVerifyOk: document.getElementById('btn-import-verify-ok'),

  biometricVerifyModal: document.getElementById('biometric-verify-modal'),
  biometricVerifyForm: document.getElementById('biometric-verify-form'),
  biometricVerifyPassword: document.getElementById('biometric-verify-password'),
  biometricVerifyError: document.getElementById('biometric-verify-error'),
  btnBiometricVerifyCancel: document.getElementById('btn-biometric-verify-cancel'),
  btnBiometricVerifyOk: document.getElementById('btn-biometric-verify-ok'),

  clipboardPill: document.getElementById('clipboard-pill'),
  clipboardPillText: document.getElementById('clipboard-pill-text'),
  toastContainer: document.getElementById('toast-container'),
  browserFileInput: document.getElementById('browser-file-input')
};

// ==================== 通用工具函数 ====================
export function esc(val) {
  return String(val == null ? '' : val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function genId() {
  const cryptoObj = (typeof window !== 'undefined' && window.crypto) || (typeof globalThis !== 'undefined' && globalThis.crypto);
  if (cryptoObj && typeof cryptoObj.randomUUID === 'function') {
    return cryptoObj.randomUUID();
  }
  if (cryptoObj && typeof cryptoObj.getRandomValues === 'function') {
    const bytes = new Uint8Array(16);
    cryptoObj.getRandomValues(bytes);
    // RFC 4122 UUID v4：设置版本位 (0100) 与变体位 (10xx)
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = [];
    for (let i = 0; i < 16; i++) {
      hex.push((bytes[i] < 16 ? '0' : '') + bytes[i].toString(16));
    }
    return (
      hex[0] + hex[1] + hex[2] + hex[3] + '-' +
      hex[4] + hex[5] + '-' +
      hex[6] + hex[7] + '-' +
      hex[8] + hex[9] + '-' +
      hex[10] + hex[11] + hex[12] + hex[13] + hex[14] + hex[15]
    );
  }
  throw new Error('当前运行环境缺少安全随机数生成器 (crypto.getRandomValues)');
}

export function loadSavedLanUrl() {
  try {
    const current = localStorage.getItem(STORAGE_LAN_URL_KEY);
    const legacy = localStorage.getItem(LEGACY_STORAGE_LAN_URL_KEY);
    if (current) {
      if (legacy !== null) {
        localStorage.removeItem(LEGACY_STORAGE_LAN_URL_KEY);
      }
      return current;
    }
    if (legacy) {
      localStorage.setItem(STORAGE_LAN_URL_KEY, legacy);
      localStorage.removeItem(LEGACY_STORAGE_LAN_URL_KEY);
      return legacy;
    }
  } catch (_) {}
  return '';
}

export function saveLanUrl(rawUrl) {
  try {
    localStorage.setItem(STORAGE_LAN_URL_KEY, String(rawUrl || ''));
    localStorage.removeItem(LEGACY_STORAGE_LAN_URL_KEY);
  } catch (_) {}
}

export function maskKey(key) {
  const s = String(key || '');
  if (s.length <= 12) return s;
  return s.slice(0, 7) + '…' + s.slice(-4);
}

export function loadSavedTheme() {
  try {
    const saved = localStorage.getItem(STORAGE_THEME_KEY);
    if (saved && THEMES[saved]) return saved;
  } catch (_) {}
  return 'obsidian';
}

export function loadSavedClipboardTtl() {
  try {
    const v = Number(localStorage.getItem(STORAGE_CLIP_TTL_KEY));
    if (v === 15 || v === 30 || v === 60) return v;
  } catch (_) {}
  return 30;
}

export function applyTheme(themeId, persist) {
  if (!THEMES[themeId]) return;
  state.theme = themeId;
  const cfg = THEMES[themeId];
  document.documentElement.setAttribute('data-theme', themeId);
  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) metaTheme.setAttribute('content', cfg.bg);
  bridge.setStatusBarTheme(cfg.bg, cfg.isLight);
  if (persist) {
    try { localStorage.setItem(STORAGE_THEME_KEY, themeId); } catch (_) {}
  }
  const swatches = dom.themeSwatchGrid.querySelectorAll('[data-theme-id]');
  for (let i = 0; i < swatches.length; i++) {
    swatches[i].classList.toggle('is-active', swatches[i].getAttribute('data-theme-id') === themeId);
  }
}

export function showToast(msg, type) {
  const el = document.createElement('div');
  el.className = 'toast' + (type === 'ok' ? ' is-ok' : (type === 'err' ? ' is-err' : ''));
  el.textContent = msg;
  dom.toastContainer.appendChild(el);
  setTimeout(function () {
    if (el.parentNode) el.parentNode.removeChild(el);
  }, 2600);
}

export function startClipboardCountdown(seconds) {
  if (state.clipboardTimer) {
    clearInterval(state.clipboardTimer);
    state.clipboardTimer = null;
  }
  state.clipboardRemaining = Math.max(1, Math.round(seconds));
  dom.clipboardPill.classList.remove('hidden');
  dom.clipboardPillText.textContent = '剪贴板将在 ' + state.clipboardRemaining + 's 后自动清空';

  state.clipboardTimer = setInterval(function () {
    state.clipboardRemaining -= 1;
    if (state.clipboardRemaining <= 0) {
      clearInterval(state.clipboardTimer);
      state.clipboardTimer = null;
      dom.clipboardPillText.textContent = '剪贴板已自动清空';
      // 浏览器降级尝试写入空字符串
      if (!bridge.isNative() && navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText('').catch(function () {});
      }
      setTimeout(function () {
        if (!state.clipboardTimer) {
          dom.clipboardPill.classList.add('hidden');
        }
      }, 1600);
    } else {
      dom.clipboardPillText.textContent = '剪贴板将在 ' + state.clipboardRemaining + 's 后自动清空';
    }
  }, 1000);
}

export function openConfirm(title, message, onConfirm, options) {
  const opts = options && typeof options === 'object' ? options : {};
  dom.confirmTitle.textContent = title;
  dom.confirmMessage.textContent = message;
  dom.btnConfirmOk.textContent = opts.okText || '确认';
  dom.btnConfirmCancel.textContent = opts.cancelText || '取消';
  dom.btnConfirmOk.className = opts.okClass || 'btn btn-danger';
  state.confirmCallback = onConfirm;
  state.confirmCancelCallback = typeof opts.onCancel === 'function' ? opts.onCancel : null;
  dom.confirmModal.classList.remove('hidden');
}

export function closeConfirm(invokeCancel) {
  const cancelCb = invokeCancel ? state.confirmCancelCallback : null;
  dom.confirmModal.classList.add('hidden');
  state.confirmCallback = null;
  state.confirmCancelCallback = null;
  if (typeof cancelCb === 'function') cancelCb();
}

export function confirmAsync(title, message, options) {
  return new Promise(function (resolve) {
    const opts = Object.assign({}, options || {}, {
      onCancel: function () { resolve(false); }
    });
    openConfirm(title, message, function () { resolve(true); }, opts);
  });
}

// 判断主机是否属于本地回环或私有局域网网段
export function isLanOrLocalHost(hostname) {
  const h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return false;
  if (h === 'localhost' || h === '::1') return true;
  if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(h)) return true;
  return false;
}

// 判断 URL 是否为非局域网的明文 HTTP 请求
export function isPublicCleartextHttp(rawUrl) {
  const clean = String(rawUrl || '').trim();
  if (!/^http:\/\//i.test(clean)) return false;
  try {
    const u = new URL(clean);
    if (u.protocol !== 'http:') return false;
    return !isLanOrLocalHost(u.hostname);
  } catch (_) {
    return false;
  }
}

// 带非局域网明文 HTTP 策略弹窗二次确认的通用请求封装
export async function httpRequestWithPolicyConfirm(opts) {
  const res = await bridge.httpRequest(opts);
  if (res && res.policyBlocked && !opts.allowInsecureHttp) {
    const allowed = await confirmAsync(
      '明文 HTTP 传输风险',
      '检测到非局域网明文 HTTP 请求，传输内容未加密，是否仅本次允许发送？',
      { okText: '仅本次允许', cancelText: '取消', okClass: 'btn btn-warn' }
    );
    if (!allowed) {
      return Object.assign({}, res, { error: '已取消非局域网明文 HTTP 请求' });
    }
    const retryRes = await bridge.httpRequest(Object.assign({}, opts, { allowInsecureHttp: true }));
    if (retryRes && typeof retryRes === 'object') {
      retryRes._approvedInsecureHttp = true;
    }
    return retryRes;
  }
  return res;
}

export function evaluatePasswordStrength(pw) {
  const s = String(pw || '');
  if (s.length === 0) return { level: 0, label: '请输入至少 8 位字符' };
  if (s.length < 8) return { level: 1, label: '密码过短（至少 8 位）' };
  let score = 1;
  if (s.length >= 12) score += 1;
  if (/[a-z]/.test(s) && /[A-Z]/.test(s)) score += 1;
  if (/\d/.test(s) && /[^a-zA-Z0-9]/.test(s)) score += 1;
  score = Math.min(4, Math.max(1, score));
  const labels = ['', '强度：弱', '强度：中等', '强度：良好', '强度：极强'];
  return { level: score, label: labels[score] };
}

// ==================== 数据规范化、合并与持久化 ====================
export function normalizeVaultData(raw) {
  const obj = raw && typeof raw === 'object' ? raw : {};
  const groups = Array.isArray(obj.groups) && obj.groups.length
    ? Array.from(new Set(obj.groups.map(function (g) { return String(g || '').trim(); }).filter(Boolean)))
    : DEFAULT_GROUPS.slice();
  const rawEntries = Array.isArray(obj.entries) ? obj.entries : [];
  const entries = rawEntries.map(normalizeEntry).filter(Boolean);
  const deletedIds = {};
  if (obj.deletedIds && typeof obj.deletedIds === 'object' && !Array.isArray(obj.deletedIds)) {
    Object.keys(obj.deletedIds).forEach(function (k) {
      if (k && typeof obj.deletedIds[k] === 'string') {
        deletedIds[k] = obj.deletedIds[k];
      }
    });
  }
  return { version: 1, groups: groups, entries: entries, deletedIds: deletedIds };
}

export function sanitizeLastTest(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const lat = Number(raw.latencyMs);
  const statusStr = raw.status != null && String(raw.status).trim() ? String(raw.status).trim().slice(0, 16) : '';
  return {
    ok: Boolean(raw.ok),
    latencyMs: Number.isFinite(lat) ? Math.max(0, Math.round(lat)) : null,
    status: statusStr,
    checkedAt: raw.checkedAt ? String(raw.checkedAt).slice(0, 40) : '',
    error: raw.error ? String(raw.error).slice(0, 200) : '',
    hint: raw.hint ? String(raw.hint).slice(0, 200) : ''
  };
}

export function sanitizeLastPing(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const lat = Number(raw.latencyMs);
  const ttft = raw.ttftMs != null ? Number(raw.ttftMs) : NaN;
  const statusStr = raw.status != null && String(raw.status).trim() ? String(raw.status).trim().slice(0, 16) : '';
  return {
    ok: Boolean(raw.ok),
    latencyMs: Number.isFinite(lat) ? Math.max(0, Math.round(lat)) : null,
    ttftMs: Number.isFinite(ttft) ? Math.max(0, Math.round(ttft)) : null,
    status: statusStr,
    model: raw.model ? String(raw.model).slice(0, 120) : '',
    reply: raw.reply ? String(raw.reply).slice(0, 500) : '',
    error: raw.error ? String(raw.error).slice(0, 200) : '',
    hint: raw.hint ? String(raw.hint).slice(0, 200) : '',
    checkedAt: raw.checkedAt ? String(raw.checkedAt).slice(0, 40) : ''
  };
}

export function sanitizeLastBalance(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const allowedCurrencies = ['$', '¥', '€', '£', 'USD', 'CNY'];
  const rawCur = String(raw.currency || '$').trim();
  const currency = allowedCurrencies.indexOf(rawCur) >= 0 ? rawCur : '$';
  const rem = raw.remainingUsd != null ? Number(raw.remainingUsd) : NaN;
  const tot = raw.totalUsd != null ? Number(raw.totalUsd) : NaN;
  const used = raw.usedUsd != null ? Number(raw.usedUsd) : NaN;
  return {
    ok: Boolean(raw.ok),
    unlimited: Boolean(raw.unlimited),
    currency: currency,
    scope: raw.scope === 'wallet' ? 'wallet' : 'token',
    remainingUsd: Number.isFinite(rem) ? rem : null,
    totalUsd: Number.isFinite(tot) ? tot : null,
    usedUsd: Number.isFinite(used) ? used : null,
    source: raw.source ? String(raw.source).slice(0, 80) : '',
    error: raw.error ? String(raw.error).slice(0, 200) : '',
    checkedAt: raw.checkedAt ? String(raw.checkedAt).slice(0, 40) : ''
  };
}

export function normalizeEntry(item) {
  if (!item || typeof item !== 'object') return null;
  const now = new Date().toISOString();
  let keys = [];
  if (Array.isArray(item.keys) && item.keys.length > 0) {
    keys = item.keys
      .filter(function (k) { return k && String(k.key || '').trim(); })
      .map(function (k, idx) {
        return {
          id: String(k.id || '').trim() || genId(),
          label: String(k.label || '').trim() || (idx === 0 ? '默认 Key' : 'Key ' + (idx + 1)),
          key: String(k.key).trim(),
          note: String(k.note || '').trim(),
          lastBalance: sanitizeLastBalance(k.lastBalance)
        };
      });
  } else if (item.apiKey && String(item.apiKey).trim()) {
    keys = [{
      id: genId(),
      label: '默认 Key',
      key: String(item.apiKey).trim(),
      note: '',
      lastBalance: sanitizeLastBalance(item.lastBalance)
    }];
  }
  const tags = Array.isArray(item.tags)
    ? item.tags.map(function (t) { return String(t || '').trim(); }).filter(Boolean)
    : (typeof item.tags === 'string'
      ? item.tags.split(/[,，\s]+/).map(function (t) { return t.trim(); }).filter(Boolean)
      : []);
  const models = Array.isArray(item.models)
    ? Array.from(new Set(item.models.map(function (m) { return String(m || '').trim(); }).filter(Boolean)))
    : [];

  return {
    id: String(item.id || '').trim() || genId(),
    name: String(item.name || '').trim() || '未命名站点',
    baseUrl: String(item.baseUrl || '').trim().replace(/\/+$/, ''),
    apiKey: keys[0] ? keys[0].key : '',
    keys: keys,
    siteUrl: String(item.siteUrl || '').trim(),
    providerType: String(item.providerType || 'new-api').trim() || 'new-api',
    group: String(item.group || '默认').trim() || '默认',
    tags: tags,
    notes: String(item.notes || '').trim(),
    models: models,
    pinned: Boolean(item.pinned),
    lastTest: sanitizeLastTest(item.lastTest),
    lastPing: sanitizeLastPing(item.lastPing),
    lastBalance: sanitizeLastBalance(item.lastBalance),
    balanceConfig: item.balanceConfig || null,
    createdAt: item.createdAt || now,
    updatedAt: item.updatedAt || now
  };
}

export function clampSyncTimestamp(val, nowMs) {
  const maxTs = nowMs + 5 * 60 * 1000;
  const ts = typeof val === 'number' ? val : Date.parse(String(val || ''));
  if (!Number.isFinite(ts) || ts <= 0) return 0;
  return Math.min(ts, maxTs);
}

// 按 updatedAt 与 deletedIds 墓碑合并本地与远端保险库条目
export function syncMergeEntries(localVault, remoteVault, nowMs) {
  const refNow = Number(nowMs) || Date.now();
  const mergedDeleted = {};
  const absorbDeleted = function (src) {
    if (!src || typeof src !== 'object') return;
    Object.keys(src).forEach(function (id) {
      const ts = clampSyncTimestamp(src[id], refNow);
      if (ts > 0 && (!mergedDeleted[id] || ts > mergedDeleted[id])) {
        mergedDeleted[id] = ts;
      }
    });
  };
  absorbDeleted(localVault && localVault.deletedIds);
  absorbDeleted(remoteVault && remoteVault.deletedIds);

  const remoteById = new Map();
  ((remoteVault && remoteVault.entries) || []).forEach(function (e) { remoteById.set(e.id, e); });
  const localById = new Map();
  ((localVault && localVault.entries) || []).forEach(function (e) { localById.set(e.id, e); });

  const allIds = new Set();
  remoteById.forEach(function (_, id) { allIds.add(id); });
  localById.forEach(function (_, id) { allIds.add(id); });

  const mergedEntries = [];
  allIds.forEach(function (id) {
    const rEntry = remoteById.get(id) || null;
    const lEntry = localById.get(id) || null;
    const rTs = rEntry ? clampSyncTimestamp(rEntry.updatedAt, refNow) : 0;
    const lTs = lEntry ? clampSyncTimestamp(lEntry.updatedAt, refNow) : 0;
    let winner = null;
    let other = null;
    let winnerTs = 0;

    if (rEntry && lEntry) {
      if (rTs >= lTs) {
        winner = Object.assign({}, rEntry, { keys: (rEntry.keys || []).slice() });
        other = lEntry;
        winnerTs = rTs;
      } else {
        winner = Object.assign({}, lEntry, { keys: (lEntry.keys || []).slice() });
        other = rEntry;
        winnerTs = lTs;
      }
      const keySeen = new Set((winner.keys || []).map(function (k) { return k.key; }));
      (other.keys || []).forEach(function (ok) {
        if (ok && ok.key && !keySeen.has(ok.key)) {
          winner.keys.push(ok);
          keySeen.add(ok.key);
        }
      });
      if (winner.keys.length && !winner.apiKey) winner.apiKey = winner.keys[0].key;
    } else if (rEntry) {
      winner = rEntry;
      winnerTs = rTs;
    } else if (lEntry) {
      winner = lEntry;
      winnerTs = lTs;
    }

    if (!winner) return;
    const delTs = mergedDeleted[id] || 0;
    if (delTs > 0 && delTs >= winnerTs) {
      // 墓碑时间更新或相等，遵循删除记录
      return;
    }
    if (delTs > 0 && winnerTs > delTs) {
      delete mergedDeleted[id];
    }
    if (winnerTs > 0) {
      winner.updatedAt = new Date(winnerTs).toISOString();
    }
    mergedEntries.push(winner);
  });

  const mergedDeletedIso = {};
  Object.keys(mergedDeleted).forEach(function (id) {
    mergedDeletedIso[id] = new Date(mergedDeleted[id]).toISOString();
  });

  const mergedGroups = Array.from(new Set([].concat(
    (remoteVault && remoteVault.groups) || [],
    (localVault && localVault.groups) || []
  )));

  return normalizeVaultData({
    version: 1,
    groups: mergedGroups,
    entries: mergedEntries,
    deletedIds: mergedDeletedIso
  });
}

export async function persistVault() {
  if (!state.unlocked) return false;
  const plainJson = JSON.stringify(state.vault);
  if (bridge.hasNativeVaultSession()) {
    const sessionRes = bridge.saveVaultSession(plainJson);
    if (!sessionRes || !sessionRes.ok) {
      const sessionErr = (sessionRes && sessionRes.error) || '保存加密保险库失败';
      showToast('加密保存失败：' + sessionErr, 'err');
      throw new Error(sessionErr);
    }
    if (sessionRes.data) {
      state.lastEnvelopeJson = sessionRes.data;
    }
    return true;
  }
  if (!state.masterPassword) {
    throw new Error('会话已锁定，无法保存保险库');
  }
  const res = await bridge.encryptVault(plainJson, state.masterPassword);
  if (!res.ok) {
    showToast('加密保存失败：' + res.error, 'err');
    throw new Error(res.error || '加密保存失败');
  }
  const saved = bridge.saveVaultFile(res.data);
  if (!saved) {
    showToast('写入加密保险库文件失败', 'err');
    throw new Error('写入加密保险库文件失败');
  }
  state.lastEnvelopeJson = res.data;
  return true;
}

export function findEntry(entryId) {
  return (state.vault.entries || []).find(function (e) { return e.id === entryId; }) || null;
}

export function getAllGroups() {
  const set = new Set(['全部']);
  (state.vault.groups || []).forEach(function (g) { if (g) set.add(g); });
  (state.vault.entries || []).forEach(function (e) { if (e.group) set.add(e.group); });
  return Array.from(set);
}

export function formatBalanceBadge(bal) {
  if (!bal || !bal.ok) return '';
  if (bal.unlimited) return '无限额度';
  const cur = bal.currency || '$';
  if (typeof bal.remainingUsd === 'number') {
    return cur + bal.remainingUsd.toFixed(2);
  }
  if (typeof bal.totalUsd === 'number') {
    return cur + bal.totalUsd.toFixed(2);
  }
  return '';
}

// ==================== 协议 URL 规范化（与桌面端对齐） ====================
export function resolveProtocol(providerType) {
  const p = String(providerType || '').toLowerCase();
  if (p === 'anthropic' || p === 'claude') return 'anthropic';
  if (p === 'gemini' || p === 'google') return 'gemini';
  return 'openai';
}

export function parseBaseUrl(raw) {
  let clean = String(raw || '').trim().replace(/\/+$/, '');
  if (!/^https?:\/\//i.test(clean)) clean = 'https://' + clean;
  const u = new URL(clean);
  return { clean: clean, origin: u.origin, pathname: u.pathname.replace(/\/+$/, '') };
}

export function buildProtocolUrls(baseUrl, protocol, model) {
  const p = parseBaseUrl(baseUrl);
  if (protocol === 'anthropic') {
    if (p.pathname.endsWith('/messages')) {
      return { chatUrl: p.clean, modelsUrl: p.clean.slice(0, -'/messages'.length) + '/models' };
    }
    return p.pathname
      ? { chatUrl: p.clean + '/messages', modelsUrl: p.clean + '/models' }
      : { chatUrl: p.clean + '/v1/messages', modelsUrl: p.clean + '/v1/models' };
  }
  if (protocol === 'gemini') {
    const prefix = (p.pathname.indexOf('/v1beta') !== -1 || p.pathname.indexOf('/v1') !== -1) ? p.clean : (p.clean + '/v1beta');
    const cleanModel = String(model || 'gemini-2.5-flash').trim().replace(/^models\//, '');
    if (!/^[A-Za-z0-9._:/-]+$/.test(cleanModel) || cleanModel.indexOf('..') !== -1) {
      throw new Error('Gemini 模型名称包含非法字符');
    }
    return {
      chatUrl: prefix + '/models/' + encodeURIComponent(cleanModel) + ':generateContent',
      modelsUrl: prefix + '/models'
    };
  }
  if (p.pathname.endsWith('/chat/completions')) {
    return { chatUrl: p.clean, modelsUrl: p.clean.slice(0, -'/chat/completions'.length) + '/models' };
  }
  return p.pathname
    ? { chatUrl: p.clean + '/chat/completions', modelsUrl: p.clean + '/models' }
    : { chatUrl: p.clean + '/v1/chat/completions', modelsUrl: p.clean + '/v1/models' };
}

export function diagnoseHttpStatus(status, body) {
  const hints = {
    400: '请求参数不被服务端接受，请检查模型名或协议类型。',
    401: '鉴权失败：API Key 无效或已过期。',
    403: '拒绝访问：Key 权限不足、地区受限或被 WAF 拦截。',
    404: '端点或模型不存在：请检查 Base URL 是否多填/漏填 /v1。',
    429: '触发限流或额度不足。',
    500: '上游服务端内部错误。',
    502: '网关错误：中转站无法连接上游。',
    503: '服务暂不可用或上游过载。',
    504: '网关超时。'
  };
  let msg = hints[status] || ('服务端返回 HTTP ' + status);
  if (/insufficient_quota|quota/i.test(String(body || ''))) {
    msg += '（响应体提示额度不足）';
  }
  return msg;
}

// ==================== 静奢自定义底部选择器（替代原生 Android select 与 datalist） ====================
let activePickerSelect = null;
let activePickerTrigger = null;
let activePickerOptions = [];
let activePickerSelectedValue = '';
let activePickerOnChoose = null;

export function syncCustomSelectLabel(selectEl) {
  if (!selectEl || !selectEl._customTrigger) return;
  const labelEl = selectEl._customTrigger.querySelector('.m-select-label');
  if (!labelEl) return;
  const opt = selectEl.options[selectEl.selectedIndex];
  labelEl.textContent = opt ? opt.textContent : '请选择';
}

export function closeMobilePicker() {
  const modal = document.getElementById('picker-sheet-modal');
  const searchInput = document.getElementById('picker-search-input');
  if (modal) modal.classList.add('hidden');
  if (searchInput) searchInput.value = '';
  if (activePickerTrigger) activePickerTrigger.classList.remove('is-open');
  activePickerSelect = null;
  activePickerTrigger = null;
  activePickerOptions = [];
  activePickerSelectedValue = '';
  activePickerOnChoose = null;
}

export function renderPickerSheetOptions(filterQuery) {
  const listEl = document.getElementById('picker-sheet-list');
  if (!listEl) return;
  const q = String(filterQuery || '').trim().toLowerCase();
  const filtered = activePickerOptions.filter(function (item) {
    if (!q) return true;
    return String(item.label || '').toLowerCase().indexOf(q) !== -1 ||
      String(item.value || '').toLowerCase().indexOf(q) !== -1;
  });
  if (filtered.length === 0) {
    listEl.innerHTML = '<div class="key-masked" style="text-align:center;padding:18px 0;">无匹配选项</div>';
    return;
  }
  listEl.innerHTML = filtered.map(function (item) {
    const selected = item.value === activePickerSelectedValue;
    return '<button type="button" class="picker-opt' + (selected ? ' is-selected' : '') + '" data-opt-idx="' + item.idx + '" role="option" aria-selected="' + (selected ? 'true' : 'false') + '">' +
      '<span>' + esc(item.label || '') + '</span>' +
      '<svg class="picker-opt-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>' +
      '</button>';
  }).join('');
}

export function openCustomPickerSheet(title, items, currentValue, onChoose, triggerBtn) {
  const modal = document.getElementById('picker-sheet-modal');
  const titleEl = document.getElementById('picker-sheet-title');
  const searchWrap = document.getElementById('picker-search-wrap');
  const searchInput = document.getElementById('picker-search-input');
  if (!modal) return;

  activePickerSelect = null;
  activePickerTrigger = triggerBtn || null;
  if (activePickerTrigger) activePickerTrigger.classList.add('is-open');
  activePickerOptions = (items || []).map(function (it, idx) {
    return { idx: idx, value: String(it.value != null ? it.value : ''), label: String(it.label != null ? it.label : '') };
  });
  activePickerSelectedValue = String(currentValue != null ? currentValue : '');
  activePickerOnChoose = onChoose;

  if (titleEl) titleEl.textContent = title || '请选择';
  if (searchWrap && searchInput) {
    searchInput.value = '';
    searchWrap.classList.toggle('hidden', activePickerOptions.length < 6);
  }
  renderPickerSheetOptions('');
  modal.classList.remove('hidden');
}

export function openMobilePicker(selectEl, triggerBtn) {
  const labelNode = selectEl.id ? document.querySelector('label[for="' + selectEl.id + '"]') : null;
  const title = labelNode ? labelNode.textContent.trim() : '请选择';
  const opts = Array.from(selectEl.options || []).map(function (opt) {
    return { value: opt.value, label: opt.textContent || '' };
  });
  const curVal = selectEl.options[selectEl.selectedIndex] ? selectEl.options[selectEl.selectedIndex].value : '';
  openCustomPickerSheet(title, opts, curVal, function (val, idx) {
    if (idx >= 0 && idx < selectEl.options.length) {
      selectEl.selectedIndex = idx;
      syncCustomSelectLabel(selectEl);
      selectEl.dispatchEvent(new Event('change', { bubbles: true }));
    }
  }, triggerBtn);
  activePickerSelect = selectEl;
}

export function enhanceMobileSelects() {
  const selects = document.querySelectorAll('select');
  selects.forEach(function (sel) {
    if (sel._customTrigger) {
      syncCustomSelectLabel(sel);
      return;
    }
    const wrap = document.createElement('div');
    wrap.className = 'm-select-wrap';
    sel.parentNode.insertBefore(wrap, sel);
    wrap.appendChild(sel);
    sel.classList.add('m-select-native');
    sel.tabIndex = -1;
    sel.setAttribute('aria-hidden', 'true');

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'm-select-trigger';
    btn.innerHTML = '<span class="m-select-label"></span>' +
      '<svg class="m-select-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>';
    wrap.appendChild(btn);
    sel._customTrigger = btn;

    btn.addEventListener('click', function () {
      if (sel.disabled) return;
      openMobilePicker(sel, btn);
    });

    sel.addEventListener('change', function () {
      syncCustomSelectLabel(sel);
    });

    // 拦截代码赋值 sel.value 时自动同步自定义按钮文字
    const valueDesc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
    if (valueDesc && valueDesc.set && valueDesc.get) {
      Object.defineProperty(sel, 'value', {
        configurable: true,
        get: function () { return valueDesc.get.call(sel); },
        set: function (v) {
          valueDesc.set.call(sel, v);
          syncCustomSelectLabel(sel);
        }
      });
    }

    // 自动监听动态填充的 option 变化，保持按钮文本实时同步
    const observer = new MutationObserver(function () {
      syncCustomSelectLabel(sel);
    });
    observer.observe(sel, { childList: true, subtree: true, attributes: true });
    syncCustomSelectLabel(sel);
  });

  // 绑定一次底部选择抽屉事件
  const modal = document.getElementById('picker-sheet-modal');
  const closeBtn = document.getElementById('btn-picker-close');
  const listEl = document.getElementById('picker-sheet-list');
  const searchInput = document.getElementById('picker-search-input');
  if (modal && !modal._bound) {
    modal._bound = true;
    modal.addEventListener('click', function (e) {
      if (e.target === modal) closeMobilePicker();
    });
    if (closeBtn) closeBtn.addEventListener('click', closeMobilePicker);
    if (searchInput) {
      searchInput.addEventListener('input', function () {
        renderPickerSheetOptions(searchInput.value);
      });
    }
    if (listEl) {
      listEl.addEventListener('click', function (e) {
        const optBtn = e.target.closest('[data-opt-idx]');
        if (!optBtn) return;
        const idx = Number(optBtn.getAttribute('data-opt-idx'));
        const chosen = activePickerOptions[idx];
        const cb = activePickerOnChoose;
        closeMobilePicker();
        if (chosen && typeof cb === 'function') {
          cb(chosen.value, chosen.idx);
        }
      });
    }
  }
}
