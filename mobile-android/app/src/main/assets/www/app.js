/* =========================================================
   API Key Vault · Android 移动端主逻辑
   全中文注释，英文变量名，零外部依赖
   ========================================================= */
(function () {
  'use strict';

  var DEFAULT_GROUPS = ['主力', '备用', '公益白嫖', '官转高稳', '测试观察'];
  var AUTO_LOCK_MS = 5 * 60 * 1000; // 5 分钟无操作自动锁定
  var STORAGE_VAULT_KEY = 'akv_mobile_vault_enc';
  var STORAGE_THEME_KEY = 'api_key_vault_theme';
  var STORAGE_CLIP_TTL_KEY = 'akv_mobile_clip_ttl';
  var STORAGE_LAN_URL_KEY = 'akv_mobile_lan_url';
  var LEGACY_STORAGE_LAN_URL_KEY = 'akv_mobile_last_lan_url';
  var WEB_FALLBACK_SALT = 'akv-mobile-web-fallback-v1';

  var THEMES = {
    obsidian: { bg: '#140e0c', isLight: false },
    porcelain: { bg: '#f5f1ea', isLight: true },
    gpt: { bg: '#141414', isLight: false },
    aurora: { bg: '#071318', isLight: false }
  };

  var TAB_TITLES = {
    vault: '保险库',
    sync: '同步与密传',
    probe: '迷你探针',
    settings: '设置'
  };

  var KEY_REGEX = /(?:sk-[a-zA-Z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|ak-[a-zA-Z0-9_-]{12,}|ghp_[a-zA-Z0-9]{20,})/;
  var URL_REGEX = /https?:\/\/[^\s"'<>]+/i;

  // ==================== 原生桥接异步回调调度表 ====================
  var httpReqSeq = 0;
  var pendingHttpMap = new Map();
  var pendingQrResolver = null;
  var pendingBiometricResolver = null;
  var pendingFileImportResolver = null;

  // 原生 HTTP 请求完成回调
  window.__onNativeHttpResult = function (requestId, resJsonStr) {
    var entry = pendingHttpMap.get(String(requestId));
    if (!entry) return;
    pendingHttpMap.delete(String(requestId));
    clearTimeout(entry.timer);
    try {
      var parsed = typeof resJsonStr === 'string' ? JSON.parse(resJsonStr) : resJsonStr;
      if (parsed && typeof parsed === 'object') {
        var ms = parsed.latencyMs != null ? parsed.latencyMs : (parsed.durationMs != null ? parsed.durationMs : 0);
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
    var resolve = pendingQrResolver;
    pendingQrResolver = null;
    if (typeof text !== 'string') {
      resolve('');
      return;
    }
    var trimmed = text.trim();
    if (trimmed.startsWith('{')) {
      try {
        var parsed = JSON.parse(trimmed);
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
    var resolve = pendingBiometricResolver;
    pendingBiometricResolver = null;
    try {
      var parsed = typeof jsonStr === 'string' ? JSON.parse(jsonStr) : jsonStr;
      resolve(parsed || { ok: false, error: '生物识别返回为空' });
    } catch (err) {
      resolve({ ok: false, error: '生物识别结果解析失败' });
    }
  };

  // 原生文件导入结果回调（兼容原生 JSON 包装 { ok, filename, data, error } 与纯文本）
  window.__onNativeFileImport = function (contentStr) {
    if (!pendingFileImportResolver) return;
    var resolve = pendingFileImportResolver;
    pendingFileImportResolver = null;
    if (typeof contentStr !== 'string') {
      resolve('');
      return;
    }
    var trimmed = contentStr.trim();
    if (trimmed.startsWith('{')) {
      try {
        var parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === 'object' && ('ok' in parsed) && ('data' in parsed)) {
          resolve(parsed.ok && typeof parsed.data === 'string' ? parsed.data : '');
          return;
        }
      } catch (_) {}
    }
    resolve(contentStr);
  };

  // ==================== 原生桥接封装（带浏览器降级） ====================
  var bridge = {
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
          var raw = window.VaultNative.getDeviceInfo();
          var parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
          var info = Object.assign({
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
          var enrolled = Boolean(info.hasBiometricKey || info.biometricEnabled);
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
          var content = window.VaultNative.loadVaultFile();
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
        var raw = window.VaultNative.unlockVaultSession(String(envelopeJsonStr), String(password));
        var res = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (!res || !res.ok) {
          return { ok: false, error: (res && res.error) || '主密码错误或文件已损坏' };
        }
        var plainStr = typeof res.data === 'string' ? res.data : JSON.stringify(res.data);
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
        var raw = window.VaultNative.setupVaultSession(String(plainJsonStr), String(password));
        var res = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (!res || !res.ok) {
          return { ok: false, error: (res && res.error) || '创建加密保险库失败' };
        }
        var outStr = res.data == null ? '' : (typeof res.data === 'string' ? res.data : JSON.stringify(res.data));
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
        var raw = window.VaultNative.saveVaultSession(String(plainJsonStr));
        var res = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (!res || !res.ok) {
          return { ok: false, error: (res && res.error) || '保存加密保险库失败' };
        }
        var outStr = res.data == null ? '' : (typeof res.data === 'string' ? res.data : JSON.stringify(res.data));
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
        var raw = window.VaultNative.changePasswordSession(String(curPw), String(newPw), String(plainJsonStr));
        var res = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (!res || !res.ok) {
          return { ok: false, error: (res && res.error) || '更改主密码失败' };
        }
        var outStr = res.data == null ? '' : (typeof res.data === 'string' ? res.data : JSON.stringify(res.data));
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
          var raw = window.VaultNative.encryptVault(String(plainJsonStr), String(password));
          var res = typeof raw === 'string' ? JSON.parse(raw) : raw;
          if (!res || !res.ok) {
            return { ok: false, error: (res && res.error) || '原生加密失败' };
          }
          var outStr = typeof res.data === 'string' ? res.data : JSON.stringify(res.data);
          return { ok: true, data: outStr };
        } catch (err) {
          return { ok: false, error: '原生加密异常: ' + err.message };
        }
      }
      // 浏览器测试降级：使用 LanCrypto AES-256-GCM 加密
      try {
        var obj = JSON.parse(plainJsonStr);
        var envelope = await window.LanCrypto.encryptPayload(obj, password, WEB_FALLBACK_SALT);
        return { ok: true, data: JSON.stringify(envelope) };
      } catch (err) {
        return { ok: false, error: err.message || '加密失败' };
      }
    },

    decryptVault: async function (envelopeJsonStr, password) {
      if (this.isNative() && typeof window.VaultNative.decryptVault === 'function') {
        try {
          var raw = window.VaultNative.decryptVault(String(envelopeJsonStr), String(password));
          var res = typeof raw === 'string' ? JSON.parse(raw) : raw;
          if (!res || !res.ok) {
            return { ok: false, error: (res && res.error) || '主密码错误或文件已损坏' };
          }
          var plainStr = typeof res.data === 'string' ? res.data : JSON.stringify(res.data);
          return { ok: true, data: plainStr };
        } catch (err) {
          return { ok: false, error: '原生解密异常: ' + err.message };
        }
      }
      try {
        var env = JSON.parse(envelopeJsonStr);
        var plainObj = await window.LanCrypto.decryptPayload(env, password, WEB_FALLBACK_SALT);
        return { ok: true, data: JSON.stringify(plainObj) };
      } catch (err) {
        return { ok: false, error: '主密码错误或密文损坏' };
      }
    },

    copySensitive: async function (text, clearAfterSec) {
      var sec = Number(clearAfterSec) || 30;
      if (this.isNative() && typeof window.VaultNative.copySensitive === 'function') {
        try {
          window.VaultNative.copySensitive(String(text), sec);
          startClipboardCountdown(sec);
          return true;
        } catch (_) {}
      }
      var copied = false;
      if (navigator.clipboard && window.isSecureContext) {
        try {
          await navigator.clipboard.writeText(String(text));
          copied = true;
        } catch (_) {}
      }
      if (!copied) {
        var ta = document.createElement('textarea');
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
      var clean = String(url || '').trim();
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
      var name = String(filename || 'attachment.bin');
      var mime = String(mimeType || 'application/octet-stream');
      var b64 = String(base64Data || '');
      if (this.isNative() && typeof window.VaultNative.saveToDownloads === 'function') {
        try {
          var raw = window.VaultNative.saveToDownloads(name, mime, b64);
          return JSON.parse(raw);
        } catch (err) {
          return { ok: false, error: err.message || '保存失败' };
        }
      }
      // 浏览器降级下载
      try {
        var pure = b64.indexOf('base64,') >= 0 ? b64.split('base64,')[1] : b64;
        var bin = atob(pure);
        var bytes = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        var blob = new Blob([bytes], { type: mime });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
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
      var url = String(opts.url || '');
      var method = String(opts.method || 'GET').toUpperCase();
      var headers = opts.headers || {};
      var body = opts.body != null ? (typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body)) : '';
      var timeoutMs = Number(opts.timeoutMs) || 20000;
      var allowInsecureHttp = Boolean(opts.allowInsecureHttp);
      var pinnedCertSha256 = typeof opts.pinnedCertSha256 === 'string' ? opts.pinnedCertSha256.trim() : '';

      var nativeFn = null;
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
        var requestId = 'req_' + (++httpReqSeq) + '_' + Date.now();
        return new Promise(function (resolve) {
          var timer = setTimeout(function () {
            pendingHttpMap.delete(requestId);
            resolve({ ok: false, status: 0, latencyMs: timeoutMs, headers: {}, body: '', error: '请求超时' });
          }, timeoutMs + 2000);

          var record = { resolve: resolve, timer: timer };
          pendingHttpMap.set(requestId, record);

          try {
            var payloadObj = {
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
            var payload = JSON.stringify(payloadObj);
            var returnedId = nativeFn(payload);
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
      var controller = new AbortController();
      var startedAt = performance.now();
      var fetchTimer = setTimeout(function () { controller.abort(); }, timeoutMs);
      var fetchOpts = { method: method, headers: headers, signal: controller.signal };
      if (method !== 'GET' && method !== 'HEAD' && body) {
        fetchOpts.body = body;
      }

      return fetch(url, fetchOpts)
        .then(function (res) {
          return res.text().then(function (text) {
            clearTimeout(fetchTimer);
            var outHeaders = {};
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
            var ret;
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
        try {
          window.VaultNative.exportFile(String(filename), String(contentStr));
          return true;
        } catch (_) {
          return false;
        }
      }
      try {
        var blob = new Blob([contentStr], { type: 'application/json;charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
        return true;
      } catch (_) {
        return false;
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
        var input = dom.browserFileInput;
        if (!input) return resolve('');
        input.value = '';
        input.onchange = function () {
          var file = input.files && input.files[0];
          if (!file) return resolve('');
          var reader = new FileReader();
          reader.onload = function () { resolve(String(reader.result || '')); };
          reader.onerror = function () { resolve(''); };
          reader.readAsText(file, 'utf-8');
        };
        input.click();
      });
    }
  };

  // ==================== 全局应用状态 ====================
  var state = {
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
    probeLastReply: ''
  };

  // ==================== DOM 引用缓存 ====================
  var dom = {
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

    clipboardPill: document.getElementById('clipboard-pill'),
    clipboardPillText: document.getElementById('clipboard-pill-text'),
    toastContainer: document.getElementById('toast-container'),
    browserFileInput: document.getElementById('browser-file-input')
  };

  // ==================== 通用工具函数 ====================
  function esc(val) {
    return String(val == null ? '' : val)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function genId() {
    var cryptoObj = (typeof window !== 'undefined' && window.crypto) || (typeof globalThis !== 'undefined' && globalThis.crypto);
    if (cryptoObj && typeof cryptoObj.randomUUID === 'function') {
      return cryptoObj.randomUUID();
    }
    if (cryptoObj && typeof cryptoObj.getRandomValues === 'function') {
      var bytes = new Uint8Array(16);
      cryptoObj.getRandomValues(bytes);
      // RFC 4122 UUID v4：设置版本位 (0100) 与变体位 (10xx)
      bytes[6] = (bytes[6] & 0x0f) | 0x40;
      bytes[8] = (bytes[8] & 0x3f) | 0x80;
      var hex = [];
      for (var i = 0; i < 16; i++) {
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

  function loadSavedLanUrl() {
    try {
      var current = localStorage.getItem(STORAGE_LAN_URL_KEY);
      var legacy = localStorage.getItem(LEGACY_STORAGE_LAN_URL_KEY);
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

  function maskKey(key) {
    var s = String(key || '');
    if (s.length <= 12) return s;
    return s.slice(0, 7) + '…' + s.slice(-4);
  }

  function loadSavedTheme() {
    try {
      var saved = localStorage.getItem(STORAGE_THEME_KEY);
      if (saved && THEMES[saved]) return saved;
    } catch (_) {}
    return 'obsidian';
  }

  function loadSavedClipboardTtl() {
    try {
      var v = Number(localStorage.getItem(STORAGE_CLIP_TTL_KEY));
      if (v === 15 || v === 30 || v === 60) return v;
    } catch (_) {}
    return 30;
  }

  function applyTheme(themeId, persist) {
    if (!THEMES[themeId]) return;
    state.theme = themeId;
    var cfg = THEMES[themeId];
    document.documentElement.setAttribute('data-theme', themeId);
    var metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) metaTheme.setAttribute('content', cfg.bg);
    bridge.setStatusBarTheme(cfg.bg, cfg.isLight);
    if (persist) {
      try { localStorage.setItem(STORAGE_THEME_KEY, themeId); } catch (_) {}
    }
    var swatches = dom.themeSwatchGrid.querySelectorAll('[data-theme-id]');
    for (var i = 0; i < swatches.length; i++) {
      swatches[i].classList.toggle('is-active', swatches[i].getAttribute('data-theme-id') === themeId);
    }
  }

  function showToast(msg, type) {
    var el = document.createElement('div');
    el.className = 'toast' + (type === 'ok' ? ' is-ok' : (type === 'err' ? ' is-err' : ''));
    el.textContent = msg;
    dom.toastContainer.appendChild(el);
    setTimeout(function () {
      if (el.parentNode) el.parentNode.removeChild(el);
    }, 2600);
  }

  function startClipboardCountdown(seconds) {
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

  function openConfirm(title, message, onConfirm, options) {
    var opts = options && typeof options === 'object' ? options : {};
    dom.confirmTitle.textContent = title;
    dom.confirmMessage.textContent = message;
    dom.btnConfirmOk.textContent = opts.okText || '确认';
    dom.btnConfirmCancel.textContent = opts.cancelText || '取消';
    dom.btnConfirmOk.className = opts.okClass || 'btn btn-danger';
    state.confirmCallback = onConfirm;
    state.confirmCancelCallback = typeof opts.onCancel === 'function' ? opts.onCancel : null;
    dom.confirmModal.classList.remove('hidden');
  }

  function closeConfirm(invokeCancel) {
    var cancelCb = invokeCancel ? state.confirmCancelCallback : null;
    dom.confirmModal.classList.add('hidden');
    state.confirmCallback = null;
    state.confirmCancelCallback = null;
    if (typeof cancelCb === 'function') cancelCb();
  }

  function confirmAsync(title, message, options) {
    return new Promise(function (resolve) {
      var opts = Object.assign({}, options || {}, {
        onCancel: function () { resolve(false); }
      });
      openConfirm(title, message, function () { resolve(true); }, opts);
    });
  }

  // 判断主机是否属于本地回环或私有局域网网段
  function isLanOrLocalHost(hostname) {
    var h = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
    if (!h) return false;
    if (h === 'localhost' || h === '::1') return true;
    if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h)) return true;
    if (/^172\.(1[6-9]|2\d|3[01])\./.test(h)) return true;
    return false;
  }

  // 判断 URL 是否为非局域网的明文 HTTP 请求
  function isPublicCleartextHttp(rawUrl) {
    var clean = String(rawUrl || '').trim();
    if (!/^http:\/\//i.test(clean)) return false;
    try {
      var u = new URL(clean);
      if (u.protocol !== 'http:') return false;
      return !isLanOrLocalHost(u.hostname);
    } catch (_) {
      return false;
    }
  }

  // 带非局域网明文 HTTP 策略弹窗二次确认的通用请求封装
  async function httpRequestWithPolicyConfirm(opts) {
    var res = await bridge.httpRequest(opts);
    if (res && res.policyBlocked && !opts.allowInsecureHttp) {
      var allowed = await confirmAsync(
        '明文 HTTP 传输风险',
        '检测到非局域网明文 HTTP 请求，传输内容未加密，是否仅本次允许发送？',
        { okText: '仅本次允许', cancelText: '取消', okClass: 'btn btn-warn' }
      );
      if (!allowed) {
        return Object.assign({}, res, { error: '已取消非局域网明文 HTTP 请求' });
      }
      var retryRes = await bridge.httpRequest(Object.assign({}, opts, { allowInsecureHttp: true }));
      if (retryRes && typeof retryRes === 'object') {
        retryRes._approvedInsecureHttp = true;
      }
      return retryRes;
    }
    return res;
  }

  function evaluatePasswordStrength(pw) {
    var s = String(pw || '');
    if (s.length === 0) return { level: 0, label: '请输入至少 8 位字符' };
    if (s.length < 8) return { level: 1, label: '密码过短（至少 8 位）' };
    var score = 1;
    if (s.length >= 12) score += 1;
    if (/[a-z]/.test(s) && /[A-Z]/.test(s)) score += 1;
    if (/\d/.test(s) && /[^a-zA-Z0-9]/.test(s)) score += 1;
    score = Math.min(4, Math.max(1, score));
    var labels = ['', '强度：弱', '强度：中等', '强度：良好', '强度：极强'];
    return { level: score, label: labels[score] };
  }

  // ==================== 数据规范化与持久化 ====================
  function normalizeVaultData(raw) {
    var obj = raw && typeof raw === 'object' ? raw : {};
    var groups = Array.isArray(obj.groups) && obj.groups.length
      ? Array.from(new Set(obj.groups.map(function (g) { return String(g || '').trim(); }).filter(Boolean)))
      : DEFAULT_GROUPS.slice();
    var rawEntries = Array.isArray(obj.entries) ? obj.entries : [];
    var entries = rawEntries.map(normalizeEntry).filter(Boolean);
    var deletedIds = {};
    if (obj.deletedIds && typeof obj.deletedIds === 'object' && !Array.isArray(obj.deletedIds)) {
      Object.keys(obj.deletedIds).forEach(function (k) {
        if (k && typeof obj.deletedIds[k] === 'string') {
          deletedIds[k] = obj.deletedIds[k];
        }
      });
    }
    return { version: 1, groups: groups, entries: entries, deletedIds: deletedIds };
  }

  function sanitizeLastTest(raw) {
    if (!raw || typeof raw !== 'object') return null;
    var lat = Number(raw.latencyMs);
    var statusStr = raw.status != null && String(raw.status).trim() ? String(raw.status).trim().slice(0, 16) : '';
    return {
      ok: Boolean(raw.ok),
      latencyMs: Number.isFinite(lat) ? Math.max(0, Math.round(lat)) : null,
      status: statusStr,
      checkedAt: raw.checkedAt ? String(raw.checkedAt).slice(0, 40) : '',
      error: raw.error ? String(raw.error).slice(0, 200) : '',
      hint: raw.hint ? String(raw.hint).slice(0, 200) : ''
    };
  }

  function sanitizeLastPing(raw) {
    if (!raw || typeof raw !== 'object') return null;
    var lat = Number(raw.latencyMs);
    var ttft = raw.ttftMs != null ? Number(raw.ttftMs) : NaN;
    var statusStr = raw.status != null && String(raw.status).trim() ? String(raw.status).trim().slice(0, 16) : '';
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

  function sanitizeLastBalance(raw) {
    if (!raw || typeof raw !== 'object') return null;
    var allowedCurrencies = ['$', '¥', '€', '£', 'USD', 'CNY'];
    var rawCur = String(raw.currency || '$').trim();
    var currency = allowedCurrencies.indexOf(rawCur) >= 0 ? rawCur : '$';
    var rem = raw.remainingUsd != null ? Number(raw.remainingUsd) : NaN;
    var tot = raw.totalUsd != null ? Number(raw.totalUsd) : NaN;
    var used = raw.usedUsd != null ? Number(raw.usedUsd) : NaN;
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

  function normalizeEntry(item) {
    if (!item || typeof item !== 'object') return null;
    var now = new Date().toISOString();
    var keys = [];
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
    var tags = Array.isArray(item.tags)
      ? item.tags.map(function (t) { return String(t || '').trim(); }).filter(Boolean)
      : (typeof item.tags === 'string'
        ? item.tags.split(/[,，\s]+/).map(function (t) { return t.trim(); }).filter(Boolean)
        : []);
    var models = Array.isArray(item.models)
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

  async function persistVault() {
    if (!state.unlocked) return false;
    var plainJson = JSON.stringify(state.vault);
    if (bridge.hasNativeVaultSession()) {
      var sessionRes = bridge.saveVaultSession(plainJson);
      if (!sessionRes || !sessionRes.ok) {
        var sessionErr = (sessionRes && sessionRes.error) || '保存加密保险库失败';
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
    var res = await bridge.encryptVault(plainJson, state.masterPassword);
    if (!res.ok) {
      showToast('加密保存失败：' + res.error, 'err');
      throw new Error(res.error || '加密保存失败');
    }
    var saved = bridge.saveVaultFile(res.data);
    if (!saved) {
      showToast('写入加密保险库文件失败', 'err');
      throw new Error('写入加密保险库文件失败');
    }
    state.lastEnvelopeJson = res.data;
    return true;
  }

  // ==================== 锁屏 / 初始化 / 生物识别 ====================
  function refreshAuthView() {
    state.deviceInfo = bridge.getDeviceInfo();
    var existingEnc = bridge.loadVaultFile();
    state.lastEnvelopeJson = existingEnc;

    dom.authView.classList.remove('hidden');
    dom.appShell.classList.add('hidden');
    dom.setupError.classList.add('hidden');
    dom.unlockError.classList.add('hidden');

    if (existingEnc) {
      dom.setupForm.classList.add('hidden');
      dom.unlockForm.classList.remove('hidden');
      dom.authSubtitle.textContent = '输入主密码或使用生物识别解锁保险库';
      var canBio = Boolean(state.deviceInfo.biometricAvailable && (state.deviceInfo.hasBiometricKey || state.deviceInfo.biometricEnabled));
      dom.btnBiometricUnlock.classList.toggle('hidden', !canBio);
      dom.unlockPassword.value = '';
    } else {
      dom.unlockForm.classList.add('hidden');
      dom.setupForm.classList.remove('hidden');
      dom.authSubtitle.textContent = '本地 AES-256-GCM 端到端加密保险库';
      dom.setupPassword.value = '';
      dom.setupPasswordConfirm.value = '';
      updateStrengthUI('');
    }
  }

  function updateStrengthUI(pw) {
    var info = evaluatePasswordStrength(pw);
    dom.setupStrengthBars.setAttribute('data-level', String(info.level));
    dom.setupStrengthLabel.textContent = info.label;
  }

  function enterAppAfterUnlock(vaultData, password, envelopeJson) {
    state.vault = normalizeVaultData(vaultData);
    // 原生会话模式由 Kotlin 侧持有密钥，严禁在 JS 内存中常驻主密码明文
    state.masterPassword = bridge.hasNativeVaultSession() ? '' : (password || '');
    state.lastEnvelopeJson = envelopeJson || bridge.loadVaultFile();
    state.unlocked = true;
    state.lastActivityAt = Date.now();

    dom.authView.classList.add('hidden');
    dom.appShell.classList.remove('hidden');
    dom.unlockPassword.value = '';
    dom.setupPassword.value = '';
    dom.setupPasswordConfirm.value = '';

    renderAll();
  }

  function lockVault(reason) {
    if (!state.unlocked) return;
    state.unlocked = false;
    state.masterPassword = '';
    bridge.lockVaultSession();
    state.vault = { version: 1, groups: DEFAULT_GROUPS.slice(), entries: [] };
    state.syncSnapshots = [];
    state.expandedIds.clear();
    state.probeLastReply = '';
    state.probeLastReasoning = '';
    currentProbeModels = [];

    // 清理探针表单与结果 DOM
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
    var reasoningBox = document.getElementById('probe-reasoning-box');
    var reasoningText = document.getElementById('probe-reasoning-text');
    var btnContinue = document.getElementById('btn-probe-continue');
    if (reasoningBox) reasoningBox.classList.add('hidden');
    if (reasoningText) reasoningText.textContent = '';
    if (btnContinue) btnContinue.classList.add('hidden');

    // 清理密传输入、待发附件与收件箱 DOM
    pendingLanAttachment = null;
    if (typeof renderPendingLanAttachment === 'function') renderPendingLanAttachment();
    if (dom.lanMsgInput) dom.lanMsgInput.value = '';
    if (dom.lanPinInput) dom.lanPinInput.value = '';
    if (dom.lanInboxList) dom.lanInboxList.innerHTML = '';
    if (dom.vaultList) dom.vaultList.innerHTML = '';

    renderSyncUndoControl();
    disconnectLan(true);
    closeEntryModal();
    closeChangePasswordModal();
    closeImportVerifyModal();
    closeConfirm(true);
    refreshAuthView();
    if (reason) showToast(reason, '');
  }

  // 供 Android MainActivity.onStop() 在应用切入后台时触发自动锁定
  window.__onAppBackground = function () {
    if (state.unlocked) {
      lockVault('应用已切入后台，保险库已自动锁定');
    }
  };

  async function handleSetupSubmit(e) {
    e.preventDefault();
    dom.setupError.classList.add('hidden');
    var pw = dom.setupPassword.value;
    var pw2 = dom.setupPasswordConfirm.value;
    if (pw.length < 8) {
      dom.setupError.textContent = '主密码长度不能少于 8 位';
      dom.setupError.classList.remove('hidden');
      return;
    }
    if (pw !== pw2) {
      dom.setupError.textContent = '两次输入的主密码不一致';
      dom.setupError.classList.remove('hidden');
      return;
    }

    dom.btnSetupSubmit.disabled = true;
    dom.btnSetupSubmit.textContent = '正在创建加密库...';
    var initialVault = { version: 1, groups: DEFAULT_GROUPS.slice(), entries: [] };
    var plainJson = JSON.stringify(initialVault);
    var res;
    if (bridge.hasNativeVaultSession() && typeof window.VaultNative.setupVaultSession === 'function') {
      res = bridge.setupVaultSession(plainJson, pw);
    } else {
      res = await bridge.encryptVault(plainJson, pw);
      if (res && res.ok) {
        var saved = bridge.saveVaultFile(res.data);
        if (!saved) {
          res = { ok: false, error: '写入加密保险库文件失败，请检查存储空间' };
        }
      }
    }
    dom.btnSetupSubmit.disabled = false;
    dom.btnSetupSubmit.textContent = '创建加密保险库';

    if (!res || !res.ok) {
      dom.setupError.textContent = (res && res.error) || '创建失败';
      dom.setupError.classList.remove('hidden');
      return;
    }

    enterAppAfterUnlock(initialVault, pw, res.data);
    showToast('保险库已创建并加密保存', 'ok');
  }

  async function unlockWithPassword(pw) {
    dom.unlockError.classList.add('hidden');
    var now = Date.now();
    if (state.unlockLockUntil && now < state.unlockLockUntil) {
      var waitSec = Math.ceil((state.unlockLockUntil - now) / 1000);
      dom.unlockError.textContent = '密码错误次数过多，请等待 ' + waitSec + ' 秒后再试';
      dom.unlockError.classList.remove('hidden');
      return false;
    }
    var encStr = bridge.loadVaultFile();
    if (!encStr) {
      refreshAuthView();
      return false;
    }
    dom.btnUnlockSubmit.disabled = true;
    dom.btnUnlockSubmit.textContent = '正在解密...';
    var res = bridge.hasNativeVaultSession()
      ? bridge.unlockVaultSession(encStr, pw)
      : await bridge.decryptVault(encStr, pw);
    dom.btnUnlockSubmit.disabled = false;
    dom.btnUnlockSubmit.textContent = '解锁保险库';

    if (!res || !res.ok) {
      state.unlockFailCount = (state.unlockFailCount || 0) + 1;
      var errMsg = (res && res.error) || '主密码错误';
      if (state.unlockFailCount >= 3) {
        var backoffMs = Math.min(5 * 60 * 1000, 2000 * Math.pow(2, state.unlockFailCount - 3));
        state.unlockLockUntil = Date.now() + backoffMs;
        errMsg += '（已连续失败 ' + state.unlockFailCount + ' 次，请等待 ' + Math.ceil(backoffMs / 1000) + ' 秒后重试）';
      }
      dom.unlockError.textContent = errMsg;
      dom.unlockError.classList.remove('hidden');
      return false;
    }

    try {
      var parsed = JSON.parse(res.data);
      state.unlockFailCount = 0;
      state.unlockLockUntil = 0;
      enterAppAfterUnlock(parsed, pw, encStr);
      return true;
    } catch (_) {
      dom.unlockError.textContent = '保险库 JSON 结构异常';
      dom.unlockError.classList.remove('hidden');
      return false;
    }
  }

  async function handleUnlockSubmit(e) {
    e.preventDefault();
    var pw = dom.unlockPassword.value;
    if (!pw) return;
    await unlockWithPassword(pw);
  }

  async function handleBiometricUnlock() {
    dom.unlockError.classList.add('hidden');
    dom.btnBiometricUnlock.disabled = true;
    var res = await bridge.unlockWithBiometric();
    dom.btnBiometricUnlock.disabled = false;
    if (!res || !res.ok) {
      if (res && res.error) {
        dom.unlockError.textContent = res.error;
        dom.unlockError.classList.remove('hidden');
      }
      return;
    }
    var pw = res.password || res.data || '';
    if (!pw) {
      dom.unlockError.textContent = '生物识别未返回有效密钥，请手动输入主密码';
      dom.unlockError.classList.remove('hidden');
      return;
    }
    await unlockWithPassword(pw);
  }

  var pendingImportContent = '';
  var pendingImportFromSettings = false;

  function closeImportVerifyModal() {
    pendingImportContent = '';
    pendingImportFromSettings = false;
    if (dom.importVerifyModal) dom.importVerifyModal.classList.add('hidden');
    if (dom.importVerifyForm) dom.importVerifyForm.reset();
    if (dom.importVerifyError) {
      dom.importVerifyError.textContent = '';
      dom.importVerifyError.classList.add('hidden');
    }
  }

  function openImportVerifyModal(content, fromSettings) {
    pendingImportContent = content;
    pendingImportFromSettings = Boolean(fromSettings);
    if (dom.importVerifyForm) dom.importVerifyForm.reset();
    if (dom.importVerifyError) {
      dom.importVerifyError.textContent = '';
      dom.importVerifyError.classList.add('hidden');
    }
    if (dom.importVerifyModal) dom.importVerifyModal.classList.remove('hidden');
    setTimeout(function () {
      if (dom.importVerifyPassword) dom.importVerifyPassword.focus();
    }, 60);
  }

  async function handleImportVerifySubmit(e) {
    e.preventDefault();
    if (!pendingImportContent) {
      closeImportVerifyModal();
      return;
    }
    var pw = dom.importVerifyPassword ? dom.importVerifyPassword.value : '';
    if (!pw) {
      if (dom.importVerifyError) {
        dom.importVerifyError.textContent = '请输入备份文件的主密码';
        dom.importVerifyError.classList.remove('hidden');
      }
      return;
    }
    if (dom.importVerifyError) dom.importVerifyError.classList.add('hidden');
    if (dom.btnImportVerifyOk) {
      dom.btnImportVerifyOk.disabled = true;
      dom.btnImportVerifyOk.textContent = '正在解密校验...';
    }
    try {
      var decRes = await bridge.decryptVault(pendingImportContent, pw);
      if (!decRes || !decRes.ok) {
        throw new Error((decRes && decRes.error) || '备份密码错误或密文已损坏，未覆盖本地数据');
      }
      var plainObj = JSON.parse(decRes.data);
      if (!plainObj || typeof plainObj !== 'object' || !Array.isArray(plainObj.entries)) {
        throw new Error('备份文件内容不是有效的保险库结构，未覆盖本地数据');
      }
      var contentToSave = pendingImportContent;
      var saved = bridge.saveVaultFile(contentToSave);
      if (!saved) {
        throw new Error('写入保险库文件失败，原数据未覆盖');
      }
      bridge.clearBiometric();
      bridge.lockVaultSession();
      state.unlocked = false;
      state.masterPassword = '';
      closeImportVerifyModal();
      refreshAuthView();
      showToast('校验通过并已导入 vault.enc.json，请输入主密码解锁', 'ok');
    } catch (err) {
      if (dom.importVerifyError) {
        dom.importVerifyError.textContent = err.message || '导入校验失败';
        dom.importVerifyError.classList.remove('hidden');
      }
    } finally {
      if (dom.btnImportVerifyOk) {
        dom.btnImportVerifyOk.disabled = false;
        dom.btnImportVerifyOk.textContent = '验证并导入';
      }
    }
  }

  async function handleImportVaultFile(fromSettings) {
    var content = await bridge.importFile();
    if (!content || !content.trim()) return;
    try {
      var parsed = JSON.parse(content);
      var looksEncrypted = parsed && typeof parsed === 'object' && (
        (parsed.ciphertext && parsed.iv && parsed.salt) ||
        (parsed.ct && parsed.iv && parsed.salt)
      );
      if (!looksEncrypted) {
        showToast('所选文件不是有效的 vault.enc.json 加密备份', 'err');
        return;
      }
    } catch (_) {
      showToast('文件不是合法 JSON 格式', 'err');
      return;
    }

    var startVerify = function () {
      openImportVerifyModal(content, fromSettings);
    };

    if (fromSettings || bridge.loadVaultFile()) {
      openConfirm('覆盖当前保险库', '导入新备份前将先验证其主密码，验证通过后覆盖当前设备上的加密保险库，是否继续？', startVerify);
    } else {
      startVerify();
    }
  }

  // ==================== 导航与主视图渲染 ====================
  function switchTab(tabId) {
    if (!TAB_TITLES[tabId]) return;
    state.activeTab = tabId;
    dom.topBarTitle.textContent = TAB_TITLES[tabId];

    var panels = document.querySelectorAll('.tab-panel');
    for (var i = 0; i < panels.length; i++) {
      panels[i].classList.toggle('is-active', panels[i].id === 'tab-' + tabId);
    }
    var navItems = document.querySelectorAll('.nav-item');
    for (var j = 0; j < navItems.length; j++) {
      var active = navItems[j].getAttribute('data-tab') === tabId;
      navItems[j].classList.toggle('is-active', active);
      navItems[j].setAttribute('aria-selected', active ? 'true' : 'false');
    }

    if (tabId === 'probe') {
      populateProbeSelectors();
    } else if (tabId === 'settings') {
      renderSettingsInfo();
    } else if (tabId === 'sync') {
      renderSyncUndoControl();
      if (state.lan.paired) {
        refreshLanMessages(true);
      }
    }
  }

  function renderAll() {
    renderVaultTab();
    populateProbeSelectors();
    renderSettingsInfo();
    renderSyncUndoControl();
  }

  // ==================== Tab 1: 保险库渲染与操作 ====================
  function getAllGroups() {
    var set = new Set(['全部']);
    (state.vault.groups || []).forEach(function (g) { if (g) set.add(g); });
    (state.vault.entries || []).forEach(function (e) { if (e.group) set.add(e.group); });
    return Array.from(set);
  }

  function formatBalanceBadge(bal) {
    if (!bal || !bal.ok) return '';
    if (bal.unlimited) return '无限额度';
    var cur = bal.currency || '$';
    if (typeof bal.remainingUsd === 'number') {
      return cur + bal.remainingUsd.toFixed(2);
    }
    if (typeof bal.totalUsd === 'number') {
      return cur + bal.totalUsd.toFixed(2);
    }
    return '';
  }

  function renderVaultTab() {
    var entries = state.vault.entries || [];
    dom.vaultCountPill.textContent = entries.length + ' 站点';

    // 渲染分组筛选胶囊
    var groups = getAllGroups();
    if (groups.indexOf(state.selectedGroup) === -1) {
      state.selectedGroup = '全部';
    }
    dom.groupFilterBar.innerHTML = groups.map(function (g) {
      var active = g === state.selectedGroup ? ' is-active' : '';
      return '<button type="button" class="group-pill' + active + '" data-group="' + esc(g) + '">' + esc(g) + '</button>';
    }).join('');

    // 过滤与排序（置顶优先，按更新时间降序）
    var q = state.searchQuery.trim().toLowerCase();
    var filtered = entries.filter(function (entry) {
      if (state.selectedGroup !== '全部' && entry.group !== state.selectedGroup) {
        return false;
      }
      if (!q) return true;
      var haystack = [
        entry.name,
        entry.baseUrl,
        entry.providerType,
        entry.group,
        entry.notes,
        (entry.tags || []).join(' '),
        (entry.models || []).join(' '),
        (entry.keys || []).map(function (k) { return k.label + ' ' + k.note; }).join(' ')
      ].join(' ').toLowerCase();
      return haystack.indexOf(q) !== -1;
    });

    filtered.sort(function (a, b) {
      if (Boolean(a.pinned) !== Boolean(b.pinned)) return a.pinned ? -1 : 1;
      return String(b.updatedAt || '').localeCompare(String(a.updatedAt || ''));
    });

    dom.vaultEmpty.classList.toggle('hidden', filtered.length > 0);
    if (filtered.length === 0) {
      dom.vaultList.innerHTML = '';
      return;
    }

    dom.vaultList.innerHTML = filtered.map(function (entry) {
      var expanded = state.expandedIds.has(entry.id);
      var keyCount = (entry.keys || []).length;
      var latencyHtml = '';
      if (entry.lastTest && typeof entry.lastTest.latencyMs === 'number') {
        var lat = entry.lastTest.latencyMs;
        var latCls = !entry.lastTest.ok ? 'is-err' : (lat < 800 ? 'is-ok' : (lat < 2000 ? 'is-warn' : 'is-err'));
        latencyHtml = '<span class="badge-pill mono ' + latCls + '">' + (entry.lastTest.ok ? esc(lat) + 'ms' : 'HTTP ' + esc(entry.lastTest.status || 'ERR')) + '</span>';
      }
      var balText = formatBalanceBadge(entry.lastBalance);
      var balHtml = balText ? '<span class="badge-pill mono is-ok">' + esc(balText) + '</span>' : '';
      var modelCountHtml = entry.models && entry.models.length
        ? '<span class="badge-pill mono">' + entry.models.length + ' 模型</span>'
        : '';
      var httpRiskHtml = isPublicCleartextHttp(entry.baseUrl)
        ? '<span class="badge-pill is-warn">明文 HTTP</span>'
        : '';

      var keysHtml = (entry.keys || []).map(function (k) {
        var kBal = formatBalanceBadge(k.lastBalance);
        return (
          '<div class="key-row">' +
            '<div class="key-info">' +
              '<div class="key-label">' + esc(k.label) + (kBal ? ' · <span class="mono">' + esc(kBal) + '</span>' : '') + '</div>' +
              '<div class="key-masked mono">' + esc(maskKey(k.key)) + '</div>' +
            '</div>' +
            '<div class="key-actions">' +
              '<button type="button" class="btn btn-sm btn-primary" data-copy-key="' + esc(entry.id) + '" data-key-id="' + esc(k.id) + '">复制</button>' +
              '<button type="button" class="btn btn-sm btn-ghost" data-probe-key="' + esc(entry.id) + '" data-key-id="' + esc(k.id) + '">探针</button>' +
            '</div>' +
          '</div>'
        );
      }).join('');

      var modelsPreview = entry.models && entry.models.length
        ? '<div class="site-models-preview mono">已发现模型: ' + esc(entry.models.slice(0, 6).join(', ')) + (entry.models.length > 6 ? ' +' + (entry.models.length - 6) : '') + '</div>'
        : '';

      var consoleUrl = entry.siteUrl || (function () {
        try { return parseBaseUrl(entry.baseUrl).origin; } catch (_) { return ''; }
      })();
      var consoleBtnHtml = consoleUrl
        ? '<span role="button" tabindex="0" class="site-ext-btn" data-open-console="' + esc(entry.id) + '" aria-label="打开中转站控制台" title="打开中转站控制台">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">' +
              '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>' +
              '<polyline points="15 3 21 3 21 9"/>' +
              '<line x1="10" y1="14" x2="21" y2="3"/>' +
            '</svg>' +
          '</span>'
        : '';

      return (
        '<article class="site-card' + (expanded ? ' is-expanded' : '') + '" data-entry-id="' + esc(entry.id) + '">' +
          '<button type="button" class="site-card-header" data-toggle-card="' + esc(entry.id) + '">' +
            '<div class="site-top-row">' +
              '<div class="site-name-wrap">' +
                (entry.pinned ? '<span class="site-pin-dot" title="已置顶"></span>' : '') +
                '<span class="site-name">' + esc(entry.name) + '</span>' +
              '</div>' +
              '<div class="site-top-right">' +
                '<span class="provider-badge mono">' + esc(entry.providerType) + '</span>' +
                consoleBtnHtml +
              '</div>' +
            '</div>' +
            '<div class="site-url mono">' + esc(entry.baseUrl) + '</div>' +
            '<div class="site-badges-row">' +
              '<span class="badge-pill mono">' + keyCount + ' Key</span>' +
              '<span class="badge-pill">' + esc(entry.group) + '</span>' +
              httpRiskHtml +
              latencyHtml +
              balHtml +
              modelCountHtml +
            '</div>' +
          '</button>' +
          '<div class="site-card-body">' +
            '<div class="key-list">' + (keysHtml || '<div class="key-masked">暂无 API Key</div>') + '</div>' +
            modelsPreview +
            '<div class="site-action-bar">' +
              '<button type="button" class="btn btn-secondary" data-action-test="' + esc(entry.id) + '">测速与模型</button>' +
              '<button type="button" class="btn btn-secondary" data-action-balance="' + esc(entry.id) + '">查询余额</button>' +
              '<button type="button" class="btn btn-ghost" data-action-edit="' + esc(entry.id) + '">编辑站点</button>' +
              '<button type="button" class="btn btn-danger-soft" data-action-delete="' + esc(entry.id) + '">删除站点</button>' +
            '</div>' +
          '</div>' +
        '</article>'
      );
    }).join('');
  }

  function findEntry(entryId) {
    return (state.vault.entries || []).find(function (e) { return e.id === entryId; }) || null;
  }

  // ==================== 协议 URL 规范化（与桌面端对齐） ====================
  function resolveProtocol(providerType) {
    var p = String(providerType || '').toLowerCase();
    if (p === 'anthropic' || p === 'claude') return 'anthropic';
    if (p === 'gemini' || p === 'google') return 'gemini';
    return 'openai';
  }

  function parseBaseUrl(raw) {
    var clean = String(raw || '').trim().replace(/\/+$/, '');
    if (!/^https?:\/\//i.test(clean)) clean = 'https://' + clean;
    var u = new URL(clean);
    return { clean: clean, origin: u.origin, pathname: u.pathname.replace(/\/+$/, '') };
  }

  function buildProtocolUrls(baseUrl, protocol, model) {
    var p = parseBaseUrl(baseUrl);
    if (protocol === 'anthropic') {
      if (p.pathname.endsWith('/messages')) {
        return { chatUrl: p.clean, modelsUrl: p.clean.slice(0, -'/messages'.length) + '/models' };
      }
      return p.pathname
        ? { chatUrl: p.clean + '/messages', modelsUrl: p.clean + '/models' }
        : { chatUrl: p.clean + '/v1/messages', modelsUrl: p.clean + '/v1/models' };
    }
    if (protocol === 'gemini') {
      var prefix = (p.pathname.indexOf('/v1beta') !== -1 || p.pathname.indexOf('/v1') !== -1) ? p.clean : (p.clean + '/v1beta');
      var cleanModel = String(model || 'gemini-2.5-flash').trim().replace(/^models\//, '');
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

  function diagnoseHttpStatus(status, body) {
    var hints = {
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
    var msg = hints[status] || ('服务端返回 HTTP ' + status);
    if (/insufficient_quota|quota/i.test(String(body || ''))) {
      msg += '（响应体提示额度不足）';
    }
    return msg;
  }

  // ==================== 测速与模型拉取 ====================
  async function testSiteSpeedAndModels(entryId, btnEl) {
    var entry = findEntry(entryId);
    if (!entry) return;
    if (btnEl) { btnEl.disabled = true; btnEl.textContent = '测速中...'; }

    try {
      var protocol = resolveProtocol(entry.providerType);
      var urls = buildProtocolUrls(entry.baseUrl, protocol);
      var headers = { Accept: 'application/json' };
      var apiKey = entry.apiKey || (entry.keys[0] && entry.keys[0].key) || '';
      if (protocol === 'openai' && apiKey) {
        headers.Authorization = 'Bearer ' + apiKey;
      } else if (protocol === 'anthropic') {
        if (apiKey) headers['x-api-key'] = apiKey;
        headers['anthropic-version'] = '2023-06-01';
      } else if (protocol === 'gemini' && apiKey) {
        headers['x-goog-api-key'] = apiKey;
      }

      var res = await httpRequestWithPolicyConfirm({ url: urls.modelsUrl, method: 'GET', headers: headers, timeoutMs: 15000 });
      var models = [];
      if (res.ok && res.body) {
        try {
          var parsed = JSON.parse(res.body);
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
      renderVaultTab();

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

  async function checkSiteBalance(entryId, btnEl) {
    var entry = findEntry(entryId);
    if (!entry) return;
    var apiKey = entry.apiKey || (entry.keys[0] && entry.keys[0].key) || '';
    if (!apiKey) {
      showToast('该站点未配置 API Key', 'err');
      return;
    }
    if (btnEl) { btnEl.disabled = true; btnEl.textContent = '查询中...'; }

    try {
      var p = parseBaseUrl(entry.baseUrl);
      var headers = { Authorization: 'Bearer ' + apiKey, Accept: 'application/json' };
      var result = null;

      // 1. 优先尝试 New-API / One-API 令牌余额接口
      var allowInsecureOnce = false;
      var tokenRes = await httpRequestWithPolicyConfirm({ url: p.origin + '/api/usage/token', method: 'GET', headers: headers, timeoutMs: 8000 });
      if (tokenRes && tokenRes._approvedInsecureHttp) allowInsecureOnce = true;
      if (tokenRes && tokenRes.policyBlocked && !allowInsecureOnce) {
        showToast(tokenRes.error || '已取消非局域网明文 HTTP 请求', 'err');
        return;
      }
      if (tokenRes.ok && tokenRes.body) {
        try {
          var parsed = JSON.parse(tokenRes.body);
          var d = parsed.data || parsed;
          if (d && (typeof d.total_granted === 'number' || typeof d.total_available === 'number' || typeof d.unlimited_quota === 'boolean')) {
            var maxVal = Math.max(Number(d.total_granted || 0), Number(d.total_available || 0), Number(d.total_used || 0));
            var divisor = maxVal > 10000 ? 500000 : 1;
            var unlimited = Boolean(d.unlimited_quota);
            var totalUsd = unlimited ? null : roundUsd(Number(d.total_granted || 0) / divisor);
            var usedUsd = roundUsd(Number(d.total_used || 0) / divisor);
            var remainingUsd = unlimited ? null : (d.total_available !== undefined ? roundUsd(Number(d.total_available) / divisor) : roundUsd(Math.max(0, (totalUsd || 0) - usedUsd)));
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
        var apiBase = /\/v\d+$/i.test(p.pathname) ? p.clean : (p.origin + '/v1');
        var subRes = await httpRequestWithPolicyConfirm({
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
            var subJson = JSON.parse(subRes.body);
            if (typeof subJson.hard_limit_usd === 'number' || typeof subJson.system_hard_limit_usd === 'number') {
              var total = roundUsd(Number(subJson.hard_limit_usd != null ? subJson.hard_limit_usd : subJson.system_hard_limit_usd));
              var endD = new Date();
              endD.setDate(endD.getDate() + 1);
              var startD = new Date();
              startD.setDate(startD.getDate() - 99);
              var usageRes = await httpRequestWithPolicyConfirm({
                url: apiBase + '/dashboard/billing/usage?start_date=' + formatDateYmd(startD) + '&end_date=' + formatDateYmd(endD),
                method: 'GET',
                headers: headers,
                timeoutMs: 10000,
                allowInsecureHttp: allowInsecureOnce
              });
              var used = null;
              if (usageRes.ok && usageRes.body) {
                try {
                  var uJson = JSON.parse(usageRes.body);
                  if (typeof uJson.total_usage === 'number') used = roundUsd(uJson.total_usage / 100);
                } catch (_) {}
              }
              var rem = used !== null ? roundUsd(Math.max(0, total - used)) : null;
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
        renderVaultTab();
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

  // ==================== 新增 / 编辑站点底部抽屉 ====================
  function createKeyEditorRow(keyItem) {
    var row = document.createElement('div');
    row.className = 'key-editor-row';
    row.setAttribute('data-key-id', (keyItem && keyItem.id) || genId());
    row.innerHTML =
      '<div class="key-editor-inputs">' +
        '<input type="text" class="key-label-input" placeholder="Key 标签（如：主力 Key）" value="' + esc((keyItem && keyItem.label) || '') + '">' +
        '<input type="text" class="key-value-input mono" placeholder="sk-... / API Key" value="' + esc((keyItem && keyItem.key) || '') + '" required>' +
      '</div>' +
      '<button type="button" class="icon-btn btn-remove-key-row" aria-label="删除此 Key">&times;</button>';
    row.querySelector('.btn-remove-key-row').addEventListener('click', function () {
      if (dom.entryKeysEditor.children.length <= 1) {
        showToast('至少保留一个 API Key', 'err');
        return;
      }
      row.parentNode.removeChild(row);
    });
    return row;
  }

  function openEntryModal(entry, prefill) {
    dom.entryKeysEditor.innerHTML = '';

    if (entry) {
      dom.entryModalTitle.textContent = '编辑中转站';
      dom.entryId.value = entry.id;
      dom.entryName.value = entry.name;
      dom.entryBaseUrl.value = entry.baseUrl;
      dom.entryProvider.value = entry.providerType || 'new-api';
      dom.entryGroup.value = entry.group || '主力';
      dom.entryTags.value = (entry.tags || []).join(', ');
      dom.entrySiteUrl.value = entry.siteUrl || '';
      dom.entryNotes.value = entry.notes || '';
      dom.entryPinned.checked = Boolean(entry.pinned);
      var keys = entry.keys && entry.keys.length ? entry.keys : [{ id: genId(), label: '默认 Key', key: entry.apiKey || '' }];
      keys.forEach(function (k) { dom.entryKeysEditor.appendChild(createKeyEditorRow(k)); });
    } else {
      dom.entryModalTitle.textContent = '新增中转站';
      dom.entryId.value = '';
      dom.entryName.value = (prefill && prefill.name) || '';
      dom.entryBaseUrl.value = (prefill && prefill.baseUrl) || '';
      dom.entryProvider.value = 'new-api';
      dom.entryGroup.value = state.selectedGroup !== '全部' ? state.selectedGroup : '主力';
      dom.entryTags.value = '';
      dom.entrySiteUrl.value = '';
      dom.entryNotes.value = (prefill && prefill.notes) || '';
      dom.entryPinned.checked = false;
      dom.entryKeysEditor.appendChild(createKeyEditorRow({
        id: genId(),
        label: '默认 Key',
        key: (prefill && prefill.apiKey) || ''
      }));
    }

    dom.entryModal.classList.remove('hidden');
  }

  function closeEntryModal() {
    dom.entryModal.classList.add('hidden');
  }

  async function handleSaveEntry(e) {
    e.preventDefault();
    var id = dom.entryId.value.trim();
    var name = dom.entryName.value.trim();
    var baseUrl = dom.entryBaseUrl.value.trim().replace(/\/+$/, '');
    if (!name || !baseUrl) {
      showToast('请填写站点名称和 Base URL', 'err');
      return;
    }

    var keyRows = dom.entryKeysEditor.querySelectorAll('.key-editor-row');
    var keys = [];
    for (var i = 0; i < keyRows.length; i++) {
      var val = keyRows[i].querySelector('.key-value-input').value.trim();
      var lbl = keyRows[i].querySelector('.key-label-input').value.trim() || (i === 0 ? '默认 Key' : 'Key ' + (i + 1));
      if (val) {
        keys.push({
          id: keyRows[i].getAttribute('data-key-id') || genId(),
          label: lbl,
          key: val,
          note: '',
          lastBalance: null
        });
      }
    }
    if (keys.length === 0) {
      showToast('请至少填写一个 API Key', 'err');
      return;
    }

    var group = dom.entryGroup.value.trim() || '主力';
    if (state.vault.groups.indexOf(group) === -1) {
      state.vault.groups.push(group);
    }

    var existing = id ? findEntry(id) : null;
    var now = new Date().toISOString();
    var nextEntry = normalizeEntry({
      id: existing ? existing.id : genId(),
      name: name,
      baseUrl: baseUrl,
      apiKey: keys[0].key,
      keys: keys,
      providerType: dom.entryProvider.value,
      group: group,
      tags: dom.entryTags.value,
      siteUrl: dom.entrySiteUrl.value.trim(),
      notes: dom.entryNotes.value.trim(),
      pinned: dom.entryPinned.checked,
      models: existing ? existing.models : [],
      lastTest: existing ? existing.lastTest : null,
      lastBalance: existing ? existing.lastBalance : null,
      balanceConfig: existing ? existing.balanceConfig : null,
      createdAt: existing ? existing.createdAt : now,
      updatedAt: now
    });

    if (existing) {
      var idx = state.vault.entries.findIndex(function (item) { return item.id === existing.id; });
      if (idx !== -1) state.vault.entries[idx] = nextEntry;
    } else {
      state.vault.entries.unshift(nextEntry);
    }
    if (state.vault.deletedIds && state.vault.deletedIds[nextEntry.id]) {
      delete state.vault.deletedIds[nextEntry.id];
    }

    var saved = await persistVault();
    if (saved) {
      closeEntryModal();
      renderAll();
      showToast(existing ? '站点已更新' : '已添加新站点', 'ok');
    }
  }

  // ==================== Tab 2: 局域网同步与密传 ====================
  var LAN_TLS_PIN_ERROR_MSG = 'HTTPS 证书指纹校验未通过，已阻断连接，请重新核对桌面端二维码';

  // 规范化并校验 SHA-256 证书指纹（支持 URL 编码、冒号分隔或纯 64 位十六进制，返回大写冒号格式）
  function normalizeSha256Fingerprint(rawFp) {
    if (rawFp == null) return '';
    var text = String(rawFp).trim();
    if (!text) return '';
    try {
      text = decodeURIComponent(text);
    } catch (_) {}
    text = text.trim().replace(/^sha-?256\s*:\s*/i, '');
    var hex = text.replace(/[:\s-]/g, '').toUpperCase();
    if (!/^[0-9A-F]{64}$/.test(hex)) {
      return '';
    }
    var pairs = [];
    for (var i = 0; i < 64; i += 2) {
      pairs.push(hex.slice(i, i + 2));
    }
    return pairs.join(':');
  }

  // 生成紧凑的 SHA-256 指纹截断预览（首尾各 4 字节）
  function formatTruncatedFingerprint(fp) {
    var norm = normalizeSha256Fingerprint(fp);
    if (!norm) return '';
    return norm.slice(0, 11) + '…' + norm.slice(-11);
  }

  function parseQrPayload(rawText) {
    var text = String(rawText || '').trim();
    if (!text) return null;
    // 尝试 JSON 格式（兼容 { url, pin, fp } 与原生包装 { ok, data }）
    if (text.startsWith('{')) {
      try {
        var obj = JSON.parse(text);
        if (obj && typeof obj.data === 'string' && obj.data.trim()) {
          return parseQrPayload(obj.data);
        }
        if (obj && obj.url) {
          var inner = parseQrPayload(String(obj.url));
          var rawJsonFp = String(obj.fp || obj.certFingerprint || obj.pinnedCertSha256 || (inner && inner.rawFp) || '').trim();
          var decodedJsonFp = rawJsonFp;
          try { decodedJsonFp = decodeURIComponent(rawJsonFp); } catch (_) {}
          return {
            url: (inner && inner.url) || String(obj.url).replace(/\/+$/, ''),
            pin: String(obj.pin || (inner && inner.pin) || '').trim(),
            fp: normalizeSha256Fingerprint(decodedJsonFp),
            rawFp: decodedJsonFp
          };
        }
      } catch (_) {}
    }
    // 保留显式 https:// 或 http:// 前缀，裸地址默认补全 http://
    var normalized = /^https?:\/\//i.test(text) ? text : ('http://' + text);
    // 解析 http(s)://192.168.x.x:port/#pin=123456&fp=... 或 ?pin=123456&fp=...
    try {
      var u = new URL(normalized);
      if (!u.hostname) return null;
      var hashStr = u.hash ? u.hash.replace(/^#/, '') : '';
      var hashParams = new URLSearchParams(hashStr);
      var pin = u.searchParams.get('pin') || hashParams.get('pin') || '';
      if (!pin && u.hash) {
        var m = u.hash.match(/(?:^#|&)pin=([0-9A-Za-z_-]{4,16})/i);
        if (m) pin = m[1];
      }
      var rawFp = u.searchParams.get('fp') || hashParams.get('fp') || '';
      if (!rawFp && u.hash) {
        var fm = u.hash.match(/(?:^#|&)fp=([^&]+)/i);
        if (fm) rawFp = fm[1];
      }
      var decodedFp = String(rawFp || '').trim();
      if (decodedFp) {
        try { decodedFp = decodeURIComponent(decodedFp); } catch (_) {}
      }
      return {
        url: u.origin,
        pin: String(pin || '').trim(),
        fp: normalizeSha256Fingerprint(decodedFp),
        rawFp: decodedFp
      };
    } catch (_) {
      return null;
    }
  }

  // 根据当前地址协议与指纹输入实时同步 HTTPS 证书指纹提示区
  function syncLanFpFieldState() {
    if (!dom.lanUrlInput || !dom.lanFpField) return;
    var rawUrl = String(dom.lanUrlInput.value || '').trim();
    var isHttps = /^https:\/\//i.test(rawUrl);
    if (!isHttps) {
      dom.lanFpField.classList.add('hidden');
      if (!state.lan.paired) {
        state.lan.pinnedCertSha256 = '';
      }
      return;
    }
    dom.lanFpField.classList.remove('hidden');
    var rawFp = dom.lanFpInput ? String(dom.lanFpInput.value || '').trim() : '';
    var normFp = normalizeSha256Fingerprint(rawFp);
    if (dom.lanFpStatusPill) {
      if (!rawFp) {
        dom.lanFpStatusPill.textContent = '需固定指纹';
        dom.lanFpStatusPill.className = 'badge-pill is-warn';
      } else if (normFp) {
        dom.lanFpStatusPill.textContent = '已固定指纹';
        dom.lanFpStatusPill.className = 'badge-pill is-ok';
      } else {
        dom.lanFpStatusPill.textContent = '格式无效';
        dom.lanFpStatusPill.className = 'badge-pill is-err';
      }
    }
    if (dom.lanFpHint) {
      if (!rawFp) {
        dom.lanFpHint.textContent = '使用自签名 HTTPS 地址时，请扫描桌面端二维码或粘贴 SHA-256 证书指纹以完成固定校验。';
      } else if (normFp) {
        dom.lanFpHint.textContent = '已绑定 SHA-256 指纹：' + formatTruncatedFingerprint(normFp);
      } else {
        dom.lanFpHint.textContent = '指纹格式无效，需为 64 位十六进制字符（支持冒号分隔），请核对桌面端二维码。';
      }
    }
  }

  // 渲染已连接面板中的协议与安全状态徽章（SPAKE2 MHF + HTTPS 指纹锁定）
  function renderLanSecurityBadges() {
    if (dom.lanProtoBadge) {
      var mhf = String(state.lan.mhf || '').trim().toLowerCase();
      if (mhf === 'pbkdf2-sha256') {
        dom.lanProtoBadge.textContent = 'SPAKE2 · PBKDF2';
        dom.lanProtoBadge.className = 'badge-pill';
      } else {
        dom.lanProtoBadge.textContent = 'SPAKE2 · scrypt';
        dom.lanProtoBadge.className = 'badge-pill is-accent';
      }
    }
    var hasPinnedTls = Boolean(state.lan.tlsEnabled && state.lan.pinnedCertSha256);
    if (dom.lanTlsBadge) {
      dom.lanTlsBadge.classList.toggle('hidden', !hasPinnedTls);
    }
    if (dom.lanFpPreview) {
      if (hasPinnedTls) {
        dom.lanFpPreview.textContent = 'SHA-256 ' + formatTruncatedFingerprint(state.lan.pinnedCertSha256);
        dom.lanFpPreview.title = state.lan.pinnedCertSha256;
        dom.lanFpPreview.classList.remove('hidden');
      } else {
        dom.lanFpPreview.textContent = '';
        dom.lanFpPreview.title = '';
        dom.lanFpPreview.classList.add('hidden');
      }
    }
  }

  async function handleScanQr() {
    var text = await bridge.startQrScan();
    if (!text) return;
    var parsed = parseQrPayload(text);
    if (!parsed || !parsed.url) {
      showToast('未识别到有效的桌面端配对二维码', 'err');
      return;
    }
    dom.lanUrlInput.value = parsed.url;
    if (/^https:\/\//i.test(parsed.url) && parsed.fp) {
      state.lan.pinnedCertSha256 = parsed.fp;
      if (dom.lanFpInput) dom.lanFpInput.value = parsed.fp;
    } else {
      state.lan.pinnedCertSha256 = '';
      if (dom.lanFpInput) dom.lanFpInput.value = parsed.rawFp && /^https:\/\//i.test(parsed.url) ? parsed.rawFp : '';
    }
    syncLanFpFieldState();
    if (parsed.pin) {
      dom.lanPinInput.value = parsed.pin;
      await connectLan(parsed.url, parsed.pin, parsed.fp || parsed.rawFp || '');
    } else {
      showToast(parsed.fp ? '已填入地址与证书指纹，请输入 6 位 PIN 码' : '已填入地址，请输入 6 位 PIN 码', 'ok');
      dom.lanPinInput.focus();
    }
  }

  // ==================== 同步前快照与一键撤销（仅存内存，锁屏即清） ====================
  function cloneVaultSnapshot(vaultObj) {
    return JSON.parse(JSON.stringify(vaultObj || { version: 1, groups: DEFAULT_GROUPS.slice(), entries: [], deletedIds: {} }));
  }

  function formatSnapshotTime(ts) {
    var d = new Date(ts || Date.now());
    return String(d.getHours()).padStart(2, '0') + ':' +
      String(d.getMinutes()).padStart(2, '0') + ':' +
      String(d.getSeconds()).padStart(2, '0');
  }

  function savePreSyncSnapshot(sourceLabel) {
    var snap = {
      id: genId(),
      createdAt: Date.now(),
      source: String(sourceLabel || '局域网同步'),
      entryCount: (state.vault.entries || []).length,
      groupCount: (state.vault.groups || []).length,
      vault: cloneVaultSnapshot(state.vault)
    };
    state.syncSnapshots.unshift(snap);
    if (state.syncSnapshots.length > 3) {
      state.syncSnapshots.length = 3;
    }
    renderSyncUndoControl();
  }

  function renderSyncUndoControl() {
    if (!dom.syncUndoBox) return;
    var count = state.syncSnapshots.length;
    if (count === 0) {
      dom.syncUndoBox.classList.add('hidden');
      return;
    }
    var latest = state.syncSnapshots[0];
    dom.syncUndoBox.classList.remove('hidden');
    if (dom.syncUndoMeta) {
      dom.syncUndoMeta.textContent =
        latest.source + '前 · ' + latest.entryCount + ' 站点 · ' + formatSnapshotTime(latest.createdAt) +
        (count > 1 ? '（共 ' + count + ' 份快照）' : '');
    }
    if (dom.btnSyncHistory) {
      dom.btnSyncHistory.classList.toggle('hidden', count <= 1);
      dom.btnSyncHistory.textContent = '历史 (' + count + ')';
    }
  }

  async function restoreSyncSnapshotByIndex(index) {
    var idx = Number(index);
    if (isNaN(idx) || idx < 0 || idx >= state.syncSnapshots.length) return;
    var snap = state.syncSnapshots[idx];
    var confirmed = await confirmAsync(
      '撤销同步并恢复快照',
      '确定将保险库回滚至「' + snap.source + '前（' + formatSnapshotTime(snap.createdAt) + '，共 ' + snap.entryCount + ' 个站点）」？恢复后将立即重新加密保存至本地磁盘。',
      { okText: '确认撤销', cancelText: '取消', okClass: 'btn btn-warn' }
    );
    if (!confirmed) return;

    state.vault = normalizeVaultData(cloneVaultSnapshot(snap.vault));
    state.syncSnapshots.splice(0, idx + 1);
    var saved = await persistVault();
    renderAll();
    if (saved) {
      if (dom.syncStatusBadge) {
        dom.syncStatusBadge.textContent = '已撤销';
        dom.syncStatusBadge.className = 'status-badge is-warn';
      }
      showToast('已恢复同步前保险库并加密保存 · 共 ' + state.vault.entries.length + ' 个站点', 'ok');
    }
  }

  // ==================== 局域网 v2.1 请求与防重放签名封装 ====================
  function parseLanJsonBody(res) {
    if (!res || !res.body) return null;
    try {
      return JSON.parse(res.body);
    } catch (_) {
      return null;
    }
  }

  // 判断桥接返回是否为局域网 HTTPS 证书指纹或 TLS 校验拦截错误
  function isLanTlsPinningError(res, targetUrl) {
    if (!res || res.ok) return false;
    var url = String(targetUrl || state.lan.baseUrl || '');
    var isHttps = /^https:\/\//i.test(url);
    var errStr = String(res.error || '');
    if (res.policyBlocked) {
      if (isHttps || !url || /https|tls|ssl|指纹|证书/i.test(errStr)) {
        return true;
      }
      return false;
    }
    if (!errStr) return false;
    if (/SSLPeerUnverifiedException|SSLHandshakeException|CertificateException|CertPathValidatorException|Hostname .+ not verified|证书.*指纹|指纹.*不匹配|X\.509|Trust anchor|PKIX|SHA-256 证书指纹/i.test(errStr)) {
      return true;
    }
    if (isHttps && res.status === 0 && /\b(ssl|tls|cert|certificate|handshake|unverified|pinning)\b/i.test(errStr)) {
      return true;
    }
    return false;
  }

  // 检测 HTTP 429 + pinRotated 自动轮换响应并提示用户
  function checkPinRotatedResponse(res) {
    if (!res || res.status !== 429) return '';
    var parsed = parseLanJsonBody(res);
    if (parsed && parsed.pinRotated === true) {
      if (dom.lanPinInput) {
        dom.lanPinInput.value = '';
        dom.lanPinInput.focus();
      }
      showToast('桌面端已自动轮换 PIN 码，请重新核对', 'err');
      return '因配对失败次数过多，桌面端已自动轮换 6 位 PIN 码，请重新查看桌面端新 PIN 或重新扫码';
    }
    return '';
  }

  function lanFetch(url, opts) {
    var reqOpts = Object.assign({ url: url, method: 'GET', timeoutMs: 8000 }, opts || {});
    var targetUrl = String(reqOpts.url || '');
    var pinnedFp = typeof reqOpts.pinnedCertSha256 === 'string'
      ? reqOpts.pinnedCertSha256.trim()
      : (state.lan.pinnedCertSha256 || '');
    if (/^https:\/\//i.test(targetUrl) && pinnedFp) {
      reqOpts.pinnedCertSha256 = pinnedFp;
    } else {
      delete reqOpts.pinnedCertSha256;
    }
    return bridge.lanHttpRequest(reqOpts);
  }

  async function lanSignedFetch(pathWithQuery, opts) {
    if (!state.lan.paired || !state.lan.baseUrl || !state.lan.sessionId || !state.lan.authKeyHex) {
      return { ok: false, status: 0, body: '', error: '未建立局域网加密会话' };
    }
    var reqOpts = opts && typeof opts === 'object' ? opts : {};
    var method = String(reqOpts.method || 'GET').toUpperCase();
    var bodyStr = reqOpts.body != null
      ? (typeof reqOpts.body === 'string' ? reqOpts.body : JSON.stringify(reqOpts.body))
      : '';
    var ts = String(Date.now());
    var nonce = window.LanCrypto.bytesToHex(window.LanCrypto.randomBytes(16));
    var sig = window.LanCrypto.signLanRequest(
      state.lan.authKeyHex,
      method,
      pathWithQuery,
      ts,
      nonce,
      bodyStr
    );
    var headers = Object.assign({}, reqOpts.headers || {}, {
      'X-Lan-Session': state.lan.sessionId,
      'X-Lan-Ts': ts,
      'X-Lan-Nonce': nonce,
      'X-Lan-Sig': sig
    });

    var targetUrl = state.lan.baseUrl + pathWithQuery;
    var res = await lanFetch(targetUrl, {
      method: method,
      headers: headers,
      body: bodyStr,
      timeoutMs: reqOpts.timeoutMs || 10000
    });

    if (res && isLanTlsPinningError(res, targetUrl)) {
      disconnectLan(true);
      showToast(LAN_TLS_PIN_ERROR_MSG, 'err');
      res.tlsBlocked = true;
      res.error = LAN_TLS_PIN_ERROR_MSG;
      return res;
    }

    if (res && res.status === 401) {
      disconnectLan(true);
      showToast('会话已失效或已被桌面端吊销，请重新配对', 'err');
      res.sessionRevoked = true;
    }
    return res;
  }

  function extractLanError(res, fallbackMsg, targetUrl) {
    if (isLanTlsPinningError(res, targetUrl)) {
      return LAN_TLS_PIN_ERROR_MSG;
    }
    if (res && res.body) {
      try {
        var parsed = JSON.parse(res.body);
        if (parsed && parsed.error) return String(parsed.error);
      } catch (_) {}
    }
    return (res && res.error) || fallbackMsg || '请求失败';
  }

  async function connectLan(rawUrl, rawPin, rawFp) {
    dom.lanConnectError.classList.add('hidden');
    var inputUrl = String(rawUrl || '').trim();
    var pin = String(rawPin || '').trim();
    // 支持直接粘贴带 #pin=...&fp=... 的完整地址，自动提取地址、PIN 与证书指纹
    var parsedPaste = parseQrPayload(inputUrl);
    var baseUrl = (parsedPaste && parsedPaste.url ? parsedPaste.url : inputUrl).replace(/\/+$/, '');
    if (!pin && parsedPaste && parsedPaste.pin) {
      pin = parsedPaste.pin;
      dom.lanPinInput.value = pin;
    }
    if (!baseUrl) {
      dom.lanConnectError.textContent = '请输入桌面端局域网地址，例如 192.168.1.175:7265';
      dom.lanConnectError.classList.remove('hidden');
      return;
    }
    if (!/^https?:\/\//i.test(baseUrl)) baseUrl = 'http://' + baseUrl;
    try {
      var checkU = new URL(baseUrl);
      if (!checkU.port && !/:\d+(?:\/|$)/.test(baseUrl)) {
        dom.lanConnectError.textContent = '请在 IP 后附上桌面端显示的端口，例如 ' + checkU.hostname + ':7265';
        dom.lanConnectError.classList.remove('hidden');
        return;
      }
      baseUrl = checkU.origin;
    } catch (_) {
      dom.lanConnectError.textContent = '地址格式无效，请输入如 192.168.1.175:7265';
      dom.lanConnectError.classList.remove('hidden');
      return;
    }

    var isHttps = /^https:\/\//i.test(baseUrl);
    var pinnedFp = '';
    if (isHttps) {
      var candidateFp = String(
        rawFp ||
        (parsedPaste && (parsedPaste.fp || parsedPaste.rawFp)) ||
        (dom.lanFpInput && dom.lanFpInput.value) ||
        ''
      ).trim();
      if (!candidateFp) {
        if (dom.lanUrlInput) dom.lanUrlInput.value = baseUrl;
        syncLanFpFieldState();
        dom.lanConnectError.textContent = '使用 HTTPS 局域网地址时，请扫描桌面端二维码（或粘贴 64 位 SHA-256 证书指纹）以固定自签名证书';
        dom.lanConnectError.classList.remove('hidden');
        return;
      }
      pinnedFp = normalizeSha256Fingerprint(candidateFp);
      if (!pinnedFp) {
        if (dom.lanUrlInput) dom.lanUrlInput.value = baseUrl;
        if (dom.lanFpInput) dom.lanFpInput.value = candidateFp;
        syncLanFpFieldState();
        dom.lanConnectError.textContent = 'SHA-256 证书指纹格式无效，需为 64 位十六进制字符（支持冒号分隔），请重新核对桌面端二维码';
        dom.lanConnectError.classList.remove('hidden');
        return;
      }
      if (dom.lanFpInput) dom.lanFpInput.value = pinnedFp;
      state.lan.pinnedCertSha256 = pinnedFp;
    } else {
      // 切换回普通 HTTP 地址时立即清除历史证书指纹固定状态
      state.lan.pinnedCertSha256 = '';
      if (dom.lanFpInput) dom.lanFpInput.value = '';
    }
    if (dom.lanUrlInput) dom.lanUrlInput.value = baseUrl;
    syncLanFpFieldState();

    if (!pin) {
      dom.lanConnectError.textContent = '请输入 6 位动态 PIN 码';
      dom.lanConnectError.classList.remove('hidden');
      return;
    }

    // 记忆最近使用的局域网地址（仅去掉 http://，显式保留 https:// 前缀）
    try {
      localStorage.setItem(STORAGE_LAN_URL_KEY, baseUrl.replace(/^http:\/\//i, ''));
      localStorage.removeItem(LEGACY_STORAGE_LAN_URL_KEY);
    } catch (_) {}

    dom.btnLanConnect.disabled = true;
    dom.btnLanConnect.textContent = isHttps ? '正在校验 HTTPS 证书指纹...' : '正在连接桌面端...';

    try {
      // 1. 获取桌面端会话盐值与 MHF 协商参数
      var infoRes = await lanFetch(baseUrl + '/api/lan/info', {
        method: 'GET',
        timeoutMs: 8000,
        pinnedCertSha256: pinnedFp
      });
      if (!infoRes.ok || !infoRes.body) {
        throw new Error(extractLanError(infoRes, '无法连接桌面端局域网服务，请确认在同一 Wi-Fi', baseUrl));
      }
      var info = JSON.parse(infoRes.body);
      if (!info || !info.ok || !info.sessionSalt) {
        throw new Error('桌面端返回握手信息异常');
      }

      // 缺省 MHF 时默认 scrypt，禁止静默降级至 pbkdf2-sha256；若服务端显式声明 pbkdf2-sha256 须经用户确认
      var resolvedMhf = (typeof info.mhf === 'string' && info.mhf.trim()) ? info.mhf.trim().toLowerCase() : 'scrypt';
      if (resolvedMhf === 'pbkdf2-sha256') {
        var allowDowngrade = await confirmAsync(
          '安全降级确认',
          '目标桌面端声明使用较弱的 pbkdf2-sha256 密钥派生算法（而非默认 scrypt）。如确认是可信旧版桌面端，可继续配对；否则请取消。',
          { okText: '确认降级配对', cancelText: '取消', okClass: 'btn btn-warn' }
        );
        if (!allowDowngrade) {
          throw new Error('已取消 pbkdf2-sha256 降级配对');
        }
      }
      var resolvedMhfParams = (info.mhfParams && typeof info.mhfParams === 'object') ? info.mhfParams : undefined;

      // 2. 使用异步 MHF（v2.1 默认 scrypt）初始化 SPAKE2 客户端并发起配对阶段一
      dom.btnLanConnect.textContent = resolvedMhf === 'scrypt' ? '正在执行 scrypt 握手...' : '正在执行 SPAKE2 密钥协商...';
      // 让出一帧确保 WebView 渲染状态提示
      await new Promise(function (resolve) { setTimeout(resolve, 16); });

      var spakeState = await window.LanCrypto.spake2ClientInitAsync(pin, info.sessionSalt, {
        mhf: resolvedMhf,
        mhfParams: resolvedMhfParams
      });
      var deviceName = (state.deviceInfo && state.deviceInfo.model) || 'Android';
      var startPayload = { deviceName: deviceName, pA: spakeState.pAHex, mhf: resolvedMhf };
      var startRes = await lanFetch(baseUrl + '/api/lan/pair/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(startPayload),
        timeoutMs: 10000,
        pinnedCertSha256: pinnedFp
      });
      if (!startRes.ok || !startRes.body) {
        var startRotatedMsg = checkPinRotatedResponse(startRes);
        if (startRotatedMsg) throw new Error(startRotatedMsg);
        throw new Error(extractLanError(startRes, 'SPAKE2 配对初始化失败', baseUrl));
      }
      var startData = JSON.parse(startRes.body);
      if (!startData || !startData.ok || !startData.pairId || !startData.pB || !startData.cB) {
        throw new Error((startData && startData.error) || '桌面端返回 SPAKE2 握手响应异常');
      }

      // 3. 验证服务端确认标签 cB，计算客户端确认标签 cA 并提交阶段二
      var activeSalt = startData.sessionSalt || info.sessionSalt;
      var finishLocal = window.LanCrypto.spake2ClientFinish(spakeState, activeSalt, startData.pB, startData.cB);
      var finishRes = await lanFetch(baseUrl + '/api/lan/pair/finish', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pairId: startData.pairId, cA: finishLocal.cAHex }),
        timeoutMs: 10000,
        pinnedCertSha256: pinnedFp
      });
      if (!finishRes.ok || !finishRes.body) {
        var finishRotatedMsg = checkPinRotatedResponse(finishRes);
        if (finishRotatedMsg) throw new Error(finishRotatedMsg);
        throw new Error(extractLanError(finishRes, 'PIN 校验失败或配对已过期', baseUrl));
      }
      var finishData = JSON.parse(finishRes.body);
      if (!finishData || !finishData.ok || !finishData.sessionId || !finishData.wrappedRoomKey) {
        throw new Error((finishData && finishData.error) || '桌面端未返回有效会话或房间密钥');
      }

      // 4. 使用 wrapKey 解包 256-bit 高熵 roomKey
      var wrapKeyBytes = window.LanCrypto.hexToBytes(finishLocal.wrapKeyHex);
      var unwrapped = window.LanCrypto.decryptWithRawKey(wrapKeyBytes, finishData.wrappedRoomKey);
      if (!unwrapped || typeof unwrapped.roomKeyHex !== 'string' || !unwrapped.roomKeyHex) {
        throw new Error('解包 256-bit 房间密钥失败');
      }
      var roomKeyBytes = window.LanCrypto.hexToBytes(unwrapped.roomKeyHex);

      state.lan.paired = true;
      state.lan.baseUrl = baseUrl;
      state.lan.pinnedCertSha256 = isHttps ? pinnedFp : '';
      state.lan.tlsEnabled = isHttps;
      state.lan.mhf = (startData && startData.mhf) || resolvedMhf;
      state.lan.mhfParams = (startData && startData.mhfParams) || resolvedMhfParams || null;
      state.lan.sessionSalt = activeSalt;
      state.lan.sessionId = finishData.sessionId;
      state.lan.authKeyHex = finishLocal.authKeyHex;
      state.lan.roomKeyBytes = roomKeyBytes;
      state.lan.messages = [];
      state.lan.decryptedMap.clear();

      // 立即使用签名请求拉取初始消息列表
      var msgRes = await lanSignedFetch('/api/lan/messages', { method: 'GET', timeoutMs: 8000 });
      if (msgRes && (msgRes.sessionRevoked || msgRes.tlsBlocked)) {
        return;
      }
      if (msgRes && msgRes.ok && msgRes.body) {
        try {
          var msgData = JSON.parse(msgRes.body);
          state.lan.messages = Array.isArray(msgData.messages) ? msgData.messages : [];
          if (dom.desktopPushBox) {
            if (msgData.desktopPush && msgData.desktopPush.id) {
              dom.desktopPushBox.classList.remove('hidden');
              if (dom.desktopPushSub) {
                dom.desktopPushSub.textContent = '共 ' + (msgData.desktopPush.entryCount || 0) + ' 个站点 · 阅后即焚';
              }
            } else {
              dom.desktopPushBox.classList.add('hidden');
            }
          }
        } catch (_) {}
      }

      try { localStorage.setItem(STORAGE_LAN_URL_KEY, baseUrl); } catch (_) {}

      dom.lanPairCard.classList.add('hidden');
      dom.lanConnectedWrap.classList.remove('hidden');
      dom.lanConnectedUrl.textContent = baseUrl;
      renderLanSecurityBadges();
      renderSyncUndoControl();
      renderLanInbox();
      startLanPolling();
      showToast(isHttps ? '已完成 HTTPS 指纹校验与 SPAKE2 密钥协商' : '已完成 SPAKE2 密钥协商并建立端到端加密通道', 'ok');
    } catch (err) {
      if (!state.lan.paired) {
        state.lan.pinnedCertSha256 = '';
      }
      dom.lanConnectError.textContent = err.message || '连接失败';
      dom.lanConnectError.classList.remove('hidden');
    } finally {
      dom.btnLanConnect.disabled = false;
      dom.btnLanConnect.textContent = '建立加密连接';
    }
  }

  function disconnectLan(silent) {
    if (state.lan.pollTimer) {
      clearInterval(state.lan.pollTimer);
      state.lan.pollTimer = null;
    }
    if (state.lan.roomKeyBytes instanceof Uint8Array) {
      state.lan.roomKeyBytes.fill(0);
    }
    state.lan.syncCancelled = true;
    state.lan.syncActive = false;
    state.lan.paired = false;
    state.lan.pinnedCertSha256 = '';
    state.lan.tlsEnabled = false;
    state.lan.mhf = '';
    state.lan.mhfParams = null;
    state.lan.sessionSalt = '';
    state.lan.sessionId = '';
    state.lan.authKeyHex = '';
    state.lan.roomKeyBytes = null;
    state.lan.messages = [];
    state.lan.decryptedMap.clear();

    if (dom.lanFpInput) dom.lanFpInput.value = '';
    syncLanFpFieldState();
    renderLanSecurityBadges();

    dom.syncProgressBox.classList.add('hidden');
    if (dom.desktopPushBox) dom.desktopPushBox.classList.add('hidden');
    dom.btnStartSync.disabled = false;
    dom.lanConnectedWrap.classList.add('hidden');
    dom.lanPairCard.classList.remove('hidden');
    if (!silent) showToast('已断开局域网连接', '');
  }

  function startLanPolling() {
    if (state.lan.pollTimer) clearInterval(state.lan.pollTimer);
    state.lan.pollTimer = setInterval(function () {
      if (state.lan.paired && state.activeTab === 'sync' && state.unlocked) {
        refreshLanMessages(true);
      }
    }, 3500);
  }

  async function refreshLanMessages(silent) {
    if (!state.lan.paired) return;
    var res = await lanSignedFetch('/api/lan/messages', {
      method: 'GET',
      timeoutMs: 8000
    });
    if (!res.ok) {
      return;
    }
    try {
      var data = JSON.parse(res.body);
      state.lan.messages = Array.isArray(data.messages) ? data.messages : [];
      if (dom.desktopPushBox) {
        if (data.desktopPush && data.desktopPush.id) {
          dom.desktopPushBox.classList.remove('hidden');
          if (dom.desktopPushSub) {
            dom.desktopPushSub.textContent = '共 ' + (data.desktopPush.entryCount || 0) + ' 个站点 · 阅后即焚';
          }
        } else {
          dom.desktopPushBox.classList.add('hidden');
        }
      }
      renderLanInbox();
      if (!silent) showToast('已刷新密传收件箱', 'ok');
    } catch (_) {}
  }

  function clampSyncTimestamp(val, nowMs) {
    var maxTs = nowMs + 5 * 60 * 1000;
    var ts = typeof val === 'number' ? val : Date.parse(String(val || ''));
    if (!Number.isFinite(ts) || ts <= 0) return 0;
    return Math.min(ts, maxTs);
  }

  // 接收电脑端主动推送的加密同步快照并与本地按 updatedAt 及 deletedIds 墓碑合并
  async function acceptDesktopPushSync() {
    if (!state.lan.paired || !state.lan.roomKeyBytes) return;
    var btn = dom.btnAcceptDesktopPush;
    if (btn) { btn.disabled = true; btn.textContent = '合并中...'; }
    try {
      var res = await lanSignedFetch('/api/lan/sync/desktop-pull', {
        method: 'POST',
        timeoutMs: 15000
      });
      if (res && (res.sessionRevoked || res.tlsBlocked)) return;
      if (!res.ok || !res.body) {
        throw new Error(extractLanError(res, '推送已过期或已被接收'));
      }
      var data = JSON.parse(res.body);
      if (!data.envelope) throw new Error('电脑端未返回有效密文信封');
      var remotePlain = window.LanCrypto.decryptWithRawKey(state.lan.roomKeyBytes, data.envelope);
      var remoteNorm = normalizeVaultData(remotePlain);

      // 合并前保留本地快照，支持一键撤销
      savePreSyncSnapshot('桌面端推送');

      var nowMs = Date.now();
      var mergedDeleted = {};
      var absorbDeleted = function (src) {
        if (!src || typeof src !== 'object') return;
        Object.keys(src).forEach(function (id) {
          var ts = clampSyncTimestamp(src[id], nowMs);
          if (ts > 0 && (!mergedDeleted[id] || ts > mergedDeleted[id])) {
            mergedDeleted[id] = ts;
          }
        });
      };
      absorbDeleted(state.vault.deletedIds);
      absorbDeleted(remoteNorm.deletedIds);

      var remoteById = new Map();
      (remoteNorm.entries || []).forEach(function (e) { remoteById.set(e.id, e); });
      var localById = new Map();
      (state.vault.entries || []).forEach(function (e) { localById.set(e.id, e); });

      var allIds = new Set();
      remoteById.forEach(function (_, id) { allIds.add(id); });
      localById.forEach(function (_, id) { allIds.add(id); });

      var mergedEntries = [];
      allIds.forEach(function (id) {
        var rEntry = remoteById.get(id) || null;
        var lEntry = localById.get(id) || null;
        var rTs = rEntry ? clampSyncTimestamp(rEntry.updatedAt, nowMs) : 0;
        var lTs = lEntry ? clampSyncTimestamp(lEntry.updatedAt, nowMs) : 0;
        var winner = null;
        var other = null;
        var winnerTs = 0;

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
          var keySeen = new Set((winner.keys || []).map(function (k) { return k.key; }));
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
        var delTs = mergedDeleted[id] || 0;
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

      var mergedGroups = Array.from(new Set([].concat(remoteNorm.groups || [], state.vault.groups || [])));
      var prevVault = state.vault;
      state.vault = normalizeVaultData({
        version: 1,
        groups: mergedGroups,
        entries: mergedEntries,
        deletedIds: mergedDeleted
      });
      try {
        await persistVault();
      } catch (saveErr) {
        state.vault = prevVault;
        throw saveErr;
      }
      renderAll();
      if (dom.desktopPushBox) dom.desktopPushBox.classList.add('hidden');
      dom.syncStatusBadge.textContent = '已同步';
      dom.syncStatusBadge.className = 'status-badge is-ok';
      showToast('已接收电脑端同步并合并 · 共 ' + state.vault.entries.length + ' 个站点', 'ok');
    } catch (err) {
      showToast('接收同步失败：' + (err.message || '未知错误'), 'err');
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = '接收合并'; }
    }
  }

  // 一键双向加密同步
  async function runTwoWaySync() {
    if (!state.lan.paired || !state.lan.roomKeyBytes || state.lan.syncActive) return;
    state.lan.syncActive = true;
    state.lan.syncCancelled = false;
    dom.btnStartSync.disabled = true;
    dom.syncStatusBadge.textContent = '同步中';
    dom.syncStatusBadge.className = 'status-badge is-warn';
    dom.syncProgressBox.classList.remove('hidden');
    dom.syncProgressTitle.textContent = '正在加密并提交手机端数据...';
    dom.syncProgressSub.textContent = 'AES-256-GCM (RAW-256)';

    try {
      var payload = {
        version: 1,
        entries: state.vault.entries,
        groups: state.vault.groups,
        deletedIds: state.vault.deletedIds || {},
        exportedAt: new Date().toISOString(),
        device: state.deviceInfo.model || 'Android'
      };
      var envelope = window.LanCrypto.encryptWithRawKey(state.lan.roomKeyBytes, payload);

      var proposeRes = await lanSignedFetch('/api/lan/sync/propose', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          deviceName: state.deviceInfo.model || 'Android 手机',
          envelope: envelope,
          summary: {
            entryCount: state.vault.entries.length,
            groupCount: state.vault.groups.length
          }
        }),
        timeoutMs: 15000
      });

      if (proposeRes && (proposeRes.sessionRevoked || proposeRes.tlsBlocked)) return;
      if (!proposeRes.ok || !proposeRes.body) {
        throw new Error('提交同步提案失败：' + extractLanError(proposeRes, 'HTTP ' + proposeRes.status));
      }

      var proposeData = JSON.parse(proposeRes.body);
      var proposalId = proposeData.proposalId || proposeData.id || (proposeData.proposal && proposeData.proposal.id);
      if (!proposalId) throw new Error('桌面端未返回同步提案 ID');

      state.lan.syncProposalId = proposalId;
      dom.syncProgressTitle.textContent = '等待桌面端验密并点击「批准同步」...';
      dom.syncProgressSub.textContent = '提案 ID: ' + String(proposalId).slice(0, 12);

      // 轮询等待桌面端审批（最长 120 秒）
      var deadline = Date.now() + 120 * 1000;
      var finalData = null;

      while (!state.lan.syncCancelled && Date.now() < deadline) {
        await new Promise(function (r) { setTimeout(r, 1500); });
        if (state.lan.syncCancelled || !state.lan.paired) break;

        var pollRes = await lanSignedFetch('/api/lan/sync/result/' + encodeURIComponent(proposalId), {
          method: 'GET',
          timeoutMs: 8000
        });
        if (pollRes && (pollRes.sessionRevoked || pollRes.tlsBlocked)) return;
        if (pollRes.status === 404) {
          throw new Error('桌面端已拒绝本次同步请求或会话已过期');
        }
        if (!pollRes.ok || !pollRes.body) continue;

        var pollJson = JSON.parse(pollRes.body);
        var st = pollJson.status || (pollJson.proposal && pollJson.proposal.status) || '';
        if (pollJson.envelope || pollJson.mergedEnvelope || st === 'approved' || st === 'completed') {
          finalData = pollJson;
          break;
        }
        if (st === 'rejected') {
          throw new Error('桌面端已拒绝本次同步请求');
        }
        if (st === 'expired') {
          throw new Error('同步请求已超时过期，请重试');
        }
      }

      if (state.lan.syncCancelled || !state.lan.paired) {
        if (state.lan.paired) showToast('已取消双向同步', '');
        return;
      }
      if (!finalData) {
        throw new Error('等待桌面端确认超时');
      }

      dom.syncProgressTitle.textContent = '正在解密并写入合并结果...';
      var mergedEnv = finalData.envelope || finalData.mergedEnvelope || (finalData.result && finalData.result.envelope);
      if (!mergedEnv) throw new Error('桌面端未返回加密合并快照');

      var mergedPlain = window.LanCrypto.decryptWithRawKey(state.lan.roomKeyBytes, mergedEnv);

      // 写入合并结果前保留本地快照，支持一键撤销
      savePreSyncSnapshot('双向同步');

      state.vault = normalizeVaultData(mergedPlain);
      state.vault.deletedIds = {};
      await persistVault();
      renderAll();

      dom.syncStatusBadge.textContent = '已同步';
      dom.syncStatusBadge.className = 'status-badge is-ok';
      showToast('双向加密同步完成 · 共 ' + state.vault.entries.length + ' 个站点', 'ok');
    } catch (err) {
      dom.syncStatusBadge.textContent = '失败';
      dom.syncStatusBadge.className = 'status-badge is-err';
      showToast(err.message || '同步失败', 'err');
    } finally {
      state.lan.syncActive = false;
      dom.btnStartSync.disabled = false;
      dom.syncProgressBox.classList.add('hidden');
    }
  }

  // 手机端待发附件暂存 { name, type, size, dataBase64 } | null
  var pendingLanAttachment = null;

  function formatFileSize(bytes) {
    var n = Number(bytes) || 0;
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / (1024 * 1024)).toFixed(2) + ' MB';
  }

  function renderPendingLanAttachment() {
    var box = document.getElementById('lan-attach-preview');
    if (!box) return;
    if (!pendingLanAttachment) {
      box.classList.add('hidden');
      box.innerHTML = '';
      return;
    }
    box.classList.remove('hidden');
    box.innerHTML =
      '<span class="lan-attach-name">' + esc(pendingLanAttachment.name) + ' (' + formatFileSize(pendingLanAttachment.size) + ')</span>' +
      '<button type="button" class="btn btn-sm btn-ghost" id="btn-lan-attach-clear">移除</button>';
    var clr = document.getElementById('btn-lan-attach-clear');
    if (clr) {
      clr.addEventListener('click', function () {
        pendingLanAttachment = null;
        var fi = document.getElementById('lan-file-input');
        if (fi) fi.value = '';
        renderPendingLanAttachment();
      });
    }
  }

  function utf8ToBase64(str) {
    var bytes = new TextEncoder().encode(String(str || ''));
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  // 发送局域网加密消息（支持文本 + 可选 5 MB 以内附件）
  async function handleLanSend(e) {
    e.preventDefault();
    if (!state.lan.paired || !state.lan.roomKeyBytes) return;
    var text = dom.lanMsgInput.value.trim();
    if (!text && !pendingLanAttachment) {
      showToast('请输入要发送的内容或选择附件', 'err');
      return;
    }

    dom.btnLanSend.disabled = true;
    dom.btnLanSend.textContent = '加密中...';
    try {
      var envelope = window.LanCrypto.encryptWithRawKey(
        state.lan.roomKeyBytes,
        {
          text: text,
          attachment: pendingLanAttachment || null,
          sentAt: Date.now()
        }
      );
      var res = await lanSignedFetch('/api/lan/messages', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sender: state.deviceInfo.model || 'Android',
          ttlSeconds: Number(dom.lanTtlSelect.value) || 600,
          burnAfterRead: dom.lanBurnToggle.checked,
          hasAttachment: Boolean(pendingLanAttachment),
          envelope: envelope
        }),
        timeoutMs: 20000
      });
      if (res && (res.sessionRevoked || res.tlsBlocked)) return;
      if (!res.ok) throw new Error(extractLanError(res, 'HTTP ' + res.status));
      dom.lanMsgInput.value = '';
      pendingLanAttachment = null;
      var fi = document.getElementById('lan-file-input');
      if (fi) fi.value = '';
      renderPendingLanAttachment();
      showToast('已端到端加密发送', 'ok');
      await refreshLanMessages(true);
    } catch (err) {
      showToast('发送失败：' + err.message, 'err');
    } finally {
      dom.btnLanSend.disabled = false;
      dom.btnLanSend.textContent = '加密发送';
    }
  }

  async function consumeLanMessage(msgId) {
    if (!state.lan.paired || !state.lan.roomKeyBytes) return;
    try {
      var res = await lanSignedFetch('/api/lan/messages/' + encodeURIComponent(msgId) + '/consume', {
        method: 'POST',
        timeoutMs: 20000
      });
      if (res && (res.sessionRevoked || res.tlsBlocked)) return;
      if (!res.ok || !res.body) throw new Error(extractLanError(res, '消息已过期或被销毁'));
      var data = JSON.parse(res.body);
      var plain = window.LanCrypto.decryptWithRawKey(state.lan.roomKeyBytes, data.envelope);
      var text = (plain && typeof plain.text === 'string') ? plain.text : '';
      var attachment = (plain && plain.attachment && typeof plain.attachment === 'object' && plain.attachment.dataBase64)
        ? {
            name: String(plain.attachment.name || 'attachment.bin'),
            type: String(plain.attachment.type || 'application/octet-stream'),
            size: Number(plain.attachment.size) || 0,
            dataBase64: String(plain.attachment.dataBase64)
          }
        : null;
      var keyMatch = text.match(KEY_REGEX);
      var urlMatch = text.match(URL_REGEX);
      state.lan.decryptedMap.set(msgId, {
        text: text,
        attachment: attachment,
        detectedKey: keyMatch ? keyMatch[0] : '',
        detectedUrl: urlMatch ? urlMatch[0].replace(/[),.;]+$/, '') : '',
        sender: (data.message && data.message.sender) || '桌面端',
        createdAt: (data.message && data.message.createdAt) || Date.now(),
        burned: Boolean(data.message && data.message.burnAfterRead)
      });
      renderLanInbox();
      if (data.message && data.message.burnAfterRead) {
        showToast('已解密读取（服务端密文已自动焚毁）', 'ok');
      }
    } catch (err) {
      showToast('解密失败：' + err.message, 'err');
    }
  }

  function renderLanInbox() {
    var list = state.lan.messages || [];
    // 合并已在本地解密但服务端已焚毁的消息
    var combined = [];
    var seen = new Set();
    list.forEach(function (m) {
      seen.add(m.id);
      combined.push({ meta: m, decrypted: state.lan.decryptedMap.get(m.id) || null });
    });
    state.lan.decryptedMap.forEach(function (dec, id) {
      if (!seen.has(id)) {
        combined.unshift({
          meta: { id: id, sender: dec.sender, createdAt: dec.createdAt, burnAfterRead: dec.burned, hasAttachment: Boolean(dec.attachment) },
          decrypted: dec
        });
      }
    });

    dom.lanInboxCount.textContent = combined.length + ' 条';
    if (combined.length === 0) {
      dom.lanInboxList.innerHTML = '<div class="key-masked" style="text-align:center;padding:16px 0;">暂无局域网密传消息</div>';
      return;
    }

    dom.lanInboxList.innerHTML = combined.map(function (item) {
      var m = item.meta;
      var dec = item.decrypted;
      var d = new Date(m.createdAt || Date.now());
      var timeStr = String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
      var burnTag = m.burnAfterRead ? '<span class="badge-pill is-warn">阅后即焚</span>' : '';
      var attachTag = m.hasAttachment ? '<span class="badge-pill">含附件</span>' : '';

      if (dec) {
        var saveKeyBtn = dec.detectedKey
          ? '<button type="button" class="btn btn-sm btn-accent-soft" data-lan-save-key="' + esc(m.id) + '">一键存入保险库</button>'
          : '';
        var copyBtn = dec.text
          ? '<button type="button" class="btn btn-sm btn-primary" data-lan-copy="' + esc(m.id) + '">复制内容</button>'
          : '';
        var saveTextBtn = dec.text
          ? '<button type="button" class="btn btn-sm btn-ghost" data-lan-save-text="' + esc(m.id) + '">存为文件</button>'
          : '';
        var attachHtml = '';
        if (dec.attachment) {
          var SAFE_IMAGE_DATA_URL_RE = /^data:image\/(?:png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$/i;
          var isImg = /^image\/(?:png|jpeg|gif|webp)$/i.test(String(dec.attachment.type || '').trim());
          var rawB64 = typeof dec.attachment.dataBase64 === 'string' ? dec.attachment.dataBase64.trim() : '';
          var candidateImgSrc = rawB64.indexOf('base64,') >= 0
            ? rawB64
            : ('data:' + String(dec.attachment.type || '').trim() + ';base64,' + rawB64);
          var safeImgSrc = (isImg && SAFE_IMAGE_DATA_URL_RE.test(candidateImgSrc)) ? candidateImgSrc : '';
          attachHtml =
            '<div class="lan-attach-card">' +
              (safeImgSrc ? '<img class="lan-attach-img" src="' + esc(safeImgSrc) + '" alt="' + esc(dec.attachment.name) + '">' : '') +
              '<div class="lan-attach-row">' +
                '<span class="lan-attach-name mono">' + esc(dec.attachment.name) + '</span>' +
                '<span class="mono">' + formatFileSize(dec.attachment.size) + '</span>' +
              '</div>' +
              '<button type="button" class="btn btn-sm btn-primary btn-block" data-lan-save-file="' + esc(m.id) + '">保存到 Download/APIKEYVAULT</button>' +
            '</div>';
        }
        return (
          '<div class="lan-msg-card">' +
            '<div class="lan-msg-meta"><span>' + esc(m.sender) + ' · ' + timeStr + '</span><span>' + attachTag + ' ' + burnTag + '</span></div>' +
            (dec.text ? '<div class="lan-msg-body mono">' + esc(dec.text) + '</div>' : '') +
            attachHtml +
            '<div class="lan-msg-actions">' +
              copyBtn +
              saveKeyBtn +
              saveTextBtn +
            '</div>' +
          '</div>'
        );
      }

      return (
        '<div class="lan-msg-card">' +
          '<div class="lan-msg-meta"><span>' + esc(m.sender) + ' · ' + timeStr + '</span><span>' + attachTag + ' ' + burnTag + '</span></div>' +
          '<div class="lan-msg-body" style="color:var(--text-3);">[AES-256-GCM 端到端加密密文]</div>' +
          '<div class="lan-msg-actions">' +
            '<button type="button" class="btn btn-sm btn-secondary" data-lan-decrypt="' + esc(m.id) + '">解密读取</button>' +
          '</div>' +
        '</div>'
      );
    }).join('');
  }

  // ==================== Tab 3: 迷你探针 ====================
  var currentProbeModels = [];

  function populateProbeSelectors(preselectEntryId, preselectKeyId) {
    var entries = state.vault.entries || [];
    if (entries.length === 0) {
      dom.probeSiteSelect.innerHTML = '<option value="">请先在保险库添加站点</option>';
      dom.probeKeySelect.innerHTML = '<option value="">无可用 Key</option>';
      if (dom.probeHttpRiskBadge) dom.probeHttpRiskBadge.classList.add('hidden');
      currentProbeModels = [];
      syncCustomSelectLabel(dom.probeSiteSelect);
      syncCustomSelectLabel(dom.probeKeySelect);
      return;
    }

    var currentSiteId = preselectEntryId || dom.probeSiteSelect.value || entries[0].id;
    if (!findEntry(currentSiteId)) currentSiteId = entries[0].id;

    dom.probeSiteSelect.innerHTML = entries.map(function (e) {
      return '<option value="' + esc(e.id) + '"' + (e.id === currentSiteId ? ' selected' : '') + '>' + esc(e.name) + '</option>';
    }).join('');
    syncCustomSelectLabel(dom.probeSiteSelect);

    syncProbeSiteDetails(currentSiteId, preselectKeyId);
  }

  function syncProbeSiteDetails(entryId, preselectKeyId) {
    var entry = findEntry(entryId);
    if (!entry) {
      if (dom.probeHttpRiskBadge) dom.probeHttpRiskBadge.classList.add('hidden');
      return;
    }
    if (dom.probeHttpRiskBadge) {
      dom.probeHttpRiskBadge.classList.toggle('hidden', !isPublicCleartextHttp(entry.baseUrl));
    }
    var keys = entry.keys || [];
    // option value 仅存放 key id，避免明文 API Key 长期暴露在 DOM 属性中
    dom.probeKeySelect.innerHTML = keys.map(function (k) {
      var sel = preselectKeyId && k.id === preselectKeyId ? ' selected' : '';
      return '<option value="' + esc(k.id) + '"' + sel + '>' + esc(k.label) + ' (' + esc(maskKey(k.key)) + ')</option>';
    }).join('');
    syncCustomSelectLabel(dom.probeKeySelect);

    var proto = resolveProtocol(entry.providerType);
    dom.probeProtocolSelect.value = proto;
    syncCustomSelectLabel(dom.probeProtocolSelect);

    var models = entry.models && entry.models.length ? entry.models : (
      proto === 'anthropic' ? ['claude-3-7-sonnet-20250219', 'claude-3-5-haiku-20241022']
        : (proto === 'gemini' ? ['gemini-2.5-flash', 'gemini-2.5-pro'] : ['gpt-4o-mini', 'gpt-4o', 'deepseek-chat'])
    );
    currentProbeModels = models.slice();
    if (!dom.probeModelInput.value.trim() || models.indexOf(dom.probeModelInput.value.trim()) === -1) {
      dom.probeModelInput.value = models[0] || '';
    }
  }

  function resolveProbeApiKey(entry) {
    if (!entry) return '';
    var selectedKeyId = dom.probeKeySelect ? dom.probeKeySelect.value : '';
    var keys = Array.isArray(entry.keys) ? entry.keys : [];
    var matched = keys.find(function (k) { return k && k.id === selectedKeyId; });
    if (matched && matched.key) return matched.key;
    return entry.apiKey || (keys[0] && keys[0].key) || '';
  }

  // 在探针页直接拉取当前站点的实时模型列表（与桌面端 Probe Studio 一致）
  async function handleProbeFetchModels() {
    var entry = findEntry(dom.probeSiteSelect.value);
    if (!entry) {
      showToast('请先选择一个站点', 'err');
      return;
    }
    var btn = dom.btnProbeFetchModels;
    if (btn) { btn.disabled = true; btn.textContent = '拉取中...'; }
    try {
      var protocol = dom.probeProtocolSelect.value || resolveProtocol(entry.providerType);
      var urls = buildProtocolUrls(entry.baseUrl, protocol);
      var apiKey = resolveProbeApiKey(entry);
      var headers = { Accept: 'application/json' };
      if (protocol === 'openai' && apiKey) {
        headers.Authorization = 'Bearer ' + apiKey;
      } else if (protocol === 'anthropic') {
        if (apiKey) headers['x-api-key'] = apiKey;
        headers['anthropic-version'] = '2023-06-01';
      } else if (protocol === 'gemini' && apiKey) {
        headers['x-goog-api-key'] = apiKey;
      }

      var res = await httpRequestWithPolicyConfirm({ url: urls.modelsUrl, method: 'GET', headers: headers, timeoutMs: 15000 });
      if (!res.ok || !res.body) {
        throw new Error(res.error || ('HTTP ' + (res.status || 'ERR')));
      }
      var parsed = JSON.parse(res.body);
      var models = [];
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

  async function handleProbeSubmit(e, overridePrompt) {
    if (e && typeof e.preventDefault === 'function') e.preventDefault();
    var entry = findEntry(dom.probeSiteSelect.value);
    if (!entry) {
      showToast('请先选择一个站点', 'err');
      return;
    }
    var apiKey = resolveProbeApiKey(entry);
    var protocol = dom.probeProtocolSelect.value;
    var model = dom.probeModelInput.value.trim();
    var prompt = typeof overridePrompt === 'string' ? overridePrompt.trim() : dom.probePromptInput.value.trim();
    if (!model || !prompt) {
      showToast('请填写测试模型与提示词', 'err');
      return;
    }

    var maxTokensEl = document.getElementById('probe-max-tokens');
    var reasoningEl = document.getElementById('probe-reasoning-effort');
    var maxTokens = Math.max(64, Math.min(131072, Number(maxTokensEl && maxTokensEl.value) || 32768));
    var reasoningEffort = reasoningEl ? String(reasoningEl.value || '').trim().toLowerCase() : '';
    var reasoningBox = document.getElementById('probe-reasoning-box');
    var reasoningSummary = document.getElementById('probe-reasoning-summary');
    var reasoningTextEl = document.getElementById('probe-reasoning-text');
    var btnContinue = document.getElementById('btn-probe-continue');

    dom.btnProbeSend.disabled = true;
    dom.btnProbeSend.textContent = '正在探测（长思考最长等待 180 秒）...';

    try {
      var urls = buildProtocolUrls(entry.baseUrl, protocol, model);
      var headers = { 'Content-Type': 'application/json' };
      var bodyObj = {};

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
          var antBudgetMap = { low: 2048, medium: 8192, high: 24576 };
          var antBudget = Math.min(antBudgetMap[reasoningEffort] || 8192, Math.max(1024, maxTokens - 1024));
          if (maxTokens <= antBudget) bodyObj.max_tokens = antBudget + 4096;
          bodyObj.thinking = { type: 'enabled', budget_tokens: antBudget };
        }
      } else {
        if (apiKey) headers['x-goog-api-key'] = apiKey;
        bodyObj = { contents: [{ parts: [{ text: prompt }] }], generationConfig: { maxOutputTokens: maxTokens } };
        if (reasoningEffort === 'off') {
          bodyObj.generationConfig.thinkingConfig = { thinkingBudget: 0 };
        } else if (reasoningEffort) {
          var gemBudgetMap = { low: 1024, medium: 4096, high: 16384 };
          bodyObj.generationConfig.thinkingConfig = { thinkingBudget: gemBudgetMap[reasoningEffort] || 4096 };
        }
      }

      var res = await httpRequestWithPolicyConfirm({
        url: urls.chatUrl,
        method: 'POST',
        headers: headers,
        body: JSON.stringify(bodyObj),
        timeoutMs: 180000
      });

      // 与桌面端对齐：遇到严格中转站返回 HTTP 400 参数不兼容时，精准降级不兼容字段并静默重试一次
      if (res && res.status === 400) {
        var firstRaw = String(res.body || '');
        var lower = firstRaw.toLowerCase();
        var patched = false;
        var retryBody = JSON.parse(JSON.stringify(bodyObj));
        var hasThinkingErr =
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
          var capMatch = firstRaw.match(/(?:<=|max(?:imum)?\s*(?:is|of|:)?|limit\s*(?:is|of|:)?|\[1,\s*)(\d{3,6})/i);
          var targetCap = capMatch ? Math.max(256, Math.min(retryBody.max_tokens - 1, Number(capMatch[1]))) : (retryBody.max_tokens > 8192 ? 8192 : 4096);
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

      var replyText = '';
      var reasoningText = '';
      var finishReason = '';
      var tokenSummary = '';
      try {
        var json = JSON.parse(res.body);
        if (protocol === 'openai') {
          var choice = json.choices && json.choices[0];
          var msg = choice && choice.message;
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
            var texts = [];
            var thoughts = [];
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
          var cand = json.candidates && json.candidates[0];
          finishReason = String((cand && cand.finishReason) || '');
          var parts = cand && cand.content && cand.content.parts;
          if (Array.isArray(parts)) {
            var gTexts = [];
            var gThoughts = [];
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

      var isTruncated = ['length', 'max_tokens', 'MAX_TOKENS'].indexOf(finishReason) !== -1;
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
              var excerpt = reasoningText.length > 2600 ? '...' + reasoningText.slice(-2600) : reasoningText;
              handleProbeSubmit(null, '上一轮回复在思考阶段达到输出上限，未能输出正文。你已完成的核心推导如下：\n\n<reasoning_excerpt>\n' + excerpt + '\n</reasoning_excerpt>\n\n请不要从头重新思考，直接基于上述推导立即输出最终完整正文。');
            } else {
              var tail = replyText.slice(-1200);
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

  // ==================== Tab 4: 设置 ====================
  function renderSettingsInfo() {
    state.deviceInfo = bridge.getDeviceInfo();
    dom.infoPlatform.textContent = state.deviceInfo.platform || '--';
    dom.infoModel.textContent = state.deviceInfo.model || '--';
    dom.infoVersion.textContent = state.deviceInfo.appVersion || '--';
    var totalKeys = (state.vault.entries || []).reduce(function (acc, e) { return acc + (e.keys ? e.keys.length : 0); }, 0);
    dom.infoStats.textContent = (state.vault.entries || []).length + ' / ' + totalKeys;

    // 生物识别开关状态与硬件/降级模式徽章
    var bioAvailable = Boolean(state.deviceInfo.biometricAvailable);
    var bioEnrolled = Boolean(state.deviceInfo.hasBiometricKey || state.deviceInfo.biometricEnabled);
    var bioMode = state.deviceInfo.biometricMode || (bioAvailable ? (state.deviceInfo.supportsStrongKeystore ? 'strong_keystore' : 'app_fallback') : 'none');

    dom.biometricToggle.disabled = !bioAvailable;
    dom.biometricToggle.checked = Boolean(bioAvailable && bioEnrolled);

    if (dom.biometricModeBadge) {
      if (!bioAvailable || bioMode === 'none') {
        dom.biometricModeBadge.classList.add('hidden');
      } else if (bioMode === 'strong_keystore') {
        dom.biometricModeBadge.textContent = '硬件强认证 Keystore';
        dom.biometricModeBadge.className = 'status-badge is-ok';
      } else {
        dom.biometricModeBadge.textContent = '应用层降级模式';
        dom.biometricModeBadge.className = 'status-badge is-warn';
      }
    }

    if (!bioAvailable) {
      dom.biometricSettingDesc.textContent = '当前设备未检测到可用的指纹或面容硬件';
    } else if (bioMode === 'strong_keystore') {
      dom.biometricSettingDesc.textContent = '使用 Android 硬件 Keystore 强绑定加密保护主密码';
    } else {
      dom.biometricSettingDesc.textContent = '当前设备不支持硬件强 Keystore 绑定，启用后将使用应用层降级门控';
    }

    // 剪贴板清空时长高亮
    var segs = dom.clipboardTtlGroup.querySelectorAll('[data-clip-ttl]');
    for (var i = 0; i < segs.length; i++) {
      segs[i].classList.toggle('is-active', Number(segs[i].getAttribute('data-clip-ttl')) === state.clipboardTtl);
    }
  }

  function updateCpStrengthUI(pw) {
    if (!dom.cpStrengthBars || !dom.cpStrengthLabel) return;
    var info = evaluatePasswordStrength(pw);
    var spans = dom.cpStrengthBars.querySelectorAll('span');
    for (var i = 0; i < spans.length; i++) {
      spans[i].className = i < info.level ? ('is-lv-' + info.level) : '';
    }
    dom.cpStrengthLabel.textContent = info.label;
  }

  function openChangePasswordModal() {
    if (!dom.changePasswordModal) return;
    dom.changePasswordForm.reset();
    dom.cpError.classList.add('hidden');
    dom.cpError.textContent = '';
    updateCpStrengthUI('');
    dom.changePasswordModal.classList.remove('hidden');
  }

  function closeChangePasswordModal() {
    if (!dom.changePasswordModal) return;
    dom.changePasswordModal.classList.add('hidden');
    dom.changePasswordForm.reset();
    dom.cpError.classList.add('hidden');
  }

  async function handleChangePasswordSubmit(e) {
    e.preventDefault();
    dom.cpError.classList.add('hidden');
    var curPw = dom.cpCurrent.value;
    var newPw = dom.cpNew.value;
    var confirmPw = dom.cpConfirm.value;

    if (!curPw) {
      dom.cpError.textContent = '请输入当前主密码';
      dom.cpError.classList.remove('hidden');
      return;
    }
    if (newPw.length < 8) {
      dom.cpError.textContent = '新主密码长度不能少于 8 位';
      dom.cpError.classList.remove('hidden');
      return;
    }
    if (newPw !== confirmPw) {
      dom.cpError.textContent = '两次输入的新主密码不一致';
      dom.cpError.classList.remove('hidden');
      return;
    }
    if (curPw === newPw) {
      dom.cpError.textContent = '新主密码不能与当前主密码相同';
      dom.cpError.classList.remove('hidden');
      return;
    }

    dom.btnCpSubmit.disabled = true;
    dom.btnCpSubmit.textContent = '正在验证并重加密...';
    try {
      var plainJson = JSON.stringify(state.vault);
      if (bridge.hasNativeVaultSession() && typeof window.VaultNative.changePasswordSession === 'function') {
        var sessionRes = bridge.changePasswordSession(curPw, newPw, plainJson);
        if (!sessionRes || !sessionRes.ok) {
          throw new Error((sessionRes && sessionRes.error) || '当前主密码校验或重加密失败');
        }
        if (sessionRes.data) {
          state.lastEnvelopeJson = sessionRes.data;
        }
        state.masterPassword = '';
      } else {
        // 浏览器降级模式：双重校验当前主密码（内存比对 + 密文真实解密校验）
        var encStr = bridge.loadVaultFile() || state.lastEnvelopeJson;
        if (curPw !== state.masterPassword) {
          throw new Error('当前主密码错误');
        }
        if (encStr) {
          var decCheck = await bridge.decryptVault(encStr, curPw);
          if (!decCheck || !decCheck.ok) {
            throw new Error('当前主密码校验失败');
          }
        }

        // 使用新主密码重新加密并原子落盘
        var encRes = await bridge.encryptVault(plainJson, newPw);
        if (!encRes || !encRes.ok) {
          throw new Error((encRes && encRes.error) || '新密码加密失败');
        }
        if (!bridge.saveVaultFile(encRes.data)) {
          throw new Error('写入新加密保险库文件失败');
        }

        state.masterPassword = newPw;
        state.lastEnvelopeJson = encRes.data;
      }

      // 若已启用生物识别，清除旧凭据并引导更新硬件 Keystore 密文
      var wasBiometric = Boolean(state.deviceInfo.hasBiometricKey || state.deviceInfo.biometricEnabled);
      var wasFallbackMode = state.deviceInfo.biometricMode === 'app_fallback';
      if (wasBiometric) {
        bridge.clearBiometric();
        var reEnroll = await bridge.enableBiometric(newPw, wasFallbackMode);
        state.deviceInfo = bridge.getDeviceInfo();
        renderSettingsInfo();
        closeChangePasswordModal();
        if (reEnroll && reEnroll.ok) {
          showToast('主密码已更新，生物识别已同步更新', 'ok');
        } else {
          showToast('主密码已更新（生物识别已重置，请按需重新开启）', 'ok');
        }
        return;
      }

      closeChangePasswordModal();
      showToast('保险库主密码已更改并重新加密保存', 'ok');
    } catch (err) {
      dom.cpError.textContent = err.message || '更改密码失败';
      dom.cpError.classList.remove('hidden');
    } finally {
      dom.btnCpSubmit.disabled = false;
      dom.btnCpSubmit.textContent = '确认更改密码';
    }
  }

  async function handleBiometricToggleChange() {
    if (dom.biometricToggle.checked) {
      var res = await bridge.enableBiometric(state.masterPassword, false);
      if (res && res.requiresFallbackConfirm) {
        dom.biometricToggle.checked = false;
        var confirmMsg = res.message ||
          '当前设备不支持硬件级强生物识别 Keystore 绑定，启用后将以降级模式（应用层生物识别门控）保护主密码。是否确认在应用层降级模式下继续启用？';
        var proceed = await confirmAsync(
          '启用应用层降级生物识别',
          confirmMsg,
          { okText: '确认降级启用', cancelText: '取消', okClass: 'btn btn-warn' }
        );
        if (!proceed) {
          renderSettingsInfo();
          return;
        }
        var fallbackRes = await bridge.enableBiometric(state.masterPassword, true);
        if (fallbackRes && fallbackRes.ok) {
          state.deviceInfo = bridge.getDeviceInfo();
          renderSettingsInfo();
          showToast('已启用生物识别解锁（应用层降级模式）', 'ok');
        } else {
          state.deviceInfo = bridge.getDeviceInfo();
          renderSettingsInfo();
          showToast((fallbackRes && fallbackRes.error) || '启用生物识别失败', 'err');
        }
        return;
      }
      if (res && res.ok) {
        state.deviceInfo = bridge.getDeviceInfo();
        renderSettingsInfo();
        showToast('已启用指纹 / 面容生物识别解锁', 'ok');
      } else {
        dom.biometricToggle.checked = false;
        state.deviceInfo = bridge.getDeviceInfo();
        renderSettingsInfo();
        showToast((res && res.error) || '启用生物识别失败', 'err');
      }
    } else {
      bridge.clearBiometric();
      state.deviceInfo = bridge.getDeviceInfo();
      renderSettingsInfo();
      showToast('已关闭生物识别解锁', '');
    }
  }

  // ==================== 5 分钟无操作自动锁定 ====================
  function markUserActivity() {
    state.lastActivityAt = Date.now();
  }

  function initAutoLockWatcher() {
    ['pointerdown', 'keydown', 'touchstart', 'scroll'].forEach(function (evt) {
      window.addEventListener(evt, markUserActivity, { passive: true });
    });
    setInterval(function () {
      if (state.unlocked && Date.now() - state.lastActivityAt >= AUTO_LOCK_MS) {
        lockVault('超过 5 分钟无操作，已自动锁定');
      }
    }, 15000);
    document.addEventListener('visibilitychange', function () {
      if (!document.hidden && state.unlocked && Date.now() - state.lastActivityAt >= AUTO_LOCK_MS) {
        lockVault('后台驻留超过 5 分钟，已自动锁定');
      }
    });
  }

  // ==================== 事件绑定 ====================
  function bindEvents() {
    // 密码可见切换
    document.querySelectorAll('[data-toggle-pw]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var target = document.getElementById(btn.getAttribute('data-toggle-pw'));
        if (!target) return;
        target.type = target.type === 'password' ? 'text' : 'password';
      });
    });

    // 首次创建与解锁
    dom.setupPassword.addEventListener('input', function () { updateStrengthUI(dom.setupPassword.value); });
    dom.setupForm.addEventListener('submit', handleSetupSubmit);
    dom.unlockForm.addEventListener('submit', handleUnlockSubmit);
    dom.btnBiometricUnlock.addEventListener('click', handleBiometricUnlock);
    dom.btnSetupImport.addEventListener('click', function () { handleImportVaultFile(false); });
    dom.btnUnlockImport.addEventListener('click', function () { handleImportVaultFile(false); });
    dom.btnTopLock.addEventListener('click', function () { lockVault('已手动锁定保险库'); });

    // 底部 4 标签导航
    document.querySelectorAll('.nav-item').forEach(function (btn) {
      btn.addEventListener('click', function () {
        switchTab(btn.getAttribute('data-tab'));
      });
    });

    // Tab 1: 搜索与分组
    dom.vaultSearch.addEventListener('input', function () {
      state.searchQuery = dom.vaultSearch.value;
      dom.btnSearchClear.classList.toggle('hidden', !state.searchQuery);
      renderVaultTab();
    });
    dom.btnSearchClear.addEventListener('click', function () {
      dom.vaultSearch.value = '';
      state.searchQuery = '';
      dom.btnSearchClear.classList.add('hidden');
      renderVaultTab();
    });
    dom.groupFilterBar.addEventListener('click', function (e) {
      var pill = e.target.closest('[data-group]');
      if (!pill) return;
      state.selectedGroup = pill.getAttribute('data-group');
      renderVaultTab();
    });

    // Tab 1: 站点卡片委托事件
    dom.vaultList.addEventListener('click', function (e) {
      var consoleBtn = e.target.closest('[data-open-console]');
      if (consoleBtn) {
        e.preventDefault();
        e.stopPropagation();
        var cEntry = findEntry(consoleBtn.getAttribute('data-open-console'));
        if (cEntry) {
          var targetUrl = cEntry.siteUrl || (function () {
            try { return parseBaseUrl(cEntry.baseUrl).origin; } catch (_) { return ''; }
          })();
          if (targetUrl && bridge.openExternalUrl(targetUrl)) {
            showToast('正在外部浏览器打开控制台...', 'ok');
          } else {
            showToast('未配置有效的控制台或站点地址', 'err');
          }
        }
        return;
      }

      var toggleBtn = e.target.closest('[data-toggle-card]');
      if (toggleBtn) {
        var id = toggleBtn.getAttribute('data-toggle-card');
        if (state.expandedIds.has(id)) state.expandedIds.delete(id);
        else state.expandedIds.add(id);
        renderVaultTab();
        return;
      }

      var copyBtn = e.target.closest('[data-copy-key]');
      if (copyBtn) {
        var entry = findEntry(copyBtn.getAttribute('data-copy-key'));
        var kId = copyBtn.getAttribute('data-key-id');
        var kObj = entry && (entry.keys || []).find(function (k) { return k.id === kId; });
        if (kObj && kObj.key) {
          bridge.copySensitive(kObj.key, state.clipboardTtl);
          showToast('已复制 ' + kObj.label, 'ok');
        }
        return;
      }

      var probeBtn = e.target.closest('[data-probe-key]');
      if (probeBtn) {
        var peId = probeBtn.getAttribute('data-probe-key');
        var pkId = probeBtn.getAttribute('data-key-id');
        switchTab('probe');
        populateProbeSelectors(peId, pkId);
        return;
      }

      var testBtn = e.target.closest('[data-action-test]');
      if (testBtn) {
        testSiteSpeedAndModels(testBtn.getAttribute('data-action-test'), testBtn);
        return;
      }

      var balBtn = e.target.closest('[data-action-balance]');
      if (balBtn) {
        checkSiteBalance(balBtn.getAttribute('data-action-balance'), balBtn);
        return;
      }

      var editBtn = e.target.closest('[data-action-edit]');
      if (editBtn) {
        var editEntry = findEntry(editBtn.getAttribute('data-action-edit'));
        if (editEntry) openEntryModal(editEntry);
        return;
      }

      var delBtn = e.target.closest('[data-action-delete]');
      if (delBtn) {
        var delId = delBtn.getAttribute('data-action-delete');
        var delEntry = findEntry(delId);
        if (!delEntry) return;
        openConfirm('删除站点', '确定删除「' + delEntry.name + '」及其全部 API Key？此操作不可撤销。', async function () {
          state.vault.entries = state.vault.entries.filter(function (item) { return item.id !== delId; });
          if (!state.vault.deletedIds || typeof state.vault.deletedIds !== 'object') {
            state.vault.deletedIds = {};
          }
          state.vault.deletedIds[delId] = new Date().toISOString();
          state.expandedIds.delete(delId);
          await persistVault();
          renderAll();
          showToast('已删除站点', 'ok');
        });
      }
    });

    // 新增/编辑站点弹窗
    dom.btnFabAdd.addEventListener('click', function () { openEntryModal(null); });
    dom.btnCloseEntryModal.addEventListener('click', closeEntryModal);
    dom.btnCancelEntry.addEventListener('click', closeEntryModal);
    dom.entryModal.addEventListener('click', function (e) {
      if (e.target === dom.entryModal) closeEntryModal();
    });
    dom.btnAddKeyRow.addEventListener('click', function () {
      dom.entryKeysEditor.appendChild(createKeyEditorRow({ id: genId(), label: 'Key ' + (dom.entryKeysEditor.children.length + 1), key: '' }));
    });
    dom.entryForm.addEventListener('submit', handleSaveEntry);

    // 通用确认弹窗
    dom.btnConfirmCancel.addEventListener('click', function () { closeConfirm(true); });
    dom.confirmModal.addEventListener('click', function (e) {
      if (e.target === dom.confirmModal) closeConfirm(true);
    });
    dom.btnConfirmOk.addEventListener('click', function () {
      var cb = state.confirmCallback;
      closeConfirm(false);
      if (typeof cb === 'function') cb();
    });

    // Tab 2: 局域网同步与密传
    var savedLanUrl = loadSavedLanUrl();
    if (savedLanUrl && dom.lanUrlInput) dom.lanUrlInput.value = savedLanUrl;
    dom.btnScanQr.addEventListener('click', handleScanQr);
    if (dom.lanUrlInput) {
      dom.lanUrlInput.addEventListener('input', function () {
        var rawVal = String(dom.lanUrlInput.value || '').trim();
        // 支持直接粘贴完整的 #pin=...&fp=... 链接或二维码 JSON，自动拆分填充
        if ((rawVal.indexOf('#') !== -1 || rawVal.indexOf('?') !== -1 || rawVal.startsWith('{')) &&
            /(?:pin=|fp=|"url")/i.test(rawVal)) {
          var parsedInput = parseQrPayload(rawVal);
          if (parsedInput && parsedInput.url) {
            dom.lanUrlInput.value = parsedInput.url;
            if (parsedInput.pin && dom.lanPinInput) {
              dom.lanPinInput.value = parsedInput.pin;
            }
            if (dom.lanFpInput) {
              dom.lanFpInput.value = /^https:\/\//i.test(parsedInput.url)
                ? (parsedInput.fp || parsedInput.rawFp || '')
                : '';
            }
          }
        } else if (!/^https:\/\//i.test(rawVal) && dom.lanFpInput && dom.lanFpInput.value) {
          dom.lanFpInput.value = '';
        }
        syncLanFpFieldState();
      });
    }
    if (dom.lanFpInput) {
      dom.lanFpInput.addEventListener('input', syncLanFpFieldState);
    }
    dom.lanConnectForm.addEventListener('submit', function (e) {
      e.preventDefault();
      connectLan(dom.lanUrlInput.value, dom.lanPinInput.value, dom.lanFpInput ? dom.lanFpInput.value : '');
    });
    dom.btnLanDisconnect.addEventListener('click', function () { disconnectLan(false); });
    dom.btnStartSync.addEventListener('click', runTwoWaySync);
    if (dom.btnUndoLastSync) {
      dom.btnUndoLastSync.addEventListener('click', function () {
        if (state.syncSnapshots.length > 0) {
          restoreSyncSnapshotByIndex(0);
        }
      });
    }
    if (dom.btnSyncHistory) {
      dom.btnSyncHistory.addEventListener('click', function () {
        if (state.syncSnapshots.length === 0) return;
        var items = state.syncSnapshots.map(function (s, idx) {
          return {
            value: String(idx),
            label: s.source + '前 · ' + formatSnapshotTime(s.createdAt) + ' · ' + s.entryCount + ' 站点'
          };
        });
        openCustomPickerSheet('选择要恢复的同步前快照', items, '0', function (val) {
          restoreSyncSnapshotByIndex(Number(val));
        });
      });
    }
    if (dom.btnAcceptDesktopPush) {
      dom.btnAcceptDesktopPush.addEventListener('click', acceptDesktopPushSync);
    }
    dom.btnSyncCancel.addEventListener('click', function () { state.lan.syncCancelled = true; });
    dom.btnLanRefresh.addEventListener('click', function () { refreshLanMessages(false); });
    dom.lanSendForm.addEventListener('submit', handleLanSend);

    dom.lanInboxList.addEventListener('click', function (e) {
      var decBtn = e.target.closest('[data-lan-decrypt]');
      if (decBtn) {
        consumeLanMessage(decBtn.getAttribute('data-lan-decrypt'));
        return;
      }
      var copyBtn = e.target.closest('[data-lan-copy]');
      if (copyBtn) {
        var rec = state.lan.decryptedMap.get(copyBtn.getAttribute('data-lan-copy'));
        if (rec) {
          bridge.copySensitive(rec.text, state.clipboardTtl);
          showToast('已复制密传内容', 'ok');
        }
        return;
      }
      var saveBtn = e.target.closest('[data-lan-save-key]');
      if (saveBtn) {
        var sRec = state.lan.decryptedMap.get(saveBtn.getAttribute('data-lan-save-key'));
        if (sRec) {
          switchTab('vault');
          openEntryModal(null, {
            name: '局域网导入站点',
            baseUrl: sRec.detectedUrl || '',
            apiKey: sRec.detectedKey || '',
            notes: '来自局域网密传'
          });
        }
        return;
      }
      var saveFileBtn = e.target.closest('[data-lan-save-file]');
      if (saveFileBtn) {
        var fRec = state.lan.decryptedMap.get(saveFileBtn.getAttribute('data-lan-save-file'));
        if (fRec && fRec.attachment) {
          var saved = bridge.saveToDownloads(fRec.attachment.name, fRec.attachment.type, fRec.attachment.dataBase64);
          if (saved && saved.ok) {
            showToast('已保存至 ' + saved.savedPath, 'ok');
          } else {
            showToast('保存失败：' + ((saved && saved.error) || '未知错误'), 'err');
          }
        }
        return;
      }
      var saveTextBtn = e.target.closest('[data-lan-save-text]');
      if (saveTextBtn) {
        var tRec = state.lan.decryptedMap.get(saveTextBtn.getAttribute('data-lan-save-text'));
        if (tRec && tRec.text) {
          var trimmedTxt = tRec.text.trim();
          var isJson = (trimmedTxt.startsWith('{') && trimmedTxt.endsWith('}')) || (trimmedTxt.startsWith('[') && trimmedTxt.endsWith(']'));
          var ext = isJson ? 'json' : 'txt';
          var mime = isJson ? 'application/json' : 'text/plain';
          var fname = 'lan-drop-' + Date.now() + '.' + ext;
          var savedT = bridge.saveToDownloads(fname, mime, utf8ToBase64(tRec.text));
          if (savedT && savedT.ok) {
            showToast('已保存至 ' + savedT.savedPath, 'ok');
          } else {
            showToast('保存失败：' + ((savedT && savedT.error) || '未知错误'), 'err');
          }
        }
      }
    });

    // 手机端密传附件选择（限制 5 MB）
    var attachBtn = document.getElementById('btn-lan-attach');
    var attachInput = document.getElementById('lan-file-input');
    if (attachBtn && attachInput) {
      attachBtn.addEventListener('click', function () { attachInput.click(); });
      attachInput.addEventListener('change', function () {
        var file = attachInput.files && attachInput.files[0];
        if (!file) return;
        if (file.size > 5 * 1024 * 1024) {
          showToast('附件超过 5 MB 限制', 'err');
          attachInput.value = '';
          return;
        }
        var reader = new FileReader();
        reader.onload = function () {
          var result = String(reader.result || '');
          var b64 = result.indexOf('base64,') >= 0 ? result.split('base64,')[1] : result;
          pendingLanAttachment = {
            name: file.name || 'file.bin',
            type: file.type || 'application/octet-stream',
            size: file.size || 0,
            dataBase64: b64
          };
          renderPendingLanAttachment();
        };
        reader.readAsDataURL(file);
      });
    }

    // Tab 3: 迷你探针
    dom.probeSiteSelect.addEventListener('change', function () {
      syncProbeSiteDetails(dom.probeSiteSelect.value);
    });
    if (dom.btnProbeModelPicker) {
      dom.btnProbeModelPicker.addEventListener('click', function () {
        var list = currentProbeModels.length ? currentProbeModels : ['gpt-4o-mini', 'gpt-4o', 'claude-3-7-sonnet-20250219', 'gemini-2.5-flash'];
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
    if (dom.btnEntryGroupPicker) {
      dom.btnEntryGroupPicker.addEventListener('click', function () {
        var groups = getAllGroups().filter(function (g) { return g !== '全部'; });
        openCustomPickerSheet('选择分组', groups.map(function (g) {
          return { value: g, label: g };
        }), dom.entryGroup.value.trim(), function (val) {
          dom.entryGroup.value = val;
        });
      });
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

    // Tab 4: 设置
    dom.themeSwatchGrid.addEventListener('click', function (e) {
      var swatch = e.target.closest('[data-theme-id]');
      if (!swatch) return;
      applyTheme(swatch.getAttribute('data-theme-id'), true);
    });
    dom.biometricToggle.addEventListener('change', handleBiometricToggleChange);
    dom.clipboardTtlGroup.addEventListener('click', function (e) {
      var btn = e.target.closest('[data-clip-ttl]');
      if (!btn) return;
      state.clipboardTtl = Number(btn.getAttribute('data-clip-ttl')) || 30;
      try { localStorage.setItem(STORAGE_CLIP_TTL_KEY, String(state.clipboardTtl)); } catch (_) {}
      renderSettingsInfo();
      showToast('剪贴板自动清空已设为 ' + state.clipboardTtl + ' 秒', 'ok');
    });
    dom.btnExportVault.addEventListener('click', async function () {
      var ok = await persistVault();
      if (!ok || !state.lastEnvelopeJson) return;
      var exported = bridge.exportFile('vault.enc.json', state.lastEnvelopeJson);
      if (exported) showToast('已导出加密备份 vault.enc.json', 'ok');
      else showToast('导出失败', 'err');
    });
    if (dom.btnChangePassword) {
      dom.btnChangePassword.addEventListener('click', openChangePasswordModal);
    }
    if (dom.btnCloseCpModal) {
      dom.btnCloseCpModal.addEventListener('click', closeChangePasswordModal);
    }
    if (dom.btnCpCancel) {
      dom.btnCpCancel.addEventListener('click', closeChangePasswordModal);
    }
    if (dom.changePasswordModal) {
      dom.changePasswordModal.addEventListener('click', function (e) {
        if (e.target === dom.changePasswordModal) closeChangePasswordModal();
      });
    }
    if (dom.cpNew) {
      dom.cpNew.addEventListener('input', function () { updateCpStrengthUI(dom.cpNew.value); });
    }
    if (dom.changePasswordForm) {
      dom.changePasswordForm.addEventListener('submit', handleChangePasswordSubmit);
    }
    if (dom.importVerifyForm) {
      dom.importVerifyForm.addEventListener('submit', handleImportVerifySubmit);
    }
    if (dom.btnImportVerifyCancel) {
      dom.btnImportVerifyCancel.addEventListener('click', closeImportVerifyModal);
    }
    if (dom.importVerifyModal) {
      dom.importVerifyModal.addEventListener('click', function (e) {
        if (e.target === dom.importVerifyModal) closeImportVerifyModal();
      });
    }
    dom.btnImportVault.addEventListener('click', function () { handleImportVaultFile(true); });
    dom.btnSettingsLock.addEventListener('click', function () { lockVault('已手动锁定保险库'); });
  }

  // ==================== 静奢自定义底部选择器（替代原生 Android select 与 datalist） ====================
  var activePickerSelect = null;
  var activePickerTrigger = null;
  var activePickerOptions = [];
  var activePickerSelectedValue = '';
  var activePickerOnChoose = null;

  function syncCustomSelectLabel(selectEl) {
    if (!selectEl || !selectEl._customTrigger) return;
    var labelEl = selectEl._customTrigger.querySelector('.m-select-label');
    if (!labelEl) return;
    var opt = selectEl.options[selectEl.selectedIndex];
    labelEl.textContent = opt ? opt.textContent : '请选择';
  }

  function closeMobilePicker() {
    var modal = document.getElementById('picker-sheet-modal');
    var searchInput = document.getElementById('picker-search-input');
    if (modal) modal.classList.add('hidden');
    if (searchInput) searchInput.value = '';
    if (activePickerTrigger) activePickerTrigger.classList.remove('is-open');
    activePickerSelect = null;
    activePickerTrigger = null;
    activePickerOptions = [];
    activePickerSelectedValue = '';
    activePickerOnChoose = null;
  }

  function renderPickerSheetOptions(filterQuery) {
    var listEl = document.getElementById('picker-sheet-list');
    if (!listEl) return;
    var q = String(filterQuery || '').trim().toLowerCase();
    var filtered = activePickerOptions.filter(function (item) {
      if (!q) return true;
      return String(item.label || '').toLowerCase().indexOf(q) !== -1 ||
        String(item.value || '').toLowerCase().indexOf(q) !== -1;
    });
    if (filtered.length === 0) {
      listEl.innerHTML = '<div class="key-masked" style="text-align:center;padding:18px 0;">无匹配选项</div>';
      return;
    }
    listEl.innerHTML = filtered.map(function (item) {
      var selected = item.value === activePickerSelectedValue;
      return '<button type="button" class="picker-opt' + (selected ? ' is-selected' : '') + '" data-opt-idx="' + item.idx + '" role="option" aria-selected="' + (selected ? 'true' : 'false') + '">' +
        '<span>' + esc(item.label || '') + '</span>' +
        '<svg class="picker-opt-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>' +
        '</button>';
    }).join('');
  }

  function openCustomPickerSheet(title, items, currentValue, onChoose, triggerBtn) {
    var modal = document.getElementById('picker-sheet-modal');
    var titleEl = document.getElementById('picker-sheet-title');
    var searchWrap = document.getElementById('picker-search-wrap');
    var searchInput = document.getElementById('picker-search-input');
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

  function openMobilePicker(selectEl, triggerBtn) {
    var labelNode = selectEl.id ? document.querySelector('label[for="' + selectEl.id + '"]') : null;
    var title = labelNode ? labelNode.textContent.trim() : '请选择';
    var opts = Array.from(selectEl.options || []).map(function (opt) {
      return { value: opt.value, label: opt.textContent || '' };
    });
    var curVal = selectEl.options[selectEl.selectedIndex] ? selectEl.options[selectEl.selectedIndex].value : '';
    openCustomPickerSheet(title, opts, curVal, function (val, idx) {
      if (idx >= 0 && idx < selectEl.options.length) {
        selectEl.selectedIndex = idx;
        syncCustomSelectLabel(selectEl);
        selectEl.dispatchEvent(new Event('change', { bubbles: true }));
      }
    }, triggerBtn);
    activePickerSelect = selectEl;
  }

  function enhanceMobileSelects() {
    var selects = document.querySelectorAll('select');
    selects.forEach(function (sel) {
      if (sel._customTrigger) {
        syncCustomSelectLabel(sel);
        return;
      }
      var wrap = document.createElement('div');
      wrap.className = 'm-select-wrap';
      sel.parentNode.insertBefore(wrap, sel);
      wrap.appendChild(sel);
      sel.classList.add('m-select-native');
      sel.tabIndex = -1;
      sel.setAttribute('aria-hidden', 'true');

      var btn = document.createElement('button');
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
      var valueDesc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
      if (valueDesc && valueDesc.set && valueDesc.get) {
        Object.defineProperty(sel, 'value', {
          configurable: true,
          get: function () { return valueDesc.get.call(sel); },
          set: function (v) {
            valueDesc.set.call(sel, v);
            syncCustomSelectLabel(sel);
          },
        });
      }

      // 自动监听动态填充的 option 变化，保持按钮文本实时同步
      var observer = new MutationObserver(function () {
        syncCustomSelectLabel(sel);
      });
      observer.observe(sel, { childList: true, subtree: true, attributes: true });
      syncCustomSelectLabel(sel);
    });

    // 绑定一次底部选择抽屉事件
    var modal = document.getElementById('picker-sheet-modal');
    var closeBtn = document.getElementById('btn-picker-close');
    var listEl = document.getElementById('picker-sheet-list');
    var searchInput = document.getElementById('picker-search-input');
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
          var optBtn = e.target.closest('[data-opt-idx]');
          if (!optBtn) return;
          var idx = Number(optBtn.getAttribute('data-opt-idx'));
          var chosen = activePickerOptions[idx];
          var cb = activePickerOnChoose;
          closeMobilePicker();
          if (chosen && typeof cb === 'function') {
            cb(chosen.value, chosen.idx);
          }
        });
      }
    }
  }

  // ==================== 启动入口 ====================
  function init() {
    applyTheme(state.theme, false);
    bindEvents();
    enhanceMobileSelects();
    // 回填上次记住的局域网地址（兼容旧键平滑迁移）
    var savedLan = loadSavedLanUrl();
    if (savedLan && dom.lanUrlInput && !dom.lanUrlInput.value) {
      dom.lanUrlInput.value = savedLan;
    }
    syncLanFpFieldState();
    initAutoLockWatcher();
    refreshAuthView();
  }

  init();
})();
