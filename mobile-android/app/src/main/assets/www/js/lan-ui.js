/* =========================================================
   API Key Vault · Android 移动端局域网同步与端到端密传模块
   ========================================================= */

import {
  DEFAULT_GROUPS,
  KEY_REGEX,
  URL_REGEX,
  appHooks,
  bridge,
  state,
  dom,
  esc,
  genId,
  loadSavedLanUrl,
  saveLanUrl,
  showToast,
  confirmAsync,
  normalizeVaultData,
  syncMergeEntries,
  persistVault,
  openCustomPickerSheet
} from './bridge.js';

const LAN_TLS_PIN_ERROR_MSG = 'HTTPS 证书指纹校验未通过，已阻断连接，请重新核对桌面端二维码';
const SAFE_IMAGE_DATA_URL_RE = /^data:image\/(?:png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$/i;

// 手机端待发附件暂存 { name, type, size, dataBase64 } | null
let pendingLanAttachment = null;

// ==================== 证书指纹规范化与二维码解析 ====================
export function normalizeSha256Fingerprint(rawFp) {
  if (rawFp == null) return '';
  let text = String(rawFp).trim();
  if (!text) return '';
  try {
    text = decodeURIComponent(text);
  } catch (_) {}
  text = text.trim().replace(/^sha-?256\s*:\s*/i, '');
  const hex = text.replace(/[:\s-]/g, '').toUpperCase();
  if (!/^[0-9A-F]{64}$/.test(hex)) {
    return '';
  }
  const pairs = [];
  for (let i = 0; i < 64; i += 2) {
    pairs.push(hex.slice(i, i + 2));
  }
  return pairs.join(':');
}

export function formatTruncatedFingerprint(fp) {
  const norm = normalizeSha256Fingerprint(fp);
  if (!norm) return '';
  return norm.slice(0, 11) + '…' + norm.slice(-11);
}

export function parseQrPayload(rawText) {
  const text = String(rawText || '').trim();
  if (!text) return null;
  // 尝试 JSON 格式（兼容 { url, pin, fp } 与原生包装 { ok, data }）
  if (text.startsWith('{')) {
    try {
      const obj = JSON.parse(text);
      if (obj && typeof obj.data === 'string' && obj.data.trim()) {
        return parseQrPayload(obj.data);
      }
      if (obj && obj.url) {
        const inner = parseQrPayload(String(obj.url));
        const rawJsonFp = String(obj.fp || obj.certFingerprint || obj.pinnedCertSha256 || (inner && inner.rawFp) || '').trim();
        let decodedJsonFp = rawJsonFp;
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
  const normalized = /^https?:\/\//i.test(text) ? text : ('http://' + text);
  // 解析 http(s)://192.168.x.x:port/#pin=123456&fp=... 或 ?pin=123456&fp=...
  try {
    const u = new URL(normalized);
    if (!u.hostname) return null;
    const hashStr = u.hash ? u.hash.replace(/^#/, '') : '';
    const hashParams = new URLSearchParams(hashStr);
    let pin = u.searchParams.get('pin') || hashParams.get('pin') || '';
    if (!pin && u.hash) {
      const m = u.hash.match(/(?:^#|&)pin=([0-9A-Za-z_-]{4,16})/i);
      if (m) pin = m[1];
    }
    let rawFp = u.searchParams.get('fp') || hashParams.get('fp') || '';
    if (!rawFp && u.hash) {
      const fm = u.hash.match(/(?:^#|&)fp=([^&]+)/i);
      if (fm) rawFp = fm[1];
    }
    let decodedFp = String(rawFp || '').trim();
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

export function syncLanFpFieldState() {
  if (!dom.lanUrlInput || !dom.lanFpField) return;
  const rawUrl = String(dom.lanUrlInput.value || '').trim();
  const isHttps = /^https:\/\//i.test(rawUrl);
  if (!isHttps) {
    dom.lanFpField.classList.add('hidden');
    if (!state.lan.paired) {
      state.lan.pinnedCertSha256 = '';
    }
    return;
  }
  dom.lanFpField.classList.remove('hidden');
  const rawFp = dom.lanFpInput ? String(dom.lanFpInput.value || '').trim() : '';
  const normFp = normalizeSha256Fingerprint(rawFp);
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

export function renderLanSecurityBadges() {
  if (dom.lanProtoBadge) {
    const mhf = String(state.lan.mhf || '').trim().toLowerCase();
    if (mhf === 'pbkdf2-sha256') {
      dom.lanProtoBadge.textContent = 'SPAKE2 · PBKDF2';
      dom.lanProtoBadge.className = 'badge-pill';
    } else {
      dom.lanProtoBadge.textContent = 'SPAKE2 · scrypt';
      dom.lanProtoBadge.className = 'badge-pill is-accent';
    }
  }
  const hasPinnedTls = Boolean(state.lan.tlsEnabled && state.lan.pinnedCertSha256);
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

export async function handleScanQr() {
  const text = await bridge.startQrScan();
  if (!text) return;
  const parsed = parseQrPayload(text);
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

export function formatSnapshotTime(ts) {
  const d = new Date(ts || Date.now());
  return String(d.getHours()).padStart(2, '0') + ':' +
    String(d.getMinutes()).padStart(2, '0') + ':' +
    String(d.getSeconds()).padStart(2, '0');
}

export function savePreSyncSnapshot(sourceLabel) {
  const snap = {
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

export function renderSyncUndoControl() {
  if (!dom.syncUndoBox) return;
  const count = state.syncSnapshots.length;
  if (count === 0) {
    dom.syncUndoBox.classList.add('hidden');
    return;
  }
  const latest = state.syncSnapshots[0];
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

export async function restoreSyncSnapshotByIndex(index) {
  const idx = Number(index);
  if (isNaN(idx) || idx < 0 || idx >= state.syncSnapshots.length) return;
  const snap = state.syncSnapshots[idx];
  const confirmed = await confirmAsync(
    '撤销同步并恢复快照',
    '确定将保险库回滚至「' + snap.source + '前（' + formatSnapshotTime(snap.createdAt) + '，共 ' + snap.entryCount + ' 个站点）」？恢复后将立即重新加密保存至本地磁盘。',
    { okText: '确认撤销', cancelText: '取消', okClass: 'btn btn-warn' }
  );
  if (!confirmed) return;

  state.vault = normalizeVaultData(cloneVaultSnapshot(snap.vault));
  state.syncSnapshots.splice(0, idx + 1);
  const saved = await persistVault();
  appHooks.renderAll();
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

function isLanTlsPinningError(res, targetUrl) {
  if (!res || res.ok) return false;
  const url = String(targetUrl || state.lan.baseUrl || '');
  const isHttps = /^https:\/\//i.test(url);
  const errStr = String(res.error || '');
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

function checkPinRotatedResponse(res) {
  if (!res || res.status !== 429) return '';
  const parsed = parseLanJsonBody(res);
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
  const reqOpts = Object.assign({ url: url, method: 'GET', timeoutMs: 8000 }, opts || {});
  const targetUrl = String(reqOpts.url || '');
  const pinnedFp = typeof reqOpts.pinnedCertSha256 === 'string'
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
  const reqOpts = opts && typeof opts === 'object' ? opts : {};
  const method = String(reqOpts.method || 'GET').toUpperCase();
  const bodyStr = reqOpts.body != null
    ? (typeof reqOpts.body === 'string' ? reqOpts.body : JSON.stringify(reqOpts.body))
    : '';
  const ts = String(Date.now());
  const nonce = window.LanCrypto.bytesToHex(window.LanCrypto.randomBytes(16));
  const sig = window.LanCrypto.signLanRequest(
    state.lan.authKeyHex,
    method,
    pathWithQuery,
    ts,
    nonce,
    bodyStr
  );
  const headers = Object.assign({}, reqOpts.headers || {}, {
    'X-Lan-Session': state.lan.sessionId,
    'X-Lan-Ts': ts,
    'X-Lan-Nonce': nonce,
    'X-Lan-Sig': sig
  });

  const targetUrl = state.lan.baseUrl + pathWithQuery;
  const res = await lanFetch(targetUrl, {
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
      const parsed = JSON.parse(res.body);
      if (parsed && parsed.error) return String(parsed.error);
    } catch (_) {}
  }
  return (res && res.error) || fallbackMsg || '请求失败';
}

export async function connectLan(rawUrl, rawPin, rawFp) {
  dom.lanConnectError.classList.add('hidden');
  const inputUrl = String(rawUrl || '').trim();
  let pin = String(rawPin || '').trim();
  // 支持直接粘贴带 #pin=...&fp=... 的完整地址，自动提取地址、PIN 与证书指纹
  const parsedPaste = parseQrPayload(inputUrl);
  let baseUrl = (parsedPaste && parsedPaste.url ? parsedPaste.url : inputUrl).replace(/\/+$/, '');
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
    const checkU = new URL(baseUrl);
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

  const isHttps = /^https:\/\//i.test(baseUrl);
  let pinnedFp = '';
  if (isHttps) {
    const candidateFp = String(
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
  saveLanUrl(baseUrl.replace(/^http:\/\//i, ''));

  dom.btnLanConnect.disabled = true;
  dom.btnLanConnect.textContent = isHttps ? '正在校验 HTTPS 证书指纹...' : '正在连接桌面端...';

  try {
    // 1. 获取桌面端会话盐值与 MHF 协商参数
    const infoRes = await lanFetch(baseUrl + '/api/lan/info', {
      method: 'GET',
      timeoutMs: 8000,
      pinnedCertSha256: pinnedFp
    });
    if (!infoRes.ok || !infoRes.body) {
      throw new Error(extractLanError(infoRes, '无法连接桌面端局域网服务，请确认在同一 Wi-Fi', baseUrl));
    }
    const info = JSON.parse(infoRes.body);
    if (!info || !info.ok || !info.sessionSalt) {
      throw new Error('桌面端返回握手信息异常');
    }

    // 缺省 MHF 时默认 scrypt，禁止静默降级至 pbkdf2-sha256；若服务端显式声明 pbkdf2-sha256 须经用户确认
    const resolvedMhf = (typeof info.mhf === 'string' && info.mhf.trim()) ? info.mhf.trim().toLowerCase() : 'scrypt';
    if (resolvedMhf === 'pbkdf2-sha256') {
      const allowDowngrade = await confirmAsync(
        '安全降级确认',
        '目标桌面端声明使用较弱的 pbkdf2-sha256 密钥派生算法（而非默认 scrypt）。如确认是可信旧版桌面端，可继续配对；否则请取消。',
        { okText: '确认降级配对', cancelText: '取消', okClass: 'btn btn-warn' }
      );
      if (!allowDowngrade) {
        throw new Error('已取消 pbkdf2-sha256 降级配对');
      }
    }
    const resolvedMhfParams = (info.mhfParams && typeof info.mhfParams === 'object') ? info.mhfParams : undefined;

    // 2. 使用异步 MHF（v2.1 默认 scrypt）初始化 SPAKE2 客户端并发起配对阶段一
    dom.btnLanConnect.textContent = resolvedMhf === 'scrypt' ? '正在执行 scrypt 握手...' : '正在执行 SPAKE2 密钥协商...';
    await new Promise(function (resolve) { setTimeout(resolve, 16); });

    const spakeState = await window.LanCrypto.spake2ClientInitAsync(pin, info.sessionSalt, {
      mhf: resolvedMhf,
      mhfParams: resolvedMhfParams
    });
    const deviceName = (state.deviceInfo && state.deviceInfo.model) || 'Android';
    const startPayload = { deviceName: deviceName, pA: spakeState.pAHex, mhf: resolvedMhf };
    const startRes = await lanFetch(baseUrl + '/api/lan/pair/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(startPayload),
      timeoutMs: 10000,
      pinnedCertSha256: pinnedFp
    });
    if (!startRes.ok || !startRes.body) {
      const startRotatedMsg = checkPinRotatedResponse(startRes);
      if (startRotatedMsg) throw new Error(startRotatedMsg);
      throw new Error(extractLanError(startRes, 'SPAKE2 配对初始化失败', baseUrl));
    }
    const startData = JSON.parse(startRes.body);
    if (!startData || !startData.ok || !startData.pairId || !startData.pB) {
      throw new Error((startData && startData.error) || '桌面端返回 SPAKE2 握手响应异常');
    }

    // 3. 计算客户端确认标签 cA 并提交阶段二（服务端验证 cA 后才返回 cB 与加密房间密钥）
    const activeSalt = startData.sessionSalt || info.sessionSalt;
    const finishLocal = window.LanCrypto.spake2ClientFinish(
      spakeState,
      activeSalt,
      startData.pB,
      startData.cB || null,
      { deferServerConfirm: !startData.cB }
    );
    const finishRes = await lanFetch(baseUrl + '/api/lan/pair/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pairId: startData.pairId, cA: finishLocal.cAHex }),
      timeoutMs: 10000,
      pinnedCertSha256: pinnedFp
    });
    if (!finishRes.ok || !finishRes.body) {
      const finishRotatedMsg = checkPinRotatedResponse(finishRes);
      if (finishRotatedMsg) throw new Error(finishRotatedMsg);
      throw new Error(extractLanError(finishRes, 'PIN 校验失败或配对已过期', baseUrl));
    }
    const finishData = JSON.parse(finishRes.body);
    if (!finishData || !finishData.ok || !finishData.sessionId || !finishData.wrappedRoomKey) {
      throw new Error((finishData && finishData.error) || '桌面端未返回有效会话或房间密钥');
    }

    // 3b. 恒定时间验证服务端确认标签 cB，防中间人伪造服务端
    const serverCB = finishData.cB || startData.cB || '';
    if (typeof window.LanCrypto.spake2VerifyServerConfirm === 'function') {
      window.LanCrypto.spake2VerifyServerConfirm(finishLocal.expectedCBHex, serverCB);
    }

    // 4. 使用 wrapKey 解包 256-bit 高熵 roomKey
    const wrapKeyBytes = window.LanCrypto.hexToBytes(finishLocal.wrapKeyHex);
    const unwrapped = window.LanCrypto.decryptWithRawKey(wrapKeyBytes, finishData.wrappedRoomKey);
    if (!unwrapped || typeof unwrapped.roomKeyHex !== 'string' || !unwrapped.roomKeyHex) {
      throw new Error('解包 256-bit 房间密钥失败');
    }
    const roomKeyBytes = window.LanCrypto.hexToBytes(unwrapped.roomKeyHex);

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
    const msgRes = await lanSignedFetch('/api/lan/messages', { method: 'GET', timeoutMs: 8000 });
    if (msgRes && (msgRes.sessionRevoked || msgRes.tlsBlocked)) {
      return;
    }
    if (msgRes && msgRes.ok && msgRes.body) {
      try {
        const msgData = JSON.parse(msgRes.body);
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

    saveLanUrl(baseUrl);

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

export function disconnectLan(silent) {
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

export function startLanPolling() {
  if (state.lan.pollTimer) clearInterval(state.lan.pollTimer);
  state.lan.pollTimer = setInterval(function () {
    if (state.lan.paired && state.activeTab === 'sync' && state.unlocked) {
      refreshLanMessages(true);
    }
  }, 3500);
}

export async function refreshLanMessages(silent) {
  if (!state.lan.paired) return;
  const res = await lanSignedFetch('/api/lan/messages', {
    method: 'GET',
    timeoutMs: 8000
  });
  if (!res.ok) {
    return;
  }
  try {
    const data = JSON.parse(res.body);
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

// ==================== 双向同步与桌面推送合并 ====================
export async function acceptDesktopPushSync() {
  if (!state.lan.paired || !state.lan.roomKeyBytes) return;
  const btn = dom.btnAcceptDesktopPush;
  if (btn) { btn.disabled = true; btn.textContent = '合并中...'; }
  try {
    const res = await lanSignedFetch('/api/lan/sync/desktop-pull', {
      method: 'POST',
      timeoutMs: 15000
    });
    if (res && (res.sessionRevoked || res.tlsBlocked)) return;
    if (!res.ok || !res.body) {
      throw new Error(extractLanError(res, '推送已过期或已被接收'));
    }
    const data = JSON.parse(res.body);
    if (!data.envelope) throw new Error('电脑端未返回有效密文信封');
    const remotePlain = window.LanCrypto.decryptWithRawKey(state.lan.roomKeyBytes, data.envelope);
    const remoteNorm = normalizeVaultData(remotePlain);

    // 合并前保留本地快照，支持一键撤销
    savePreSyncSnapshot('桌面端推送');

    const prevVault = state.vault;
    state.vault = syncMergeEntries(state.vault, remoteNorm, Date.now());
    try {
      await persistVault();
    } catch (saveErr) {
      state.vault = prevVault;
      throw saveErr;
    }
    appHooks.renderAll();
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

export async function runTwoWaySync() {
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
    const payload = {
      version: 1,
      entries: state.vault.entries,
      groups: state.vault.groups,
      deletedIds: state.vault.deletedIds || {},
      exportedAt: new Date().toISOString(),
      device: state.deviceInfo.model || 'Android'
    };
    const envelope = window.LanCrypto.encryptWithRawKey(state.lan.roomKeyBytes, payload);

    const proposeRes = await lanSignedFetch('/api/lan/sync/propose', {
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

    const proposeData = JSON.parse(proposeRes.body);
    const proposalId = proposeData.proposalId || proposeData.id || (proposeData.proposal && proposeData.proposal.id);
    if (!proposalId) throw new Error('桌面端未返回同步提案 ID');

    state.lan.syncProposalId = proposalId;
    dom.syncProgressTitle.textContent = '等待桌面端验密并点击「批准同步」...';
    dom.syncProgressSub.textContent = '提案 ID: ' + String(proposalId).slice(0, 12);

    // 轮询等待桌面端审批（最长 120 秒）
    const deadline = Date.now() + 120 * 1000;
    let finalData = null;

    while (!state.lan.syncCancelled && Date.now() < deadline) {
      await new Promise(function (r) { setTimeout(r, 1500); });
      if (state.lan.syncCancelled || !state.lan.paired) break;

      const pollRes = await lanSignedFetch('/api/lan/sync/result/' + encodeURIComponent(proposalId), {
        method: 'GET',
        timeoutMs: 8000
      });
      if (pollRes && (pollRes.sessionRevoked || pollRes.tlsBlocked)) return;
      if (pollRes.status === 404) {
        throw new Error('桌面端已拒绝本次同步请求或会话已过期');
      }
      if (!pollRes.ok || !pollRes.body) continue;

      const pollJson = JSON.parse(pollRes.body);
      const st = pollJson.status || (pollJson.proposal && pollJson.proposal.status) || '';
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
    const mergedEnv = finalData.envelope || finalData.mergedEnvelope || (finalData.result && finalData.result.envelope);
    if (!mergedEnv) throw new Error('桌面端未返回加密合并快照');

    const mergedPlain = window.LanCrypto.decryptWithRawKey(state.lan.roomKeyBytes, mergedEnv);

    // 写入合并结果前保留本地快照，支持一键撤销
    savePreSyncSnapshot('双向同步');

    state.vault = normalizeVaultData(mergedPlain);
    state.vault.deletedIds = {};
    await persistVault();
    appHooks.renderAll();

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

// ==================== 密传附件与收件箱 ====================
function formatFileSize(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  return (n / (1024 * 1024)).toFixed(2) + ' MB';
}

export function renderPendingLanAttachment() {
  const box = document.getElementById('lan-attach-preview');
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
  const clr = document.getElementById('btn-lan-attach-clear');
  if (clr) {
    clr.addEventListener('click', function () {
      pendingLanAttachment = null;
      const fi = document.getElementById('lan-file-input');
      if (fi) fi.value = '';
      renderPendingLanAttachment();
    });
  }
}

function utf8ToBase64(str) {
  const bytes = new TextEncoder().encode(String(str || ''));
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export async function handleLanSend(e) {
  e.preventDefault();
  if (!state.lan.paired || !state.lan.roomKeyBytes) return;
  const text = dom.lanMsgInput.value.trim();
  if (!text && !pendingLanAttachment) {
    showToast('请输入要发送的内容或选择附件', 'err');
    return;
  }

  dom.btnLanSend.disabled = true;
  dom.btnLanSend.textContent = '加密中...';
  try {
    const envelope = window.LanCrypto.encryptWithRawKey(
      state.lan.roomKeyBytes,
      {
        text: text,
        attachment: pendingLanAttachment || null,
        sentAt: Date.now()
      }
    );
    const res = await lanSignedFetch('/api/lan/messages', {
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
    const fi = document.getElementById('lan-file-input');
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

export async function consumeLanMessage(msgId) {
  if (!state.lan.paired || !state.lan.roomKeyBytes) return;
  try {
    const res = await lanSignedFetch('/api/lan/messages/' + encodeURIComponent(msgId) + '/consume', {
      method: 'POST',
      timeoutMs: 20000
    });
    if (res && (res.sessionRevoked || res.tlsBlocked)) return;
    if (!res.ok || !res.body) throw new Error(extractLanError(res, '消息已过期或被销毁'));
    const data = JSON.parse(res.body);
    const plain = window.LanCrypto.decryptWithRawKey(state.lan.roomKeyBytes, data.envelope);
    const text = (plain && typeof plain.text === 'string') ? plain.text : '';
    const attachment = (plain && plain.attachment && typeof plain.attachment === 'object' && plain.attachment.dataBase64)
      ? {
          name: String(plain.attachment.name || 'attachment.bin'),
          type: String(plain.attachment.type || 'application/octet-stream'),
          size: Number(plain.attachment.size) || 0,
          dataBase64: String(plain.attachment.dataBase64)
        }
      : null;
    const keyMatch = text.match(KEY_REGEX);
    const urlMatch = text.match(URL_REGEX);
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

export function renderLanInbox() {
  const list = state.lan.messages || [];
  // 合并已在本地解密但服务端已焚毁的消息
  const combined = [];
  const seen = new Set();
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
    const m = item.meta;
    const dec = item.decrypted;
    const d = new Date(m.createdAt || Date.now());
    const timeStr = String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
    const burnTag = m.burnAfterRead ? '<span class="badge-pill is-warn">阅后即焚</span>' : '';
    const attachTag = m.hasAttachment ? '<span class="badge-pill">含附件</span>' : '';

    if (dec) {
      const saveKeyBtn = dec.detectedKey
        ? '<button type="button" class="btn btn-sm btn-accent-soft" data-lan-save-key="' + esc(m.id) + '">一键存入保险库</button>'
        : '';
      const copyBtn = dec.text
        ? '<button type="button" class="btn btn-sm btn-primary" data-lan-copy="' + esc(m.id) + '">复制内容</button>'
        : '';
      const saveTextBtn = dec.text
        ? '<button type="button" class="btn btn-sm btn-ghost" data-lan-save-text="' + esc(m.id) + '">存为文件</button>'
        : '';
      let attachHtml = '';
      if (dec.attachment) {
        const isImg = /^image\/(?:png|jpeg|gif|webp)$/i.test(String(dec.attachment.type || '').trim());
        const rawB64 = typeof dec.attachment.dataBase64 === 'string' ? dec.attachment.dataBase64.trim() : '';
        const candidateImgSrc = rawB64.indexOf('base64,') >= 0
          ? rawB64
          : ('data:' + String(dec.attachment.type || '').trim() + ';base64,' + rawB64);
        const safeImgSrc = (isImg && SAFE_IMAGE_DATA_URL_RE.test(candidateImgSrc)) ? candidateImgSrc : '';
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

// ==================== 锁库清理 ====================
export function resetLanOnLock() {
  pendingLanAttachment = null;
  renderPendingLanAttachment();
  if (dom.lanMsgInput) dom.lanMsgInput.value = '';
  if (dom.lanPinInput) dom.lanPinInput.value = '';
  if (dom.lanInboxList) dom.lanInboxList.innerHTML = '';
  renderSyncUndoControl();
  disconnectLan(true);
}

// ==================== 事件绑定（局域网同步与密传） ====================
export function bindLanEvents() {
  const savedLanUrl = loadSavedLanUrl();
  if (savedLanUrl && dom.lanUrlInput) dom.lanUrlInput.value = savedLanUrl;

  dom.btnScanQr.addEventListener('click', handleScanQr);
  if (dom.lanUrlInput) {
    dom.lanUrlInput.addEventListener('input', function () {
      const rawVal = String(dom.lanUrlInput.value || '').trim();
      // 支持直接粘贴完整的 #pin=...&fp=... 链接或二维码 JSON，自动拆分填充
      if ((rawVal.indexOf('#') !== -1 || rawVal.indexOf('?') !== -1 || rawVal.startsWith('{')) &&
          /(?:pin=|fp=|"url")/i.test(rawVal)) {
        const parsedInput = parseQrPayload(rawVal);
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
      const items = state.syncSnapshots.map(function (s, idx) {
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
    const decBtn = e.target.closest('[data-lan-decrypt]');
    if (decBtn) {
      consumeLanMessage(decBtn.getAttribute('data-lan-decrypt'));
      return;
    }
    const copyBtn = e.target.closest('[data-lan-copy]');
    if (copyBtn) {
      const rec = state.lan.decryptedMap.get(copyBtn.getAttribute('data-lan-copy'));
      if (rec) {
        bridge.copySensitive(rec.text, state.clipboardTtl);
        showToast('已复制密传内容', 'ok');
      }
      return;
    }
    const saveBtn = e.target.closest('[data-lan-save-key]');
    if (saveBtn) {
      const sRec = state.lan.decryptedMap.get(saveBtn.getAttribute('data-lan-save-key'));
      if (sRec) {
        appHooks.switchTab('vault');
        appHooks.openEntryModal(null, {
          name: '局域网导入站点',
          baseUrl: sRec.detectedUrl || '',
          apiKey: sRec.detectedKey || '',
          notes: '来自局域网密传'
        });
      }
      return;
    }
    const saveFileBtn = e.target.closest('[data-lan-save-file]');
    if (saveFileBtn) {
      const fRec = state.lan.decryptedMap.get(saveFileBtn.getAttribute('data-lan-save-file'));
      if (fRec && fRec.attachment) {
        const saved = bridge.saveToDownloads(fRec.attachment.name, fRec.attachment.type, fRec.attachment.dataBase64);
        if (saved && saved.ok) {
          showToast('已保存至 ' + saved.savedPath, 'ok');
        } else {
          showToast('保存失败：' + ((saved && saved.error) || '未知错误'), 'err');
        }
      }
      return;
    }
    const saveTextBtn = e.target.closest('[data-lan-save-text]');
    if (saveTextBtn) {
      const tRec = state.lan.decryptedMap.get(saveTextBtn.getAttribute('data-lan-save-text'));
      if (tRec && tRec.text) {
        const trimmedTxt = tRec.text.trim();
        const isJson = (trimmedTxt.startsWith('{') && trimmedTxt.endsWith('}')) || (trimmedTxt.startsWith('[') && trimmedTxt.endsWith(']'));
        const ext = isJson ? 'json' : 'txt';
        const mime = isJson ? 'application/json' : 'text/plain';
        const fname = 'lan-drop-' + Date.now() + '.' + ext;
        const savedT = bridge.saveToDownloads(fname, mime, utf8ToBase64(tRec.text));
        if (savedT && savedT.ok) {
          showToast('已保存至 ' + savedT.savedPath, 'ok');
        } else {
          showToast('保存失败：' + ((savedT && savedT.error) || '未知错误'), 'err');
        }
      }
    }
  });

  // 手机端密传附件选择（限制 5 MB）
  const attachBtn = document.getElementById('btn-lan-attach');
  const attachInput = document.getElementById('lan-file-input');
  if (attachBtn && attachInput) {
    attachBtn.addEventListener('click', function () { attachInput.click(); });
    attachInput.addEventListener('change', function () {
      const file = attachInput.files && attachInput.files[0];
      if (!file) return;
      if (file.size > 5 * 1024 * 1024) {
        showToast('附件超过 5 MB 限制', 'err');
        attachInput.value = '';
        return;
      }
      const reader = new FileReader();
      reader.onload = function () {
        const result = String(reader.result || '');
        const b64 = result.indexOf('base64,') >= 0 ? result.split('base64,')[1] : result;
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
}
