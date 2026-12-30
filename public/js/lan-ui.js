import {
  state,
  $,
  esc,
  refreshSelect,
  toMaskedEntries,
  copyText,
  showToast,
  openModal,
  closeModal,
} from './state.js';
import { api } from './api.js';

const hooks = {
  renderAll: () => {},
  openEntryModal: () => {},
  switchEntryTab: () => {},
};

export function configureLanHooks({ renderAll, openEntryModal, switchEntryTab } = {}) {
  if (typeof renderAll === 'function') hooks.renderAll = renderAll;
  if (typeof openEntryModal === 'function') hooks.openEntryModal = openEntryModal;
  if (typeof switchEntryTab === 'function') hooks.switchEntryTab = switchEntryTab;
}

// ---------------- 局域网密传 (LAN Drop) 状态 ----------------
function createEmptyLanDropState() {
  return {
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
}

let lanDropState = createEmptyLanDropState();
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
let lanPushBusy = false;

export function getLanDropUrl() {
  return lanDropState?.url || '';
}

export function stopLanDropPolling() {
  if (lanDropPollTimer) {
    clearInterval(lanDropPollTimer);
    lanDropPollTimer = null;
  }
}

export function resetLanDropState() {
  stopLanDropPolling();
  lanDropState = createEmptyLanDropState();
  lanDropIframeKey = '';
  lanDropLastQrUrl = '';
  lanDropLastIpKey = '';
  lanDropLastDevicesKey = '';
  lanSyncHistory = [];
  lanActiveRollbackId = '';
}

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
    const countText =
      pending.summary && typeof pending.summary.entryCount === 'number'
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
      qrBox.innerHTML = window.QrLite.toSvg(targetUrl, {
        size: 164,
        margin: 2,
        dark: '#140e0c',
        light: '#ffffff',
      });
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
    const paramDesc =
      mhfName === 'scrypt' && mp
        ? `N=${mp.N ?? 16384}, r=${mp.r ?? 8}, p=${mp.p ?? 1}`
        : mp && mp.iterations
          ? `iterations=${mp.iterations}`
          : '';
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
    const selectedVal = hasPrev ? prevSelectedIp : activeBindIp || lanDropState.ips[0]?.ip || '';
    const nextIpKey = `${selectedVal}|${lanDropState.ips.map((i) => `${i.ip}:${i.name}`).join(',')}`;
    if (nextIpKey !== lanDropLastIpKey) {
      lanDropLastIpKey = nextIpKey;
      if (lanDropState.ips.length) {
        sel.innerHTML = lanDropState.ips
          .map(
            (item) =>
              `<option value="${esc(item.ip)}"${item.ip === selectedVal ? ' selected' : ''}>${esc(item.ip)} (${esc(item.name)})</option>`
          )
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
    if ($('lan-client-stat')) {
      $('lan-client-stat').textContent = `在线设备: ${lanDropState.connectedClients ?? 0} · 暂存: ${lanDropState.messageCount ?? 0}`;
    }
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

export async function refreshLanDropStatus() {
  if (!state.token) return;
  try {
    const res = await api('/api/lan-drop/status');
    renderLanDropUi(res);
  } catch {
    // 忽略未解锁或网络瞬断
  }
}

export async function openLanDropModal() {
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
    const pending =
      pendingRes?.pendingSync ||
      (pendingRes?.envelope ? pendingRes : pendingRes?.sync || pendingRes?.pending || null);
    if (!pending || !pending.id || !pending.envelope) {
      throw new Error('同步请求已过期或不存在');
    }

    // 2. 在浏览器本地优先使用 v2 256-bit roomKey 解密手机端密文（兼容 v1 信封回退）
    const isLegacyV1Envelope = Number(pending.envelope?.v) === 1;
    const remotePayload =
      isLegacyV1Envelope && typeof window.LanCrypto.decryptPayload === 'function'
        ? await window.LanCrypto.decryptPayload(pending.envelope, lanDropState.pin, lanDropState.sessionSalt)
        : window.LanCrypto.decryptWithRawKey(lanDropState.roomKeyHex, pending.envelope);
    const remoteEntries = Array.isArray(remotePayload?.entries) ? remotePayload.entries : [];
    const remoteGroups = Array.isArray(remotePayload?.groups) ? remotePayload.groups : [];
    const remoteDeletedIds =
      remotePayload?.deletedIds && typeof remotePayload.deletedIds === 'object' ? remotePayload.deletedIds : {};

    // 3. 提交桌面后端校验电脑端主密码并执行双向无损合并持久化（严格绑定提案 ID，服务端直接解密密文并自动定向发布结果）
    const applyRes = await api('/api/lan-drop/sync/apply', {
      method: 'POST',
      body: {
        id: pending.id,
        password,
      },
    });

    // 4. 仅当旧版后端未自动发布合并结果时，才在浏览器本地加密回传
    if (!applyRes?.publishedId) {
      const snapSource = applyRes?.snapshot || {};
      const mergedSnapshot = {
        entries: Array.isArray(snapSource.entries)
          ? snapSource.entries
          : Array.isArray(applyRes?.entriesList)
            ? applyRes.entriesList
            : Array.isArray(applyRes?.entries)
              ? applyRes.entries
              : [],
        groups: Array.isArray(snapSource.groups)
          ? snapSource.groups
          : Array.isArray(applyRes?.groups)
            ? applyRes.groups
            : state.groups,
        syncedAt: Date.now(),
      };
      const mergedEnvelope =
        isLegacyV1Envelope && typeof window.LanCrypto.encryptPayload === 'function'
          ? await window.LanCrypto.encryptPayload(mergedSnapshot, lanDropState.pin, lanDropState.sessionSalt)
          : window.LanCrypto.encryptWithRawKey(lanDropState.roomKeyHex, mergedSnapshot);

      await api('/api/lan-drop/sync/publish', {
        method: 'POST',
        body: { id: pending.id, envelope: mergedEnvelope },
      });
    }

    // 6. 刷新桌面端保险库列表、同步历史并隐藏同步卡片
    if (Array.isArray(applyRes?.entriesList)) state.entries = toMaskedEntries(applyRes.entriesList);
    if (Array.isArray(applyRes?.groups)) state.groups = applyRes.groups;
    hooks.renderAll();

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
    showToast(
      `双向加密同步完成（新增 ${addedSites} · 更新 ${updatedSites} · 删除 ${deletedSites} · 合并 ${mergedKeys} Key）`
    );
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
    hooks.renderAll();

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

// ---------------- 事件绑定 ----------------
export function bindLanEvents() {
  $('btn-lan-sync-approve')?.addEventListener('click', handleLanSyncApprove);
  $('lan-sync-password')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      handleLanSyncApprove();
    }
  });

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
    hooks.openEntryModal(null, false);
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
      hooks.switchEntryTab('keys');
    }
    showToast('已从局域网密传预填字段，核对后点击保存即可加密入库');
  });
}
