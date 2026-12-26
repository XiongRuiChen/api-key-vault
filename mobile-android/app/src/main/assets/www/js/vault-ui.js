/* =========================================================
   API Key Vault · Android 移动端保险库、解锁、设置与备份模块
   ========================================================= */

import {
  DEFAULT_GROUPS,
  AUTO_LOCK_MS,
  STORAGE_CLIP_TTL_KEY,
  appHooks,
  bridge,
  state,
  dom,
  esc,
  genId,
  maskKey,
  applyTheme,
  showToast,
  openConfirm,
  closeConfirm,
  confirmAsync,
  isPublicCleartextHttp,
  evaluatePasswordStrength,
  normalizeVaultData,
  normalizeEntry,
  persistVault,
  findEntry,
  getAllGroups,
  formatBalanceBadge,
  parseBaseUrl,
  openCustomPickerSheet
} from './bridge.js';

// ==================== 锁屏 / 初始化 / 生物识别 ====================
export function refreshAuthView() {
  state.deviceInfo = bridge.getDeviceInfo();
  const existingEnc = bridge.loadVaultFile();
  state.lastEnvelopeJson = existingEnc;

  dom.authView.classList.remove('hidden');
  dom.appShell.classList.add('hidden');
  dom.setupError.classList.add('hidden');
  dom.unlockError.classList.add('hidden');

  if (existingEnc) {
    dom.setupForm.classList.add('hidden');
    dom.unlockForm.classList.remove('hidden');
    dom.authSubtitle.textContent = '输入主密码或使用生物识别解锁保险库';
    const canBio = Boolean(state.deviceInfo.biometricAvailable && (state.deviceInfo.hasBiometricKey || state.deviceInfo.biometricEnabled));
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

export function updateStrengthUI(pw) {
  const info = evaluatePasswordStrength(pw);
  dom.setupStrengthBars.setAttribute('data-level', String(info.level));
  dom.setupStrengthLabel.textContent = info.label;
}

export function enterAppAfterUnlock(vaultData, password, envelopeJson) {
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

  appHooks.renderAll();
}

export function lockVault(reason) {
  if (!state.unlocked) return;
  state.unlocked = false;
  state.masterPassword = '';
  bridge.lockVaultSession();
  state.vault = { version: 1, groups: DEFAULT_GROUPS.slice(), entries: [] };
  state.syncSnapshots = [];
  state.expandedIds.clear();

  if (dom.vaultList) dom.vaultList.innerHTML = '';

  // 通知探针模块与局域网模块清理敏感内存与 DOM
  appHooks.onLockVault();

  closeEntryModal();
  closeChangePasswordModal();
  closeImportVerifyModal();
  closeBiometricVerifyModal();
  closeConfirm(true);
  refreshAuthView();
  if (reason) showToast(reason, '');
}

export async function handleSetupSubmit(e) {
  e.preventDefault();
  dom.setupError.classList.add('hidden');
  const pw = dom.setupPassword.value;
  const pw2 = dom.setupPasswordConfirm.value;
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
  const initialVault = { version: 1, groups: DEFAULT_GROUPS.slice(), entries: [] };
  const plainJson = JSON.stringify(initialVault);
  let res;
  if (bridge.hasNativeVaultSession() && typeof window.VaultNative.setupVaultSession === 'function') {
    res = bridge.setupVaultSession(plainJson, pw);
  } else {
    res = await bridge.encryptVault(plainJson, pw);
    if (res && res.ok) {
      const saved = bridge.saveVaultFile(res.data);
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

export async function unlockWithPassword(pw) {
  dom.unlockError.classList.add('hidden');
  const now = Date.now();
  if (state.unlockLockUntil && now < state.unlockLockUntil) {
    const waitSec = Math.ceil((state.unlockLockUntil - now) / 1000);
    dom.unlockError.textContent = '密码错误次数过多，请等待 ' + waitSec + ' 秒后再试';
    dom.unlockError.classList.remove('hidden');
    return false;
  }
  const encStr = bridge.loadVaultFile();
  if (!encStr) {
    refreshAuthView();
    return false;
  }
  dom.btnUnlockSubmit.disabled = true;
  dom.btnUnlockSubmit.textContent = '正在解密...';
  const res = bridge.hasNativeVaultSession()
    ? bridge.unlockVaultSession(encStr, pw)
    : await bridge.decryptVault(encStr, pw);
  dom.btnUnlockSubmit.disabled = false;
  dom.btnUnlockSubmit.textContent = '解锁保险库';

  if (!res || !res.ok) {
    state.unlockFailCount = (state.unlockFailCount || 0) + 1;
    let errMsg = (res && res.error) || '主密码错误';
    if (state.unlockFailCount >= 3) {
      const backoffMs = Math.min(5 * 60 * 1000, 2000 * Math.pow(2, state.unlockFailCount - 3));
      state.unlockLockUntil = Date.now() + backoffMs;
      errMsg += '（已连续失败 ' + state.unlockFailCount + ' 次，请等待 ' + Math.ceil(backoffMs / 1000) + ' 秒后重试）';
    }
    dom.unlockError.textContent = errMsg;
    dom.unlockError.classList.remove('hidden');
    return false;
  }

  try {
    const parsed = JSON.parse(res.data);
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

export async function handleUnlockSubmit(e) {
  e.preventDefault();
  const pw = dom.unlockPassword.value;
  if (!pw) return;
  await unlockWithPassword(pw);
}

export async function handleBiometricUnlock() {
  dom.unlockError.classList.add('hidden');
  dom.btnBiometricUnlock.disabled = true;
  const res = await bridge.unlockWithBiometric();
  dom.btnBiometricUnlock.disabled = false;
  if (!res || !res.ok) {
    if (res && res.error) {
      dom.unlockError.textContent = res.error;
      dom.unlockError.classList.remove('hidden');
    }
    return;
  }
  const pw = res.password || res.data || '';
  if (!pw) {
    dom.unlockError.textContent = '生物识别未返回有效密钥，请手动输入主密码';
    dom.unlockError.classList.remove('hidden');
    return;
  }
  await unlockWithPassword(pw);
}

// ==================== 备份导入校验弹窗 ====================
let pendingImportContent = '';
let pendingImportFromSettings = false;

export function closeImportVerifyModal() {
  pendingImportContent = '';
  pendingImportFromSettings = false;
  if (dom.importVerifyModal) dom.importVerifyModal.classList.add('hidden');
  if (dom.importVerifyForm) dom.importVerifyForm.reset();
  if (dom.importVerifyError) {
    dom.importVerifyError.textContent = '';
    dom.importVerifyError.classList.add('hidden');
  }
}

export function openImportVerifyModal(content, fromSettings) {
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

export async function handleImportVerifySubmit(e) {
  e.preventDefault();
  if (!pendingImportContent) {
    closeImportVerifyModal();
    return;
  }
  const pw = dom.importVerifyPassword ? dom.importVerifyPassword.value : '';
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
    const decRes = await bridge.decryptVault(pendingImportContent, pw);
    if (!decRes || !decRes.ok) {
      throw new Error((decRes && decRes.error) || '备份密码错误或密文已损坏，未覆盖本地数据');
    }
    const plainObj = JSON.parse(decRes.data);
    if (!plainObj || typeof plainObj !== 'object' || !Array.isArray(plainObj.entries)) {
      throw new Error('备份文件内容不是有效的保险库结构，未覆盖本地数据');
    }
    const contentToSave = pendingImportContent;
    const saved = bridge.saveVaultFile(contentToSave);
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

export async function handleImportVaultFile(fromSettings) {
  const content = await bridge.importFile();
  if (!content || !content.trim()) return;
  try {
    const parsed = JSON.parse(content);
    const looksEncrypted = parsed && typeof parsed === 'object' && (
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

  const startVerify = function () {
    openImportVerifyModal(content, fromSettings);
  };

  if (fromSettings || bridge.loadVaultFile()) {
    openConfirm('覆盖当前保险库', '导入新备份前将先验证其主密码，验证通过后覆盖当前设备上的加密保险库，是否继续？', startVerify);
  } else {
    startVerify();
  }
}

// ==================== Tab 1: 保险库渲染与操作 ====================
export function renderVaultTab() {
  const entries = state.vault.entries || [];
  dom.vaultCountPill.textContent = entries.length + ' 站点';

  // 渲染分组筛选胶囊
  const groups = getAllGroups();
  if (groups.indexOf(state.selectedGroup) === -1) {
    state.selectedGroup = '全部';
  }
  dom.groupFilterBar.innerHTML = groups.map(function (g) {
    const active = g === state.selectedGroup ? ' is-active' : '';
    return '<button type="button" class="group-pill' + active + '" data-group="' + esc(g) + '">' + esc(g) + '</button>';
  }).join('');

  // 过滤与排序（置顶优先，按更新时间降序）
  const q = state.searchQuery.trim().toLowerCase();
  const filtered = entries.filter(function (entry) {
    if (state.selectedGroup !== '全部' && entry.group !== state.selectedGroup) {
      return false;
    }
    if (!q) return true;
    const haystack = [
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
    const expanded = state.expandedIds.has(entry.id);
    const keyCount = (entry.keys || []).length;
    let latencyHtml = '';
    if (entry.lastTest && typeof entry.lastTest.latencyMs === 'number') {
      const lat = entry.lastTest.latencyMs;
      const latCls = !entry.lastTest.ok ? 'is-err' : (lat < 800 ? 'is-ok' : (lat < 2000 ? 'is-warn' : 'is-err'));
      latencyHtml = '<span class="badge-pill mono ' + latCls + '">' + (entry.lastTest.ok ? esc(lat) + 'ms' : 'HTTP ' + esc(entry.lastTest.status || 'ERR')) + '</span>';
    }
    const balText = formatBalanceBadge(entry.lastBalance);
    const balHtml = balText ? '<span class="badge-pill mono is-ok">' + esc(balText) + '</span>' : '';
    const modelCountHtml = entry.models && entry.models.length
      ? '<span class="badge-pill mono">' + entry.models.length + ' 模型</span>'
      : '';
    const httpRiskHtml = isPublicCleartextHttp(entry.baseUrl)
      ? '<span class="badge-pill is-warn">明文 HTTP</span>'
      : '';

    const keysHtml = (entry.keys || []).map(function (k) {
      const kBal = formatBalanceBadge(k.lastBalance);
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

    const modelsPreview = entry.models && entry.models.length
      ? '<div class="site-models-preview mono">已发现模型: ' + esc(entry.models.slice(0, 6).join(', ')) + (entry.models.length > 6 ? ' +' + (entry.models.length - 6) : '') + '</div>'
      : '';

    const consoleUrl = entry.siteUrl || (function () {
      try { return parseBaseUrl(entry.baseUrl).origin; } catch (_) { return ''; }
    })();
    const consoleBtnHtml = consoleUrl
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

// ==================== 新增 / 编辑站点底部抽屉 ====================
export function createKeyEditorRow(keyItem) {
  const row = document.createElement('div');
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

export function openEntryModal(entry, prefill) {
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
    const keys = entry.keys && entry.keys.length ? entry.keys : [{ id: genId(), label: '默认 Key', key: entry.apiKey || '' }];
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

export function closeEntryModal() {
  dom.entryModal.classList.add('hidden');
}

export async function handleSaveEntry(e) {
  e.preventDefault();
  const id = dom.entryId.value.trim();
  const name = dom.entryName.value.trim();
  const baseUrl = dom.entryBaseUrl.value.trim().replace(/\/+$/, '');
  if (!name || !baseUrl) {
    showToast('请填写站点名称和 Base URL', 'err');
    return;
  }

  const keyRows = dom.entryKeysEditor.querySelectorAll('.key-editor-row');
  const keys = [];
  for (let i = 0; i < keyRows.length; i++) {
    const val = keyRows[i].querySelector('.key-value-input').value.trim();
    const lbl = keyRows[i].querySelector('.key-label-input').value.trim() || (i === 0 ? '默认 Key' : 'Key ' + (i + 1));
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

  const group = dom.entryGroup.value.trim() || '主力';
  if (state.vault.groups.indexOf(group) === -1) {
    state.vault.groups.push(group);
  }

  const existing = id ? findEntry(id) : null;
  const now = new Date().toISOString();
  const nextEntry = normalizeEntry({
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
    const idx = state.vault.entries.findIndex(function (item) { return item.id === existing.id; });
    if (idx !== -1) state.vault.entries[idx] = nextEntry;
  } else {
    state.vault.entries.unshift(nextEntry);
  }
  if (state.vault.deletedIds && state.vault.deletedIds[nextEntry.id]) {
    delete state.vault.deletedIds[nextEntry.id];
  }

  const saved = await persistVault();
  if (saved) {
    closeEntryModal();
    appHooks.renderAll();
    showToast(existing ? '站点已更新' : '已添加新站点', 'ok');
  }
}

// ==================== Tab 4: 设置与修改主密码 ====================
export function renderSettingsInfo() {
  state.deviceInfo = bridge.getDeviceInfo();
  dom.infoPlatform.textContent = state.deviceInfo.platform || '--';
  dom.infoModel.textContent = state.deviceInfo.model || '--';
  dom.infoVersion.textContent = state.deviceInfo.appVersion || '--';
  const totalKeys = (state.vault.entries || []).reduce(function (acc, e) { return acc + (e.keys ? e.keys.length : 0); }, 0);
  dom.infoStats.textContent = (state.vault.entries || []).length + ' / ' + totalKeys;

  // 生物识别开关状态与硬件/降级模式徽章
  const bioAvailable = Boolean(state.deviceInfo.biometricAvailable);
  const bioEnrolled = Boolean(state.deviceInfo.hasBiometricKey || state.deviceInfo.biometricEnabled);
  const bioMode = state.deviceInfo.biometricMode || (bioAvailable ? (state.deviceInfo.supportsStrongKeystore ? 'strong_keystore' : 'app_fallback') : 'none');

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
  const segs = dom.clipboardTtlGroup.querySelectorAll('[data-clip-ttl]');
  for (let i = 0; i < segs.length; i++) {
    segs[i].classList.toggle('is-active', Number(segs[i].getAttribute('data-clip-ttl')) === state.clipboardTtl);
  }
}

export function updateCpStrengthUI(pw) {
  if (!dom.cpStrengthBars || !dom.cpStrengthLabel) return;
  const info = evaluatePasswordStrength(pw);
  const spans = dom.cpStrengthBars.querySelectorAll('span');
  for (let i = 0; i < spans.length; i++) {
    spans[i].className = i < info.level ? ('is-lv-' + info.level) : '';
  }
  dom.cpStrengthLabel.textContent = info.label;
}

export function openChangePasswordModal() {
  if (!dom.changePasswordModal) return;
  dom.changePasswordForm.reset();
  dom.cpError.classList.add('hidden');
  dom.cpError.textContent = '';
  updateCpStrengthUI('');
  dom.changePasswordModal.classList.remove('hidden');
}

export function closeChangePasswordModal() {
  if (!dom.changePasswordModal) return;
  dom.changePasswordModal.classList.add('hidden');
  dom.changePasswordForm.reset();
  dom.cpError.classList.add('hidden');
}

export async function handleChangePasswordSubmit(e) {
  e.preventDefault();
  dom.cpError.classList.add('hidden');
  const curPw = dom.cpCurrent.value;
  const newPw = dom.cpNew.value;
  const confirmPw = dom.cpConfirm.value;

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
    const plainJson = JSON.stringify(state.vault);
    if (bridge.hasNativeVaultSession() && typeof window.VaultNative.changePasswordSession === 'function') {
      const sessionRes = bridge.changePasswordSession(curPw, newPw, plainJson);
      if (!sessionRes || !sessionRes.ok) {
        throw new Error((sessionRes && sessionRes.error) || '当前主密码校验或重加密失败');
      }
      if (sessionRes.data) {
        state.lastEnvelopeJson = sessionRes.data;
      }
      state.masterPassword = '';
    } else {
      // 浏览器降级模式：双重校验当前主密码（内存比对 + 密文真实解密校验）
      const encStr = bridge.loadVaultFile() || state.lastEnvelopeJson;
      if (curPw !== state.masterPassword) {
        throw new Error('当前主密码错误');
      }
      if (encStr) {
        const decCheck = await bridge.decryptVault(encStr, curPw);
        if (!decCheck || !decCheck.ok) {
          throw new Error('当前主密码校验失败');
        }
      }

      // 使用新主密码重新加密并原子落盘
      const encRes = await bridge.encryptVault(plainJson, newPw);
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
    const wasBiometric = Boolean(state.deviceInfo.hasBiometricKey || state.deviceInfo.biometricEnabled);
    const wasFallbackMode = state.deviceInfo.biometricMode === 'app_fallback';
    if (wasBiometric) {
      bridge.clearBiometric();
      const reEnroll = await bridge.enableBiometric(newPw, wasFallbackMode);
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

export function openBiometricVerifyModal() {
  if (!dom.biometricVerifyModal) return;
  if (dom.biometricVerifyPassword) dom.biometricVerifyPassword.value = '';
  if (dom.biometricVerifyError) {
    dom.biometricVerifyError.textContent = '';
    dom.biometricVerifyError.classList.add('hidden');
  }
  dom.biometricVerifyModal.classList.remove('hidden');
  setTimeout(function () {
    if (dom.biometricVerifyPassword) dom.biometricVerifyPassword.focus();
  }, 60);
}

export function closeBiometricVerifyModal() {
  if (dom.biometricVerifyPassword) dom.biometricVerifyPassword.value = '';
  if (dom.biometricVerifyError) {
    dom.biometricVerifyError.textContent = '';
    dom.biometricVerifyError.classList.add('hidden');
  }
  if (dom.biometricVerifyModal) dom.biometricVerifyModal.classList.add('hidden');
  renderSettingsInfo();
}

async function enrollBiometricWithPassword(masterPassword) {
  const res = await bridge.enableBiometric(masterPassword, false);
  if (res && res.requiresFallbackConfirm) {
    dom.biometricToggle.checked = false;
    const confirmMsg = res.message ||
      '当前设备不支持硬件级强生物识别 Keystore 绑定，启用后将以降级模式（应用层生物识别门控）保护主密码。是否确认在应用层降级模式下继续启用？';
    const proceed = await confirmAsync(
      '启用应用层降级生物识别',
      confirmMsg,
      { okText: '确认降级启用', cancelText: '取消', okClass: 'btn btn-warn' }
    );
    if (!proceed) {
      renderSettingsInfo();
      return { ok: false, cancelled: true };
    }
    const fallbackRes = await bridge.enableBiometric(masterPassword, true);
    state.deviceInfo = bridge.getDeviceInfo();
    renderSettingsInfo();
    if (fallbackRes && fallbackRes.ok) {
      showToast('已启用生物识别解锁（应用层降级模式）', 'ok');
      return { ok: true };
    }
    return { ok: false, error: (fallbackRes && fallbackRes.error) || '启用生物识别失败' };
  }
  state.deviceInfo = bridge.getDeviceInfo();
  renderSettingsInfo();
  if (res && res.ok) {
    showToast('已启用指纹 / 面容生物识别解锁', 'ok');
    return { ok: true };
  }
  return { ok: false, error: (res && res.error) || '启用生物识别失败' };
}

async function handleBiometricVerifySubmit(e) {
  e.preventDefault();
  if (!dom.biometricVerifyPassword) return;
  const pw = dom.biometricVerifyPassword.value;
  if (!pw) {
    if (dom.biometricVerifyError) {
      dom.biometricVerifyError.textContent = '请输入当前主密码';
      dom.biometricVerifyError.classList.remove('hidden');
    }
    return;
  }
  if (dom.biometricVerifyError) dom.biometricVerifyError.classList.add('hidden');
  if (dom.btnBiometricVerifyOk) {
    dom.btnBiometricVerifyOk.disabled = true;
    dom.btnBiometricVerifyOk.textContent = '验证中...';
  }
  try {
    const result = await enrollBiometricWithPassword(pw);
    if (result.ok || result.cancelled) {
      closeBiometricVerifyModal();
      return;
    }
    if (dom.biometricVerifyError) {
      dom.biometricVerifyError.textContent = result.error || '启用生物识别失败';
      dom.biometricVerifyError.classList.remove('hidden');
    } else {
      showToast(result.error || '启用生物识别失败', 'err');
    }
  } finally {
    if (dom.btnBiometricVerifyOk) {
      dom.btnBiometricVerifyOk.disabled = false;
      dom.btnBiometricVerifyOk.textContent = '验证并启用';
    }
  }
}

export async function handleBiometricToggleChange() {
  if (dom.biometricToggle.checked) {
    // 原生会话模式下主密码不常驻 JS 内存，需弹窗验证一次当前主密码后再封装入 Keystore
    if (!state.masterPassword) {
      dom.biometricToggle.checked = false;
      openBiometricVerifyModal();
      return;
    }
    const result = await enrollBiometricWithPassword(state.masterPassword);
    if (!result.ok && !result.cancelled) {
      dom.biometricToggle.checked = false;
      showToast(result.error || '启用生物识别失败', 'err');
    }
  } else {
    bridge.clearBiometric();
    state.deviceInfo = bridge.getDeviceInfo();
    renderSettingsInfo();
    showToast('已关闭生物识别解锁', '');
  }
}

// ==================== 5 分钟无操作自动锁定 ====================
export function markUserActivity() {
  state.lastActivityAt = Date.now();
}

export function initAutoLockWatcher() {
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

// ==================== 事件绑定（认证 / 保险库 / 弹窗 / 设置） ====================
export function bindVaultEvents() {
  // 首次创建与解锁
  dom.setupPassword.addEventListener('input', function () { updateStrengthUI(dom.setupPassword.value); });
  dom.setupForm.addEventListener('submit', handleSetupSubmit);
  dom.unlockForm.addEventListener('submit', handleUnlockSubmit);
  dom.btnBiometricUnlock.addEventListener('click', handleBiometricUnlock);
  dom.btnSetupImport.addEventListener('click', function () { handleImportVaultFile(false); });
  dom.btnUnlockImport.addEventListener('click', function () { handleImportVaultFile(false); });
  dom.btnTopLock.addEventListener('click', function () { lockVault('已手动锁定保险库'); });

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
    const pill = e.target.closest('[data-group]');
    if (!pill) return;
    state.selectedGroup = pill.getAttribute('data-group');
    renderVaultTab();
  });

  // Tab 1: 站点卡片委托事件
  dom.vaultList.addEventListener('click', function (e) {
    const consoleBtn = e.target.closest('[data-open-console]');
    if (consoleBtn) {
      e.preventDefault();
      e.stopPropagation();
      const cEntry = findEntry(consoleBtn.getAttribute('data-open-console'));
      if (cEntry) {
        const targetUrl = cEntry.siteUrl || (function () {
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

    const toggleBtn = e.target.closest('[data-toggle-card]');
    if (toggleBtn) {
      const id = toggleBtn.getAttribute('data-toggle-card');
      if (state.expandedIds.has(id)) state.expandedIds.delete(id);
      else state.expandedIds.add(id);
      renderVaultTab();
      return;
    }

    const copyBtn = e.target.closest('[data-copy-key]');
    if (copyBtn) {
      const entry = findEntry(copyBtn.getAttribute('data-copy-key'));
      const kId = copyBtn.getAttribute('data-key-id');
      const kObj = entry && (entry.keys || []).find(function (k) { return k.id === kId; });
      if (kObj && kObj.key) {
        bridge.copySensitive(kObj.key, state.clipboardTtl);
        showToast('已复制 ' + kObj.label, 'ok');
      }
      return;
    }

    const probeBtn = e.target.closest('[data-probe-key]');
    if (probeBtn) {
      const peId = probeBtn.getAttribute('data-probe-key');
      const pkId = probeBtn.getAttribute('data-key-id');
      appHooks.openProbeForKey(peId, pkId);
      return;
    }

    const testBtn = e.target.closest('[data-action-test]');
    if (testBtn) {
      appHooks.testSiteSpeedAndModels(testBtn.getAttribute('data-action-test'), testBtn);
      return;
    }

    const balBtn = e.target.closest('[data-action-balance]');
    if (balBtn) {
      appHooks.checkSiteBalance(balBtn.getAttribute('data-action-balance'), balBtn);
      return;
    }

    const editBtn = e.target.closest('[data-action-edit]');
    if (editBtn) {
      const editEntry = findEntry(editBtn.getAttribute('data-action-edit'));
      if (editEntry) openEntryModal(editEntry);
      return;
    }

    const delBtn = e.target.closest('[data-action-delete]');
    if (delBtn) {
      const delId = delBtn.getAttribute('data-action-delete');
      const delEntry = findEntry(delId);
      if (!delEntry) return;
      openConfirm('删除站点', '确定删除「' + delEntry.name + '」及其全部 API Key？此操作不可撤销。', async function () {
        state.vault.entries = state.vault.entries.filter(function (item) { return item.id !== delId; });
        if (!state.vault.deletedIds || typeof state.vault.deletedIds !== 'object') {
          state.vault.deletedIds = {};
        }
        state.vault.deletedIds[delId] = new Date().toISOString();
        state.expandedIds.delete(delId);
        await persistVault();
        appHooks.renderAll();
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

  if (dom.btnEntryGroupPicker) {
    dom.btnEntryGroupPicker.addEventListener('click', function () {
      const groups = getAllGroups().filter(function (g) { return g !== '全部'; });
      openCustomPickerSheet('选择分组', groups.map(function (g) {
        return { value: g, label: g };
      }), dom.entryGroup.value.trim(), function (val) {
        dom.entryGroup.value = val;
      });
    });
  }

  // 通用确认弹窗
  dom.btnConfirmCancel.addEventListener('click', function () { closeConfirm(true); });
  dom.confirmModal.addEventListener('click', function (e) {
    if (e.target === dom.confirmModal) closeConfirm(true);
  });
  dom.btnConfirmOk.addEventListener('click', function () {
    const cb = state.confirmCallback;
    closeConfirm(false);
    if (typeof cb === 'function') cb();
  });

  // Tab 4: 设置
  dom.themeSwatchGrid.addEventListener('click', function (e) {
    const swatch = e.target.closest('[data-theme-id]');
    if (!swatch) return;
    applyTheme(swatch.getAttribute('data-theme-id'), true);
  });
  dom.biometricToggle.addEventListener('change', handleBiometricToggleChange);
  dom.clipboardTtlGroup.addEventListener('click', function (e) {
    const btn = e.target.closest('[data-clip-ttl]');
    if (!btn) return;
    state.clipboardTtl = Number(btn.getAttribute('data-clip-ttl')) || 30;
    try { localStorage.setItem(STORAGE_CLIP_TTL_KEY, String(state.clipboardTtl)); } catch (_) {}
    renderSettingsInfo();
    showToast('剪贴板自动清空已设为 ' + state.clipboardTtl + ' 秒', 'ok');
  });
  dom.btnExportVault.addEventListener('click', async function () {
    const ok = await persistVault();
    if (!ok || !state.lastEnvelopeJson) return;
    const res = await bridge.exportFile('vault.enc.json', state.lastEnvelopeJson);
    if (res && res.ok) {
      showToast('已导出加密备份 vault.enc.json', 'ok');
    } else if (res && res.error && res.error !== '已取消导出') {
      showToast('导出失败：' + res.error, 'err');
    }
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
  if (dom.biometricVerifyForm) {
    dom.biometricVerifyForm.addEventListener('submit', handleBiometricVerifySubmit);
  }
  if (dom.btnBiometricVerifyCancel) {
    dom.btnBiometricVerifyCancel.addEventListener('click', closeBiometricVerifyModal);
  }
  if (dom.biometricVerifyModal) {
    dom.biometricVerifyModal.addEventListener('click', function (e) {
      if (e.target === dom.biometricVerifyModal) closeBiometricVerifyModal();
    });
  }
  dom.btnImportVault.addEventListener('click', function () { handleImportVaultFile(true); });
  dom.btnSettingsLock.addEventListener('click', function () { lockVault('已手动锁定保险库'); });
}
