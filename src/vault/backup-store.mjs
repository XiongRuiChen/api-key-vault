import fs from 'node:fs';
import { decryptWithPassword, generateId } from '../crypto.mjs';

// 默认预设分组
export const DEFAULT_GROUPS = ['主力', '备用', '公益白嫖', '官转高稳', '测试观察'];

// 内存中保留的最大同步快照数量（上锁时自动清空）
export const MAX_SYNC_HISTORY = 5;

/**
 * 构造带 HTTP 状态码的错误对象
 * @param {string} message
 * @param {number} statusCode
 * @param {Record<string, any>} [extra]
 */
export function httpError(message, statusCode, extra = null) {
  const err = new Error(message);
  err.statusCode = statusCode;
  if (extra && typeof extra === 'object') {
    Object.assign(err, extra);
  }
  return err;
}

/**
 * 深拷贝纯 JSON 数据，用于同步前快照隔离
 * @param {any} value
 */
export function deepClone(value) {
  return JSON.parse(JSON.stringify(value));
}

/**
 * 仅允许 http/https 协议的网址，其他协议（如 javascript:）一律清空
 * @param {string} raw
 */
export function sanitizeHttpUrl(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  try {
    const u = new URL(s);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : '';
  } catch {
    return '';
  }
}

/**
 * 规范化自定义余额查询配置（仅当填写了合法 URL/相对路径时保留）
 * @param {any} raw
 */
export function normalizeBalanceConfig(raw) {
  if (!raw || typeof raw !== 'object') return null;
  let url = String(raw.url || '').trim();
  if (!url) return null;

  // 允许以 / 开头的站内相对路径，或 http/https 绝对 URL
  if (!url.startsWith('/')) {
    url = sanitizeHttpUrl(url);
    if (!url) return null;
  }

  const method = String(raw.method || 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET';
  const allowedAuth = new Set(['bearer', 'x-api-key', 'query', 'custom']);
  const authType = allowedAuth.has(raw.authType) ? raw.authType : 'bearer';
  const queryParam = String(raw.queryParam || 'key').trim().replace(/[^a-zA-Z0-9_.-]/g, '') || 'key';
  const headers = String(raw.headers || '').trim();
  const remainingPath = String(raw.remainingPath || '').trim();
  const usedPath = String(raw.usedPath || '').trim();
  const totalPath = String(raw.totalPath || '').trim();
  const rawDivisor = Number(raw.divisor);
  const divisor = Number.isFinite(rawDivisor) && rawDivisor > 0 ? rawDivisor : 1;
  const currency = String(raw.currency || '$').trim().slice(0, 6) || '$';
  const scope = raw.scope === 'token' ? 'token' : 'wallet';

  return {
    url, method, authType, queryParam, headers,
    remainingPath, usedPath, totalPath, divisor, currency, scope,
  };
}

/**
 * 规范化单条中转站记录
 * @param {object} input
 * @param {object|null} existing
 * @param {boolean} touch 是否刷新 updatedAt
 */
export function normalizeEntry(input, existing = null, touch = true) {
  const now = new Date().toISOString();
  const rawTags = Array.isArray(input.tags)
    ? input.tags
    : typeof input.tags === 'string'
      ? input.tags.split(/[,，\s]+/)
      : existing?.tags || [];

  const tags = [...new Set(rawTags.map((t) => String(t).trim()).filter(Boolean))];
  const models = Array.isArray(input.models)
    ? [...new Set(input.models.map((m) => String(m).trim()).filter(Boolean))]
    : existing?.models || [];

  // 规范化单站多 Key 数组，并保持 apiKey 与 keys[0] 同步
  const existingKeys = Array.isArray(existing?.keys) ? existing.keys : [];
  let keys;
  if (Array.isArray(input.keys)) {
    const existingKeyMap = new Map(
      existingKeys.filter((k) => k && k.id).map((k) => [String(k.id), k]),
    );
    const validRawKeys = input.keys.filter((item) => item && String(item.key ?? '').trim());
    keys = validRawKeys.map((item, idx) => {
      const id = String(item.id || '').trim() || generateId();
      const prev = existingKeyMap.get(id);
      const label = String(item.label ?? '').trim() || (idx === 0 ? '默认 Key' : `Key ${idx + 1}`);
      return {
        id,
        label,
        key: String(item.key).trim(),
        note: String(item.note ?? prev?.note ?? '').trim(),
        lastBalance: item.lastBalance !== undefined ? item.lastBalance : (prev?.lastBalance ?? null),
      };
    });
  } else if (input.apiKey !== undefined) {
    const cleanKey = String(input.apiKey || '').trim();
    if (existingKeys.length > 0) {
      keys = existingKeys.map((k, idx) => ({
        id: String(k?.id || '').trim() || generateId(),
        label: String(k?.label ?? '').trim() || (idx === 0 ? '默认 Key' : `Key ${idx + 1}`),
        key: idx === 0 ? cleanKey : String(k?.key ?? '').trim(),
        note: String(k?.note ?? '').trim(),
        lastBalance: k?.lastBalance ?? null,
      }));
    } else {
      keys = cleanKey
        ? [{ id: generateId(), label: '默认 Key', key: cleanKey, note: '', lastBalance: existing?.lastBalance ?? null }]
        : [];
    }
  } else if (existingKeys.length > 0) {
    keys = existingKeys
      .map((k, idx) => ({
        id: String(k?.id || '').trim() || generateId(),
        label: String(k?.label ?? '').trim() || (idx === 0 ? '默认 Key' : `Key ${idx + 1}`),
        key: String(k?.key ?? '').trim(),
        note: String(k?.note ?? '').trim(),
        lastBalance: k?.lastBalance ?? null,
      }))
      .filter((k) => k.key);
  } else if (existing?.apiKey) {
    const cleanExistingKey = String(existing.apiKey).trim();
    keys = cleanExistingKey
      ? [{ id: generateId(), label: '默认 Key', key: cleanExistingKey, note: '', lastBalance: existing?.lastBalance ?? null }]
      : [];
  } else {
    keys = [];
  }

  return {
    id: existing?.id || input.id || generateId(),
    name: String(input.name ?? existing?.name ?? '').trim(),
    baseUrl: String(input.baseUrl ?? existing?.baseUrl ?? '').trim().replace(/\/+$/, ''),
    apiKey: keys[0]?.key || '',
    keys,
    siteUrl: sanitizeHttpUrl(input.siteUrl ?? existing?.siteUrl ?? ''),
    providerType: String(input.providerType ?? existing?.providerType ?? 'new-api').trim() || 'new-api',
    group: String(input.group ?? existing?.group ?? '默认').trim() || '默认',
    tags,
    priceNote: String(input.priceNote ?? existing?.priceNote ?? '').trim(),
    expiresAt: String(input.expiresAt ?? existing?.expiresAt ?? '').trim(),
    notes: String(input.notes ?? existing?.notes ?? '').trim(),
    balanceConfig: input.balanceConfig !== undefined
      ? normalizeBalanceConfig(input.balanceConfig)
      : normalizeBalanceConfig(existing?.balanceConfig),
    models,
    pinned: Boolean(input.pinned ?? existing?.pinned ?? false),
    lastTest: input.lastTest !== undefined ? input.lastTest : existing?.lastTest ?? null,
    lastPing: input.lastPing !== undefined ? input.lastPing : existing?.lastPing ?? null,
    lastBalance: input.lastBalance !== undefined ? input.lastBalance : existing?.lastBalance ?? null,
    createdAt: existing?.createdAt || input.createdAt || now,
    updatedAt: touch || !existing?.updatedAt ? now : existing.updatedAt,
  };
}

/**
 * 原子写入加密信封文件到磁盘（先写临时文件再 rename，确保断电不损坏原文件）
 */
export function writeEnvelopeAtomic(dataDir, vaultPath, envelope) {
  fs.mkdirSync(dataDir, { recursive: true });
  const tmpPath = `${vaultPath}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(envelope, null, 2), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmpPath, vaultPath);
}

/**
 * 从磁盘读取并解析加密信封文件
 */
export function readEnvelopeFile(vaultPath) {
  const raw = fs.readFileSync(vaultPath, 'utf8');
  return JSON.parse(raw);
}

/**
 * 向内存环形缓冲写入一条同步前快照，超出上限自动淘汰最旧记录
 */
export function pushSyncSnapshot(syncHistory, { source, summary, entries, groups }) {
  const snapshotId = generateId();
  syncHistory.unshift({
    id: snapshotId,
    createdAt: new Date().toISOString(),
    source: String(source || '').trim() || 'LAN 同步',
    summary: { added: summary.added, updated: summary.updated, deleted: summary.deleted },
    entries,
    groups,
  });
  if (syncHistory.length > MAX_SYNC_HISTORY) {
    syncHistory.length = MAX_SYNC_HISTORY;
  }
  return snapshotId;
}

/**
 * 仅投影同步前快照的安全元数据（不含明文 API Key 与完整条目列表）
 */
export function formatSyncHistoryMetadata(syncHistory) {
  return syncHistory.map((item) => ({
    id: item.id,
    createdAt: item.createdAt,
    source: item.source,
    summary: { added: item.summary.added, updated: item.summary.updated, deleted: item.summary.deleted },
    entryCount: Array.isArray(item.entries) ? item.entries.length : 0,
  }));
}

/**
 * 一键回滚至指定同步前快照并原子持久化（持久化失败时自动恢复回滚前内存态）
 */
export function rollbackToSnapshot(syncHistory, snapshotId, { data, persist, listGroups }) {
  const targetId = String(snapshotId || '').trim();
  if (!targetId) throw httpError('缺少快照 ID', 400);
  const idx = syncHistory.findIndex((item) => item.id === targetId);
  if (idx === -1) throw httpError('未找到对应的同步快照或该快照已失效', 404);

  const snapshot = syncHistory[idx];
  const prevEntries = data.entries;
  const prevGroups = data.groups;
  data.entries = deepClone(snapshot.entries);
  data.groups = deepClone(snapshot.groups);

  try {
    persist();
  } catch (err) {
    data.entries = prevEntries;
    data.groups = prevGroups;
    throw err;
  }

  syncHistory.splice(idx, 1);
  return {
    restored: true,
    snapshotId: targetId,
    entryCount: data.entries.length,
    groupCount: listGroups().length,
  };
}

/**
 * 构造明文 JSON 备份数据结构
 */
export function buildPlainBackupPayload({ groups, entries }) {
  return {
    type: 'api-key-vault-plain-backup',
    exportedAt: new Date().toISOString(),
    schemaVersion: 1,
    groups,
    entries,
  };
}

/**
 * 解析导入的加密或明文备份载荷
 */
export function parseBackupPayload(payload, backupPassword) {
  if (payload && payload.ciphertext && payload.iv && payload.salt && payload.authTag) {
    if (!backupPassword) throw new Error('导入加密备份需要提供该备份的主密码');
    const { data, key: backupKey } = decryptWithPassword(payload, String(backupPassword));
    backupKey.fill(0);
    if (!data || !Array.isArray(data.entries)) throw new Error('加密备份中的数据结构无效');
    return { entries: data.entries, groups: Array.isArray(data.groups) ? data.groups : [] };
  }
  if (payload && Array.isArray(payload.entries)) {
    return { entries: payload.entries, groups: Array.isArray(payload.groups) ? payload.groups : [] };
  }
  if (Array.isArray(payload)) {
    return { entries: payload, groups: [] };
  }
  throw new Error('无法识别的备份文件格式');
}

/**
 * 执行备份导入（支持 merge 去重合并与 replace 全量替换），返回新数据与统计摘要
 */
export function applyBackupImport({ currentEntries, currentGroups, payload, options = {} }) {
  const mode = options.mode === 'replace' ? 'replace' : 'merge';
  const { entries: incomingEntries, groups: incomingGroups } = parseBackupPayload(payload, options.backupPassword);

  const normalized = incomingEntries
    .map((item) => normalizeEntry(item))
    .filter((item) => item.name && item.baseUrl && item.keys.length > 0 && item.apiKey);

  const mergeGroups = (extraEntries) => {
    const cleanIncoming = incomingGroups
      .map((g) => String(g || '').trim())
      .filter((g) => g && g !== '全部' && g !== '已置顶');
    const entryGroups = extraEntries
      .map((item) => String(item.group || '').trim())
      .filter((g) => g && g !== '全部' && g !== '已置顶');
    const current = Array.isArray(currentGroups) ? currentGroups : [...DEFAULT_GROUPS];
    return [...new Set([...current, ...cleanIncoming, ...entryGroups])];
  };

  if (mode === 'replace') {
    return {
      entries: normalized,
      groups: mergeGroups(normalized),
      summary: { total: normalized.length, imported: normalized.length, mode },
    };
  }

  // 合并模式：按 id 或 (baseUrl + apiKey) 去重
  const nextEntries = [...currentEntries];
  const existingMap = new Map();
  for (const item of nextEntries) {
    existingMap.set(item.id, item);
    existingMap.set(`${item.baseUrl}::${item.apiKey}`, item);
  }

  let added = 0;
  const addedItems = [];
  for (const item of normalized) {
    const keySig = `${item.baseUrl}::${item.apiKey}`;
    if (!existingMap.has(item.id) && !existingMap.has(keySig)) {
      nextEntries.unshift(item);
      existingMap.set(item.id, item);
      existingMap.set(keySig, item);
      added += 1;
      addedItems.push(item);
    }
  }

  return {
    entries: nextEntries,
    groups: mergeGroups(addedItems),
    summary: { total: nextEntries.length, imported: added, mode },
  };
}
