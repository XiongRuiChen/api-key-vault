import { generateId } from '../crypto.mjs';
import { DEFAULT_GROUPS, normalizeBalanceConfig, normalizeEntry } from './backup-store.mjs';

// 远端时间戳允许的最大未来时钟偏移（5 分钟）
const MAX_REMOTE_FUTURE_SKEW_MS = 5 * 60 * 1000;

/**
 * 安全解析并钳制远端时间戳，防止异常未来时间（如 2099 年）永久覆盖本地编辑或删除
 * @param {any} rawIso
 * @param {number} [nowMs]
 * @returns {{ ms: number, iso: string | null }}
 */
export function clampRemoteTimestamp(rawIso, nowMs = Date.now()) {
  if (typeof rawIso !== 'string') return { ms: 0, iso: null };
  const trimmed = rawIso.trim();
  if (!trimmed) return { ms: 0, iso: null };
  const parsed = Date.parse(trimmed);
  if (!Number.isFinite(parsed) || parsed <= 0) return { ms: 0, iso: null };
  const maxAllowedMs = nowMs + MAX_REMOTE_FUTURE_SKEW_MS;
  const clampedMs = Math.min(parsed, maxAllowedMs);
  return { ms: clampedMs, iso: new Date(clampedMs).toISOString() };
}

/**
 * 规范化站点归并键：按协议 + 域名 + 端口 + 去除末尾 /v1 /v1beta /chat/completions /messages 后的路径归一
 * @param {string} baseUrl
 */
export function siteMergeKey(baseUrl) {
  let clean = String(baseUrl || '').trim();
  if (!clean) return '';
  if (!/^https?:\/\//i.test(clean)) {
    clean = `https://${clean}`;
  }
  try {
    const u = new URL(clean);
    let p = u.pathname.toLowerCase().replace(/\/+$/, '');
    p = p.replace(/\/(chat\/completions|messages)$/i, '');
    p = p.replace(/\/v1(beta)?$/i, '');
    p = p.replace(/\/+$/, '');
    return `${u.origin.toLowerCase()}${p}`;
  } catch {
    return clean.toLowerCase().replace(/\/+$/, '');
  }
}

/**
 * 在同站记录分组中选出主记录（优先已置顶，其次按最新时间，再保持靠前顺序）
 * @param {object[]} groupEntries
 */
export function pickPrimaryEntry(groupEntries) {
  let best = groupEntries[0];
  let bestTime = Date.parse(best.updatedAt || best.createdAt || '') || 0;
  for (let i = 1; i < groupEntries.length; i += 1) {
    const candidate = groupEntries[i];
    const candPinned = Boolean(candidate.pinned);
    const bestPinned = Boolean(best.pinned);
    if (candPinned !== bestPinned) {
      if (candPinned) {
        best = candidate;
        bestTime = Date.parse(best.updatedAt || best.createdAt || '') || 0;
      }
      continue;
    }
    const candTime = Date.parse(candidate.updatedAt || candidate.createdAt || '') || 0;
    if (candTime > bestTime) {
      best = candidate;
      bestTime = candTime;
    }
  }
  return best;
}

/**
 * 规范化单个条目的 Key 列表（兼容旧版单 apiKey 字段）
 * @param {object} entry
 */
function extractEntryKeys(entry) {
  if (Array.isArray(entry.keys) && entry.keys.length > 0) {
    return entry.keys;
  }
  if (entry.apiKey) {
    return [
      {
        id: generateId(),
        label: '默认 Key',
        key: String(entry.apiKey).trim(),
        note: '',
        lastBalance: entry.lastBalance ?? null,
      },
    ];
  }
  return [];
}

/**
 * 按相同 Base URL 统计可合并分组
 * @param {object[]} entries
 */
export function collectSiteMergeGroups(entries) {
  const bucket = new Map();
  for (const entry of entries) {
    const mergeKey = siteMergeKey(entry?.baseUrl);
    if (!mergeKey) continue;
    let list = bucket.get(mergeKey);
    if (!list) {
      list = [];
      bucket.set(mergeKey, list);
    }
    list.push(entry);
  }

  const groups = [];
  for (const groupEntries of bucket.values()) {
    if (groupEntries.length >= 2) {
      const primary = pickPrimaryEntry(groupEntries);
      groups.push({ primary, groupEntries });
    }
  }
  return groups;
}

/**
 * 预览按相同 Base URL 合并的计划
 * @param {object[]} entries
 */
export function previewSiteMerge(entries) {
  const mergeGroups = collectSiteMergeGroups(entries);
  const plan = mergeGroups.map(({ primary, groupEntries }) => ({
    baseUrl: primary.baseUrl,
    primaryName: primary.name,
    count: groupEntries.length,
    names: groupEntries.map((e) => e.name),
  }));
  const groupCount = plan.length;
  const totalRecords = plan.reduce((sum, item) => sum + item.count, 0);
  return {
    groupCount,
    totalRecords,
    mergedInto: groupCount,
    plan,
  };
}

/**
 * 按相同 Base URL 无损合并同站记录，返回新条目数组与统计信息
 * @param {object[]} entries
 */
export function mergeEntriesBySite(entries) {
  const mergeGroups = collectSiteMergeGroups(entries);
  if (mergeGroups.length === 0) {
    return {
      mergedGroups: 0,
      removedCount: 0,
      entries,
    };
  }

  const now = new Date().toISOString();
  const mergedById = new Map();
  const removedIds = new Set();

  for (const { primary, groupEntries } of mergeGroups) {
    const ordered = [primary, ...groupEntries.filter((e) => e.id !== primary.id)];
    for (const e of ordered) {
      if (e.id !== primary.id) {
        removedIds.add(e.id);
      }
    }

    // 收集组内所有记录的 keys，按 key 字符串去重
    const seenKeys = new Map();
    const usedKeyIds = new Set();
    const mergedKeys = [];

    for (const entry of ordered) {
      const entryKeys = extractEntryKeys(entry);

      for (const k of entryKeys) {
        const keyStr = String(k?.key ?? '').trim();
        if (!keyStr) continue;

        const rawLabel = String(k?.label ?? '').trim();
        let label = rawLabel || '默认 Key';
        if (entry.name) {
          if (!rawLabel || rawLabel === '默认 Key') {
            // 保留该 Key 原本所属记录的命名
            label = entry.name;
          } else if (entry.id !== primary.id && entry.name !== primary.name && !rawLabel.includes(entry.name)) {
            label = `${entry.name} · ${rawLabel}`;
          }
        }
        const note = String(k?.note ?? '').trim();
        const lastBalance = k?.lastBalance !== undefined ? k.lastBalance : null;

        const existingKeyObj = seenKeys.get(keyStr);
        if (existingKeyObj) {
          if (!existingKeyObj.note && note) {
            existingKeyObj.note = note;
          }
          if (existingKeyObj.lastBalance == null && lastBalance != null) {
            existingKeyObj.lastBalance = lastBalance;
          }
          continue;
        }

        let keyId = String(k?.id || '').trim() || generateId();
        if (usedKeyIds.has(keyId)) {
          keyId = generateId();
        }
        usedKeyIds.add(keyId);

        const keyObj = {
          id: keyId,
          label,
          key: keyStr,
          note,
          lastBalance,
        };
        seenKeys.set(keyStr, keyObj);
        mergedKeys.push(keyObj);
      }
    }

    const tags = [
      ...new Set(
        ordered
          .flatMap((e) => (Array.isArray(e.tags) ? e.tags : []))
          .map((t) => String(t || '').trim())
          .filter(Boolean),
      ),
    ];

    const models = [
      ...new Set(
        ordered
          .flatMap((e) => (Array.isArray(e.models) ? e.models : []))
          .map((m) => String(m || '').trim())
          .filter(Boolean),
      ),
    ].sort();

    const pinned = ordered.some((e) => Boolean(e.pinned));
    const siteUrl = ordered.map((e) => String(e.siteUrl || '').trim()).find(Boolean) || '';
    const priceNote = ordered.map((e) => String(e.priceNote || '').trim()).find(Boolean) || '';
    const expiresAt = ordered.map((e) => String(e.expiresAt || '').trim()).find(Boolean) || '';
    const balanceConfig = ordered.map((e) => normalizeBalanceConfig(e.balanceConfig)).find(Boolean) || null;
    const notes = [
      ...new Set(
        ordered
          .map((e) => String(e.notes || '').trim())
          .filter(Boolean),
      ),
    ].join('\n');

    const mergedPrimary = {
      ...primary,
      apiKey: mergedKeys[0]?.key || primary.apiKey || '',
      keys: mergedKeys,
      tags,
      models,
      pinned,
      siteUrl,
      priceNote,
      expiresAt,
      balanceConfig,
      notes,
      lastBalance: primary.lastBalance ?? mergedKeys[0]?.lastBalance ?? null,
      updatedAt: now,
    };
    mergedById.set(primary.id, mergedPrimary);
  }

  const nextEntries = entries
    .filter((entry) => !removedIds.has(entry.id))
    .map((entry) => mergedById.get(entry.id) || entry);

  return {
    mergedGroups: mergeGroups.length,
    removedCount: removedIds.size,
    entries: nextEntries,
  };
}

/**
 * 合并本地与远端同站条目的全部 Key，按密钥明文去重并保留双方所有唯一 Key
 * @param {object} local
 * @param {object} normalizedRemote
 */
function reconcileEntryKeys(local, normalizedRemote) {
  const localRawKeys = extractEntryKeys(local);
  const seenKeySecrets = new Map();
  const usedKeyIds = new Set();
  const combinedKeys = [];

  for (let i = 0; i < localRawKeys.length; i += 1) {
    const k = localRawKeys[i];
    const keyStr = String(k?.key ?? '').trim();
    if (!keyStr || seenKeySecrets.has(keyStr)) continue;
    let keyId = String(k?.id || '').trim() || generateId();
    if (usedKeyIds.has(keyId)) {
      keyId = generateId();
    }
    usedKeyIds.add(keyId);
    const keyObj = {
      id: keyId,
      label: String(k?.label ?? '').trim() || (combinedKeys.length === 0 ? '默认 Key' : `Key ${combinedKeys.length + 1}`),
      key: keyStr,
      note: String(k?.note ?? '').trim(),
      lastBalance: k?.lastBalance !== undefined ? k.lastBalance : null,
    };
    seenKeySecrets.set(keyStr, keyObj);
    combinedKeys.push(keyObj);
  }

  let newlyMergedKeys = 0;
  for (const rk of normalizedRemote.keys) {
    const keyStr = String(rk?.key ?? '').trim();
    if (!keyStr) continue;
    const existingKeyObj = seenKeySecrets.get(keyStr);
    if (existingKeyObj) {
      if (!existingKeyObj.note && rk.note) {
        existingKeyObj.note = rk.note;
      }
      if (existingKeyObj.lastBalance == null && rk.lastBalance != null) {
        existingKeyObj.lastBalance = rk.lastBalance;
      }
      continue;
    }
    let keyId = String(rk?.id || '').trim() || generateId();
    if (usedKeyIds.has(keyId)) {
      keyId = generateId();
    }
    usedKeyIds.add(keyId);
    const keyObj = {
      id: keyId,
      label: String(rk?.label ?? '').trim() || (combinedKeys.length === 0 ? '默认 Key' : `Key ${combinedKeys.length + 1}`),
      key: keyStr,
      note: String(rk?.note ?? '').trim(),
      lastBalance: rk?.lastBalance !== undefined ? rk.lastBalance : null,
    };
    seenKeySecrets.set(keyStr, keyObj);
    combinedKeys.push(keyObj);
    newlyMergedKeys += 1;
  }

  return { combinedKeys, newlyMergedKeys };
}

/**
 * 双向同步快照无损合并：处理分组归并、删除墓碑、条目与多 Key 冲突消解以及变更统计
 * @param {object} params
 */
export function mergeRemoteVaultSnapshot({
  localEntries = [],
  localGroups = [],
  remoteEntries = [],
  remoteGroups = [],
  remoteDeletedIds = {},
  nowMs = Date.now(),
}) {
  const incomingEntries = Array.isArray(remoteEntries) ? remoteEntries : [];
  const incomingGroups = Array.isArray(remoteGroups) ? remoteGroups : [];
  const incomingDeleted =
    remoteDeletedIds && typeof remoteDeletedIds === 'object' && !Array.isArray(remoteDeletedIds)
      ? remoteDeletedIds
      : {};

  // 合并远端分组，去重并保留默认分组与现有分组
  const baseGroups = Array.isArray(localGroups) ? localGroups : [...DEFAULT_GROUPS];
  const cleanRemoteGroups = incomingGroups
    .map((g) => String(g || '').trim())
    .filter((g) => g && g !== '全部' && g !== '已置顶');
  const nextGroups = [
    ...new Set([
      ...baseGroups.map((g) => String(g || '').trim()).filter((g) => g && g !== '全部' && g !== '已置顶'),
      ...cleanRemoteGroups,
    ]),
  ];

  const ensureGroup = (group) => {
    const clean = String(group || '').trim();
    if (clean && clean !== '全部' && clean !== '已置顶' && !nextGroups.includes(clean)) {
      nextGroups.push(clean);
    }
  };

  let added = 0;
  let updated = 0;
  let deleted = 0;
  let mergedKeys = 0;

  // 先处理远端删除墓碑：若钳制后的远端删除时间晚于或等于本地条目最后修改时间，则同步删除本地条目
  let nextEntries = Array.isArray(localEntries) ? [...localEntries] : [];
  const deletedKeys = Object.keys(incomingDeleted);
  if (deletedKeys.length > 0) {
    const surviving = [];
    for (const local of nextEntries) {
      const delTsRaw = Object.hasOwn(incomingDeleted, local.id) ? incomingDeleted[local.id] : null;
      if (typeof delTsRaw === 'string' && delTsRaw) {
        const { ms: delTime } = clampRemoteTimestamp(delTsRaw, nowMs);
        const localTime = Date.parse(local.updatedAt || local.createdAt || '') || 0;
        if (delTime > 0 && delTime >= localTime) {
          deleted += 1;
          continue;
        }
      }
      surviving.push(local);
    }
    nextEntries = surviving;
  }

  for (const rawRemote of incomingEntries) {
    if (!rawRemote || typeof rawRemote !== 'object') continue;

    // 规范化远端条目并对 updatedAt / createdAt 进行未来时钟偏移钳制
    const normalizedRemote = normalizeEntry(rawRemote, null, false);
    const clampedUpdated = clampRemoteTimestamp(rawRemote.updatedAt, nowMs);
    if (clampedUpdated.iso) {
      normalizedRemote.updatedAt = clampedUpdated.iso;
    }
    const clampedCreated = clampRemoteTimestamp(rawRemote.createdAt, nowMs);
    if (clampedCreated.iso) {
      normalizedRemote.createdAt = clampedCreated.iso;
    }

    if (!normalizedRemote.name && !normalizedRemote.baseUrl) continue;

    // 仅使用远端真实时间戳参与冲突裁决，绝不使用 normalizeEntry 自动填充的 now 覆盖本地较新条目
    const remoteTime = clampedUpdated.ms || clampedCreated.ms || 0;

    // 若远端同时携带了针对该条目的更新/等时删除墓碑，则跳过避免已删条目复活
    if (normalizedRemote.id && Object.hasOwn(incomingDeleted, normalizedRemote.id)) {
      const delTsRaw = incomingDeleted[normalizedRemote.id];
      if (typeof delTsRaw === 'string' && delTsRaw) {
        const { ms: delTime } = clampRemoteTimestamp(delTsRaw, nowMs);
        if (delTime > 0 && delTime >= remoteTime) {
          continue;
        }
      }
    }

    // 优先按精确 id 匹配，其次按规范化后的 baseUrl 匹配
    let matchIdx = -1;
    if (normalizedRemote.id) {
      matchIdx = nextEntries.findIndex((item) => item.id === normalizedRemote.id);
    }
    if (matchIdx === -1) {
      const remoteSiteKey = siteMergeKey(normalizedRemote.baseUrl);
      if (remoteSiteKey) {
        matchIdx = nextEntries.findIndex((item) => siteMergeKey(item.baseUrl) === remoteSiteKey);
      }
    }

    if (matchIdx === -1) {
      ensureGroup(normalizedRemote.group);
      nextEntries.unshift(normalizedRemote);
      added += 1;
      continue;
    }

    const local = nextEntries[matchIdx];
    const localTime = Date.parse(local.updatedAt || local.createdAt || '') || 0;
    const remoteIsNewer = remoteTime > localTime;

    const { combinedKeys, newlyMergedKeys } = reconcileEntryKeys(local, normalizedRemote);
    mergedKeys += newlyMergedKeys;

    // 标量字段合并：优先 updatedAt 更新的一侧，但绝不以空值覆盖非空值
    const pickScalar = (localVal, remoteVal) => {
      const l = String(localVal ?? '').trim();
      const r = String(remoteVal ?? '').trim();
      if (!l) return r;
      if (!r) return l;
      return remoteIsNewer ? r : l;
    };

    const mergedTags = [
      ...new Set(
        [
          ...(Array.isArray(local.tags) ? local.tags : []),
          ...(Array.isArray(normalizedRemote.tags) ? normalizedRemote.tags : []),
        ]
          .map((t) => String(t || '').trim())
          .filter(Boolean),
      ),
    ];

    const localModels = Array.isArray(local.models)
      ? local.models.map((m) => String(m || '').trim()).filter(Boolean)
      : [];
    const remoteModels = Array.isArray(normalizedRemote.models)
      ? normalizedRemote.models.map((m) => String(m || '').trim()).filter(Boolean)
      : [];
    const mergedModels =
      localModels.length === 0
        ? remoteModels
        : remoteModels.length === 0
          ? localModels
          : remoteIsNewer
            ? remoteModels
            : localModels;

    const localBalanceCfg = normalizeBalanceConfig(local.balanceConfig);
    const remoteBalanceCfg = normalizeBalanceConfig(normalizedRemote.balanceConfig);
    const mergedBalanceCfg = !localBalanceCfg
      ? remoteBalanceCfg
      : !remoteBalanceCfg
        ? localBalanceCfg
        : remoteIsNewer
          ? remoteBalanceCfg
          : localBalanceCfg;

    const mergedPinned = remoteIsNewer ? Boolean(normalizedRemote.pinned) : Boolean(local.pinned);
    const mergedGroup = pickScalar(local.group, normalizedRemote.group) || '默认';
    ensureGroup(mergedGroup);

    const mergedEntry = {
      ...local,
      name: pickScalar(local.name, normalizedRemote.name),
      baseUrl: pickScalar(local.baseUrl, normalizedRemote.baseUrl),
      apiKey: combinedKeys[0]?.key || local.apiKey || normalizedRemote.apiKey || '',
      keys: combinedKeys,
      siteUrl: pickScalar(local.siteUrl, normalizedRemote.siteUrl),
      providerType: pickScalar(local.providerType, normalizedRemote.providerType) || 'new-api',
      group: mergedGroup,
      tags: mergedTags,
      priceNote: pickScalar(local.priceNote, normalizedRemote.priceNote),
      expiresAt: pickScalar(local.expiresAt, normalizedRemote.expiresAt),
      notes: pickScalar(local.notes, normalizedRemote.notes),
      balanceConfig: mergedBalanceCfg,
      models: mergedModels,
      pinned: mergedPinned,
      lastTest:
        local.lastTest && normalizedRemote.lastTest
          ? remoteIsNewer
            ? normalizedRemote.lastTest
            : local.lastTest
          : (local.lastTest ?? normalizedRemote.lastTest ?? null),
      lastPing:
        local.lastPing && normalizedRemote.lastPing
          ? remoteIsNewer
            ? normalizedRemote.lastPing
            : local.lastPing
          : (local.lastPing ?? normalizedRemote.lastPing ?? null),
      lastBalance:
        local.lastBalance && normalizedRemote.lastBalance
          ? remoteIsNewer
            ? normalizedRemote.lastBalance
            : local.lastBalance
          : (local.lastBalance ?? normalizedRemote.lastBalance ?? null),
      createdAt: local.createdAt || normalizedRemote.createdAt || new Date().toISOString(),
      updatedAt:
        newlyMergedKeys > 0
          ? new Date(Math.max(localTime, remoteTime, nowMs)).toISOString()
          : remoteIsNewer
            ? normalizedRemote.updatedAt
            : local.updatedAt || new Date(nowMs).toISOString(),
    };

    if (newlyMergedKeys > 0 || JSON.stringify(mergedEntry) !== JSON.stringify(local)) {
      nextEntries[matchIdx] = mergedEntry;
      updated += 1;
    }
  }

  return {
    entries: nextEntries,
    groups: nextGroups,
    added,
    updated,
    deleted,
    mergedKeys,
  };
}
