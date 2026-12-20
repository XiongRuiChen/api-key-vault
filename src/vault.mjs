import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_SCRYPT_PARAMS,
  decryptWithPassword,
  encryptWithKey,
  encryptWithPassword,
  generateId,
  generateToken,
} from './crypto.mjs';
import {
  DEFAULT_GROUPS,
  applyBackupImport,
  buildPlainBackupPayload,
  deepClone,
  formatSyncHistoryMetadata,
  httpError,
  normalizeBalanceConfig,
  normalizeEntry,
  pushSyncSnapshot,
  readEnvelopeFile,
  rollbackToSnapshot,
  writeEnvelopeAtomic,
} from './vault/backup-store.mjs';
import {
  mergeEntriesBySite,
  mergeRemoteVaultSnapshot,
  previewSiteMerge,
} from './vault/sync-merge.mjs';

export { normalizeBalanceConfig };

// 主密码最小长度（仅约束新建与修改，解锁旧保险库不受影响）
export const MIN_PASSWORD_LENGTH = 8;

// 用户可编辑的内容字段，只有这些字段变化时才刷新 updatedAt
const CONTENT_FIELDS = [
  'name', 'baseUrl', 'apiKey', 'keys', 'siteUrl', 'providerType',
  'group', 'tags', 'priceNote', 'expiresAt', 'notes', 'balanceConfig',
];

export class VaultManager {
  /**
   * @param {string} dataDir 数据目录路径
   */
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.vaultPath = path.join(dataDir, 'vault.enc.json');
    this.key = null;
    this.salt = null;
    this.kdfParams = null;
    this.sessionToken = null;
    this.data = null;
    // 闲置自动上锁时长（分钟），可通过 VAULT_IDLE_MINUTES 覆盖，0 表示关闭
    const idleMinutes = Number(process.env.VAULT_IDLE_MINUTES);
    this.idleMinutes = Number.isFinite(idleMinutes) && idleMinutes >= 0 ? idleMinutes : 15;
    this.lastActivity = 0;
    // 解锁失败限速状态
    this.failedAttempts = 0;
    this.lockoutUntil = 0;
    // 内存态同步前快照历史（最多保留 5 条，上锁时清空）
    this.syncHistory = [];
  }

  /**
   * 记录一次有效操作，重置闲置计时
   */
  touch() {
    this.lastActivity = Date.now();
  }

  /**
   * 若超过闲置时长则自动上锁，返回是否发生了上锁
   */
  checkIdle() {
    if (!this.isUnlocked() || this.idleMinutes <= 0) return false;
    if (Date.now() - this.lastActivity > this.idleMinutes * 60 * 1000) {
      this.lock();
      return true;
    }
    return false;
  }

  /** 检查保险库文件是否已初始化 */
  isInitialized() {
    return fs.existsSync(this.vaultPath);
  }

  /** 检查当前是否已解锁 */
  isUnlocked() {
    return Boolean(this.key && this.data && this.sessionToken);
  }

  /**
   * 校验请求携带的会话 Token
   * @param {string|undefined} token
   */
  verifyToken(token) {
    this.checkIdle();
    if (!this.isUnlocked() || typeof token !== 'string' || typeof this.sessionToken !== 'string') {
      return false;
    }
    const a = Buffer.from(token, 'utf8');
    const b = Buffer.from(this.sessionToken, 'utf8');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  }

  #assertUnlocked(statusCode = null) {
    if (!this.isUnlocked()) {
      throw statusCode ? httpError('保险库未解锁', statusCode) : new Error('保险库未解锁');
    }
  }

  #writeEnvelope(envelope) {
    writeEnvelopeAtomic(this.dataDir, this.vaultPath, envelope);
  }

  #persist() {
    if (!this.key || !this.salt || !this.data) throw new Error('保险库未解锁');
    const envelope = encryptWithKey(this.data, this.key, this.salt, this.kdfParams || DEFAULT_SCRYPT_PARAMS);
    this.#writeEnvelope(envelope);
  }

  #assertNotLockedOut() {
    const now = Date.now();
    if (now < this.lockoutUntil) {
      const waitSec = Math.ceil((this.lockoutUntil - now) / 1000);
      throw httpError(`密码错误次数过多，请 ${waitSec} 秒后再试`, 429, { retryAfter: waitSec });
    }
  }

  #recordFailedPasswordAttempt() {
    this.failedAttempts += 1;
    if (this.failedAttempts >= 3) {
      const delayMs = Math.min(5 * 60 * 1000, 2000 * 2 ** (this.failedAttempts - 3));
      this.lockoutUntil = Date.now() + delayMs;
    }
  }

  #ensureGroupRegistered(group) {
    if (!Array.isArray(this.data.groups)) this.data.groups = [...DEFAULT_GROUPS];
    const clean = String(group || '').trim();
    if (clean && clean !== '全部' && clean !== '已置顶' && !this.data.groups.includes(clean)) {
      this.data.groups.push(clean);
    }
  }

  /**
   * 首次初始化保险库
   * @param {string} password
   */
  setup(password) {
    if (this.isInitialized()) throw new Error('保险库已存在，请直接解锁');
    if (!password || String(password).length < MIN_PASSWORD_LENGTH) {
      throw new Error(`主密码长度至少为 ${MIN_PASSWORD_LENGTH} 位`);
    }

    const initialData = {
      schemaVersion: 1,
      entries: [],
      groups: [...DEFAULT_GROUPS],
      createdAt: new Date().toISOString(),
    };

    const { envelope, key, salt, kdfParams } = encryptWithPassword(initialData, String(password));
    this.#writeEnvelope(envelope);

    this.key = key;
    this.salt = salt;
    this.kdfParams = kdfParams;
    this.data = initialData;
    this.sessionToken = generateToken();
    this.touch();
    return this.sessionToken;
  }

  /**
   * 使用主密码解锁保险库（连续失败 3 次后指数退避，最长 5 分钟）
   * @param {string} password
   */
  unlock(password) {
    if (!this.isInitialized()) throw new Error('保险库尚未初始化');
    this.#assertNotLockedOut();

    const envelope = readEnvelopeFile(this.vaultPath);
    let result;
    try {
      result = decryptWithPassword(envelope, String(password || ''));
    } catch (err) {
      this.#recordFailedPasswordAttempt();
      throw httpError(err.message, 401);
    }
    const { data, key, salt, kdfParams } = result;

    if (!data || !Array.isArray(data.entries)) {
      key.fill(0);
      throw new Error('保险库数据结构异常');
    }

    if (!Array.isArray(data.groups)) {
      const entryGroups = data.entries
        .map((item) => String(item?.group || '').trim())
        .filter((g) => g && g !== '全部' && g !== '已置顶');
      data.groups = [...new Set([...DEFAULT_GROUPS, ...entryGroups])];
    } else {
      data.groups = [
        ...new Set(data.groups.map((g) => String(g || '').trim()).filter((g) => g && g !== '全部' && g !== '已置顶')),
      ];
    }

    data.entries = data.entries.map((item) =>
      Array.isArray(item?.keys) ? item : normalizeEntry({}, item, false),
    );

    let activeKey = key;
    let activeSalt = salt;
    let activeKdfParams = kdfParams;

    // 检测到旧版较低成本的 scrypt 参数时，解锁成功后自动无感升级并原子回写
    if (kdfParams.N < DEFAULT_SCRYPT_PARAMS.N) {
      const upgraded = encryptWithPassword(data, String(password || ''), DEFAULT_SCRYPT_PARAMS);
      try {
        this.#writeEnvelope(upgraded.envelope);
      } catch (err) {
        upgraded.key.fill(0);
        key.fill(0);
        throw err;
      }
      key.fill(0);
      activeKey = upgraded.key;
      activeSalt = upgraded.salt;
      activeKdfParams = upgraded.kdfParams;
    }

    if (this.key && this.key !== activeKey) this.key.fill(0);
    this.failedAttempts = 0;
    this.lockoutUntil = 0;
    this.key = activeKey;
    this.salt = activeSalt;
    this.kdfParams = activeKdfParams;
    this.data = data;
    this.sessionToken = generateToken();
    this.touch();
    return this.sessionToken;
  }

  /** 上锁并清除内存中的密钥和明文数据 */
  lock() {
    if (this.key) this.key.fill(0);
    this.key = null;
    this.salt = null;
    this.kdfParams = null;
    this.data = null;
    this.sessionToken = null;
    this.syncHistory = [];
  }

  /**
   * 在已解锁状态下二次校验当前主密码（用于改密、导出明文备份、同步写入与回滚，共享指数退避限速）
   * @param {string} password
   */
  verifyMasterPassword(password) {
    this.#assertUnlocked(401);
    this.#assertNotLockedOut();
    if (!password) throw httpError('请输入当前主密码', 400);

    const currentEnvelope = readEnvelopeFile(this.vaultPath);
    try {
      const { key } = decryptWithPassword(currentEnvelope, String(password));
      key.fill(0);
      this.failedAttempts = 0;
      this.lockoutUntil = 0;
    } catch {
      this.#recordFailedPasswordAttempt();
      throw httpError('当前主密码错误', 403);
    }
  }

  /** 修改主密码并重新加密存储 */
  changePassword(currentPassword, newPassword) {
    this.#assertUnlocked(401);
    if (!newPassword || String(newPassword).length < MIN_PASSWORD_LENGTH) {
      throw new Error(`新密码长度至少为 ${MIN_PASSWORD_LENGTH} 位`);
    }
    this.verifyMasterPassword(String(currentPassword || ''));

    const { envelope, key, salt, kdfParams } = encryptWithPassword(this.data, String(newPassword));
    this.#writeEnvelope(envelope);

    if (this.key) this.key.fill(0);
    this.key = key;
    this.salt = salt;
    this.kdfParams = kdfParams;
  }

  /** 获取所有条目 */
  listEntries() {
    this.#assertUnlocked();
    return this.data.entries;
  }

  /** 按 ID 获取单条记录 */
  getEntry(id) {
    this.#assertUnlocked();
    return this.data.entries.find((item) => item.id === id) || null;
  }

  /** 获取所有自定义分组（去重） */
  listGroups() {
    this.#assertUnlocked();
    const raw = Array.isArray(this.data.groups) ? this.data.groups : DEFAULT_GROUPS;
    return [...new Set(raw.map((g) => String(g || '').trim()).filter((g) => g && g !== '全部' && g !== '已置顶'))];
  }

  /** 新增分组 */
  addGroup(name) {
    this.#assertUnlocked();
    const clean = String(name ?? '').trim();
    if (!clean) throw new Error('分组名称不能为空');
    if (clean === '全部' || clean === '已置顶') throw new Error(`不能使用保留分组名「${clean}」`);
    if (!Array.isArray(this.data.groups)) this.data.groups = [...DEFAULT_GROUPS];
    if (!this.data.groups.includes(clean)) {
      this.data.groups.push(clean);
      this.#persist();
    }
    return this.listGroups();
  }

  /** 重命名分组，并同步更新所有关联条目（不刷新 updatedAt） */
  renameGroup(oldName, newName) {
    this.#assertUnlocked();
    const oldClean = String(oldName ?? '').trim();
    const newClean = String(newName ?? '').trim();
    if (!oldClean || !newClean) throw new Error('分组名称不能为空');
    if (newClean === '全部' || newClean === '已置顶') throw new Error(`不能使用保留分组名「${newClean}」`);
    if (!Array.isArray(this.data.groups)) this.data.groups = [...DEFAULT_GROUPS];
    const idx = this.data.groups.indexOf(oldClean);
    if (idx === -1) throw new Error('原分组不存在');
    if (oldClean === newClean) return { groups: this.listGroups(), entries: this.listEntries() };
    if (this.data.groups.includes(newClean)) throw new Error('目标分组名已存在');

    this.data.groups[idx] = newClean;
    for (const entry of this.data.entries) {
      if (entry.group === oldClean) entry.group = newClean;
    }
    this.#persist();
    return { groups: this.listGroups(), entries: this.listEntries() };
  }

  /** 删除分组，并将该分组下条目安全移至「默认」（不刷新 updatedAt） */
  deleteGroup(name) {
    this.#assertUnlocked();
    const clean = String(name ?? '').trim();
    if (!clean) throw new Error('分组名称不能为空');
    if (!Array.isArray(this.data.groups)) this.data.groups = [...DEFAULT_GROUPS];
    this.data.groups = this.data.groups.filter((g) => g !== clean);
    for (const entry of this.data.entries) {
      if (entry.group === clean) entry.group = '默认';
    }
    this.#persist();
    return { groups: this.listGroups(), entries: this.listEntries() };
  }

  /** 新增条目 */
  createEntry(input) {
    this.#assertUnlocked();
    const entry = normalizeEntry(input);
    if (!entry.name) throw new Error('请填写中转站名称');
    if (!entry.baseUrl) throw new Error('请填写 Base URL');
    if (!entry.keys.length || !entry.apiKey) throw new Error('请填写 API Key');

    this.#ensureGroupRegistered(entry.group);
    this.data.entries.unshift(entry);
    this.#persist();
    return entry;
  }

  /** 更新条目 */
  updateEntry(id, patch, options = {}) {
    this.#assertUnlocked();
    const idx = this.data.entries.findIndex((item) => item.id === id);
    if (idx === -1) throw new Error('未找到对应记录');
    // 仅当用户编辑了内容字段时才刷新 updatedAt，测速/查余额/置顶不影响排序
    const touch = options.touch !== undefined
      ? Boolean(options.touch)
      : CONTENT_FIELDS.some((field) => patch[field] !== undefined);
    const updated = normalizeEntry(patch, this.data.entries[idx], touch);
    if (!updated.name || !updated.baseUrl || !updated.keys.length || !updated.apiKey) {
      throw new Error('名称、Base URL 和 API Key 不能为空');
    }
    this.#ensureGroupRegistered(updated.group);
    this.data.entries[idx] = updated;
    this.#persist();
    return updated;
  }

  /** 删除条目 */
  deleteEntry(id) {
    this.#assertUnlocked();
    const idx = this.data.entries.findIndex((item) => item.id === id);
    if (idx === -1) throw new Error('未找到对应记录');
    const [removed] = this.data.entries.splice(idx, 1);
    this.#persist();
    return removed;
  }

  /** 为指定中转站快捷追加新 Key */
  addKeyToEntry(entryId, keyInput) {
    this.#assertUnlocked();
    const idx = this.data.entries.findIndex((item) => item.id === entryId);
    if (idx === -1) throw httpError('未找到对应记录', 404);
    const cleanKey = String(keyInput?.key ?? '').trim();
    if (!cleanKey) throw new Error('API Key 不能为空');

    const entry = this.data.entries[idx];
    const currentKeys = Array.isArray(entry.keys)
      ? [...entry.keys]
      : entry.apiKey
        ? [{ id: generateId(), label: '默认 Key', key: String(entry.apiKey).trim(), note: '', lastBalance: entry.lastBalance ?? null }]
        : [];

    entry.keys = [
      ...currentKeys,
      {
        id: generateId(),
        label: String(keyInput?.label || '').trim() || `Key ${currentKeys.length + 1}`,
        key: cleanKey,
        note: String(keyInput?.note || '').trim(),
        lastBalance: null,
      },
    ];
    entry.apiKey = entry.keys[0].key;
    entry.updatedAt = new Date().toISOString();
    this.#persist();
    return entry;
  }

  /** 预览按相同 Base URL 合并的计划 */
  previewMergeBySite() {
    this.#assertUnlocked();
    return previewSiteMerge(this.data.entries);
  }

  /** 按相同 Base URL 无损合并同站记录 */
  mergeBySite() {
    this.#assertUnlocked();
    const merged = mergeEntriesBySite(this.data.entries);
    if (merged.mergedGroups > 0) {
      this.data.entries = merged.entries;
      this.#persist();
    }
    return {
      mergedGroups: merged.mergedGroups,
      removedCount: merged.removedCount,
      entries: this.data.entries,
      groups: this.listGroups(),
    };
  }

  /** 无损合并来自远端设备（如局域网同步移动端）的快照数据 */
  mergeRemoteSnapshot(remoteEntries = [], remoteGroups = [], remoteDeletedIds = {}, meta = {}) {
    this.#assertUnlocked(401);
    const prevEntries = deepClone(Array.isArray(this.data.entries) ? this.data.entries : []);
    const prevGroups = deepClone(Array.isArray(this.data.groups) ? this.data.groups : [...DEFAULT_GROUPS]);

    const result = mergeRemoteVaultSnapshot({
      localEntries: this.data.entries,
      localGroups: this.data.groups,
      remoteEntries,
      remoteGroups,
      remoteDeletedIds,
    });

    this.data.entries = result.entries;
    this.data.groups = result.groups;
    this.#persist();

    let snapshotId = null;
    if (result.added + result.updated + result.deleted > 0) {
      snapshotId = pushSyncSnapshot(this.syncHistory, {
        source: meta?.source,
        summary: { added: result.added, updated: result.updated, deleted: result.deleted },
        entries: prevEntries,
        groups: prevGroups,
      });
    }

    return {
      added: result.added,
      updated: result.updated,
      deleted: result.deleted,
      mergedKeys: result.mergedKeys,
      totalEntries: this.data.entries.length,
      snapshotId,
      snapshot: { entries: this.data.entries, groups: this.listGroups() },
    };
  }

  /** 列出当前内存中的同步前快照元数据（不含明文 API Key） */
  listSyncHistory() {
    this.#assertUnlocked(401);
    return formatSyncHistoryMetadata(this.syncHistory);
  }

  /** 一键回滚至指定同步前快照并原子持久化到磁盘 */
  rollbackSyncSnapshot(snapshotId) {
    this.#assertUnlocked(401);
    return rollbackToSnapshot(this.syncHistory, snapshotId, {
      data: this.data,
      persist: () => this.#persist(),
      listGroups: () => this.listGroups(),
    });
  }

  /** 导出备份（encrypted 返回当前磁盘密文；plain 必须校验当前主密码后才返回明文 JSON） */
  exportBackup(mode = 'encrypted', password = '') {
    this.#assertUnlocked(401);
    if (mode === 'plain') {
      if (!password) throw httpError('导出明文备份必须验证当前主密码', 400);
      this.verifyMasterPassword(password);
      return buildPlainBackupPayload({ groups: this.listGroups(), entries: this.data.entries });
    }
    return readEnvelopeFile(this.vaultPath);
  }

  /** 导入备份（支持加密备份和明文备份，支持 merge 或 replace） */
  importBackup(payload, options = {}) {
    this.#assertUnlocked();
    const { entries, groups, summary } = applyBackupImport({
      currentEntries: this.data.entries,
      currentGroups: this.data.groups,
      payload,
      options,
    });
    this.data.entries = entries;
    this.data.groups = groups;
    this.#persist();
    return summary;
  }
}
