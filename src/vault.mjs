import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_SCRYPT_PARAMS,
  decryptWithPassword,
  decryptWithPasswordAsync,
  encryptWithKey,
  encryptWithPassword,
  encryptWithPasswordAsync,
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

/**
 * 校验新建或修改的主密码必须为非纯空白字符串且达到最小长度
 * @param {any} password
 * @param {string} [label]
 */
function assertValidNewPassword(password, label = '主密码') {
  if (typeof password !== 'string' || password.trim().length === 0 || password.length < MIN_PASSWORD_LENGTH) {
    throw new Error(`${label}必须为非空白字符串且长度至少为 ${MIN_PASSWORD_LENGTH} 位`);
  }
}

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

  #persistData(nextData) {
    if (!this.key || !this.salt || !nextData) throw new Error('保险库未解锁');
    const envelope = encryptWithKey(nextData, this.key, this.salt, this.kdfParams || DEFAULT_SCRYPT_PARAMS);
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

  #ensureGroupIn(targetData, group) {
    if (!Array.isArray(targetData.groups)) targetData.groups = [...DEFAULT_GROUPS];
    const clean = String(group || '').trim();
    if (clean && clean !== '全部' && clean !== '已置顶' && !targetData.groups.includes(clean)) {
      targetData.groups.push(clean);
    }
  }

  #createInitialData() {
    return {
      schemaVersion: 1,
      entries: [],
      groups: [...DEFAULT_GROUPS],
      createdAt: new Date().toISOString(),
    };
  }

  #normalizeUnlockedData(data, key) {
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
  }

  #commitUnlockedSession(data, activeKey, activeSalt, activeKdfParams) {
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

  /**
   * 首次初始化保险库（同步版）
   * @param {string} password
   */
  setup(password) {
    if (this.isInitialized()) throw new Error('保险库已存在，请直接解锁');
    assertValidNewPassword(password, '主密码');

    const initialData = this.#createInitialData();
    const { envelope, key, salt, kdfParams } = encryptWithPassword(initialData, password);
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
   * 首次初始化保险库（异步非阻塞 scrypt）
   * @param {string} password
   * @returns {Promise<string>}
   */
  async setupAsync(password) {
    if (this.isInitialized()) throw new Error('保险库已存在，请直接解锁');
    assertValidNewPassword(password, '主密码');

    const initialData = this.#createInitialData();
    const { envelope, key, salt, kdfParams } = await encryptWithPasswordAsync(initialData, password);
    try {
      this.#writeEnvelope(envelope);
    } catch (err) {
      key.fill(0);
      throw err;
    }

    this.key = key;
    this.salt = salt;
    this.kdfParams = kdfParams;
    this.data = initialData;
    this.sessionToken = generateToken();
    this.touch();
    return this.sessionToken;
  }

  /**
   * 使用主密码解锁保险库（同步版，连续失败 3 次后指数退避，最长 5 分钟）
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
    this.#normalizeUnlockedData(data, key);

    let activeKey = key;
    let activeSalt = salt;
    let activeKdfParams = kdfParams;

    // 检测到旧版较低成本的 scrypt 参数时，解锁成功后自动无感升级并原子回写（写入失败时降级保留原密钥继续解锁）
    if (kdfParams.N < DEFAULT_SCRYPT_PARAMS.N) {
      const upgraded = encryptWithPassword(data, String(password || ''), DEFAULT_SCRYPT_PARAMS);
      try {
        this.#writeEnvelope(upgraded.envelope);
        key.fill(0);
        activeKey = upgraded.key;
        activeSalt = upgraded.salt;
        activeKdfParams = upgraded.kdfParams;
      } catch (err) {
        upgraded.key.fill(0);
        console.warn(`[Vault] KDF 自动升级写入失败，将继续使用原密钥完成解锁：${err?.message || err}`);
      }
    }

    return this.#commitUnlockedSession(data, activeKey, activeSalt, activeKdfParams);
  }

  /**
   * 使用主密码异步解锁保险库（非阻塞 scrypt，连续失败 3 次后指数退避，最长 5 分钟）
   * @param {string} password
   * @returns {Promise<string>}
   */
  async unlockAsync(password) {
    if (!this.isInitialized()) throw new Error('保险库尚未初始化');
    this.#assertNotLockedOut();

    const envelope = readEnvelopeFile(this.vaultPath);
    let result;
    try {
      result = await decryptWithPasswordAsync(envelope, String(password || ''));
    } catch (err) {
      this.#recordFailedPasswordAttempt();
      throw httpError(err.message, 401);
    }
    const { data, key, salt, kdfParams } = result;
    this.#normalizeUnlockedData(data, key);

    let activeKey = key;
    let activeSalt = salt;
    let activeKdfParams = kdfParams;

    // 检测到旧版较低成本的 scrypt 参数时，解锁成功后自动无感升级并原子回写（写入失败时降级保留原密钥继续解锁）
    if (kdfParams.N < DEFAULT_SCRYPT_PARAMS.N) {
      const upgraded = await encryptWithPasswordAsync(data, String(password || ''), DEFAULT_SCRYPT_PARAMS);
      try {
        this.#writeEnvelope(upgraded.envelope);
        key.fill(0);
        activeKey = upgraded.key;
        activeSalt = upgraded.salt;
        activeKdfParams = upgraded.kdfParams;
      } catch (err) {
        upgraded.key.fill(0);
        console.warn(`[Vault] KDF 自动升级写入失败，将继续使用原密钥完成解锁：${err?.message || err}`);
      }
    }

    return this.#commitUnlockedSession(data, activeKey, activeSalt, activeKdfParams);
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
   * 在已解锁状态下二次校验当前主密码（同步版，共享指数退避限速）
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

  /**
   * 在已解锁状态下异步二次校验当前主密码（非阻塞 scrypt，共享指数退避限速）
   * @param {string} password
   * @returns {Promise<void>}
   */
  async verifyMasterPasswordAsync(password) {
    this.#assertUnlocked(401);
    this.#assertNotLockedOut();
    if (!password) throw httpError('请输入当前主密码', 400);

    const currentEnvelope = readEnvelopeFile(this.vaultPath);
    try {
      const { key } = await decryptWithPasswordAsync(currentEnvelope, String(password));
      key.fill(0);
      this.failedAttempts = 0;
      this.lockoutUntil = 0;
    } catch {
      this.#recordFailedPasswordAttempt();
      throw httpError('当前主密码错误', 403);
    }
  }

  /** 修改主密码并重新加密存储，同时立即轮换会话 Token（同步版） */
  changePassword(currentPassword, newPassword) {
    this.#assertUnlocked(401);
    assertValidNewPassword(newPassword, '新密码');
    this.verifyMasterPassword(typeof currentPassword === 'string' ? currentPassword : '');

    const { envelope, key, salt, kdfParams } = encryptWithPassword(this.data, newPassword);
    this.#writeEnvelope(envelope);

    if (this.key) this.key.fill(0);
    this.key = key;
    this.salt = salt;
    this.kdfParams = kdfParams;
    this.sessionToken = generateToken();
    this.touch();
    return this.sessionToken;
  }

  /** 异步修改主密码并重新加密存储，同时立即轮换会话 Token（非阻塞 scrypt） */
  async changePasswordAsync(currentPassword, newPassword) {
    this.#assertUnlocked(401);
    assertValidNewPassword(newPassword, '新密码');
    await this.verifyMasterPasswordAsync(typeof currentPassword === 'string' ? currentPassword : '');

    const { envelope, key, salt, kdfParams } = await encryptWithPasswordAsync(this.data, newPassword);
    try {
      this.#writeEnvelope(envelope);
    } catch (err) {
      key.fill(0);
      throw err;
    }

    if (this.key) this.key.fill(0);
    this.key = key;
    this.salt = salt;
    this.kdfParams = kdfParams;
    this.sessionToken = generateToken();
    this.touch();
    return this.sessionToken;
  }

  /** 获取所有条目（返回深拷贝，避免外部误改内部状态） */
  listEntries() {
    this.#assertUnlocked();
    return this.data.entries.map((item) => deepClone(item));
  }

  /** 按 ID 获取单条记录（返回深拷贝） */
  getEntry(id) {
    this.#assertUnlocked();
    const found = this.data.entries.find((item) => item.id === id);
    return found ? deepClone(found) : null;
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
    const nextData = deepClone(this.data);
    if (!Array.isArray(nextData.groups)) nextData.groups = [...DEFAULT_GROUPS];
    if (!nextData.groups.includes(clean)) {
      nextData.groups.push(clean);
      this.#persistData(nextData);
      this.data = nextData;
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
    const nextData = deepClone(this.data);
    if (!Array.isArray(nextData.groups)) nextData.groups = [...DEFAULT_GROUPS];
    const idx = nextData.groups.indexOf(oldClean);
    if (idx === -1) throw new Error('原分组不存在');
    if (oldClean === newClean) return { groups: this.listGroups(), entries: this.listEntries() };
    if (nextData.groups.includes(newClean)) throw new Error('目标分组名已存在');

    nextData.groups[idx] = newClean;
    for (const entry of nextData.entries) {
      if (entry.group === oldClean) entry.group = newClean;
    }
    this.#persistData(nextData);
    this.data = nextData;
    return { groups: this.listGroups(), entries: this.listEntries() };
  }

  /** 删除分组，并将该分组下条目安全移至「默认」（不刷新 updatedAt） */
  deleteGroup(name) {
    this.#assertUnlocked();
    const clean = String(name ?? '').trim();
    if (!clean) throw new Error('分组名称不能为空');
    const nextData = deepClone(this.data);
    if (!Array.isArray(nextData.groups)) nextData.groups = [...DEFAULT_GROUPS];
    nextData.groups = nextData.groups.filter((g) => g !== clean);
    for (const entry of nextData.entries) {
      if (entry.group === clean) entry.group = '默认';
    }
    this.#persistData(nextData);
    this.data = nextData;
    return { groups: this.listGroups(), entries: this.listEntries() };
  }

  /** 新增条目 */
  createEntry(input) {
    this.#assertUnlocked();
    const entry = normalizeEntry(input);
    if (!entry.name) throw new Error('请填写中转站名称');
    if (!entry.baseUrl) throw new Error('请填写 Base URL');
    if (!entry.keys.length || !entry.apiKey) throw new Error('请填写 API Key');

    const nextData = deepClone(this.data);
    this.#ensureGroupIn(nextData, entry.group);
    nextData.entries.unshift(entry);
    this.#persistData(nextData);
    this.data = nextData;
    return deepClone(entry);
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
    const nextData = deepClone(this.data);
    this.#ensureGroupIn(nextData, updated.group);
    nextData.entries[idx] = updated;
    this.#persistData(nextData);
    this.data = nextData;
    return deepClone(updated);
  }

  /** 删除条目 */
  deleteEntry(id) {
    this.#assertUnlocked();
    const idx = this.data.entries.findIndex((item) => item.id === id);
    if (idx === -1) throw new Error('未找到对应记录');
    const nextData = deepClone(this.data);
    const [removed] = nextData.entries.splice(idx, 1);
    this.#persistData(nextData);
    this.data = nextData;
    return deepClone(removed);
  }

  /** 为指定中转站快捷追加新 Key */
  addKeyToEntry(entryId, keyInput) {
    this.#assertUnlocked();
    const idx = this.data.entries.findIndex((item) => item.id === entryId);
    if (idx === -1) throw httpError('未找到对应记录', 404);
    const cleanKey = String(keyInput?.key ?? '').trim();
    if (!cleanKey) throw new Error('API Key 不能为空');

    const nextData = deepClone(this.data);
    const entry = nextData.entries[idx];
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
    this.#persistData(nextData);
    this.data = nextData;
    return deepClone(entry);
  }

  /** 预览按相同 Base URL 合并的计划 */
  previewMergeBySite() {
    this.#assertUnlocked();
    return previewSiteMerge(this.data.entries);
  }

  /** 按相同 Base URL 无损合并同站记录 */
  mergeBySite() {
    this.#assertUnlocked();
    const nextData = deepClone(this.data);
    const merged = mergeEntriesBySite(nextData.entries);
    if (merged.mergedGroups > 0) {
      nextData.entries = merged.entries;
      this.#persistData(nextData);
      this.data = nextData;
    }
    return {
      mergedGroups: merged.mergedGroups,
      removedCount: merged.removedCount,
      entries: this.listEntries(),
      groups: this.listGroups(),
    };
  }

  /** 无损合并来自远端设备（如局域网同步移动端）的快照数据 */
  mergeRemoteSnapshot(remoteEntries = [], remoteGroups = [], remoteDeletedIds = {}, meta = {}) {
    this.#assertUnlocked(401);
    const prevEntries = deepClone(Array.isArray(this.data.entries) ? this.data.entries : []);
    const prevGroups = deepClone(Array.isArray(this.data.groups) ? this.data.groups : [...DEFAULT_GROUPS]);

    const nextData = deepClone(this.data);
    const result = mergeRemoteVaultSnapshot({
      localEntries: nextData.entries,
      localGroups: nextData.groups,
      remoteEntries,
      remoteGroups,
      remoteDeletedIds,
    });

    nextData.entries = result.entries;
    nextData.groups = result.groups;
    this.#persistData(nextData);
    this.data = nextData;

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
      snapshot: { entries: this.listEntries(), groups: this.listGroups() },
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
      persistData: (nextData) => {
        this.#persistData(nextData);
        this.data = nextData;
      },
      listGroups: () => this.listGroups(),
    });
  }

  /** 导出备份（encrypted 返回当前磁盘密文；plain 必须校验当前主密码后才返回明文 JSON，同步版） */
  exportBackup(mode = 'encrypted', password = '') {
    this.#assertUnlocked(401);
    if (mode === 'plain') {
      if (!password) throw httpError('导出明文备份必须验证当前主密码', 400);
      this.verifyMasterPassword(password);
      return buildPlainBackupPayload({ groups: this.listGroups(), entries: this.listEntries() });
    }
    return readEnvelopeFile(this.vaultPath);
  }

  /** 异步导出备份（plain 模式使用非阻塞 scrypt 校验主密码） */
  async exportBackupAsync(mode = 'encrypted', password = '') {
    this.#assertUnlocked(401);
    if (mode === 'plain') {
      if (!password) throw httpError('导出明文备份必须验证当前主密码', 400);
      await this.verifyMasterPasswordAsync(password);
      return buildPlainBackupPayload({ groups: this.listGroups(), entries: this.listEntries() });
    }
    return readEnvelopeFile(this.vaultPath);
  }

  /** 导入备份（支持加密备份和明文备份，支持 merge 或 replace，默认落盘后记录导入前快照） */
  importBackup(payload, options = {}) {
    this.#assertUnlocked();
    const prevEntries = deepClone(Array.isArray(this.data.entries) ? this.data.entries : []);
    const prevGroups = deepClone(Array.isArray(this.data.groups) ? this.data.groups : [...DEFAULT_GROUPS]);

    const nextData = deepClone(this.data);
    const { entries, groups, summary } = applyBackupImport({
      currentEntries: nextData.entries,
      currentGroups: nextData.groups,
      payload,
      options,
    });
    nextData.entries = entries;
    nextData.groups = groups;
    this.#persistData(nextData);
    this.data = nextData;

    const hasChanged = summary.mode === 'replace'
      ? (prevEntries.length > 0 || entries.length > 0)
      : summary.imported > 0;
    let snapshotId = null;
    if (options.recordSnapshot !== false && hasChanged) {
      const added = summary.mode === 'replace' ? entries.length : summary.imported;
      const deleted = summary.mode === 'replace' ? prevEntries.length : 0;
      snapshotId = pushSyncSnapshot(this.syncHistory, {
        source: options.source || '备份导入',
        summary: { added, updated: 0, deleted },
        entries: prevEntries,
        groups: prevGroups,
      });
    }
    return { ...summary, snapshotId };
  }
}
