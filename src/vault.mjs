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

// 主密码最小长度（仅约束新建与修改，解锁旧保险库不受影响）
export const MIN_PASSWORD_LENGTH = 8;

// 默认预设分组
const DEFAULT_GROUPS = ['主力', '备用', '公益白嫖', '官转高稳', '测试观察'];

// 内存中保留的最大同步快照数量（上锁时自动清空）
const MAX_SYNC_HISTORY = 5;

/**
 * 深拷贝纯 JSON 数据，用于同步前快照隔离
 * @param {any} value
 */
function deepClone(value) {
  return JSON.parse(JSON.stringify(value));
}

// 用户可编辑的内容字段，只有这些字段变化时才刷新 updatedAt
const CONTENT_FIELDS = [
  'name', 'baseUrl', 'apiKey', 'keys', 'siteUrl', 'providerType',
  'group', 'tags', 'priceNote', 'expiresAt', 'notes', 'balanceConfig',
];

/**
 * 构造带 HTTP 状态码的错误
 * @param {string} message
 * @param {number} statusCode
 */
function httpError(message, statusCode) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}

/**
 * 规范化站点归并键：按协议 + 域名 + 端口 + 去除末尾 /v1 /v1beta /chat/completions /messages 后的路径归一
 * @param {string} baseUrl
 */
function siteMergeKey(baseUrl) {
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
function pickPrimaryEntry(groupEntries) {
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
 * 仅允许 http/https 协议的网址，其他协议（如 javascript:）一律清空
 * @param {string} raw
 */
function sanitizeHttpUrl(raw) {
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
    url,
    method,
    authType,
    queryParam,
    headers,
    remainingPath,
    usedPath,
    totalPath,
    divisor,
    currency,
    scope,
  };
}

/**
 * 规范化单条中转站记录
 * @param {object} input
 * @param {object|null} existing
 * @param {boolean} touch 是否刷新 updatedAt
 */
function normalizeEntry(input, existing = null, touch = true) {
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
        ? [{
            id: generateId(),
            label: '默认 Key',
            key: cleanKey,
            note: '',
            lastBalance: existing?.lastBalance ?? null,
          }]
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
      ? [{
          id: generateId(),
          label: '默认 Key',
          key: cleanExistingKey,
          note: '',
          lastBalance: existing?.lastBalance ?? null,
        }]
      : [];
  } else {
    keys = [];
  }

  const apiKey = keys[0]?.key || '';

  return {
    id: existing?.id || input.id || generateId(),
    name: String(input.name ?? existing?.name ?? '').trim(),
    baseUrl: String(input.baseUrl ?? existing?.baseUrl ?? '').trim().replace(/\/+$/, ''),
    apiKey,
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

  /**
   * 检查保险库文件是否已初始化
   */
  isInitialized() {
    return fs.existsSync(this.vaultPath);
  }

  /**
   * 检查当前是否已解锁
   */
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

  /**
   * 原子写入加密文件到磁盘
   * @param {object} envelope
   */
  #writeEnvelope(envelope) {
    fs.mkdirSync(this.dataDir, { recursive: true });
    const tmpPath = `${this.vaultPath}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(envelope, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, this.vaultPath);
  }

  /**
   * 将当前内存数据加密并持久化
   */
  #persist() {
    if (!this.key || !this.salt || !this.data) {
      throw new Error('保险库未解锁');
    }
    const envelope = encryptWithKey(this.data, this.key, this.salt, this.kdfParams || DEFAULT_SCRYPT_PARAMS);
    this.#writeEnvelope(envelope);
  }

  /**
   * 首次初始化保险库
   * @param {string} password
   */
  setup(password) {
    if (this.isInitialized()) {
      throw new Error('保险库已存在，请直接解锁');
    }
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
    if (!this.isInitialized()) {
      throw new Error('保险库尚未初始化');
    }
    const now = Date.now();
    if (now < this.lockoutUntil) {
      const waitSec = Math.ceil((this.lockoutUntil - now) / 1000);
      throw httpError(`密码错误次数过多，请 ${waitSec} 秒后再试`, 429);
    }

    const raw = fs.readFileSync(this.vaultPath, 'utf8');
    const envelope = JSON.parse(raw);
    let result;
    try {
      result = decryptWithPassword(envelope, String(password || ''));
    } catch (err) {
      this.failedAttempts += 1;
      if (this.failedAttempts >= 3) {
        const delayMs = Math.min(5 * 60 * 1000, 2000 * 2 ** (this.failedAttempts - 3));
        this.lockoutUntil = Date.now() + delayMs;
      }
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
        ...new Set(
          data.groups
            .map((g) => String(g || '').trim())
            .filter((g) => g && g !== '全部' && g !== '已置顶')
        ),
      ];
    }

    data.entries = data.entries.map((item) =>
      Array.isArray(item?.keys) ? item : normalizeEntry({}, item, false)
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

    if (this.key && this.key !== activeKey) {
      this.key.fill(0);
    }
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
   * 上锁并清除内存中的密钥和明文数据
   */
  lock() {
    if (this.key) {
      this.key.fill(0);
    }
    this.key = null;
    this.salt = null;
    this.kdfParams = null;
    this.data = null;
    this.sessionToken = null;
    this.syncHistory = [];
  }

  /**
   * 在已解锁状态下二次校验当前主密码（用于改密、导出明文备份等高敏操作，共享指数退避限速）
   * @param {string} password
   */
  verifyMasterPassword(password) {
    if (!this.isUnlocked()) {
      throw httpError('保险库未解锁', 401);
    }
    const now = Date.now();
    if (now < this.lockoutUntil) {
      const waitSec = Math.ceil((this.lockoutUntil - now) / 1000);
      throw httpError(`密码错误次数过多，请 ${waitSec} 秒后再试`, 429);
    }
    if (!password) {
      throw httpError('请输入当前主密码', 400);
    }

    const raw = fs.readFileSync(this.vaultPath, 'utf8');
    const currentEnvelope = JSON.parse(raw);
    try {
      const { key } = decryptWithPassword(currentEnvelope, String(password));
      key.fill(0);
      this.failedAttempts = 0;
      this.lockoutUntil = 0;
    } catch {
      this.failedAttempts += 1;
      if (this.failedAttempts >= 3) {
        const delayMs = Math.min(5 * 60 * 1000, 2000 * 2 ** (this.failedAttempts - 3));
        this.lockoutUntil = Date.now() + delayMs;
      }
      throw httpError('当前主密码错误', 403);
    }
  }

  /**
   * 修改主密码并重新加密存储
   * @param {string} currentPassword
   * @param {string} newPassword
   */
  changePassword(currentPassword, newPassword) {
    if (!this.isUnlocked()) {
      throw httpError('保险库未解锁', 401);
    }
    if (!newPassword || String(newPassword).length < MIN_PASSWORD_LENGTH) {
      throw new Error(`新密码长度至少为 ${MIN_PASSWORD_LENGTH} 位`);
    }

    this.verifyMasterPassword(String(currentPassword || ''));

    const { envelope, key, salt, kdfParams } = encryptWithPassword(this.data, String(newPassword));
    this.#writeEnvelope(envelope);

    if (this.key) {
      this.key.fill(0);
    }
    this.key = key;
    this.salt = salt;
    this.kdfParams = kdfParams;
  }

  /**
   * 获取所有条目
   */
  listEntries() {
    if (!this.isUnlocked()) {
      throw new Error('保险库未解锁');
    }
    return this.data.entries;
  }

  /**
   * 按 ID 获取单条记录
   * @param {string} id
   */
  getEntry(id) {
    if (!this.isUnlocked()) {
      throw new Error('保险库未解锁');
    }
    return this.data.entries.find((item) => item.id === id) || null;
  }

  /**
   * 确保条目所属分组存在於持久化分组列表中
   * @param {string} group
   */
  #ensureGroupRegistered(group) {
    if (!Array.isArray(this.data.groups)) {
      this.data.groups = [...DEFAULT_GROUPS];
    }
    const clean = String(group || '').trim();
    if (clean && clean !== '全部' && clean !== '已置顶' && !this.data.groups.includes(clean)) {
      this.data.groups.push(clean);
    }
  }

  /**
   * 获取所有自定义分组（去重）
   */
  listGroups() {
    if (!this.isUnlocked()) {
      throw new Error('保险库未解锁');
    }
    const raw = Array.isArray(this.data.groups) ? this.data.groups : DEFAULT_GROUPS;
    return [
      ...new Set(
        raw
          .map((g) => String(g || '').trim())
          .filter((g) => g && g !== '全部' && g !== '已置顶')
      ),
    ];
  }

  /**
   * 新增分组
   * @param {string} name
   */
  addGroup(name) {
    if (!this.isUnlocked()) {
      throw new Error('保险库未解锁');
    }
    const clean = String(name ?? '').trim();
    if (!clean) {
      throw new Error('分组名称不能为空');
    }
    if (clean === '全部' || clean === '已置顶') {
      throw new Error(`不能使用保留分组名「${clean}」`);
    }
    if (!Array.isArray(this.data.groups)) {
      this.data.groups = [...DEFAULT_GROUPS];
    }
    if (!this.data.groups.includes(clean)) {
      this.data.groups.push(clean);
      this.#persist();
    }
    return this.listGroups();
  }

  /**
   * 重命名分组，并同步更新所有关联条目（不刷新 updatedAt）
   * @param {string} oldName
   * @param {string} newName
   */
  renameGroup(oldName, newName) {
    if (!this.isUnlocked()) {
      throw new Error('保险库未解锁');
    }
    const oldClean = String(oldName ?? '').trim();
    const newClean = String(newName ?? '').trim();
    if (!oldClean || !newClean) {
      throw new Error('分组名称不能为空');
    }
    if (newClean === '全部' || newClean === '已置顶') {
      throw new Error(`不能使用保留分组名「${newClean}」`);
    }
    if (!Array.isArray(this.data.groups)) {
      this.data.groups = [...DEFAULT_GROUPS];
    }
    const idx = this.data.groups.indexOf(oldClean);
    if (idx === -1) {
      throw new Error('原分组不存在');
    }
    if (oldClean === newClean) {
      return { groups: this.listGroups(), entries: this.listEntries() };
    }
    if (this.data.groups.includes(newClean)) {
      throw new Error('目标分组名已存在');
    }
    this.data.groups[idx] = newClean;
    for (const entry of this.data.entries) {
      if (entry.group === oldClean) {
        entry.group = newClean;
      }
    }
    this.#persist();
    return { groups: this.listGroups(), entries: this.listEntries() };
  }

  /**
   * 删除分组，并将该分组下条目安全移至「默认」（不刷新 updatedAt）
   * @param {string} name
   */
  deleteGroup(name) {
    if (!this.isUnlocked()) {
      throw new Error('保险库未解锁');
    }
    const clean = String(name ?? '').trim();
    if (!clean) {
      throw new Error('分组名称不能为空');
    }
    if (!Array.isArray(this.data.groups)) {
      this.data.groups = [...DEFAULT_GROUPS];
    }
    this.data.groups = this.data.groups.filter((g) => g !== clean);
    for (const entry of this.data.entries) {
      if (entry.group === clean) {
        entry.group = '默认';
      }
    }
    this.#persist();
    return { groups: this.listGroups(), entries: this.listEntries() };
  }

  /**
   * 新增条目
   * @param {object} input
   */
  createEntry(input) {
    if (!this.isUnlocked()) {
      throw new Error('保险库未解锁');
    }
    const entry = normalizeEntry(input);
    if (!entry.name) {
      throw new Error('请填写中转站名称');
    }
    if (!entry.baseUrl) {
      throw new Error('请填写 Base URL');
    }
    if (!entry.keys.length || !entry.apiKey) {
      throw new Error('请填写 API Key');
    }

    this.#ensureGroupRegistered(entry.group);
    this.data.entries.unshift(entry);
    this.#persist();
    return entry;
  }

  /**
   * 更新条目
   * @param {string} id
   * @param {object} patch
   * @param {{ touch?: boolean }} options
   */
  updateEntry(id, patch, options = {}) {
    if (!this.isUnlocked()) {
      throw new Error('保险库未解锁');
    }
    const idx = this.data.entries.findIndex((item) => item.id === id);
    if (idx === -1) {
      throw new Error('未找到对应记录');
    }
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

  /**
   * 删除条目
   * @param {string} id
   */
  deleteEntry(id) {
    if (!this.isUnlocked()) {
      throw new Error('保险库未解锁');
    }
    const idx = this.data.entries.findIndex((item) => item.id === id);
    if (idx === -1) {
      throw new Error('未找到对应记录');
    }
    const [removed] = this.data.entries.splice(idx, 1);
    this.#persist();
    return removed;
  }

  /**
   * 为指定中转站快捷追加新 Key
   * @param {string} entryId
   * @param {{ label?: string, key: string, note?: string }} keyInput
   */
  addKeyToEntry(entryId, keyInput) {
    if (!this.isUnlocked()) {
      throw new Error('保险库未解锁');
    }
    const idx = this.data.entries.findIndex((item) => item.id === entryId);
    if (idx === -1) {
      throw httpError('未找到对应记录', 404);
    }
    const cleanKey = String(keyInput?.key ?? '').trim();
    if (!cleanKey) {
      throw new Error('API Key 不能为空');
    }

    const entry = this.data.entries[idx];
    const currentKeys = Array.isArray(entry.keys)
      ? [...entry.keys]
      : entry.apiKey
        ? [{
            id: generateId(),
            label: '默认 Key',
            key: String(entry.apiKey).trim(),
            note: '',
            lastBalance: entry.lastBalance ?? null,
          }]
        : [];

    const newKey = {
      id: generateId(),
      label: String(keyInput?.label || '').trim() || ('Key ' + (currentKeys.length + 1)),
      key: cleanKey,
      note: String(keyInput?.note || '').trim(),
      lastBalance: null,
    };

    entry.keys = [...currentKeys, newKey];
    entry.apiKey = entry.keys[0].key;
    entry.updatedAt = new Date().toISOString();
    this.#persist();
    return entry;
  }

  /**
   * 按相同 Base URL 统计可合并分组
   */
  #collectSiteMergeGroups() {
    const bucket = new Map();
    for (const entry of this.data.entries) {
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
   */
  previewMergeBySite() {
    if (!this.isUnlocked()) {
      throw new Error('保险库未解锁');
    }
    const mergeGroups = this.#collectSiteMergeGroups();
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
   * 按相同 Base URL 无损合并同站记录
   */
  mergeBySite() {
    if (!this.isUnlocked()) {
      throw new Error('保险库未解锁');
    }
    const mergeGroups = this.#collectSiteMergeGroups();
    if (mergeGroups.length === 0) {
      return {
        mergedGroups: 0,
        removedCount: 0,
        entries: this.data.entries,
        groups: this.listGroups(),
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
        const entryKeys = Array.isArray(entry.keys) && entry.keys.length > 0
          ? entry.keys
          : entry.apiKey
            ? [{
                id: generateId(),
                label: '默认 Key',
                key: String(entry.apiKey).trim(),
                note: '',
                lastBalance: entry.lastBalance ?? null,
              }]
            : [];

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

    this.data.entries = this.data.entries
      .filter((entry) => !removedIds.has(entry.id))
      .map((entry) => mergedById.get(entry.id) || entry);

    this.#persist();
    return {
      mergedGroups: mergeGroups.length,
      removedCount: removedIds.size,
      entries: this.data.entries,
      groups: this.listGroups(),
    };
  }

  /**
   * 无损合并来自远端设备（如局域网同步移动端）的快照数据，支持远端新增、更新、多 Key 合并与删除墓碑同步
   * @param {object[]} remoteEntries
   * @param {string[]} remoteGroups
   * @param {Record<string, string>} [remoteDeletedIds]
   * @param {{ source?: string }} [meta]
   */
  mergeRemoteSnapshot(remoteEntries = [], remoteGroups = [], remoteDeletedIds = {}, meta = {}) {
    if (!this.isUnlocked()) {
      throw httpError('保险库未解锁', 401);
    }

    // 合并前深拷贝当前数据，若实际发生变更则记入内存同步快照历史
    const prevEntries = deepClone(Array.isArray(this.data.entries) ? this.data.entries : []);
    const prevGroups = deepClone(Array.isArray(this.data.groups) ? this.data.groups : [...DEFAULT_GROUPS]);

    const incomingEntries = Array.isArray(remoteEntries) ? remoteEntries : [];
    const incomingGroups = Array.isArray(remoteGroups) ? remoteGroups : [];
    const incomingDeleted = remoteDeletedIds && typeof remoteDeletedIds === 'object' && !Array.isArray(remoteDeletedIds)
      ? remoteDeletedIds
      : {};

    // 合并远端分组，去重并保留默认分组与现有分组
    const baseGroups = Array.isArray(this.data.groups) ? this.data.groups : [...DEFAULT_GROUPS];
    const cleanRemoteGroups = incomingGroups
      .map((g) => String(g || '').trim())
      .filter((g) => g && g !== '全部' && g !== '已置顶');
    this.data.groups = [
      ...new Set([
        ...baseGroups.map((g) => String(g || '').trim()).filter((g) => g && g !== '全部' && g !== '已置顶'),
        ...cleanRemoteGroups,
      ]),
    ];

    let added = 0;
    let updated = 0;
    let deleted = 0;
    let mergedKeys = 0;

    // 先处理远端删除墓碑：若远端删除时间晚于本地条目最后修改时间，则同步删除本地条目
    const deletedKeys = Object.keys(incomingDeleted);
    if (deletedKeys.length > 0) {
      const surviving = [];
      for (const local of this.data.entries) {
        const delTsRaw = incomingDeleted[local.id];
        if (typeof delTsRaw === 'string' && delTsRaw) {
          const delTime = Date.parse(delTsRaw) || 0;
          const localTime = Date.parse(local.updatedAt || local.createdAt || '') || 0;
          if (delTime > 0 && delTime >= localTime) {
            deleted += 1;
            continue;
          }
        }
        surviving.push(local);
      }
      this.data.entries = surviving;
    }

    for (const rawRemote of incomingEntries) {
      if (!rawRemote || typeof rawRemote !== 'object') continue;

      // 规范化远端条目并保留其原始 updatedAt / createdAt 以便精确比较新旧
      const normalizedRemote = normalizeEntry(rawRemote, null, false);
      if (rawRemote.updatedAt) {
        normalizedRemote.updatedAt = String(rawRemote.updatedAt);
      }
      if (rawRemote.createdAt) {
        normalizedRemote.createdAt = String(rawRemote.createdAt);
      }

      if (!normalizedRemote.name && !normalizedRemote.baseUrl) continue;

      // 优先按精确 id 匹配，其次按规范化后的 baseUrl 匹配
      let matchIdx = -1;
      if (normalizedRemote.id) {
        matchIdx = this.data.entries.findIndex((item) => item.id === normalizedRemote.id);
      }
      if (matchIdx === -1) {
        const remoteSiteKey = siteMergeKey(normalizedRemote.baseUrl);
        if (remoteSiteKey) {
          matchIdx = this.data.entries.findIndex((item) => siteMergeKey(item.baseUrl) === remoteSiteKey);
        }
      }

      if (matchIdx === -1) {
        this.#ensureGroupRegistered(normalizedRemote.group);
        this.data.entries.unshift(normalizedRemote);
        added += 1;
        continue;
      }

      const local = this.data.entries[matchIdx];
      const localTime = Date.parse(local.updatedAt || local.createdAt || '') || 0;
      const remoteTime = Date.parse(normalizedRemote.updatedAt || normalizedRemote.createdAt || '') || 0;
      const remoteIsNewer = remoteTime > localTime;

      // 收集本地与远端的全部 Key，按密钥明文去重并保留双方所有唯一 Key
      const localRawKeys = Array.isArray(local.keys) && local.keys.length > 0
        ? local.keys
        : local.apiKey
          ? [{
              id: generateId(),
              label: '默认 Key',
              key: String(local.apiKey).trim(),
              note: '',
              lastBalance: local.lastBalance ?? null,
            }]
          : [];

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
        ...new Set([
          ...(Array.isArray(local.tags) ? local.tags : []),
          ...(Array.isArray(normalizedRemote.tags) ? normalizedRemote.tags : []),
        ].map((t) => String(t || '').trim()).filter(Boolean)),
      ];

      const localModels = Array.isArray(local.models) ? local.models.map((m) => String(m || '').trim()).filter(Boolean) : [];
      const remoteModels = Array.isArray(normalizedRemote.models) ? normalizedRemote.models.map((m) => String(m || '').trim()).filter(Boolean) : [];
      const mergedModels = localModels.length === 0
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
      this.#ensureGroupRegistered(mergedGroup);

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
        lastTest: local.lastTest && normalizedRemote.lastTest
          ? (remoteIsNewer ? normalizedRemote.lastTest : local.lastTest)
          : (local.lastTest ?? normalizedRemote.lastTest ?? null),
        lastPing: local.lastPing && normalizedRemote.lastPing
          ? (remoteIsNewer ? normalizedRemote.lastPing : local.lastPing)
          : (local.lastPing ?? normalizedRemote.lastPing ?? null),
        lastBalance: local.lastBalance && normalizedRemote.lastBalance
          ? (remoteIsNewer ? normalizedRemote.lastBalance : local.lastBalance)
          : (local.lastBalance ?? normalizedRemote.lastBalance ?? null),
        createdAt: local.createdAt || normalizedRemote.createdAt || new Date().toISOString(),
        updatedAt: newlyMergedKeys > 0
          ? new Date(Math.max(localTime, remoteTime, Date.now())).toISOString()
          : (remoteIsNewer ? normalizedRemote.updatedAt : (local.updatedAt || new Date().toISOString())),
      };

      if (newlyMergedKeys > 0 || JSON.stringify(mergedEntry) !== JSON.stringify(local)) {
        this.data.entries[matchIdx] = mergedEntry;
        updated += 1;
      }
    }

    this.#persist();

    let snapshotId = null;
    if (added + updated + deleted > 0) {
      snapshotId = generateId();
      this.syncHistory.unshift({
        id: snapshotId,
        createdAt: new Date().toISOString(),
        source: String(meta?.source || '').trim() || 'LAN 同步',
        summary: { added, updated, deleted },
        entries: prevEntries,
        groups: prevGroups,
      });
      if (this.syncHistory.length > MAX_SYNC_HISTORY) {
        this.syncHistory.length = MAX_SYNC_HISTORY;
      }
    }

    return {
      added,
      updated,
      deleted,
      mergedKeys,
      totalEntries: this.data.entries.length,
      snapshotId,
      snapshot: {
        entries: this.data.entries,
        groups: this.listGroups(),
      },
    };
  }

  /**
   * 列出当前内存中的同步前快照元数据（不含明文 API Key）
   */
  listSyncHistory() {
    if (!this.isUnlocked()) {
      throw httpError('保险库未解锁', 401);
    }
    return this.syncHistory.map((item) => ({
      id: item.id,
      createdAt: item.createdAt,
      source: item.source,
      summary: {
        added: item.summary.added,
        updated: item.summary.updated,
        deleted: item.summary.deleted,
      },
      entryCount: Array.isArray(item.entries) ? item.entries.length : 0,
    }));
  }

  /**
   * 一键回滚至指定同步前快照并原子持久化到磁盘
   * @param {string} snapshotId
   */
  rollbackSyncSnapshot(snapshotId) {
    if (!this.isUnlocked()) {
      throw httpError('保险库未解锁', 401);
    }
    const targetId = String(snapshotId || '').trim();
    if (!targetId) {
      throw httpError('缺少快照 ID', 400);
    }
    const idx = this.syncHistory.findIndex((item) => item.id === targetId);
    if (idx === -1) {
      throw httpError('未找到对应的同步快照或该快照已失效', 404);
    }

    const snapshot = this.syncHistory[idx];
    const prevEntries = this.data.entries;
    const prevGroups = this.data.groups;
    this.data.entries = deepClone(snapshot.entries);
    this.data.groups = deepClone(snapshot.groups);

    try {
      this.#persist();
    } catch (err) {
      this.data.entries = prevEntries;
      this.data.groups = prevGroups;
      throw err;
    }

    this.syncHistory.splice(idx, 1);

    return {
      restored: true,
      snapshotId: targetId,
      entryCount: this.data.entries.length,
      groupCount: this.listGroups().length,
    };
  }

  /**
   * 导出备份（encrypted 返回当前磁盘密文；plain 必须校验当前主密码后才返回明文 JSON）
   * @param {'encrypted'|'plain'} mode
   * @param {string} [password]
   */
  exportBackup(mode = 'encrypted', password = '') {
    if (!this.isUnlocked()) {
      throw httpError('保险库未解锁', 401);
    }
    if (mode === 'plain') {
      if (!password) {
        throw httpError('导出明文备份必须验证当前主密码', 400);
      }
      this.verifyMasterPassword(password);
      return {
        type: 'api-key-vault-plain-backup',
        exportedAt: new Date().toISOString(),
        schemaVersion: 1,
        groups: this.listGroups(),
        entries: this.data.entries,
      };
    }
    const raw = fs.readFileSync(this.vaultPath, 'utf8');
    return JSON.parse(raw);
  }

  /**
   * 导入备份（支持加密备份和明文备份，支持 merge 或 replace）
   * @param {object} payload
   * @param {{ mode?: 'merge'|'replace', backupPassword?: string }} options
   */
  importBackup(payload, options = {}) {
    if (!this.isUnlocked()) {
      throw new Error('保险库未解锁');
    }

    const mode = options.mode === 'replace' ? 'replace' : 'merge';
    let incomingEntries = [];
    let incomingGroups = [];

    if (payload && payload.ciphertext && payload.iv && payload.salt && payload.authTag) {
      if (!options.backupPassword) {
        throw new Error('导入加密备份需要提供该备份的主密码');
      }
      const { data, key: backupKey } = decryptWithPassword(payload, String(options.backupPassword));
      backupKey.fill(0);
      if (!data || !Array.isArray(data.entries)) {
        throw new Error('加密备份中的数据结构无效');
      }
      incomingEntries = data.entries;
      if (Array.isArray(data.groups)) {
        incomingGroups = data.groups;
      }
    } else if (payload && Array.isArray(payload.entries)) {
      incomingEntries = payload.entries;
      if (Array.isArray(payload.groups)) {
        incomingGroups = payload.groups;
      }
    } else if (Array.isArray(payload)) {
      incomingEntries = payload;
    } else {
      throw new Error('无法识别的备份文件格式');
    }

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
      const current = Array.isArray(this.data.groups) ? this.data.groups : [...DEFAULT_GROUPS];
      this.data.groups = [...new Set([...current, ...cleanIncoming, ...entryGroups])];
    };

    if (mode === 'replace') {
      this.data.entries = normalized;
      mergeGroups(normalized);
    } else {
      // 合并模式：按 id 或 (baseUrl + apiKey) 去重
      const existingMap = new Map();
      for (const item of this.data.entries) {
        existingMap.set(item.id, item);
        existingMap.set(`${item.baseUrl}::${item.apiKey}`, item);
      }

      let added = 0;
      const addedItems = [];
      for (const item of normalized) {
        const keySig = `${item.baseUrl}::${item.apiKey}`;
        if (!existingMap.has(item.id) && !existingMap.has(keySig)) {
          this.data.entries.unshift(item);
          existingMap.set(item.id, item);
          existingMap.set(keySig, item);
          added += 1;
          addedItems.push(item);
        }
      }
      mergeGroups(addedItems);
      this.#persist();
      return { total: this.data.entries.length, imported: added, mode };
    }

    this.#persist();
    return { total: this.data.entries.length, imported: normalized.length, mode };
  }
}
