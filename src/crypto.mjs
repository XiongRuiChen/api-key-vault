import crypto from 'node:crypto';

// 加密配置常量
const ALGORITHM = 'aes-256-gcm';
const KEY_LENGTH = 32;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;

// 新建与改密默认使用更强的 scrypt 成本参数（64 MiB 内存成本，兼顾安全与本地解锁流畅度）
export const DEFAULT_SCRYPT_PARAMS = Object.freeze({ N: 65536, r: 8, p: 1 });
// 兼容旧版本未记录 kdfParams 时的默认参数
const LEGACY_SCRYPT_PARAMS = Object.freeze({ N: 16384, r: 8, p: 1 });

/**
 * 校验并规范化信封中记录的 scrypt 参数，兼容旧库同时防止异常参数导致 DoS
 * @param {unknown} raw
 * @returns {{ N: number, r: number, p: number }}
 */
export function resolveScryptParams(raw) {
  if (!raw || typeof raw !== 'object') {
    return { ...LEGACY_SCRYPT_PARAMS };
  }
  const N = Number(raw.N);
  const r = Number(raw.r);
  const p = Number(raw.p);
  const isPowerOfTwo = Number.isInteger(N) && N >= 16384 && N <= 1048576 && (N & (N - 1)) === 0;
  const validR = Number.isInteger(r) && r >= 1 && r <= 32;
  const validP = Number.isInteger(p) && p >= 1 && p <= 16;
  if (!isPowerOfTwo || !validR || !validP) {
    return { ...LEGACY_SCRYPT_PARAMS };
  }
  return { N, r, p };
}

/**
 * 从主密码与盐值派生 256 位对称密钥
 * @param {string} password
 * @param {Buffer} salt
 * @param {{ N: number, r: number, p: number }} [params]
 * @returns {Buffer}
 */
export function deriveKey(password, salt, params = DEFAULT_SCRYPT_PARAMS) {
  const safeParams = resolveScryptParams(params);
  // Node.js scrypt 默认 maxmem 仅 32 MiB，N>=32768 时需显式放宽内存上限
  const maxmem = Math.max(128 * 1024 * 1024, 256 * safeParams.N * safeParams.r);
  return crypto.scryptSync(password, salt, KEY_LENGTH, {
    N: safeParams.N,
    r: safeParams.r,
    p: safeParams.p,
    maxmem,
  });
}

/**
 * 使用指定密钥加密任意 JSON 可序列化对象
 * @param {unknown} payload
 * @param {Buffer} key
 * @param {Buffer} salt
 * @param {{ N: number, r: number, p: number }} [kdfParams]
 * @returns {object}
 */
export function encryptWithKey(payload, key, salt, kdfParams = DEFAULT_SCRYPT_PARAMS) {
  const safeParams = resolveScryptParams(kdfParams);
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    version: 1,
    cipher: ALGORITHM,
    kdf: 'scrypt',
    kdfParams: { N: safeParams.N, r: safeParams.r, p: safeParams.p },
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: encrypted.toString('base64'),
    updatedAt: new Date().toISOString(),
  };
}

/**
 * 使用主密码加密数据（自动生成随机盐）
 * @param {unknown} payload
 * @param {string} password
 * @param {{ N: number, r: number, p: number }} [kdfParams]
 * @returns {{ envelope: object, key: Buffer, salt: Buffer, kdfParams: { N: number, r: number, p: number } }}
 */
export function encryptWithPassword(payload, password, kdfParams = DEFAULT_SCRYPT_PARAMS) {
  const safeParams = resolveScryptParams(kdfParams);
  const salt = crypto.randomBytes(SALT_LENGTH);
  const key = deriveKey(password, salt, safeParams);
  const envelope = encryptWithKey(payload, key, salt, safeParams);
  return { envelope, key, salt, kdfParams: safeParams };
}

/**
 * 使用主密码解密密文信封（自动按信封内 kdfParams 兼容旧库）
 * @param {object} envelope
 * @param {string} password
 * @returns {{ data: any, key: Buffer, salt: Buffer, kdfParams: { N: number, r: number, p: number } }}
 */
export function decryptWithPassword(envelope, password) {
  if (!envelope || typeof envelope !== 'object' || !envelope.salt || !envelope.iv || !envelope.authTag || !envelope.ciphertext) {
    throw new Error('无效的加密数据格式');
  }

  const salt = Buffer.from(envelope.salt, 'base64');
  const iv = Buffer.from(envelope.iv, 'base64');
  const authTag = Buffer.from(envelope.authTag, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertext, 'base64');
  const kdfParams = resolveScryptParams(envelope.kdfParams);

  const key = deriveKey(password, salt, kdfParams);
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);

  try {
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const data = JSON.parse(decrypted.toString('utf8'));
    return { data, key, salt, kdfParams };
  } catch {
    key.fill(0);
    throw new Error('主密码错误或数据已损坏');
  }
}

/**
 * 生成安全的随机会话 Token
 * @returns {string}
 */
export function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}

/**
 * 生成唯一条目 ID
 * @returns {string}
 */
export function generateId() {
  return crypto.randomUUID();
}
