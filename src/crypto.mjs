import crypto from 'node:crypto';

// 加密配置常量
const ALGORITHM = 'aes-256-gcm';
const KEY_LENGTH = 32;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;
const AAD_VERSION = 2;
const MAX_SCRYPT_MEM = 256 * 1024 * 1024;

// 新建与改密默认使用更强的 scrypt 成本参数（64 MiB 内存成本，兼顾安全与本地解锁流畅度）
export const DEFAULT_SCRYPT_PARAMS = Object.freeze({ N: 65536, r: 8, p: 1 });
// 兼容旧版本未记录 kdfParams 时的默认参数
const LEGACY_SCRYPT_PARAMS = Object.freeze({ N: 16384, r: 8, p: 1 });

/**
 * 构造确定性的 AES-256-GCM 附加认证数据（AAD），绑定加密算法与 KDF 参数防篡改
 * @param {unknown} kdfParams
 * @returns {Buffer}
 */
function buildAad(kdfParams) {
  const N = kdfParams && typeof kdfParams === 'object' ? Number(kdfParams.N) : NaN;
  const r = kdfParams && typeof kdfParams === 'object' ? Number(kdfParams.r) : NaN;
  const p = kdfParams && typeof kdfParams === 'object' ? Number(kdfParams.p) : NaN;
  return Buffer.from(
    JSON.stringify({
      v: AAD_VERSION,
      cipher: ALGORITHM,
      kdf: 'scrypt',
      kdfParams: { N, r, p },
    }),
    'utf8'
  );
}

/**
 * 校验并规范化信封中记录的 scrypt 参数，兼容旧库同时防止异常参数导致 DoS
 * @param {unknown} raw
 * @returns {{ N: number, r: number, p: number }}
 */
export function resolveScryptParams(raw) {
  // 仅当旧版信封未记录 kdfParams（undefined / null）时回退兼容参数
  if (raw === undefined || raw === null) {
    return { ...LEGACY_SCRYPT_PARAMS };
  }
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('无效的 scrypt KDF 参数');
  }
  const N = Number(raw.N);
  const r = Number(raw.r);
  const p = Number(raw.p);
  const isPowerOfTwo = Number.isInteger(N) && N >= 16384 && N <= 131072 && (N & (N - 1)) === 0;
  const validR = Number.isInteger(r) && r >= 1 && r <= 16;
  const validP = Number.isInteger(p) && p >= 1 && p <= 4;
  // 严格限制 scrypt 估算内存总量不超过 256 MiB，越界直接拒绝（禁止静默降级）
  const estimatedMem = 128 * N * r;
  if (!isPowerOfTwo || !validR || !validP || estimatedMem > MAX_SCRYPT_MEM) {
    throw new Error('无效的 scrypt KDF 参数或超出内存预算');
  }
  return { N, r, p };
}

/**
 * 从主密码与盐值派生 256 位对称密钥（同步版，保留向后兼容）
 * @param {string} password
 * @param {Buffer} salt
 * @param {{ N: number, r: number, p: number }} [params]
 * @returns {Buffer}
 */
export function deriveKey(password, salt, params = DEFAULT_SCRYPT_PARAMS) {
  const safeParams = resolveScryptParams(params);
  // Node.js scrypt 默认 maxmem 仅 32 MiB，按需放宽但严格封顶在 256 MiB
  const maxmem = Math.min(MAX_SCRYPT_MEM, Math.max(128 * 1024 * 1024, 256 * safeParams.N * safeParams.r));
  return crypto.scryptSync(password, salt, KEY_LENGTH, {
    N: safeParams.N,
    r: safeParams.r,
    p: safeParams.p,
    maxmem,
  });
}

/**
 * 从主密码与盐值异步派生 256 位对称密钥（非阻塞 libuv 线程池，不阻塞事件循环）
 * @param {string} password
 * @param {Buffer} salt
 * @param {{ N: number, r: number, p: number }} [params]
 * @returns {Promise<Buffer>}
 */
export async function deriveKeyAsync(password, salt, params = DEFAULT_SCRYPT_PARAMS) {
  const safeParams = resolveScryptParams(params);
  // Node.js scrypt 默认 maxmem 仅 32 MiB，按需放宽但严格封顶在 256 MiB
  const maxmem = Math.min(MAX_SCRYPT_MEM, Math.max(128 * 1024 * 1024, 256 * safeParams.N * safeParams.r));
  return new Promise((resolve, reject) => {
    crypto.scrypt(
      password,
      salt,
      KEY_LENGTH,
      {
        N: safeParams.N,
        r: safeParams.r,
        p: safeParams.p,
        maxmem,
      },
      (err, derivedKey) => {
        if (err) reject(err);
        else resolve(derivedKey);
      },
    );
  });
}

/**
 * 校验并解析密文信封基础字段（同步与异步解密共用）
 * @param {object} envelope
 */
function parseEnvelopeForDecrypt(envelope) {
  if (
    !envelope ||
    typeof envelope !== 'object' ||
    typeof envelope.salt !== 'string' ||
    typeof envelope.iv !== 'string' ||
    typeof envelope.authTag !== 'string' ||
    typeof envelope.ciphertext !== 'string' ||
    !envelope.salt ||
    !envelope.iv ||
    !envelope.authTag ||
    !envelope.ciphertext
  ) {
    throw new Error('无效的加密数据格式');
  }

  // 校验算法标识，防止算法替换或未知信封格式绕过校验
  if (envelope.cipher !== undefined && envelope.cipher !== ALGORITHM) {
    throw new Error('无效的加密数据格式');
  }
  if (envelope.kdf !== undefined && envelope.kdf !== 'scrypt') {
    throw new Error('无效的加密数据格式');
  }

  const salt = Buffer.from(envelope.salt, 'base64');
  const iv = Buffer.from(envelope.iv, 'base64');
  const authTag = Buffer.from(envelope.authTag, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertext, 'base64');

  // 严格校验 salt / iv / authTag 字节长度，阻断截断 Tag 攻击
  if (salt.length !== SALT_LENGTH || iv.length !== IV_LENGTH || authTag.length !== AUTH_TAG_LENGTH) {
    throw new Error('无效的加密数据格式');
  }

  const kdfParams = resolveScryptParams(envelope.kdfParams);
  return { salt, iv, authTag, ciphertext, kdfParams };
}

/**
 * 使用派生密钥执行 AES-256-GCM 解密、AAD v2 校验与明文缓冲清零
 */
function decryptEnvelopeWithKey(envelope, key, { salt, iv, authTag, ciphertext, kdfParams }) {
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LENGTH });
  // v2 信封使用 AAD 保护 kdfParams（按原始解析数值构造，篡改即触发 AuthTag 校验失败）；旧版无 aadVersion 保持向后兼容
  if (envelope.aadVersion === AAD_VERSION) {
    decipher.setAAD(buildAad(envelope.kdfParams));
  }
  decipher.setAuthTag(authTag);

  let decrypted = null;
  try {
    decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const data = JSON.parse(decrypted.toString('utf8'));
    return { data, key, salt, kdfParams };
  } catch {
    key.fill(0);
    throw new Error('主密码错误或数据已损坏');
  } finally {
    if (decrypted) {
      decrypted.fill(0);
    }
  }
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
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LENGTH });
  cipher.setAAD(buildAad(safeParams));
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  let encrypted;
  let authTag;
  try {
    encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    authTag = cipher.getAuthTag();
  } finally {
    plaintext.fill(0);
  }

  return {
    version: 1,
    aadVersion: AAD_VERSION,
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
 * 使用主密码加密数据（自动生成随机盐，同步版）
 * @param {unknown} payload
 * @param {string} password
 * @param {{ N: number, r: number, p: number }} [kdfParams]
 * @returns {{ envelope: object, key: Buffer, salt: Buffer, kdfParams: { N: number, r: number, p: number } }}
 */
export function encryptWithPassword(payload, password, kdfParams = DEFAULT_SCRYPT_PARAMS) {
  const safeParams = resolveScryptParams(kdfParams);
  const salt = crypto.randomBytes(SALT_LENGTH);
  const key = deriveKey(password, salt, safeParams);
  try {
    const envelope = encryptWithKey(payload, key, salt, safeParams);
    return { envelope, key, salt, kdfParams: safeParams };
  } catch (err) {
    key.fill(0);
    throw err;
  }
}

/**
 * 使用主密码异步加密数据（自动生成随机盐，非阻塞 scrypt）
 * @param {unknown} payload
 * @param {string} password
 * @param {{ N: number, r: number, p: number }} [kdfParams]
 * @returns {Promise<{ envelope: object, key: Buffer, salt: Buffer, kdfParams: { N: number, r: number, p: number } }>}
 */
export async function encryptWithPasswordAsync(payload, password, kdfParams = DEFAULT_SCRYPT_PARAMS) {
  const safeParams = resolveScryptParams(kdfParams);
  const salt = crypto.randomBytes(SALT_LENGTH);
  const key = await deriveKeyAsync(password, salt, safeParams);
  try {
    const envelope = encryptWithKey(payload, key, salt, safeParams);
    return { envelope, key, salt, kdfParams: safeParams };
  } catch (err) {
    key.fill(0);
    throw err;
  }
}

/**
 * 使用主密码解密密文信封（自动按信封内 kdfParams 兼容旧库，同步版）
 * @param {object} envelope
 * @param {string} password
 * @returns {{ data: any, key: Buffer, salt: Buffer, kdfParams: { N: number, r: number, p: number } }}
 */
export function decryptWithPassword(envelope, password) {
  const parsed = parseEnvelopeForDecrypt(envelope);
  const key = deriveKey(password, parsed.salt, parsed.kdfParams);
  return decryptEnvelopeWithKey(envelope, key, parsed);
}

/**
 * 使用主密码异步解密密文信封（自动按信封内 kdfParams 兼容旧库，非阻塞 scrypt）
 * @param {object} envelope
 * @param {string} password
 * @returns {Promise<{ data: any, key: Buffer, salt: Buffer, kdfParams: { N: number, r: number, p: number } }>}
 */
export async function decryptWithPasswordAsync(envelope, password) {
  const parsed = parseEnvelopeForDecrypt(envelope);
  const key = await deriveKeyAsync(password, parsed.salt, parsed.kdfParams);
  return decryptEnvelopeWithKey(envelope, key, parsed);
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
