import crypto from 'node:crypto';

// 加密配置常量
const ALGORITHM = 'aes-256-gcm';
const KEY_LENGTH = 32;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };

/**
 * 从主密码与盐值派生 256 位对称密钥
 * @param {string} password
 * @param {Buffer} salt
 * @returns {Buffer}
 */
export function deriveKey(password, salt) {
  return crypto.scryptSync(password, salt, KEY_LENGTH, SCRYPT_PARAMS);
}

/**
 * 使用指定密钥加密任意 JSON 可序列化对象
 * @param {unknown} payload
 * @param {Buffer} key
 * @param {Buffer} salt
 * @returns {object}
 */
export function encryptWithKey(payload, key, salt) {
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    version: 1,
    cipher: ALGORITHM,
    kdf: 'scrypt',
    kdfParams: SCRYPT_PARAMS,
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
 * @returns {{ envelope: object, key: Buffer, salt: Buffer }}
 */
export function encryptWithPassword(payload, password) {
  const salt = crypto.randomBytes(SALT_LENGTH);
  const key = deriveKey(password, salt);
  const envelope = encryptWithKey(payload, key, salt);
  return { envelope, key, salt };
}

/**
 * 使用主密码解密密文信封
 * @param {object} envelope
 * @param {string} password
 * @returns {{ data: any, key: Buffer, salt: Buffer }}
 */
export function decryptWithPassword(envelope, password) {
  if (!envelope || typeof envelope !== 'object' || !envelope.salt || !envelope.iv || !envelope.authTag || !envelope.ciphertext) {
    throw new Error('无效的加密数据格式');
  }

  const salt = Buffer.from(envelope.salt, 'base64');
  const iv = Buffer.from(envelope.iv, 'base64');
  const authTag = Buffer.from(envelope.authTag, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertext, 'base64');

  const key = deriveKey(password, salt);
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);

  try {
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const data = JSON.parse(decrypted.toString('utf8'));
    return { data, key, salt };
  } catch {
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
