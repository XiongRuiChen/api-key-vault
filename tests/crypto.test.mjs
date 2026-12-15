import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  DEFAULT_SCRYPT_PARAMS,
  decryptWithPassword,
  deriveKey,
  encryptWithPassword,
  resolveScryptParams,
} from '../src/crypto.mjs';

/**
 * 构造无 AAD 的旧版密文信封，用于验证向后兼容性
 */
function createLegacyEnvelope(payload, password, kdfParams, omitKdfParams = false) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = deriveKey(password, salt, kdfParams);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(payload), 'utf8')),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();
  key.fill(0);

  const envelope = {
    version: 1,
    cipher: 'aes-256-gcm',
    kdf: 'scrypt',
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: encrypted.toString('base64'),
    updatedAt: new Date().toISOString(),
  };
  if (!omitKdfParams && kdfParams) {
    envelope.kdfParams = { ...kdfParams };
  }
  return envelope;
}

test('scrypt + AES-256-GCM 正常加解密往返（含 v2 AAD）', () => {
  const payload = { entries: [{ name: 'Demo', apiKey: 'sk-test-123456' }], groups: ['主力'] };
  const { envelope, key } = encryptWithPassword(payload, 'StrongPass#2026!');
  assert.equal(envelope.cipher, 'aes-256-gcm');
  assert.equal(envelope.aadVersion, 2);
  assert.deepEqual(envelope.kdfParams, DEFAULT_SCRYPT_PARAMS);
  key.fill(0);

  const decrypted = decryptWithPassword(envelope, 'StrongPass#2026!');
  assert.deepEqual(decrypted.data, payload);
  decrypted.key.fill(0);
});

test('向后兼容旧版无 aadVersion 信封（含无 kdfParams 与有 kdfParams）', () => {
  const legacyParams = { N: 16384, r: 8, p: 1 };
  const payload = { version: 1, legacy: true };

  // 旧版无 kdfParams、无 aadVersion
  const legacyNoParams = createLegacyEnvelope(payload, 'LegacyPass#2025', legacyParams, true);
  const decrypted1 = decryptWithPassword(legacyNoParams, 'LegacyPass#2025');
  assert.deepEqual(decrypted1.data, payload);
  assert.deepEqual(decrypted1.kdfParams, legacyParams);
  decrypted1.key.fill(0);

  // 旧版带 kdfParams、无 aadVersion
  const legacyWithParams = createLegacyEnvelope(payload, 'LegacyPass#2025', DEFAULT_SCRYPT_PARAMS, false);
  const decrypted2 = decryptWithPassword(legacyWithParams, 'LegacyPass#2025');
  assert.deepEqual(decrypted2.data, payload);
  assert.deepEqual(decrypted2.kdfParams, DEFAULT_SCRYPT_PARAMS);
  decrypted2.key.fill(0);
});

test('错误密码或篡改密文 / AuthTag 必须解密失败', () => {
  const { envelope, key } = encryptWithPassword({ secret: 'top' }, 'CorrectHorseBattery');
  key.fill(0);

  assert.throws(() => decryptWithPassword(envelope, 'WrongPassword123'), /主密码错误或数据已损坏/);

  const tamperedCipher = {
    ...envelope,
    ciphertext: Buffer.from('tampered-data').toString('base64'),
  };
  assert.throws(() => decryptWithPassword(tamperedCipher, 'CorrectHorseBattery'), /主密码错误或数据已损坏/);

  const tamperedTag = {
    ...envelope,
    authTag: Buffer.alloc(16, 0).toString('base64'),
  };
  assert.throws(() => decryptWithPassword(tamperedTag, 'CorrectHorseBattery'), /主密码错误或数据已损坏/);
});

test('篡改 v2 AAD 信封的 kdfParams 或降级移除 aadVersion 必须解密失败', () => {
  // 使用默认参数加密
  const { envelope, key } = encryptWithPassword({ secret: 'aad-protected' }, 'AadPass#2026');
  key.fill(0);

  // 篡改 kdfParams 为其他合法参数
  const tamperedValidParams = {
    ...envelope,
    kdfParams: { N: 16384, r: 8, p: 1 },
  };
  assert.throws(() => decryptWithPassword(tamperedValidParams, 'AadPass#2026'), /主密码错误或数据已损坏/);

  // 降级攻击：移除 aadVersion，AuthTag 仍因 AAD 不匹配而校验失败
  const strippedAadVersion = { ...envelope };
  delete strippedAadVersion.aadVersion;
  assert.throws(() => decryptWithPassword(strippedAadVersion, 'AadPass#2026'), /主密码错误或数据已损坏/);

  // 使用 legacy 参数加密后，将 kdfParams 篡改为非法超大值（即使派生回退到同组 legacy 参数，AAD 仍须拦截）
  const legacyParams = { N: 16384, r: 8, p: 1 };
  const { envelope: legacyV2, key: key2 } = encryptWithPassword({ secret: 'fallback-trap' }, 'AadPass#2026', legacyParams);
  key2.fill(0);

  const tamperedInvalidParams = {
    ...legacyV2,
    kdfParams: { N: 1048576, r: 16, p: 1 },
  };
  assert.throws(() => decryptWithPassword(tamperedInvalidParams, 'AadPass#2026'), /主密码错误或数据已损坏/);

  const removedParams = { ...legacyV2 };
  delete removedParams.kdfParams;
  assert.throws(() => decryptWithPassword(removedParams, 'AadPass#2026'), /主密码错误或数据已损坏/);
});

test('resolveScryptParams 严格执行参数范围与 256 MiB 内存预算防止 DoS', () => {
  const legacy = { N: 16384, r: 8, p: 1 };

  // 超出 N 上限（> 131072）或非 2 的幂
  assert.deepEqual(resolveScryptParams({ N: 262144, r: 8, p: 1 }), legacy);
  assert.deepEqual(resolveScryptParams({ N: 1048576, r: 8, p: 1 }), legacy);
  assert.deepEqual(resolveScryptParams({ N: 999999999, r: 8, p: 1 }), legacy);
  assert.deepEqual(resolveScryptParams({ N: 30000, r: 8, p: 1 }), legacy);

  // 超出 r（> 16）或 p（> 4）上限，或总内存预算超限
  assert.deepEqual(resolveScryptParams({ N: 65536, r: 32, p: 1 }), legacy);
  assert.deepEqual(resolveScryptParams({ N: 131072, r: 32, p: 1 }), legacy);
  assert.deepEqual(resolveScryptParams({ N: 65536, r: 100, p: 1 }), legacy);
  assert.deepEqual(resolveScryptParams({ N: 65536, r: 8, p: 5 }), legacy);
  assert.deepEqual(resolveScryptParams({ N: 65536, r: 8, p: 16 }), legacy);

  // 合法范围内参数应原样保留
  assert.deepEqual(resolveScryptParams({ N: 65536, r: 8, p: 1 }), { N: 65536, r: 8, p: 1 });
  assert.deepEqual(resolveScryptParams({ N: 131072, r: 16, p: 4 }), { N: 131072, r: 16, p: 4 });
});
