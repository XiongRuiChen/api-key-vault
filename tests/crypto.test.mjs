import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  DEFAULT_SCRYPT_PARAMS,
  decryptWithPassword,
  decryptWithPasswordAsync,
  deriveKey,
  deriveKeyAsync,
  encryptWithPassword,
  encryptWithPasswordAsync,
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

  // 使用 legacy 参数加密后，将 kdfParams 篡改为非法超大值，必须直接抛出 KDF 参数异常而非静默降级
  const legacyParams = { N: 16384, r: 8, p: 1 };
  const { envelope: legacyV2, key: key2 } = encryptWithPassword({ secret: 'fallback-trap' }, 'AadPass#2026', legacyParams);
  key2.fill(0);

  const tamperedInvalidParams = {
    ...legacyV2,
    kdfParams: { N: 1048576, r: 16, p: 1 },
  };
  assert.throws(() => decryptWithPassword(tamperedInvalidParams, 'AadPass#2026'), /无效的 scrypt KDF 参数/);

  const removedParams = { ...legacyV2 };
  delete removedParams.kdfParams;
  assert.throws(() => decryptWithPassword(removedParams, 'AadPass#2026'), /主密码错误或数据已损坏/);
});

test('resolveScryptParams 严格校验参数范围与内存预算：仅 undefined/null 回退 legacy，非法值一律抛错', () => {
  const legacy = { N: 16384, r: 8, p: 1 };

  // 仅旧版缺省（undefined / null）回退 legacy
  assert.deepEqual(resolveScryptParams(undefined), legacy);
  assert.deepEqual(resolveScryptParams(null), legacy);

  // 非对象参数必须抛错
  assert.throws(() => resolveScryptParams('bad'), /无效的 scrypt KDF 参数/);
  assert.throws(() => resolveScryptParams(123), /无效的 scrypt KDF 参数/);
  assert.throws(() => resolveScryptParams([]), /无效的 scrypt KDF 参数/);

  // 超出 N 范围（< 16384 或 > 131072）或非 2 的幂必须抛错
  assert.throws(() => resolveScryptParams({ N: 8192, r: 8, p: 1 }), /无效的 scrypt KDF 参数/);
  assert.throws(() => resolveScryptParams({ N: 262144, r: 8, p: 1 }), /无效的 scrypt KDF 参数/);
  assert.throws(() => resolveScryptParams({ N: 1048576, r: 8, p: 1 }), /无效的 scrypt KDF 参数/);
  assert.throws(() => resolveScryptParams({ N: 999999999, r: 8, p: 1 }), /无效的 scrypt KDF 参数/);
  assert.throws(() => resolveScryptParams({ N: 30000, r: 8, p: 1 }), /无效的 scrypt KDF 参数/);

  // 超出 r（1-16）或 p（1-4）上限，或总内存预算超限（> 256 MiB）必须抛错
  assert.throws(() => resolveScryptParams({ N: 65536, r: 0, p: 1 }), /无效的 scrypt KDF 参数/);
  assert.throws(() => resolveScryptParams({ N: 65536, r: 32, p: 1 }), /无效的 scrypt KDF 参数/);
  assert.throws(() => resolveScryptParams({ N: 131072, r: 32, p: 1 }), /无效的 scrypt KDF 参数/);
  assert.throws(() => resolveScryptParams({ N: 65536, r: 100, p: 1 }), /无效的 scrypt KDF 参数/);
  assert.throws(() => resolveScryptParams({ N: 65536, r: 8, p: 0 }), /无效的 scrypt KDF 参数/);
  assert.throws(() => resolveScryptParams({ N: 65536, r: 8, p: 5 }), /无效的 scrypt KDF 参数/);
  assert.throws(() => resolveScryptParams({ N: 65536, r: 8, p: 16 }), /无效的 scrypt KDF 参数/);

  // 合法范围内参数应原样保留
  assert.deepEqual(resolveScryptParams({ N: 65536, r: 8, p: 1 }), { N: 65536, r: 8, p: 1 });
  assert.deepEqual(resolveScryptParams({ N: 131072, r: 16, p: 4 }), { N: 131072, r: 16, p: 4 });
});

test('decryptWithPassword 严格拒绝截断 AuthTag（4/8/12 字节）、错误 IV/Salt 长度及非法 cipher/kdf', () => {
  const { envelope, key } = encryptWithPassword({ secret: 'strict-format' }, 'StrictPass#2026!');
  key.fill(0);

  const rawTag = Buffer.from(envelope.authTag, 'base64');
  for (const len of [4, 8, 12, 15, 20]) {
    const badTag = len < rawTag.length ? rawTag.subarray(0, len) : Buffer.alloc(len, 1);
    assert.throws(
      () => decryptWithPassword({ ...envelope, authTag: badTag.toString('base64') }, 'StrictPass#2026!'),
      /无效的加密数据格式/,
      `authTag 长度 ${len} 必须被拒绝`,
    );
  }

  for (const ivLen of [8, 11, 16]) {
    assert.throws(
      () => decryptWithPassword({ ...envelope, iv: crypto.randomBytes(ivLen).toString('base64') }, 'StrictPass#2026!'),
      /无效的加密数据格式/,
      `iv 长度 ${ivLen} 必须被拒绝`,
    );
  }

  for (const saltLen of [8, 15, 32]) {
    assert.throws(
      () => decryptWithPassword({ ...envelope, salt: crypto.randomBytes(saltLen).toString('base64') }, 'StrictPass#2026!'),
      /无效的加密数据格式/,
      `salt 长度 ${saltLen} 必须被拒绝`,
    );
  }

  assert.throws(
    () => decryptWithPassword({ ...envelope, cipher: 'aes-128-gcm' }, 'StrictPass#2026!'),
    /无效的加密数据格式/,
  );
  assert.throws(
    () => decryptWithPassword({ ...envelope, kdf: 'pbkdf2' }, 'StrictPass#2026!'),
    /无效的加密数据格式/,
  );
});

test('deriveKeyAsync / encryptWithPasswordAsync / decryptWithPasswordAsync 与同步版逐字节互通', async () => {
  const password = 'AsyncInteropPass#2026!';
  const salt = crypto.randomBytes(16);

  // 1. 派生密钥逐字节一致
  const syncKey = deriveKey(password, salt, DEFAULT_SCRYPT_PARAMS);
  const asyncKey = await deriveKeyAsync(password, salt, DEFAULT_SCRYPT_PARAMS);
  assert.equal(Buffer.compare(syncKey, asyncKey), 0);
  syncKey.fill(0);
  asyncKey.fill(0);

  // 2. 异步加密 -> 同步解密 & 异步解密
  const payload = {
    entries: [
      { id: 'async-1', name: 'Async Relay', apiKey: 'sk-async-secret-9999' },
    ],
    groups: ['主力'],
  };
  const encAsync = await encryptWithPasswordAsync(payload, password);
  assert.equal(encAsync.envelope.aadVersion, 2);
  assert.deepEqual(encAsync.envelope.kdfParams, DEFAULT_SCRYPT_PARAMS);
  encAsync.key.fill(0);

  const decSync = decryptWithPassword(encAsync.envelope, password);
  assert.deepEqual(decSync.data, payload);
  decSync.key.fill(0);

  const decAsync = await decryptWithPasswordAsync(encAsync.envelope, password);
  assert.deepEqual(decAsync.data, payload);
  decAsync.key.fill(0);

  // 3. 同步加密 -> 异步解密
  const encSync = encryptWithPassword(payload, password);
  encSync.key.fill(0);
  const decFromSync = await decryptWithPasswordAsync(encSync.envelope, password);
  assert.deepEqual(decFromSync.data, payload);
  decFromSync.key.fill(0);
});

test('异步版严格校验错误密码、AAD 篡改、截断 Tag 及非法 KDF 参数', async () => {
  const password = 'AsyncStrictPass#2026!';
  const { envelope, key } = await encryptWithPasswordAsync({ secret: 'strict-async' }, password);
  key.fill(0);

  // 错误密码
  await assert.rejects(
    () => decryptWithPasswordAsync(envelope, 'WrongAsyncPass#2026!'),
    /主密码错误或数据已损坏/,
  );

  // 篡改 AAD 绑定的 kdfParams
  await assert.rejects(
    () => decryptWithPasswordAsync({ ...envelope, kdfParams: { N: 16384, r: 8, p: 1 } }, password),
    /主密码错误或数据已损坏/,
  );

  // 截断 AuthTag
  const badTag = Buffer.from(envelope.authTag, 'base64').subarray(0, 8).toString('base64');
  await assert.rejects(
    () => decryptWithPasswordAsync({ ...envelope, authTag: badTag }, password),
    /无效的加密数据格式/,
  );

  // 非法 KDF 参数
  await assert.rejects(
    () => deriveKeyAsync(password, crypto.randomBytes(16), { N: 1048576, r: 16, p: 1 }),
    /无效的 scrypt KDF 参数/,
  );
  await assert.rejects(
    () => decryptWithPasswordAsync({ ...envelope, kdfParams: { N: 262144, r: 8, p: 1 } }, password),
    /无效的 scrypt KDF 参数/,
  );
});
