import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_SCRYPT_PARAMS,
  decryptWithPassword,
  encryptWithPassword,
  resolveScryptParams,
} from '../src/crypto.mjs';

test('scrypt + AES-256-GCM 正常加解密往返', () => {
  const payload = { entries: [{ name: 'Demo', apiKey: 'sk-test-123456' }], groups: ['主力'] };
  const { envelope, key } = encryptWithPassword(payload, 'StrongPass#2026!');
  assert.equal(envelope.cipher, 'aes-256-gcm');
  assert.deepEqual(envelope.kdfParams, DEFAULT_SCRYPT_PARAMS);
  key.fill(0);

  const decrypted = decryptWithPassword(envelope, 'StrongPass#2026!');
  assert.deepEqual(decrypted.data, payload);
  decrypted.key.fill(0);
});

test('向后兼容旧版 N=16384 无 kdfParams 信封', () => {
  const legacyParams = { N: 16384, r: 8, p: 1 };
  const payload = { version: 1, legacy: true };
  const { envelope, key } = encryptWithPassword(payload, 'LegacyPass#2025', legacyParams);
  delete envelope.kdfParams;
  key.fill(0);

  const decrypted = decryptWithPassword(envelope, 'LegacyPass#2025');
  assert.deepEqual(decrypted.data, payload);
  assert.deepEqual(decrypted.kdfParams, legacyParams);
  decrypted.key.fill(0);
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

test('resolveScryptParams 拦截非法或超大参数防止 DoS', () => {
  assert.deepEqual(resolveScryptParams({ N: 999999999, r: 8, p: 1 }), { N: 16384, r: 8, p: 1 });
  assert.deepEqual(resolveScryptParams({ N: 30000, r: 8, p: 1 }), { N: 16384, r: 8, p: 1 });
  assert.deepEqual(resolveScryptParams({ N: 65536, r: 100, p: 1 }), { N: 16384, r: 8, p: 1 });
  assert.deepEqual(resolveScryptParams({ N: 65536, r: 8, p: 1 }), { N: 65536, r: 8, p: 1 });
});
