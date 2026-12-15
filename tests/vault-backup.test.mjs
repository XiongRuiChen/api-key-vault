import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { VaultManager } from '../src/vault.mjs';
import { DEFAULT_SCRYPT_PARAMS, encryptWithPassword } from '../src/crypto.mjs';

test('保险库初始化、上锁、连续输错 3 次触发指数退避 429 与正确解锁', () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-vault-auth-'));
  try {
    const vault = new VaultManager(dataDir);
    const token = vault.setup('MyMasterPass#2026');
    assert.equal(vault.verifyToken(token), true);
    assert.equal(vault.verifyToken('invalid-token'), false);

    vault.lock();
    assert.equal(vault.isUnlocked(), false);
    assert.equal(vault.verifyToken(token), false);

    // 连续输错 3 次主密码（401），第 4 次必须触发 429 指数退避
    for (let i = 0; i < 3; i += 1) {
      assert.throws(() => vault.unlock('WrongPassword!'), (err) => err.statusCode === 401);
    }
    assert.throws(() => vault.unlock('MyMasterPass#2026'), (err) => err.statusCode === 429);
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('旧版 N=16384 保险库解锁时自动无感升级至 N=65536', () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-vault-upgrade-'));
  try {
    const legacyPayload = {
      version: 1,
      groups: ['主力'],
      entries: [
        {
          id: 'legacy-1',
          name: 'Legacy Relay',
          baseUrl: 'https://legacy.example/v1',
          apiKey: 'sk-legacy-1234',
        },
      ],
    };
    const { envelope, key } = encryptWithPassword(legacyPayload, 'LegacySecret#99', { N: 16384, r: 8, p: 1 });
    key.fill(0);
    fs.writeFileSync(path.join(dataDir, 'vault.enc.json'), JSON.stringify(envelope), 'utf8');

    const vault = new VaultManager(dataDir);
    vault.unlock('LegacySecret#99');
    assert.equal(vault.listEntries().length, 1);
    assert.equal(vault.listEntries()[0].keys[0].key, 'sk-legacy-1234');

    const upgraded = JSON.parse(fs.readFileSync(path.join(dataDir, 'vault.enc.json'), 'utf8'));
    assert.deepEqual(upgraded.kdfParams, DEFAULT_SCRYPT_PARAMS);
    vault.lock();
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('加密备份导出、明文二次验密导出，以及合并/覆盖恢复全流程', () => {
  const srcDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-vault-src-'));
  const dstDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-vault-dst-'));
  try {
    const src = new VaultManager(srcDir);
    src.setup('SourcePass#2026');
    src.createEntry({
      name: 'Relay Alpha',
      baseUrl: 'https://alpha.example/v1',
      keys: [
        { label: '主力 Key', key: 'sk-alpha-1' },
        { label: '备用 Key', key: 'sk-alpha-2' },
      ],
      group: '主力',
      tags: ['Claude', 'GPT'],
    });

    // 明文导出未给密码或密码错误必须拦截
    assert.throws(() => src.exportBackup('plain', ''), (err) => err.statusCode === 400);
    assert.throws(() => src.exportBackup('plain', 'WrongPass!'), /当前主密码错误/);

    // 明文导出验证正确主密码成功
    const plainBackup = src.exportBackup('plain', 'SourcePass#2026');
    assert.equal(plainBackup.entries.length, 1);

    // 加密备份导出
    const encBackup = src.exportBackup('encrypted');
    assert.equal(encBackup.cipher, 'aes-256-gcm');

    // 在另一个不同主密码的目标保险库中恢复加密备份（merge + replace）
    const dst = new VaultManager(dstDir);
    dst.setup('TargetPass#2026');
    dst.createEntry({
      name: 'Existing Relay',
      baseUrl: 'https://existing.example/v1',
      apiKey: 'sk-existing-1',
    });

    const mergeRes = dst.importBackup(encBackup, { mode: 'merge', backupPassword: 'SourcePass#2026' });
    assert.equal(mergeRes.imported, 1);
    assert.equal(dst.listEntries().length, 2);

    // 再次 merge 相同加密备份应自动去重不重复新增
    const dupRes = dst.importBackup(encBackup, { mode: 'merge', backupPassword: 'SourcePass#2026' });
    assert.equal(dupRes.imported, 0);
    assert.equal(dst.listEntries().length, 2);

    // replace 模式全量覆盖恢复
    const replaceRes = dst.importBackup(plainBackup, { mode: 'replace' });
    assert.equal(replaceRes.total, 1);
    assert.equal(dst.listEntries().length, 1);
    assert.equal(dst.listEntries()[0].name, 'Relay Alpha');
    assert.equal(dst.listEntries()[0].keys.length, 2);

    src.lock();
    dst.lock();
  } finally {
    fs.rmSync(srcDir, { recursive: true, force: true });
    fs.rmSync(dstDir, { recursive: true, force: true });
  }
});

test('同站多记录按入口无损合并 Key 并保留原命名', () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-vault-merge-'));
  try {
    const vault = new VaultManager(dataDir);
    vault.setup('MergePass#2026');
    vault.createEntry({
      name: '中转站A-主力',
      baseUrl: 'https://relay.example/v1',
      apiKey: 'sk-key-one',
      tags: ['GPT'],
    });
    vault.createEntry({
      name: '中转站A-备用',
      baseUrl: 'https://relay.example',
      apiKey: 'sk-key-two',
      tags: ['Claude'],
    });

    const preview = vault.previewMergeBySite();
    assert.equal(preview.groupCount, 1);
    assert.equal(preview.plan.length, 1);

    const res = vault.mergeBySite();
    assert.equal(res.mergedGroups, 1);
    assert.equal(vault.listEntries().length, 1);
    const merged = vault.listEntries()[0];
    assert.equal(merged.keys.length, 2);
    assert.ok(merged.tags.includes('GPT'));
    assert.ok(merged.tags.includes('Claude'));
    vault.lock();
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
