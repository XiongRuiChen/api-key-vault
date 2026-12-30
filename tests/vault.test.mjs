import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { VaultManager } from '../src/vault.mjs';
import { normalizeEntry } from '../src/vault/backup-store.mjs';
import { clampRemoteTimestamp, mergeRemoteVaultSnapshot } from '../src/vault/sync-merge.mjs';

test('mergeRemoteSnapshot 自动记录同步前快照并返回准确 summary 与 snapshotId，无变更时不产生空快照', () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-sync-history-'));
  try {
    const vault = new VaultManager(dataDir);
    vault.setup('SyncPass#2026');

    const entryA = vault.createEntry({
      name: 'Alpha Relay',
      baseUrl: 'https://alpha.example/v1',
      apiKey: 'sk-alpha-secret-111',
      group: '主力',
    });
    const entryB = vault.createEntry({
      name: 'Beta Relay',
      baseUrl: 'https://beta.example/v1',
      apiKey: 'sk-beta-secret-222',
      group: '备用',
    });

    const futureIso = new Date(Date.now() + 60_000).toISOString();
    const mergeRes = vault.mergeRemoteSnapshot(
      [
        {
          id: entryA.id,
          name: 'Alpha Relay Updated',
          baseUrl: 'https://alpha.example/v1',
          apiKey: 'sk-alpha-secret-111',
          group: '主力',
          updatedAt: futureIso,
        },
        {
          id: 'remote-gamma-1',
          name: 'Gamma Relay',
          baseUrl: 'https://gamma.example/v1',
          apiKey: 'sk-gamma-secret-333',
          group: '手机新增分组',
          updatedAt: futureIso,
        },
      ],
      ['手机新增分组'],
      { [entryB.id]: futureIso },
      { source: 'iPhone 16 Pro' },
    );

    assert.equal(mergeRes.added, 1);
    assert.equal(mergeRes.updated, 1);
    assert.equal(mergeRes.deleted, 1);
    assert.ok(mergeRes.snapshotId);

    const history = vault.listSyncHistory();
    assert.equal(history.length, 1);
    assert.equal(history[0].id, mergeRes.snapshotId);
    assert.equal(history[0].source, 'iPhone 16 Pro');
    assert.deepEqual(history[0].summary, { added: 1, updated: 1, deleted: 1 });
    assert.equal(history[0].entryCount, 2);

    // 再次合并空变更不应新增噪音快照
    const noopRes = vault.mergeRemoteSnapshot([], [], {}, { source: 'Noop Device' });
    assert.equal(noopRes.added, 0);
    assert.equal(noopRes.updated, 0);
    assert.equal(noopRes.deleted, 0);
    assert.equal(noopRes.snapshotId, null);
    assert.equal(vault.listSyncHistory().length, 1);

    vault.lock();
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('listSyncHistory 仅返回快照元数据，绝不泄露明文 API Key', () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-sync-noleak-'));
  try {
    const vault = new VaultManager(dataDir);
    vault.setup('NoLeakPass#2026');

    vault.createEntry({
      name: 'Secret Provider',
      baseUrl: 'https://secret.example/v1',
      apiKey: 'sk-top-secret-plaintext-999999',
      group: '主力',
    });

    vault.mergeRemoteSnapshot(
      [
        {
          id: 'remote-new-1',
          name: 'Remote Provider',
          baseUrl: 'https://remote.example/v1',
          apiKey: 'sk-remote-plaintext-888888',
          group: '备用',
        },
      ],
      [],
      {},
      { source: 'Pixel 9' },
    );

    const history = vault.listSyncHistory();
    assert.equal(history.length, 1);
    assert.equal('entries' in history[0], false);
    assert.equal('groups' in history[0], false);

    const serialized = JSON.stringify(history);
    assert.equal(serialized.includes('sk-top-secret-plaintext-999999'), false);
    assert.equal(serialized.includes('sk-remote-plaintext-888888'), false);

    vault.lock();
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('rollbackSyncSnapshot 精确恢复同步前的条目与分组并持久化到磁盘，同时支持最多保留 5 条历史', () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-sync-rollback-'));
  try {
    const vault = new VaultManager(dataDir);
    vault.setup('RollbackPass#2026');

    const origEntry = vault.createEntry({
      name: 'Origin Relay',
      baseUrl: 'https://origin.example/v1',
      apiKey: 'sk-origin-key-001',
      group: '主力',
    });
    const preGroups = [...vault.listGroups()];

    // 连续触发 6 次有效同步，验证上限为 5 条
    let firstSnapId = null;
    for (let i = 1; i <= 6; i += 1) {
      const res = vault.mergeRemoteSnapshot(
        [
          {
            id: `remote-batch-${i}`,
            name: `Remote ${i}`,
            baseUrl: `https://remote-${i}.example/v1`,
            apiKey: `sk-remote-key-${i}`,
            group: `远端分组${i}`,
          },
        ],
        [`远端分组${i}`],
        {},
        { source: `Device #${i}` },
      );
      if (i === 1) firstSnapId = res.snapshotId;
    }

    const histBeforeRollback = vault.listSyncHistory();
    assert.equal(histBeforeRollback.length, 5);
    assert.equal(histBeforeRollback.some((h) => h.id === firstSnapId), false);
    assert.equal(vault.listEntries().length, 7);

    // 回滚到第 2 次同步前的状态（即仅有 origEntry + remote-batch-1）
    const targetSnap = histBeforeRollback[histBeforeRollback.length - 1];
    const rollbackRes = vault.rollbackSyncSnapshot(targetSnap.id);
    assert.equal(rollbackRes.restored, true);
    assert.equal(rollbackRes.snapshotId, targetSnap.id);
    assert.equal(rollbackRes.entryCount, 2);
    assert.equal(vault.listEntries().length, 2);
    assert.ok(vault.listEntries().some((e) => e.id === origEntry.id && e.apiKey === 'sk-origin-key-001'));
    assert.ok(vault.listEntries().some((e) => e.id === 'remote-batch-1'));
    assert.ok(vault.listGroups().includes('远端分组1'));
    assert.equal(vault.listGroups().includes('远端分组6'), false);
    assert.equal(vault.listGroups().length, preGroups.length + 1);

    // 已回滚的快照应从列表中移除，再次回滚返回 404
    assert.equal(vault.listSyncHistory().some((h) => h.id === targetSnap.id), false);
    assert.throws(() => vault.rollbackSyncSnapshot(targetSnap.id), (err) => err.statusCode === 404);
    assert.throws(() => vault.rollbackSyncSnapshot(''), (err) => err.statusCode === 400);

    // 关闭后用全新实例从磁盘重新解锁，验证回滚结果已原子持久化
    vault.lock();
    const reopened = new VaultManager(dataDir);
    reopened.unlock('RollbackPass#2026');
    assert.equal(reopened.listEntries().length, 2);
    assert.ok(reopened.listEntries().some((e) => e.id === origEntry.id && e.apiKey === 'sk-origin-key-001'));
    assert.equal(reopened.listGroups().includes('远端分组6'), false);
    reopened.lock();
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('lock() 会彻底清空内存中的 syncHistory', () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-sync-lockclear-'));
  try {
    const vault = new VaultManager(dataDir);
    vault.setup('LockClear#2026');

    vault.mergeRemoteSnapshot(
      [
        {
          id: 'remote-lock-1',
          name: 'Lock Test Relay',
          baseUrl: 'https://locktest.example/v1',
          apiKey: 'sk-lock-test-1',
          group: '主力',
        },
      ],
      [],
      {},
      { source: 'Android Phone' },
    );

    assert.equal(vault.listSyncHistory().length, 1);

    vault.lock();
    assert.equal(vault.syncHistory.length, 0);
    assert.throws(() => vault.listSyncHistory(), (err) => err.statusCode === 401);

    vault.unlock('LockClear#2026');
    assert.deepEqual(vault.listSyncHistory(), []);
    vault.lock();
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('主密码含中文、日文与复杂 Unicode 符号时加解密与验密完全准确', () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-unicode-pass-'));
  try {
    const unicodePass = '密钥金库#キー🔐2026·αβγ!';
    const vault = new VaultManager(dataDir);
    vault.setup(unicodePass);

    vault.createEntry({
      name: 'Unicode 测试站点',
      baseUrl: 'https://unicode.example/v1',
      apiKey: 'sk-unicode-secret-值-999',
      group: '测试',
    });
    vault.lock();

    const reopened = new VaultManager(dataDir);
    assert.throws(() => reopened.unlock('密钥金库#キー🔐2026·αβγ?'), (err) => err.statusCode === 401);
    reopened.unlock(unicodePass);
    assert.doesNotThrow(() => reopened.verifyMasterPassword(unicodePass));
    assert.throws(() => reopened.verifyMasterPassword('wrong-unicode-密码'), (err) => err.statusCode === 401 || err.statusCode === 403);

    const list = reopened.listEntries();
    assert.equal(list.length, 1);
    assert.equal(list[0].apiKey, 'sk-unicode-secret-值-999');
    reopened.lock();
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('大容量保险库压测：500 条中转站记录原子落盘、重启解密与完整校验', () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-large-vault-'));
  try {
    const pass = 'LargeVaultStress#2026';
    const vault = new VaultManager(dataDir);
    vault.setup(pass);

    const batch = [];
    for (let i = 0; i < 500; i += 1) {
      batch.push({
        id: `stress-entry-${i}`,
        name: `Stress Relay #${i}`,
        baseUrl: `https://relay-${i}.example.com/v1`,
        apiKey: `sk-stress-${String(i).padStart(4, '0')}-${'x'.repeat(32)}`,
        group: i % 2 === 0 ? '主力' : '备用',
        models: ['gpt-4o', 'claude-3-7-sonnet', 'gemini-2.5-pro'],
        notes: `批量压测备注 ${i}`,
      });
    }

    const res = vault.mergeRemoteSnapshot(batch, ['主力', '备用'], {}, { source: 'StressBatch' });
    assert.equal(res.added, 500);
    assert.equal(vault.listEntries().length, 500);
    vault.lock();

    const reopened = new VaultManager(dataDir);
    reopened.unlock(pass);
    const entries = reopened.listEntries();
    assert.equal(entries.length, 500);
    const sample = entries.find((e) => e.id === 'stress-entry-499');
    assert.ok(sample);
    assert.equal(sample.apiKey, `sk-stress-0499-${'x'.repeat(32)}`);
    reopened.lock();
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('并发错误解锁尝试下状态一致且触发退避限流，冷却后正确密码可正常解锁', async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-race-unlock-'));
  try {
    const pass = 'RaceSafePass#2026';
    const vault = new VaultManager(dataDir);
    vault.setup(pass);
    vault.createEntry({
      name: 'Race Relay',
      baseUrl: 'https://race.example/v1',
      apiKey: 'sk-race-ok',
      group: '主力',
    });
    vault.lock();

    const attempts = await Promise.all(
      Array.from({ length: 6 }, (_, idx) =>
        Promise.resolve().then(() => {
          try {
            vault.unlock(`wrong-pass-${idx}`);
            return { ok: true };
          } catch (err) {
            return { ok: false, statusCode: err.statusCode };
          }
        }),
      ),
    );

    assert.equal(attempts.every((a) => !a.ok), true);
    assert.equal(attempts.some((a) => a.statusCode === 429), true);
    assert.equal(vault.isUnlocked(), false);

    // 模拟冷却时间过后使用正确密码解锁
    vault.lockoutUntil = 0;
    vault.unlock(pass);
    assert.equal(vault.isUnlocked(), true);
    assert.equal(vault.listEntries().length, 1);
    vault.lock();
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('listEntries 与 getEntry 返回深拷贝，外部修改不会污染保险库内部状态', () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-deep-clone-'));
  try {
    const vault = new VaultManager(dataDir);
    vault.setup('CloneGuard#2026');
    const created = vault.createEntry({
      name: 'Original Relay',
      baseUrl: 'https://orig.example/v1',
      apiKey: 'sk-orig-secret-1',
      tags: ['GPT'],
    });

    const listed = vault.listEntries();
    listed[0].name = 'Tampered Name';
    listed[0].keys[0].key = 'sk-tampered';
    listed[0].tags.push('Injected');

    const fetched = vault.getEntry(created.id);
    assert.equal(fetched.name, 'Original Relay');
    assert.equal(fetched.keys[0].key, 'sk-orig-secret-1');
    assert.deepEqual(fetched.tags, ['GPT']);

    fetched.name = 'Tampered Again';
    assert.equal(vault.getEntry(created.id).name, 'Original Relay');
    vault.lock();
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('磁盘持久化失败时不污染内存状态且自动清理残留临时文件', (t) => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-persist-fail-'));
  try {
    const vault = new VaultManager(dataDir);
    vault.setup('PersistSafe#2026');
    const entry = vault.createEntry({
      name: 'Stable Relay',
      baseUrl: 'https://stable.example/v1',
      apiKey: 'sk-stable-1',
      group: '主力',
    });

    t.mock.method(fs, 'renameSync', () => {
      throw Object.assign(new Error('EACCES: simulated write failure'), { code: 'EACCES' });
    });

    assert.throws(() => vault.createEntry({
      name: 'Should Fail',
      baseUrl: 'https://fail.example/v1',
      apiKey: 'sk-fail-1',
    }), /simulated write failure/);
    assert.throws(() => vault.updateEntry(entry.id, { name: 'Dirty Name' }), /simulated write failure/);
    assert.throws(() => vault.deleteEntry(entry.id), /simulated write failure/);
    assert.throws(() => vault.addGroup('失败分组'), /simulated write failure/);
    assert.throws(() => vault.renameGroup('主力', '改名失败'), /simulated write failure/);
    assert.throws(() => vault.deleteGroup('主力'), /simulated write failure/);

    // 内存状态必须与失败前完全一致
    const entries = vault.listEntries();
    assert.equal(entries.length, 1);
    assert.equal(entries[0].name, 'Stable Relay');
    assert.equal(entries[0].group, '主力');
    assert.equal(vault.listGroups().includes('主力'), true);
    assert.equal(vault.listGroups().includes('失败分组'), false);

    // 临时文件已被清理，不存在残留 .tmp
    const leftoverTmp = fs.readdirSync(dataDir).filter((name) => name.endsWith('.tmp'));
    assert.deepEqual(leftoverTmp, []);
    vault.lock();
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('normalizeEntry 严格清洗 lastTest / lastPing / lastBalance 中的 XSS 载荷与非法键', () => {
  const entry = normalizeEntry({
    name: 'Sanitize Relay',
    baseUrl: 'https://sanitize.example/v1',
    apiKey: 'sk-clean-1',
    lastTest: {
      ok: true,
      status: 200,
      latencyMs: '<img src=x onerror=alert(1)>',
      evilProp: '<script>alert(1)</script>',
      requestUrl: 'javascript:alert(1)',
      testedAt: '2026-01-01T00:00:00Z',
    },
    lastPing: {
      ok: true,
      status: 200,
      ttftMs: '<svg/onload=alert(1)>',
      latencyMs: 180,
      model: 'gpt-4o',
      injectedHtml: '<b>xss</b>',
      testedAt: '2026-01-01T00:00:00Z',
    },
    lastBalance: {
      ok: true,
      remainingUsd: 12.5,
      currency: '<img src=x onerror=alert(1)>',
      extraEvil: { nested: true },
      checkedAt: '2026-01-01T00:00:00Z',
    },
  });

  assert.equal(entry.lastTest.latencyMs, null);
  assert.equal(entry.lastTest.requestUrl, '');
  assert.equal('evilProp' in entry.lastTest, false);

  assert.equal(entry.lastPing.ttftMs, null);
  assert.equal(entry.lastPing.latencyMs, 180);
  assert.equal(entry.lastPing.model, 'gpt-4o');
  assert.equal('injectedHtml' in entry.lastPing, false);

  assert.equal(entry.lastBalance.currency, '$');
  assert.equal(entry.lastBalance.remainingUsd, 12.5);
  assert.equal('extraEvil' in entry.lastBalance, false);
});

test('sync-merge 钳制 2099 年未来时间戳，防止恶意远端条目或墓碑永久覆盖本地较新编辑', () => {
  const baseNow = Date.parse('2026-06-01T12:00:00.000Z');
  const clamped = clampRemoteTimestamp('2099-01-01T00:00:00Z', baseNow);
  assert.equal(clamped.ms, baseNow + 5 * 60 * 1000);
  assert.equal(clamped.iso, '2026-06-01T12:05:00.000Z');
  assert.deepEqual(clampRemoteTimestamp('not-a-date', baseNow), { ms: 0, iso: null });

  // 本地条目在 12:10 编辑（晚于 12:00 + 5 分钟的钳制上限），远端伪造 2099 时间戳必须被钳制并由本地胜出
  const localEntry = {
    id: 'entry-clamp-1',
    name: 'Local Newer Name',
    baseUrl: 'https://clamp.example/v1',
    apiKey: 'sk-local-1',
    keys: [{ id: 'k1', label: '默认 Key', key: 'sk-local-1', note: '', lastBalance: null }],
    group: '主力',
    updatedAt: '2026-06-01T12:10:00.000Z',
    createdAt: '2026-06-01T10:00:00.000Z',
  };

  const merged = mergeRemoteVaultSnapshot({
    localEntries: [localEntry],
    localGroups: ['主力'],
    remoteEntries: [
      {
        id: 'entry-clamp-1',
        name: 'Rogue 2099 Name',
        baseUrl: 'https://clamp.example/v1',
        apiKey: 'sk-local-1',
        group: '主力',
        updatedAt: '2099-01-01T00:00:00Z',
      },
    ],
    remoteDeletedIds: {
      'entry-clamp-1': '2099-01-01T00:00:00Z',
    },
    nowMs: baseNow,
  });

  assert.equal(merged.deleted, 0);
  assert.equal(merged.entries.length, 1);
  assert.equal(merged.entries[0].name, 'Local Newer Name');
  assert.equal(merged.entries[0].updatedAt, '2026-06-01T12:10:00.000Z');
});

test('红队回归：缺省或畸形时间戳的远端条目不得覆盖本地条目，同批墓碑不复活', () => {
  const baseNow = Date.parse('2026-06-01T12:00:00.000Z');
  const localEntry = {
    id: 'entry-no-ts-1',
    name: 'Local Valid Name',
    baseUrl: 'https://valid.example/v1',
    apiKey: 'sk-local-valid',
    keys: [{ id: 'k1', label: '默认 Key', key: 'sk-local-valid', note: '', lastBalance: null }],
    group: '主力',
    notes: '本地最新备注',
    updatedAt: '2026-05-01T00:00:00.000Z',
    createdAt: '2026-04-01T00:00:00.000Z',
  };

  const merged = mergeRemoteVaultSnapshot({
    localEntries: [localEntry],
    localGroups: ['主力'],
    remoteEntries: [
      // 缺少 updatedAt 与 createdAt（或畸形字符串）的远端条目
      {
        id: 'entry-no-ts-1',
        name: 'Stale Missing-TS Name',
        baseUrl: 'https://valid.example/v1',
        apiKey: 'sk-local-valid',
        group: '旧分组',
        notes: '无时间戳旧备注',
        updatedAt: 'invalid-date',
        createdAt: '',
      },
      // 同时出现在 incomingDeleted 中的远端条目不得被重新新增复活
      {
        id: 'entry-dead-1',
        name: 'Zombie Entry',
        baseUrl: 'https://zombie.example/v1',
        apiKey: 'sk-zombie',
        updatedAt: '2026-05-10T00:00:00.000Z',
      },
    ],
    remoteDeletedIds: {
      'entry-dead-1': '2026-05-11T00:00:00.000Z',
    },
    nowMs: baseNow,
  });

  assert.equal(merged.entries.length, 1);
  assert.equal(merged.entries[0].name, 'Local Valid Name', '无时间戳远端条目绝不能覆盖本地较新条目');
  assert.equal(merged.entries[0].notes, '本地最新备注');
  assert.equal(merged.entries[0].group, '主力');
});
