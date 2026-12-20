import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { VaultManager } from '../src/vault.mjs';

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
