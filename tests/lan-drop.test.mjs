import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import '../public/lan-crypto.js';
import '../public/qrcode-lite.js';
import { createLanDropManager } from '../src/lan-drop.mjs';
import { VaultManager } from '../src/vault.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');
const LanCrypto = globalThis.LanCrypto;
const QrLite = globalThis.QrLite;

test('LanCrypto 纯 JS PBKDF2-SHA256 + AES-256-GCM 与 Node 原生 crypto 逐比特双向互通', async () => {
  const pin = '849201';
  const sessionSalt = 'a1b2c3d4e5f60708a1b2c3d4e5f60708';
  const payload = {
    text: 'sk-test-1234567890abcdef 中文密文测试 https://api.example.com/v1',
    attachment: { name: 'key.txt', type: 'text/plain', size: 12, dataBase64: 'aGVsbG8gd29ybGQ=' },
  };

  // 1. 纯 JS 加密 -> 纯 JS 解密 & Node 原生解密
  const env = await LanCrypto.encryptPayload(payload, pin, sessionSalt);
  assert.equal(env.v, 1);
  assert.equal(env.alg, 'AES-256-GCM');

  const decJs = await LanCrypto.decryptPayload(env, pin, sessionSalt);
  assert.deepEqual(decJs, payload);

  // Node 原生 PBKDF2 + AES-256-GCM 验证
  const saltBytes = Buffer.concat([
    Buffer.from(`${sessionSalt}:`, 'utf8'),
    Buffer.from(env.salt, 'base64'),
  ]);
  const key = crypto.pbkdf2Sync(Buffer.from(pin, 'utf8'), saltBytes, env.iter, 32, 'sha256');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(env.iv, 'base64'));
  decipher.setAAD(Buffer.from('akv-lan-drop-v1', 'utf8'));
  decipher.setAuthTag(Buffer.from(env.tag, 'base64'));
  const raw = Buffer.concat([decipher.update(Buffer.from(env.ct, 'base64')), decipher.final()]);
  assert.deepEqual(JSON.parse(raw.toString('utf8')), payload);

  // 2. 错误配对码与篡改密文必须失败
  await assert.rejects(() => LanCrypto.decryptPayload(env, '000000', sessionSalt));
  const tampered = { ...env, ct: Buffer.from(env.ct, 'base64').map((b, i) => (i === 0 ? b ^ 1 : b)).toString('base64') };
  await assert.rejects(() => LanCrypto.decryptPayload(tampered, pin, sessionSalt));
});

test('QrLite 零依赖二维码生成器输出标准矩阵与合法 SVG', () => {
  const url = 'http://192.168.1.88:54321/#pin=654321';
  const matrix = QrLite.generateMatrix(url);
  assert.ok(Array.isArray(matrix) && matrix.length >= 21);
  assert.equal(matrix.length, matrix[0].length);
  const svg = QrLite.toSvg(url, { size: 180, margin: 2 });
  assert.match(svg, /^<svg\b/);
  assert.match(svg, /<path\b/);
  assert.match(svg, /<\/svg>$/);
});

test('LAN Drop 临时服务：白名单隔离、端到端密文投递、阅后即焚、刷新配对码与停服清零', async () => {
  const manager = createLanDropManager({ publicDir: PUBLIC_DIR });
  try {
    assert.equal(manager.getStatus().running, false);

    const status = await manager.start();
    assert.equal(status.running, true);
    assert.ok(status.port > 0);
    assert.match(status.pin, /^\d{6}$/);

    const base = `http://127.0.0.1:${status.port}`;

    // 1. 静态文件白名单：允许 lan-drop.html，严格禁止访问主保险库 index.html / app.js
    const okHtml = await fetch(`${base}/`);
    assert.equal(okHtml.status, 200);
    const blockedVault = await fetch(`${base}/index.html`);
    assert.equal(blockedVault.status, 404);
    const blockedApp = await fetch(`${base}/app.js`);
    assert.equal(blockedApp.status, 404);

    // 2. 公开 info 接口不得泄露 PIN
    const infoRes = await fetch(`${base}/api/lan/info`);
    const info = await infoRes.json();
    assert.equal(info.ok, true);
    assert.equal(info.sessionSalt, status.sessionSalt);
    assert.equal(info.pin, undefined);

    // 3. 未授权请求拦截 401
    const unauth = await fetch(`${base}/api/lan/messages`);
    assert.equal(unauth.status, 401);

    // 4. 正确认证投递加密密文（阅后即焚）
    const authHash = LanCrypto.derivePinAuth(status.sessionSalt, status.pin);
    const envelope = await LanCrypto.encryptPayload({ text: 'sk-burn-after-read-secret' }, status.pin, status.sessionSalt);
    const postRes = await fetch(`${base}/api/lan/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Lan-Auth': authHash },
      body: JSON.stringify({ envelope, sender: '测试手机', burnAfterRead: true, ttlSeconds: 300, hasAttachment: false }),
    });
    assert.equal(postRes.status, 201);
    const created = await postRes.json();
    assert.equal(created.ok, true);

    // 5. 列表仅返回元数据，不含密文
    const listRes = await fetch(`${base}/api/lan/messages`, { headers: { 'X-Lan-Auth': authHash } });
    const listJson = await listRes.json();
    assert.equal(listJson.messages.length, 1);
    assert.equal(listJson.messages[0].envelope, undefined);

    // 6. 首次消费可解密，二次消费 404（阅后即焚生效）
    const consume1 = await fetch(`${base}/api/lan/messages/${created.message.id}/consume`, {
      method: 'POST',
      headers: { 'X-Lan-Auth': authHash },
    });
    assert.equal(consume1.status, 200);
    const c1 = await consume1.json();
    const plain = await LanCrypto.decryptPayload(c1.envelope, status.pin, status.sessionSalt);
    assert.equal(plain.text, 'sk-burn-after-read-secret');

    const consume2 = await fetch(`${base}/api/lan/messages/${created.message.id}/consume`, {
      method: 'POST',
      headers: { 'X-Lan-Auth': authHash },
    });
    assert.equal(consume2.status, 404);

    // 7. 刷新配对码后旧凭据失效
    const rotated = manager.rotatePin();
    assert.notEqual(rotated.sessionSalt, status.sessionSalt);
    const staleRes = await fetch(`${base}/api/lan/messages`, { headers: { 'X-Lan-Auth': authHash } });
    assert.equal(staleRes.status, 401);

    // 8. 停服后状态清零
    await manager.stop();
    assert.equal(manager.getStatus().running, false);
    assert.equal(manager.getStatus().pin, null);
  } finally {
    await manager.stop();
  }
});

test('LAN 双向加密同步：移动端提案 -> 桌面端解密无损合并 -> 加密发布 -> 移动端阅后即焚取回', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-lan-sync-'));
  const vault = new VaultManager(tmpDir);
  const manager = createLanDropManager({ publicDir: PUBLIC_DIR });

  try {
    // 1. 初始化桌面端保险库并写入初始数据
    vault.setup('StrongPass1234');
    const desktopShared = vault.createEntry({
      name: '共享中转站（桌面旧名）',
      baseUrl: 'https://relay.example.com/v1',
      keys: [
        { label: '共同 Key', key: 'sk-common-key-001', note: '桌面备注' },
        { label: '桌面独有 Key', key: 'sk-desktop-only-002' },
      ],
      group: '主力',
      tags: ['桌面标签', '高速'],
      notes: '桌面原有说明',
      models: ['gpt-4o'],
      pinned: true,
    });
    // 模拟桌面记录时间较早
    desktopShared.updatedAt = '2026-01-01T10:00:00.000Z';

    vault.createEntry({
      name: '桌面独有站点',
      baseUrl: 'https://desktop-only.example.com',
      apiKey: 'sk-desktop-site-999',
      group: '备用',
    });

    // 2. 启动局域网快传服务
    const status = await manager.start();
    const base = `http://127.0.0.1:${status.port}`;
    const authHash = LanCrypto.derivePinAuth(status.sessionSalt, status.pin);

    // 3. 移动端构造本地快照并端到端加密后发起同步提案
    const mobileSnapshot = {
      groups: ['主力', '移动端分组'],
      entries: [
        {
          id: 'mobile-different-id',
          // 末尾带 /v1/chat/completions，验证按规范化 baseUrl 命中同一站点
          name: '共享中转站（移动新版）',
          baseUrl: 'https://relay.example.com/v1/chat/completions',
          keys: [
            { label: '共同 Key', key: 'sk-common-key-001' },
            { label: '移动独有 Key', key: 'sk-mobile-only-003', note: '手机端新增' },
          ],
          group: '移动端分组',
          tags: ['移动标签', '高速'],
          notes: '', // 空字符串不得覆盖桌面端的非空 notes
          models: ['gpt-4o', 'claude-3-7-sonnet'],
          pinned: false,
          updatedAt: '2026-06-01T12:00:00.000Z',
        },
        {
          id: 'mobile-new-site-id',
          name: '移动独有站点',
          baseUrl: 'https://mobile-only.example.com/v1',
          apiKey: 'sk-mobile-site-888',
          group: '移动端分组',
          tags: ['手机'],
          updatedAt: '2026-06-01T12:05:00.000Z',
        },
      ],
    };

    const proposeEnvelope = await LanCrypto.encryptPayload(mobileSnapshot, status.pin, status.sessionSalt);
    const proposeRes = await fetch(`${base}/api/lan/sync/propose`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Lan-Auth': authHash },
      body: JSON.stringify({ deviceName: 'Pixel 9 Pro', envelope: proposeEnvelope }),
    });
    assert.equal(proposeRes.status, 201);
    const proposed = await proposeRes.json();
    assert.equal(proposed.ok, true);
    assert.ok(proposed.id);

    // 4. 在桌面端尚未发布结果前，移动端轮询应返回 202 pending
    const pollPending = await fetch(`${base}/api/lan/sync/result/${proposed.id}`, {
      headers: { 'X-Lan-Auth': authHash },
    });
    assert.equal(pollPending.status, 202);
    const pollPendingJson = await pollPending.json();
    assert.equal(pollPendingJson.pending, true);

    // getStatus() 仅暴露摘要，不泄露密文；getPendingSync() 返回完整密文信封
    const statusWithPending = manager.getStatus();
    assert.equal(statusWithPending.pendingSync.id, proposed.id);
    assert.equal(statusWithPending.pendingSync.deviceName, 'Pixel 9 Pro');
    assert.equal(statusWithPending.pendingSync.envelope, undefined);

    const pending = manager.getPendingSync();
    assert.equal(pending.id, proposed.id);

    // 5. 桌面端解密提案并执行无损合并
    const decryptedRemote = await LanCrypto.decryptPayload(pending.envelope, status.pin, status.sessionSalt);
    const mergeResult = vault.mergeRemoteSnapshot(decryptedRemote.entries, decryptedRemote.groups);

    assert.equal(mergeResult.added, 1);
    assert.equal(mergeResult.updated, 1);
    assert.equal(mergeResult.mergedKeys, 1);
    assert.equal(mergeResult.totalEntries, 3);
    assert.ok(mergeResult.snapshot.groups.includes('移动端分组'));
    assert.ok(mergeResult.snapshot.groups.includes('主力'));

    const mergedShared = mergeResult.snapshot.entries.find((e) => e.id === desktopShared.id);
    assert.ok(mergedShared);
    // 移动端 updatedAt 更新 -> 采纳新版名称、分组、模型列表
    assert.equal(mergedShared.name, '共享中转站（移动新版）');
    assert.equal(mergedShared.group, '移动端分组');
    assert.deepEqual(mergedShared.models, ['gpt-4o', 'claude-3-7-sonnet']);
    // 空值不覆盖非空值 -> 保留桌面原有说明
    assert.equal(mergedShared.notes, '桌面原有说明');
    // 标签取并集
    assert.deepEqual(new Set(mergedShared.tags), new Set(['桌面标签', '高速', '移动标签']));
    // 双方所有唯一 Key 无损保留并去重
    assert.deepEqual(
      mergedShared.keys.map((k) => k.key),
      ['sk-common-key-001', 'sk-desktop-only-002', 'sk-mobile-only-003'],
    );

    // 6. 桌面端加密合并后的全量快照并发布结果
    const mergedEnvelope = await LanCrypto.encryptPayload(mergeResult.snapshot, status.pin, status.sessionSalt);
    const pub = manager.publishSyncResult(proposed.id, mergedEnvelope);
    assert.equal(pub.ok, true);
    assert.equal(manager.getPendingSync(), null);

    // 7. 移动端首次拉取成功并可解密出完整合并快照
    const res1 = await fetch(`${base}/api/lan/sync/result/${proposed.id}`, {
      headers: { 'X-Lan-Auth': authHash },
    });
    assert.equal(res1.status, 200);
    const res1Json = await res1.json();
    assert.equal(res1Json.ok, true);
    assert.equal(res1Json.id, proposed.id);

    const decryptedMerged = await LanCrypto.decryptPayload(res1Json.envelope, status.pin, status.sessionSalt);
    assert.equal(decryptedMerged.entries.length, 3);
    assert.ok(decryptedMerged.entries.some((e) => e.name === '桌面独有站点'));
    assert.ok(decryptedMerged.entries.some((e) => e.name === '移动独有站点'));

    // 8. 二次拉取返回 404（阅后即焚生效）
    const res2 = await fetch(`${base}/api/lan/sync/result/${proposed.id}`, {
      headers: { 'X-Lan-Auth': authHash },
    });
    assert.equal(res2.status, 404);

    // 9. 验证拒绝同步提案后返回 404
    const rejectProposeRes = await fetch(`${base}/api/lan/sync/propose`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Lan-Auth': authHash },
      body: JSON.stringify({ deviceName: 'Test Phone', envelope: proposeEnvelope }),
    });
    const rejectProposed = await rejectProposeRes.json();
    manager.rejectPendingSync(rejectProposed.id);
    assert.equal(manager.getPendingSync(), null);

    const afterReject = await fetch(`${base}/api/lan/sync/result/${rejectProposed.id}`, {
      headers: { 'X-Lan-Auth': authHash },
    });
    assert.equal(afterReject.status, 404);

    // 10. 验证手机删除墓碑（deletedIds）同步到电脑端，以及电脑端主密码二次校验
    assert.throws(() => vault.verifyMasterPassword('WrongPassword!'), /当前主密码错误/);
    vault.verifyMasterPassword('StrongPass1234');

    const toDeleteEntry = vault.createEntry({
      name: '待手机删除站点',
      baseUrl: 'https://to-delete.example.com/v1',
      apiKey: 'sk-to-delete-001',
      group: '测试观察',
    });
    const delMerge = vault.mergeRemoteSnapshot(
      [],
      [],
      { [toDeleteEntry.id]: new Date(Date.now() + 5000).toISOString() },
    );
    assert.equal(delMerge.deleted, 1);
    assert.equal(vault.getEntry(toDeleteEntry.id), null);
  } finally {
    await manager.stop();
    vault.lock();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
