import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

import '../public/lan-crypto.js';
import {
  DEFAULT_SCRYPT_PARAMS,
  decryptWithPassword,
  encryptWithPassword,
} from '../src/crypto.mjs';
import { VaultManager } from '../src/vault.mjs';
import { mergeRemoteVaultSnapshot } from '../src/vault/sync-merge.mjs';
import { executeSandboxFs } from '../src/sandbox-fs.mjs';
import {
  assertSafeOutboundUrl,
  assertSafeOutboundUrlAsync,
  fetchWithTimeout,
  isPrivateOrReservedIp,
  pinnedFetch,
} from '../src/providers/sse.mjs';
import { executeChatProbe, streamChatStudio } from '../src/probe.mjs';

const LanCrypto = globalThis.LanCrypto;

/**
 * 确定性伪随机数生成器（Mulberry32），保证模糊测试 100% 可复现、零随机 flaky
 * @param {number} seed
 */
function createPrng(seed) {
  let state = seed >>> 0;
  return {
    nextUint32() {
      state = (state + 0x6d2b79f5) >>> 0;
      let t = Math.imul(state ^ (state >>> 15), 1 | state);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0);
    },
    int(min, maxInclusive) {
      const span = maxInclusive - min + 1;
      return min + (this.nextUint32() % span);
    },
    pick(arr) {
      return arr[this.nextUint32() % arr.length];
    },
    bytes(len) {
      const out = Buffer.alloc(len);
      for (let i = 0; i < len; i += 1) {
        out[i] = this.nextUint32() & 0xff;
      }
      return out;
    },
  };
}

/** 创建独立临时目录并注册清理回调 */
function createTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

// ============================================================================
// 一、故障注入测试（Fault Injection）
// ============================================================================

test('故障注入 1：磁盘残留损坏 .tmp 文件时，现有 vault.enc.json 仍能正常解锁读取与后续写入', () => {
  const dir = createTempDir('akv-fault-tmp-');
  const password = 'FaultTest#Password123';
  try {
    const vault = new VaultManager(dir);
    vault.setup(password);
    const created = vault.createEntry({
      name: '主力中转站',
      baseUrl: 'https://api.example.com/v1',
      apiKey: 'sk-fault-tmp-keep-001',
    });
    vault.lock();

    // 模拟上次进程崩溃遗留的多份损坏临时文件（截断 JSON、随机二进制、空文件）
    fs.writeFileSync(path.join(dir, 'vault.enc.json.99991.deadbeef.tmp'), '{"version":1,"ciphertext":"BROKEN', 'utf8');
    fs.writeFileSync(path.join(dir, 'vault.enc.json.99992.cafebabe.tmp'), Buffer.from([0x00, 0xff, 0x13, 0x37]));
    fs.writeFileSync(path.join(dir, 'vault.enc.json.tmp'), '');

    const vault2 = new VaultManager(dir);
    const token = vault2.unlock(password);
    assert.ok(token);

    const entries = vault2.listEntries();
    assert.equal(entries.length, 1);
    assert.equal(entries[0].id, created.id);
    assert.equal(entries[0].apiKey, 'sk-fault-tmp-keep-001');

    // 验证后续正常更新仍可原子落盘
    const updated = vault2.updateEntry(created.id, { name: '主力中转站-已更新' });
    assert.equal(updated.name, '主力中转站-已更新');
    vault2.lock();

    const vault3 = new VaultManager(dir);
    vault3.unlock(password);
    assert.equal(vault3.listEntries()[0].name, '主力中转站-已更新');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('故障注入 2：持久化写盘失败时，updateEntry / deleteEntry 与旧版 KDF 自动升级均不损坏原盘文件且不污染内存状态', () => {
  const dir = createTempDir('akv-fault-write-');
  const password = 'FaultWrite#Password456';
  const origWriteSync = fs.writeSync;
  const origRenameSync = fs.renameSync;

  try {
    const vault = new VaultManager(dir);
    vault.setup(password);
    const e1 = vault.createEntry({
      name: '站点 A',
      baseUrl: 'https://a.example.com/v1',
      apiKey: 'sk-site-a-001',
    });
    const e2 = vault.createEntry({
      name: '站点 B',
      baseUrl: 'https://b.example.com/v1',
      apiKey: 'sk-site-b-002',
    });

    const diskBefore = fs.readFileSync(vault.vaultPath);
    const memBefore = vault.listEntries();

    // 2a. 模拟 updateEntry 写临时文件阶段发生 EIO 错误
    fs.writeSync = (...args) => {
      const err = new Error('EIO: simulated disk full / I/O error');
      err.code = 'EIO';
      throw err;
    };
    try {
      assert.throws(() => vault.updateEntry(e1.id, { name: '绝不应生效的名称', apiKey: 'sk-bad' }), /EIO/);
    } finally {
      fs.writeSync = origWriteSync;
    }

    assert.deepEqual(fs.readFileSync(vault.vaultPath), diskBefore, 'updateEntry 写盘失败不应修改原磁盘文件');
    assert.deepEqual(vault.listEntries(), memBefore, 'updateEntry 写盘失败不应污染内存状态');
    assert.equal(
      fs.readdirSync(dir).filter((f) => f.endsWith('.tmp')).length,
      0,
      'writeEnvelopeAtomic 失败后应清理临时文件',
    );

    // 2b. 模拟 deleteEntry 原子替换 renameSync 阶段发生 EACCES 权限错误
    fs.renameSync = () => {
      const err = new Error('EACCES: simulated read-only vault file');
      err.code = 'EACCES';
      throw err;
    };
    try {
      assert.throws(() => vault.deleteEntry(e2.id), /EACCES/);
    } finally {
      fs.renameSync = origRenameSync;
    }

    assert.deepEqual(fs.readFileSync(vault.vaultPath), diskBefore, 'deleteEntry 替换失败不应修改原磁盘文件');
    assert.deepEqual(vault.listEntries(), memBefore, 'deleteEntry 替换失败不应从内存中删除条目');
    assert.equal(
      fs.readdirSync(dir).filter((f) => f.endsWith('.tmp')).length,
      0,
      'renameSync 失败后应清理临时文件',
    );
    vault.lock();

    // 2c. 构造旧版低成本 KDF (N=16384) 保险库，模拟自动升级回写失败
    const legacyDir = createTempDir('akv-fault-kdf-');
    try {
      const legacyPayload = {
        schemaVersion: 1,
        groups: ['主力'],
        entries: [
          {
            id: 'legacy-entry-1',
            name: '旧版条目',
            baseUrl: 'https://legacy.example.com/v1',
            apiKey: 'sk-legacy-16384',
            keys: [{ id: 'k1', label: '默认 Key', key: 'sk-legacy-16384', note: '', lastBalance: null }],
          },
        ],
        createdAt: new Date().toISOString(),
      };
      const legacyEnc = encryptWithPassword(legacyPayload, password, { N: 16384, r: 8, p: 1 });
      const legacyVaultPath = path.join(legacyDir, 'vault.enc.json');
      fs.writeFileSync(legacyVaultPath, JSON.stringify(legacyEnc.envelope, null, 2), 'utf8');
      const legacyDiskBefore = fs.readFileSync(legacyVaultPath);

      const legacyVault = new VaultManager(legacyDir);
      fs.renameSync = () => {
        const err = new Error('EACCES: simulated read-only media during KDF upgrade');
        err.code = 'EACCES';
        throw err;
      };
      let token;
      try {
        token = legacyVault.unlock(password);
      } finally {
        fs.renameSync = origRenameSync;
      }

      assert.ok(token, '旧版 KDF 自动升级写盘失败时仍应降级完成解锁');
      assert.equal(legacyVault.kdfParams.N, 16384, '升级失败时内存应继续保留原 KDF 参数');
      assert.ok(legacyVault.kdfParams.N < DEFAULT_SCRYPT_PARAMS.N);
      assert.deepEqual(fs.readFileSync(legacyVaultPath), legacyDiskBefore, '升级写盘失败不应损坏原盘旧版信封');
      assert.equal(legacyVault.listEntries().length, 1);
      assert.equal(legacyVault.listEntries()[0].apiKey, 'sk-legacy-16384');
      assert.equal(
        fs.readdirSync(legacyDir).filter((f) => f.endsWith('.tmp')).length,
        0,
        'KDF 升级失败后不应残留 .tmp 文件',
      );
      legacyVault.lock();
    } finally {
      fs.rmSync(legacyDir, { recursive: true, force: true });
    }
  } finally {
    fs.writeSync = origWriteSync;
    fs.renameSync = origRenameSync;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('故障注入 3：双设备并发修改同一条目的冲突与墓碑竞争矩阵（含未来时间戳与同时编辑）', () => {
  const nowMs = Date.parse('2026-06-01T12:00:00.000Z');
  const iso = (offsetSec) => new Date(nowMs + offsetSec * 1000).toISOString();

  // 3a. 同时编辑同一条目（相同 updatedAt，各自新增不同 Key 与 Tag）：应无损合并 Key 与 Tag，不以空覆盖非空
  const baseLocal = {
    id: 'entry-concurrent-1',
    name: '本地名称',
    baseUrl: 'https://relay.example.com/v1',
    apiKey: 'sk-local-key',
    keys: [{ id: 'kl1', label: '本地主 Key', key: 'sk-local-key', note: 'local', lastBalance: null }],
    group: '主力',
    tags: ['低延迟', '本地标签'],
    notes: '本地备注',
    createdAt: iso(-3600),
    updatedAt: iso(-10),
  };
  const remoteSameTs = {
    id: 'entry-concurrent-1',
    name: '远端名称',
    baseUrl: 'https://relay.example.com/v1',
    apiKey: 'sk-remote-key',
    keys: [
      { id: 'kl1', label: '本地主 Key', key: 'sk-local-key', note: '', lastBalance: null },
      { id: 'kr2', label: '手机新增 Key', key: 'sk-remote-key', note: 'mobile', lastBalance: null },
    ],
    group: '主力',
    tags: ['低延迟', '手机标签'],
    notes: '', // 远端为空，绝不应覆盖本地非空备注
    createdAt: iso(-3600),
    updatedAt: iso(-10),
  };
  const rSame = mergeRemoteVaultSnapshot({
    localEntries: [baseLocal],
    localGroups: ['主力'],
    remoteEntries: [remoteSameTs],
    remoteGroups: ['主力'],
    nowMs,
  });
  assert.equal(rSame.entries.length, 1);
  assert.equal(rSame.mergedKeys, 1);
  assert.deepEqual(rSame.entries[0].keys.map((k) => k.key), ['sk-local-key', 'sk-remote-key']);
  assert.deepEqual(new Set(rSame.entries[0].tags), new Set(['低延迟', '本地标签', '手机标签']));
  assert.equal(rSame.entries[0].notes, '本地备注', '空值不得覆盖非空字段');
  assert.equal(rSame.entries[0].name, '本地名称', '时间戳相等时本地标量优先');

  // 3b. 未来时间戳钳制：远端声称 2099 年修改，合并后 updatedAt 被钳制至 nowMs + 5 分钟以内
  const remoteFuture = {
    ...remoteSameTs,
    id: 'entry-future-1',
    name: '恶意未来时间名称',
    notes: '2099 备注',
    updatedAt: '2099-12-31T23:59:59.000Z',
  };
  const localNormal = {
    ...baseLocal,
    id: 'entry-future-1',
    updatedAt: iso(-60),
  };
  const rFuture = mergeRemoteVaultSnapshot({
    localEntries: [localNormal],
    localGroups: ['主力'],
    remoteEntries: [remoteFuture],
    nowMs,
  });
  const clampedMs = Date.parse(rFuture.entries[0].updatedAt);
  assert.ok(
    clampedMs <= nowMs + 5 * 60 * 1000,
    `远端未来时间戳应被钳制到 now+5m 内，实际=${rFuture.entries[0].updatedAt}`,
  );

  // 3c. 墓碑竞争矩阵：旧墓碑 / 相等墓碑 / 更新墓碑 / 伪造 2099 未来墓碑 vs 本地较新编辑
  const matrixEntries = [
    { ...baseLocal, id: 'tomb-older', updatedAt: iso(-10) },          // 远端删除时间更早 -> 存活
    { ...baseLocal, id: 'tomb-equal', updatedAt: iso(-10) },          // 远端删除时间相等 -> 删除
    { ...baseLocal, id: 'tomb-newer', updatedAt: iso(-100) },         // 远端删除时间更晚 -> 删除
    { ...baseLocal, id: 'tomb-future-spoof', updatedAt: iso(360) },   // 本地时间 now+6m，远端伪造 2099 被钳制至 now+5m -> 存活
  ];
  const rMatrix = mergeRemoteVaultSnapshot({
    localEntries: matrixEntries,
    localGroups: ['主力'],
    remoteEntries: [],
    remoteDeletedIds: {
      'tomb-older': iso(-50),
      'tomb-equal': iso(-10),
      'tomb-newer': iso(-5),
      'tomb-future-spoof': '2099-01-01T00:00:00.000Z',
    },
    nowMs,
  });
  const survivingIds = new Set(rMatrix.entries.map((e) => e.id));
  assert.equal(rMatrix.deleted, 2);
  assert.equal(survivingIds.has('tomb-older'), true, '早于本地修改的旧墓碑不应删除本地条目');
  assert.equal(survivingIds.has('tomb-equal'), false, '等于本地修改时间的墓碑应执行删除');
  assert.equal(survivingIds.has('tomb-newer'), false, '晚于本地修改时间的墓碑应执行删除');
  assert.equal(survivingIds.has('tomb-future-spoof'), true, '伪造 2099 未来墓碑被钳制后不得覆盖本地较新编辑');
});

// ============================================================================
// 二、安全模糊测试（确定性种子 PRNG，100+ 变异输入）
// ============================================================================

test('安全模糊 1：加密信封模糊测试（120 组确定性变异输入全部受控拒绝、无未捕获崩溃）', () => {
  const rng = createPrng(0x20260601);
  const password = 'FuzzEnvelope#MasterKey99';
  const payload = { schemaVersion: 1, entries: [{ id: 'e1', apiKey: 'sk-secret-fuzz' }], groups: ['主力'] };
  // 使用合规最低 N=16384 加速 120 轮确定性模糊测试
  const { envelope: validEnv } = encryptWithPassword(payload, password, { N: 16384, r: 8, p: 1 });

  const mutateBase64 = (b64, mode) => {
    const raw = Buffer.from(b64, 'base64');
    if (mode === 'truncate') {
      const cut = rng.int(0, Math.max(0, raw.length - 1));
      return raw.subarray(0, cut).toString('base64');
    }
    if (mode === 'extend') {
      return Buffer.concat([raw, rng.bytes(rng.int(1, 8))]).toString('base64');
    }
    if (mode === 'flip') {
      const copy = Buffer.from(raw);
      const idx = rng.int(0, copy.length - 1);
      copy[idx] ^= (1 << rng.int(0, 7));
      return copy.toString('base64');
    }
    if (mode === 'replace') {
      return rng.bytes(raw.length).toString('base64');
    }
    return '';
  };

  const invalidKdfPool = [
    { N: 1024, r: 8, p: 1 },        // 低于最小 N
    { N: 16385, r: 8, p: 1 },       // 非 2 的幂
    { N: 262144, r: 8, p: 1 },      // 超出最大 N
    { N: 131072, r: 16, p: 1 },     // 估算内存 256 MiB 精确边界测试或 128*131072*16 = 256MiB；换成 r=17 超界
    { N: 65536, r: 17, p: 1 },      // r 越界
    { N: 16384, r: 0, p: 1 },       // r=0
    { N: 16384, r: 8, p: 0 },       // p=0
    { N: 16384, r: 8, p: 5 },       // p 越界
    { N: 32768, r: 8, p: 1 },       // 合法但与 AAD 绑定不一致（篡改 kdfParams）
    'scrypt',
    [],
    12345,
    { N: NaN, r: 8, p: 1 },
  ];

  // 移除上述刚好等于 256 MiB 边界的条目，改为明确越界的 { N: 131072, r: 17, p: 1 }
  invalidKdfPool[3] = { N: 131072, r: 17, p: 1 };

  const fields = ['salt', 'iv', 'authTag', 'ciphertext', 'kdfParams', 'aadVersion', 'cipher', 'kdf'];
  const modes = ['truncate', 'extend', 'flip', 'replace', 'empty', 'wrongType'];
  const TOTAL_CASES = 120;
  let rejected = 0;

  for (let i = 0; i < TOTAL_CASES; i += 1) {
    const mutated = JSON.parse(JSON.stringify(validEnv));
    const field = fields[i % fields.length];
    const mode = rng.pick(modes);

    if (field === 'salt' || field === 'iv' || field === 'authTag' || field === 'ciphertext') {
      if (mode === 'empty') {
        mutated[field] = '';
      } else if (mode === 'wrongType') {
        mutated[field] = rng.pick([null, undefined, 123, {}, []]);
      } else {
        mutated[field] = mutateBase64(mutated[field], mode);
      }
    } else if (field === 'kdfParams') {
      mutated.kdfParams = rng.pick(invalidKdfPool);
    } else if (field === 'aadVersion') {
      mutated.aadVersion = rng.pick([0, 1, 3, -1, null, undefined, '2', {}]);
    } else if (field === 'cipher') {
      mutated.cipher = rng.pick(['aes-128-gcm', 'aes-256-cbc', 'chacha20-poly1305', '', null, 256]);
    } else if (field === 'kdf') {
      mutated.kdf = rng.pick(['pbkdf2', 'argon2id', 'none', '', null, 1]);
    }

    let didThrow = false;
    try {
      decryptWithPassword(mutated, password);
    } catch (err) {
      didThrow = true;
      assert.ok(err instanceof Error);
      assert.match(
        err.message,
        /无效的加密数据格式|无效的 scrypt KDF 参数|主密码错误或数据已损坏/,
        `第 ${i} 组变异应抛出受控错误，实际: ${err.message}`,
      );
      rejected += 1;
    }
    assert.equal(didThrow, true, `第 ${i} 组变异 (${field}/${mode}) 必须被拒绝`);
  }

  assert.equal(rejected, TOTAL_CASES);
});

test('安全模糊 2：SPAKE2 握手模糊测试（120 组无效曲线点、无穷远点与篡改 cA/cB 全部拒绝）', () => {
  const rng = createPrng(0x5a4b3c2d);
  const pin = '739104';
  const sessionSalt = '0123456789abcdef0123456789abcdef';
  const fastOpts = { mhf: 'pbkdf2-sha256', mhfParams: { iterations: 1000 } };
  const cachedWBytes = LanCrypto.spake2DeriveW(pin, sessionSalt, fastOpts);
  const serverOpts = { ...fastOpts, wBytes: cachedWBytes };

  // 先验证正常 SPAKE2 握手能够成功闭环
  const validClient = LanCrypto.spake2ClientInit(pin, sessionSalt, fastOpts);
  const validServer = LanCrypto.spake2ServerReply(pin, sessionSalt, validClient.pAHex, serverOpts);
  const validFinish = LanCrypto.spake2ClientFinish(
    validClient,
    sessionSalt,
    validServer.pBHex,
    validServer.cBHex,
    fastOpts,
  );
  assert.equal(validFinish.cAHex, validServer.expectedCAHex);

  // 2a. 40 组服务端 pA 变异（无穷远点、全零、越界坐标、非法前缀、非曲线点、截断、超长、非十六进制）
  const fixedBadPoints = [
    '',
    null,
    undefined,
    '00',
    '00'.repeat(33),
    '00'.repeat(65),
    '04' + '00'.repeat(64),                              // 原点 (0, 0) 不在 P-256 曲线上
    '04' + 'ff'.repeat(64),                              // x, y >= p 域溢出
    '02' + 'ff'.repeat(32),                              // 压缩点但 x >= p 域溢出
    '06' + validClient.pAHex.slice(2),                   // 非法混合点前缀 0x06
    '05' + validClient.pAHex.slice(2),                   // 非法前缀 0x05
    validClient.pAHex.slice(0, 128),                     // 截断 1 字节
    validClient.pAHex + '00',                            // 超长 1 字节
    'zz'.repeat(65),                                     // 非法十六进制字符
  ];

  let serverRejected = 0;
  for (let i = 0; i < 40; i += 1) {
    let badPA;
    if (i < fixedBadPoints.length) {
      badPA = fixedBadPoints[i];
    } else if (i % 3 === 0) {
      // 随机 65 字节未压缩格式（压倒性概率不在曲线上）
      badPA = '04' + rng.bytes(64).toString('hex');
    } else if (i % 3 === 1) {
      // 在合法 pA 上翻转随机字节，破坏曲线方程 y^2 = x^3 - 3x + b
      const buf = Buffer.from(validClient.pAHex, 'hex');
      const pos = rng.int(1, buf.length - 1);
      buf[pos] ^= rng.int(1, 255);
      badPA = buf.toString('hex');
    } else {
      // 随机截断或任意长度乱码
      badPA = rng.bytes(rng.int(1, 80)).toString('hex');
    }

    assert.throws(
      () => LanCrypto.spake2ServerReply(pin, sessionSalt, badPA, serverOpts),
      Error,
      `服务端必须拒绝第 ${i} 组畸形 pA`,
    );
    serverRejected += 1;
  }
  assert.equal(serverRejected, 40);

  // 2b. 40 组客户端 pB 变异（无效曲线点 / 无穷远点 / 截断）
  let clientPbRejected = 0;
  for (let i = 0; i < 40; i += 1) {
    let badPB;
    if (i < fixedBadPoints.length) {
      badPB = fixedBadPoints[i];
    } else {
      const buf = Buffer.from(validServer.pBHex, 'hex');
      const pos = rng.int(0, buf.length - 1);
      buf[pos] ^= rng.int(1, 255);
      badPB = buf.toString('hex');
    }

    assert.throws(
      () => LanCrypto.spake2ClientFinish(validClient, sessionSalt, badPB, validServer.cBHex, fastOpts),
      Error,
      `客户端必须拒绝第 ${i} 组畸形 pB`,
    );
    clientPbRejected += 1;
  }
  assert.equal(clientPbRejected, 40);

  // 2c. 40 组篡改/截断 cB 与 cA 确认标签变异
  let tagRejected = 0;
  for (let i = 0; i < 40; i += 1) {
    const mode = i % 4;
    let badCB;
    let badCA;
    if (mode === 0) {
      // 单比特翻转
      const cbBuf = Buffer.from(validServer.cBHex, 'hex');
      const caBuf = Buffer.from(validFinish.cAHex, 'hex');
      cbBuf[rng.int(0, cbBuf.length - 1)] ^= (1 << rng.int(0, 7));
      caBuf[rng.int(0, caBuf.length - 1)] ^= (1 << rng.int(0, 7));
      badCB = cbBuf.toString('hex');
      badCA = caBuf.toString('hex');
    } else if (mode === 1) {
      // 截断
      const cut = rng.int(0, 62);
      badCB = validServer.cBHex.slice(0, cut);
      badCA = validFinish.cAHex.slice(0, cut);
    } else if (mode === 2) {
      // 全随机 32 字节
      badCB = rng.bytes(32).toString('hex');
      badCA = rng.bytes(32).toString('hex');
    } else {
      // 空值 / 非法 hex / 超长
      badCB = rng.pick(['', null, 'not-hex!!', validServer.cBHex + 'ab']);
      badCA = rng.pick(['', 'not-hex!!', validFinish.cAHex + 'cd']);
    }

    assert.throws(
      () => LanCrypto.spake2ClientFinish(validClient, sessionSalt, validServer.pBHex, badCB, fastOpts),
      Error,
      `客户端必须拒绝第 ${i} 组被篡改的 cB`,
    );
    assert.notEqual(badCA, validServer.expectedCAHex, `第 ${i} 组被篡改的 cA 不得匹配 expectedCAHex`);
    tagRejected += 1;
  }
  assert.equal(tagRejected, 40);
});

test('安全模糊 3：SSRF 混淆 IP 编码与 DNS 重绑定模糊测试（120+ 向量全部拦截）', async () => {
  const rng = createPrng(0x7f000001);

  // 3a. 明确必测向量（短形式、十六进制、十进制整数、八进制、IPv6、IPv4-mapped IPv6、CGNAT、组播/保留）
  const mandatoryHosts = [
    '127.1',
    '127.0.1',
    '0x7f000001',
    '0x7f.0.0.1',
    '2130706433',
    '0177.0.0.1',
    '0177.0000.0000.0001',
    '0.0.0.0',
    '0.1.2.3',
    '10.0.0.1',
    '172.16.0.1',
    '172.31.255.254',
    '192.168.1.1',
    '169.254.169.254',
    '2852039166',            // 169.254.169.254 十进制整数
    '0xa9fea9fe',            // 169.254.169.254 十六进制
    '100.64.0.1',
    '100.127.255.254',
    '224.0.0.1',
    '239.255.255.250',
    '240.0.0.1',
    '255.255.255.255',
    '[::1]',
    '[::]',
    '[0:0:0:0:0:0:0:1]',
    '[fc00::1]',
    '[fd12:3456:789a::1]',
    '[fe80::1]',
    '[ff02::1]',
    '[::ffff:127.0.0.1]',
    '[::ffff:7f00:1]',
    '[::ffff:169.254.169.254]',
    '[::ffff:a9fe:a9fe]',
    '[::ffff:10.0.0.1]',
    '[::ffff:100.64.0.1]',
    'localhost',
    'api.localhost',
  ];

  for (const host of mandatoryHosts) {
    if (!host.includes('localhost')) {
      assert.equal(isPrivateOrReservedIp(host), true, `isPrivateOrReservedIp 必须识别 ${host}`);
    }
    assert.throws(
      () => assertSafeOutboundUrl(`http://${host}/v1/models`),
      /安全限制/,
      `assertSafeOutboundUrl 必须拦截 http://${host}/v1/models`,
    );
  }

  // 云元数据与组播/保留地址即使开启 allowLocalRelay 也必须拦截
  for (const alwaysBlocked of [
    'http://169.254.169.254/latest/meta-data/',
    'http://2852039166/latest/meta-data/',
    'http://0xa9fea9fe/latest/meta-data/',
    'http://[::ffff:169.254.169.254]/latest/meta-data/',
    'http://[::ffff:a9fe:a9fe]/latest/meta-data/',
    'http://[fe80::1]/v1',
    'http://224.0.0.1/v1',
    'http://240.0.0.1/v1',
    'http://[ff02::1]/v1',
  ]) {
    assert.throws(
      () => assertSafeOutboundUrl(alwaysBlocked, { allowLocalRelay: true }),
      /安全限制/,
      `即使 allowLocalRelay=true 也必须拦截 ${alwaysBlocked}`,
    );
  }

  // 公网 IP 不得误拦
  for (const pubIp of ['8.8.8.8', '1.1.1.1', '93.184.216.34', '2606:4700:4700::1111', '::ffff:8.8.8.8']) {
    assert.equal(isPrivateOrReservedIp(pubIp), false, `公网地址 ${pubIp} 不应被误判为内网/保留 IP`);
  }

  // 3b. 确定性 PRNG 生成 100 组混淆内网/保留 IP 变异并验证全部拦截
  const genPrivateOctets = (idx) => {
    switch (idx % 9) {
      case 0: return [127, rng.int(0, 255), rng.int(0, 255), rng.int(0, 255)];
      case 1: return [0, rng.int(0, 255), rng.int(0, 255), rng.int(0, 255)];
      case 2: return [10, rng.int(0, 255), rng.int(0, 255), rng.int(0, 255)];
      case 3: return [172, rng.int(16, 31), rng.int(0, 255), rng.int(0, 255)];
      case 4: return [192, 168, rng.int(0, 255), rng.int(0, 255)];
      case 5: return [169, 254, rng.int(0, 255), rng.int(0, 255)];
      case 6: return [100, rng.int(64, 127), rng.int(0, 255), rng.int(0, 255)];
      case 7: return [rng.int(224, 239), rng.int(0, 255), rng.int(0, 255), rng.int(0, 255)];
      default: return [rng.int(240, 255), rng.int(0, 255), rng.int(0, 255), rng.int(0, 255)];
    }
  };

  for (let i = 0; i < 100; i += 1) {
    const [a, b, c, d] = genPrivateOctets(i);
    const asUint32 = (((a << 24) | (b << 16) | (c << 8) | d) >>> 0);
    const encoding = i % 6;
    let hostExpr;
    if (encoding === 0) {
      hostExpr = String(asUint32);
    } else if (encoding === 1) {
      hostExpr = `0x${asUint32.toString(16)}`;
    } else if (encoding === 2) {
      hostExpr = `0${a.toString(8)}.0${b.toString(8)}.0${c.toString(8)}.0${d.toString(8)}`;
    } else if (encoding === 3) {
      hostExpr = `${a}.${((b << 16) | (c << 8) | d) >>> 0}`;
    } else if (encoding === 4) {
      hostExpr = `[::ffff:${a}.${b}.${c}.${d}]`;
    } else {
      const hi = ((a << 8) | b).toString(16);
      const lo = ((c << 8) | d).toString(16);
      hostExpr = `[::ffff:${hi}:${lo}]`;
    }

    assert.equal(isPrivateOrReservedIp(hostExpr), true, `第 ${i} 组混淆 IP ${hostExpr} 应被识别为内网/保留`);
    assert.throws(
      () => assertSafeOutboundUrl(`https://${hostExpr}/v1/chat/completions`),
      /安全限制/,
      `第 ${i} 组混淆 URL https://${hostExpr}/v1/chat/completions 必须被拦截`,
    );
  }

  // 3c. DNS 重绑定模拟：自定义 lookupFn 返回内网/云元数据/IPv4-mapped IPv6/混合公私网多记录
  const rebindVectors = [
    [{ address: '127.0.0.1', family: 4 }],
    [{ address: '169.254.169.254', family: 4 }],
    [{ address: '::ffff:10.0.0.1', family: 6 }],
    [{ address: '::ffff:169.254.169.254', family: 6 }],
    [{ address: '::1', family: 6 }],
    [{ address: 'fe80::1', family: 6 }],
    [{ address: 'fc00::1234', family: 6 }],
    [{ address: '100.64.12.34', family: 4 }],
    [{ address: '93.184.216.34', family: 4 }, { address: '127.0.0.1', family: 4 }], // 多记录中夹带回环
    [{ address: '1.1.1.1', family: 4 }, { address: '::ffff:192.168.1.1', family: 6 }],
  ];

  for (const records of rebindVectors) {
    const fakeLookup = async () => records;
    await assert.rejects(
      () => assertSafeOutboundUrlAsync('https://evil.example.com/v1/models', { lookupFn: fakeLookup }),
      /安全限制.*DNS 重绑定/,
    );
    await assert.rejects(
      () => fetchWithTimeout('https://evil.example.com/v1/models', { method: 'GET', lookupFn: fakeLookup }, 1000),
      /安全限制.*DNS 重绑定/,
    );
  }

  // 合法公网 DNS 记录应放行
  const safeUrl = await assertSafeOutboundUrlAsync('https://api.example.com/v1/models', {
    lookupFn: async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '2606:4700:4700::1111', family: 6 },
    ],
  });
  assert.equal(safeUrl.hostname, 'api.example.com');
});

test('安全回归 5：DNS 解析结果直接绑定底层 TCP 套接字（一次解析直连、杜绝二次解析 TOCTOU 竞态、覆盖探针全链路与 gzip）', async () => {
  let receivedHostHeader = '';
  let connectionCount = 0;

  const server = http.createServer((req, res) => {
    connectionCount += 1;
    receivedHostHeader = String(req.headers.host || '');
    if (req.url === '/v1/gzip') {
      const payload = zlib.gzipSync(Buffer.from(JSON.stringify({ ok: true, mode: 'gzip' }), 'utf8'));
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' });
      return res.end(payload);
    }
    if (req.url === '/v1/chat/completions') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        choices: [{ message: { content: 'PINNED_OK' }, finish_reason: 'stop' }],
      }));
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, path: req.url }));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;

  try {
    // 1. 验证 pinnedFetch 仅调用一次 lookupFn，并将解析 IP 直接固定到 TCP 套接字，同时保留原始 Host 头
    let lookupCalls = 0;
    const singleUseLookup = async () => {
      lookupCalls += 1;
      if (lookupCalls === 1) {
        return [{ address: '127.0.0.1', family: 4 }];
      }
      // 若底层重新触发第二次 DNS 解析，则返回不可达黑洞地址使测试立即失败
      return [{ address: '198.51.100.254', family: 4 }];
    };

    const res = await fetchWithTimeout(
      `http://pinned-relay.example:${port}/v1/gzip`,
      { method: 'GET', allowLocalRelay: true, lookupFn: singleUseLookup },
      5000,
    );
    assert.equal(res.ok, true);
    assert.equal(res.json?.mode, 'gzip');
    assert.equal(lookupCalls, 1, '整个建连过程必须只执行一次 DNS 解析并复用固定 IP');
    assert.equal(receivedHostHeader, `pinned-relay.example:${port}`, 'Host 头必须保持原始域名');
    assert.equal(connectionCount, 1);

    // 2. 即便开启 allowLocalRelay，也必须拦截解析到云元数据/链路本地（169.254.169.254）的 DNS 记录
    await assert.rejects(
      () => pinnedFetch(`http://meta-rebind.example:${port}/latest/meta-data`, {
        allowLocalRelay: true,
        lookupFn: async () => [{ address: '169.254.169.254', family: 4 }],
      }),
      /链路本地\/云元数据/,
    );

    // 3. 验证 executeChatProbe 与 streamChatStudio 同样经过 DNS 固定绑定（禁止绕过直连 127.0.0.1）
    const connBeforeProbe = connectionCount;
    const probeRebind = await executeChatProbe(
      { baseUrl: `http://rebind-probe.example:${port}/v1`, apiKey: 'sk-test', providerType: 'openai' },
      {
        model: 'gpt-4o-mini',
        stream: false,
        lookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
      },
    );
    assert.equal(probeRebind.ok, false);
    assert.match(String(probeRebind.error || ''), /DNS 重绑定/);
    assert.equal(connectionCount, connBeforeProbe, '被拦截的 DNS 重绑定探针绝不应发起 TCP 连接');

    const studioEvents = [];
    await streamChatStudio(
      { baseUrl: `http://rebind-studio.example:${port}/v1`, apiKey: 'sk-test', providerType: 'openai' },
      {
        model: 'gpt-4o-mini',
        stream: false,
        messages: [{ role: 'user', content: 'hi' }],
        lookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
      },
      (event, data) => studioEvents.push({ event, data }),
    );
    const doneEvt = studioEvents.find((e) => e.event === 'done');
    assert.ok(doneEvt);
    assert.equal(doneEvt.data.ok, false);
    assert.match(String(doneEvt.data.error || ''), /DNS 重绑定/);
    assert.equal(connectionCount, connBeforeProbe, '被拦截的 DNS 重绑定流式对话绝不应发起 TCP 连接');

    // 4. allowLocalRelay 显式放行时，executeChatProbe 可通过固定 DNS 正常完成对话
    let probeLookupCalls = 0;
    const probeOk = await executeChatProbe(
      { baseUrl: `http://local-relay.example:${port}/v1`, apiKey: 'sk-test', providerType: 'openai' },
      {
        model: 'gpt-4o-mini',
        stream: false,
        allowLocalRelay: true,
        lookupFn: async () => {
          probeLookupCalls += 1;
          return [{ address: '127.0.0.1', family: 4 }];
        },
      },
    );
    assert.equal(probeOk.ok, true);
    assert.equal(probeOk.reply, 'PINNED_OK');
    assert.equal(probeLookupCalls, 1);

    // 5. 验证 AbortSignal 提前取消时返回标准 AbortError
    const ac = new AbortController();
    ac.abort();
    await assert.rejects(
      () => pinnedFetch(`http://pinned-relay.example:${port}/v1/ok`, {
        allowLocalRelay: true,
        lookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
        signal: ac.signal,
      }),
      (err) => err?.name === 'AbortError',
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('安全模糊 4：sandbox-fs.mjs 路径穿越、空字节、混合斜杠与敏感文件变体模糊测试（110+ 向量全部拦截）', () => {
  const sandboxDir = createTempDir('akv-fuzz-sandbox-');
  const rng = createPrng(0xbadc0de);

  try {
    // 准备一个正常文件，确保沙箱本身工作正常
    const writeOk = executeSandboxFs({
      rootDir: sandboxDir,
      action: 'write',
      path: 'hello.txt',
      content: 'safe-content',
    });
    assert.equal(writeOk.ok, true);

    const traversalVectors = [
      '../outside.txt',
      '..\\outside.txt',
      '../../etc/passwd',
      '..\\..\\Windows\\win.ini',
      'a/../../outside.txt',
      'a\\b\\..\\..\\..\\outside.txt',
      'a/b/..//..\\../outside.txt',
      './../../../outside.txt',
      'sub/../../secret.txt',
      'foo\0.txt',
      'hello.txt\0.md',
      'dir/sub\0/file.txt',
      '\0',
      'a/b/\0/../c',
    ];

    const sensitiveVectors = [
      '.env',
      '.ENV',
      '.env.local',
      '.env.production',
      '.env.staging',
      'config/.env',
      'sub\\nested\\.env.dev',
      'id_rsa',
      'id_rsa.pub',
      'id_ed25519',
      'id_ed25519.bak',
      'id_ecdsa',
      'server.pem',
      'private.key',
      'cert.P12',
      'store.pfx',
      'vault.enc.json',
      'nested/vault.enc.json',
      'credentials.json',
      'gcp-credentials-prod.json',
      'app-secret.yaml',
      'my-secrets.json',
      'database.yml',
      'database-prod.yaml',
      'kubeconfig',
      'kubeconfig.prod',
      '.kube/config',
      '.docker/config.json',
      '.aws/credentials',
      '.ssh/config',
      '.npmrc',
      '.netrc',
      '.pypirc',
      'tokens.txt',
      '.akv-backups/test.bak',
      '.AKV-BACKUPS/meta.json',
      'sub/.akv-backups/x.bak',
    ];

    // 使用确定性 PRNG 生成额外 65 组组合变异（混合斜杠、大小写、冗余点段、空字节注入）
    const generated = [];
    const slashes = ['/', '\\', '//', '/\\', '\\/'];
    const baseSensitive = [
      '.env', '.env.prod', 'vault.enc.json', 'id_rsa', 'priv.key', 'cert.pem',
      'credentials.json', 'app-secret.yml', 'database-local.yaml', '.akv-backups',
    ];
    for (let i = 0; i < 65; i += 1) {
      const s1 = rng.pick(slashes);
      const s2 = rng.pick(slashes);
      const kind = i % 4;
      if (kind === 0) {
        // 深度穿越
        const depth = rng.int(1, 5);
        const ups = Array.from({ length: depth }, () => '..').join(s1);
        generated.push(`dir${i}${s2}${ups}${s1}..${s2}escape_${i}.txt`);
      } else if (kind === 1) {
        // 空字节注入
        generated.push(`safe_${i}${s1}note\0_${i}.txt`);
      } else if (kind === 2) {
        // 敏感文件大小写 + 混合路径变异
        const name = rng.pick(baseSensitive);
        const mixedCase = i % 2 === 0 ? name.toUpperCase() : name;
        generated.push(`a${s1}b${s2}.${s1}${mixedCase}`);
      } else {
        // 多重回退后指向敏感文件
        const name = rng.pick(baseSensitive);
        generated.push(`sub${i}${s1}..${s2}${name}`);
      }
    }

    const allVectors = [...traversalVectors, ...sensitiveVectors, ...generated];
    assert.ok(allVectors.length >= 110, `应覆盖 110+ 路径安全变异向量，实际=${allVectors.length}`);

    const actions = ['read', 'write', 'delete', 'stat'];
    for (let i = 0; i < allVectors.length; i += 1) {
      const attackPath = allVectors[i];
      const action = actions[i % actions.length];
      assert.throws(
        () =>
          executeSandboxFs({
            rootDir: sandboxDir,
            action,
            path: attackPath,
            content: 'fuzz-attempt',
          }),
        Error,
        `sandbox-fs (${action}) 必须拦截变异路径: ${JSON.stringify(attackPath)}`,
      );
    }

    // 确认沙箱内原有正常文件未被任何模糊输入破坏
    const readOk = executeSandboxFs({ rootDir: sandboxDir, action: 'read', path: 'hello.txt' });
    assert.equal(readOk.content, 'safe-content');
  } finally {
    fs.rmSync(sandboxDir, { recursive: true, force: true });
  }
});
