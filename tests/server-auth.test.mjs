import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createAppServer } from '../src/server.mjs';

/**
 * 使用原生 node:http 发送请求（允许自由覆盖 Host / Origin 等受限头以测试安全防护）
 * @param {number} port
 * @param {{ method?: string, path: string, headers?: Record<string, string>, body?: any, rawBody?: string|Buffer }} opts
 */
function httpRequest(port, { method = 'GET', path: reqPath, headers = {}, body, rawBody }) {
  return new Promise((resolve, reject) => {
    let payloadBuf = null;
    if (rawBody !== undefined) {
      payloadBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody), 'utf8');
    } else if (body !== undefined) {
      payloadBuf = Buffer.from(JSON.stringify(body), 'utf8');
    }

    const reqHeaders = {
      Host: `127.0.0.1:${port}`,
      ...(method !== 'GET' && method !== 'HEAD' ? { 'x-vault-client': '1' } : {}),
      ...(payloadBuf
        ? {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': String(payloadBuf.length),
          }
        : {}),
      ...headers,
    };

    // 允许测试显式移除某些头（设为 undefined）
    for (const [k, v] of Object.entries(reqHeaders)) {
      if (v === undefined) delete reqHeaders[k];
    }

    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: reqPath,
        method,
        headers: reqHeaders,
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {}
          resolve({
            status: res.statusCode,
            headers: res.headers,
            text,
            json,
          });
        });
      },
    );

    req.on('error', reject);
    if (payloadBuf) {
      req.write(payloadBuf);
    }
    req.end();
  });
}

/**
 * 启动绑定在临时数据目录与随机空闲端口的隔离服务实例
 * @param {object} [options]
 */
async function withIsolatedServer(options, fn) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-server-auth-'));
  const app = createAppServer({
    dataDir,
    host: '127.0.0.1',
    port: 0,
    ...options,
  });
  try {
    const { port } = await app.start(0, '127.0.0.1');
    await fn({ app, port, dataDir });
  } finally {
    await app.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
}

test('未认证请求访问受保护接口 /api/entries 必须返回 401', async () => {
  await withIsolatedServer({}, async ({ port }) => {
    const resNoToken = await httpRequest(port, { method: 'GET', path: '/api/entries' });
    assert.equal(resNoToken.status, 401);
    assert.equal(resNoToken.json?.ok, false);

    const resBadToken = await httpRequest(port, {
      method: 'GET',
      path: '/api/entries',
      headers: { 'x-vault-token': 'forged-token-12345' },
    });
    assert.equal(resBadToken.status, 401);
    assert.equal(resBadToken.json?.ok, false);
  });
});

test('初始化主密码 -> 上锁 -> 解锁获取有效会话 Token -> 完整条目 CRUD 流程成功', async () => {
  await withIsolatedServer({}, async ({ port }) => {
    const masterPass = 'ServerAuthPass#2026';

    // 1. 首次初始化
    const setupRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/setup',
      body: { password: masterPass },
    });
    assert.equal(setupRes.status, 200);
    assert.equal(setupRes.json?.ok, true);
    assert.ok(setupRes.json?.token);

    // 2. 上锁后重新通过 /api/unlock 解锁获取新会话 Token
    const lockRes = await httpRequest(port, { method: 'POST', path: '/api/lock', body: {} });
    assert.equal(lockRes.status, 200);

    const unlockRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/unlock',
      body: { password: masterPass },
    });
    assert.equal(unlockRes.status, 200);
    assert.equal(unlockRes.json?.ok, true);
    const token = unlockRes.json.token;
    assert.ok(token);

    const authHeaders = { 'x-vault-token': token };

    // 3. Create
    const createRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/entries',
      headers: authHeaders,
      body: {
        name: 'Auth Test Relay',
        baseUrl: 'https://relay.auth.example/v1',
        apiKey: 'sk-auth-crud-001',
        group: '主力',
        tags: ['GPT'],
      },
    });
    assert.equal(createRes.status, 201);
    assert.equal(createRes.json?.ok, true);
    const createdId = createRes.json.entry.id;
    assert.ok(createdId);

    // 4. Read
    const listRes = await httpRequest(port, {
      method: 'GET',
      path: '/api/entries',
      headers: authHeaders,
    });
    assert.equal(listRes.status, 200);
    assert.equal(listRes.json.entries.length, 1);
    assert.equal(listRes.json.entries[0].name, 'Auth Test Relay');

    // 5. Update
    const updateRes = await httpRequest(port, {
      method: 'PUT',
      path: `/api/entries/${encodeURIComponent(createdId)}`,
      headers: authHeaders,
      body: { name: 'Auth Test Relay Updated', notes: '已验证更新' },
    });
    assert.equal(updateRes.status, 200);
    assert.equal(updateRes.json.entry.name, 'Auth Test Relay Updated');
    assert.equal(updateRes.json.entry.notes, '已验证更新');

    // 6. Delete
    const deleteRes = await httpRequest(port, {
      method: 'DELETE',
      path: `/api/entries/${encodeURIComponent(createdId)}`,
      headers: authHeaders,
    });
    assert.equal(deleteRes.status, 200);
    assert.equal(deleteRes.json.removed.id, createdId);

    const afterDeleteRes = await httpRequest(port, {
      method: 'GET',
      path: '/api/entries',
      headers: authHeaders,
    });
    assert.equal(afterDeleteRes.status, 200);
    assert.equal(afterDeleteRes.json.entries.length, 0);
  });
});

test('连续输入错误主密码触发退避锁定并返回 HTTP 429 与 retryAfter / 锁定提示', async () => {
  await withIsolatedServer({}, async ({ port }) => {
    const masterPass = 'LockoutMaster#2026';

    const setupRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/setup',
      body: { password: masterPass },
    });
    assert.equal(setupRes.status, 200);

    await httpRequest(port, { method: 'POST', path: '/api/lock', body: {} });

    // 连续 5 次错误密码尝试：前 3 次返回 401，第 4、5 次处于退避窗口必须返回 429
    const statuses = [];
    let lockoutRes = null;
    for (let i = 1; i <= 5; i += 1) {
      const res = await httpRequest(port, {
        method: 'POST',
        path: '/api/unlock',
        body: { password: `WrongPass#${i}` },
      });
      statuses.push(res.status);
      if (res.status === 429) {
        lockoutRes = res;
      }
    }

    assert.deepEqual(statuses.slice(0, 3), [401, 401, 401]);
    assert.equal(statuses[3], 429);
    assert.equal(statuses[4], 429);
    assert.ok(lockoutRes);
    assert.equal(lockoutRes.json?.ok, false);
    assert.equal(typeof lockoutRes.json?.retryAfter, 'number');
    assert.ok(lockoutRes.json.retryAfter >= 1);
    assert.ok(Number(lockoutRes.headers['retry-after']) >= 1);
    assert.match(String(lockoutRes.json?.error || ''), /密码错误次数过多/);

    // 锁定期间即使输入正确密码也必须被 429 拦截
    const duringLockout = await httpRequest(port, {
      method: 'POST',
      path: '/api/unlock',
      body: { password: masterPass },
    });
    assert.equal(duringLockout.status, 429);
  });
});

test('调用 /api/lock 上锁后立即作废旧会话 Token，继续携带旧 Token 请求返回 401', async () => {
  await withIsolatedServer({}, async ({ port }) => {
    const setupRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/setup',
      body: { password: 'LockInvalidate#2026' },
    });
    const oldToken = setupRes.json.token;

    const okBeforeLock = await httpRequest(port, {
      method: 'GET',
      path: '/api/entries',
      headers: { 'x-vault-token': oldToken },
    });
    assert.equal(okBeforeLock.status, 200);

    const lockRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/lock',
      headers: { 'x-vault-token': oldToken },
      body: {},
    });
    assert.equal(lockRes.status, 200);

    const deniedAfterLock = await httpRequest(port, {
      method: 'GET',
      path: '/api/entries',
      headers: { 'x-vault-token': oldToken },
    });
    assert.equal(deniedAfterLock.status, 401);
    assert.equal(deniedAfterLock.json?.ok, false);
  });
});

test('非法外部 Host / Origin（DNS 重绑定与 CSRF 攻击）及缺少客户端头均返回 403', async () => {
  await withIsolatedServer({}, async ({ port }) => {
    // 1. 伪造外部 Host（DNS rebinding）
    const badHostRes = await httpRequest(port, {
      method: 'GET',
      path: '/api/status',
      headers: { Host: 'evil.attacker.example:3842' },
    });
    assert.equal(badHostRes.status, 403);
    assert.match(String(badHostRes.json?.error || ''), /非法 Host/);

    // 2. 跨站外部 Origin
    const badOriginRes = await httpRequest(port, {
      method: 'GET',
      path: '/api/status',
      headers: { Origin: 'https://evil.attacker.example' },
    });
    assert.equal(badOriginRes.status, 403);
    assert.match(String(badOriginRes.json?.error || ''), /跨站/);

    // 3. 沙箱 iframe 发起的 Origin: null
    const nullOriginRes = await httpRequest(port, {
      method: 'GET',
      path: '/api/status',
      headers: { Origin: 'null' },
    });
    assert.equal(nullOriginRes.status, 403);
    assert.match(String(nullOriginRes.json?.error || ''), /跨站/);

    // 4. 写接口未携带 x-vault-client: 1 自定义头
    const noClientHeaderRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/setup',
      headers: { 'x-vault-client': undefined },
      body: { password: 'ShouldBeBlocked#2026' },
    });
    assert.equal(noClientHeaderRes.status, 403);
    assert.match(String(noClientHeaderRes.json?.error || ''), /客户端标识/);
  });
});

test('超过请求体大小上限的载荷必须被拒绝并返回 HTTP 413', async () => {
  await withIsolatedServer({ maxBodyBytes: 4096 }, async ({ port }) => {
    const oversizedPayload = JSON.stringify({
      password: 'ValidLengthPassword#2026',
      padding: 'A'.repeat(8192),
    });

    const res = await httpRequest(port, {
      method: 'POST',
      path: '/api/setup',
      rawBody: oversizedPayload,
    });
    assert.equal(res.status, 413);
    assert.equal(res.json?.ok, false);
    assert.match(String(res.json?.error || ''), /请求体过大/);
  });
});

test('同步回滚接口 POST /api/lan-drop/sync/rollback 拒绝缺失或错误主密码，并在密码正确时精确回滚', async () => {
  await withIsolatedServer({}, async ({ port }) => {
    const masterPass = 'RollbackAuth#2026';

    const setupRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/setup',
      body: { password: masterPass },
    });
    const token = setupRes.json.token;
    const authHeaders = { 'x-vault-token': token };

    // 创建初始本地条目
    const createRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/entries',
      headers: authHeaders,
      body: {
        name: 'Desktop Original',
        baseUrl: 'https://desktop.example/v1',
        apiKey: 'sk-desktop-orig-1',
        group: '主力',
      },
    });
    assert.equal(createRes.status, 201);

    // 触发一次远端同步写入以生成可回滚快照
    const applyRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/lan-drop/sync/apply',
      headers: authHeaders,
      body: {
        password: masterPass,
        deviceName: 'Test Phone',
        entries: [
          {
            id: 'phone-added-1',
            name: 'Phone Added Relay',
            baseUrl: 'https://phone.example/v1',
            apiKey: 'sk-phone-added-1',
            group: '备用',
          },
        ],
        groups: ['备用'],
        deletedIds: {},
      },
    });
    assert.equal(applyRes.status, 200);
    const snapshotId = applyRes.json.snapshotId;
    assert.ok(snapshotId);
    assert.equal(applyRes.json.totalEntries, 2);

    // 1. 缺失主密码 -> 400
    const missingPassRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/lan-drop/sync/rollback',
      headers: authHeaders,
      body: { snapshotId },
    });
    assert.equal(missingPassRes.status, 400);
    assert.equal(missingPassRes.json?.ok, false);

    // 2. 错误主密码 -> 403
    const wrongPassRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/lan-drop/sync/rollback',
      headers: authHeaders,
      body: { snapshotId, password: 'WrongMasterPassword!' },
    });
    assert.equal(wrongPassRes.status, 403);
    assert.equal(wrongPassRes.json?.ok, false);

    // 确认回滚尚未执行，仍为 2 条记录
    const beforeRollback = await httpRequest(port, {
      method: 'GET',
      path: '/api/entries',
      headers: authHeaders,
    });
    assert.equal(beforeRollback.json.entries.length, 2);

    // 3. 正确主密码 -> 200 且恢复至同步前的 1 条记录
    const okRollbackRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/lan-drop/sync/rollback',
      headers: authHeaders,
      body: { snapshotId, password: masterPass },
    });
    assert.equal(okRollbackRes.status, 200);
    assert.equal(okRollbackRes.json?.ok, true);
    assert.equal(okRollbackRes.json?.restored, true);
    assert.equal(okRollbackRes.json?.entryCount, 1);
    assert.equal(okRollbackRes.json?.entries.length, 1);
    assert.equal(okRollbackRes.json?.entries[0].name, 'Desktop Original');
  });
});

test('LAN Drop TLS 控制接口在未实现 setTls 时返回 501，实现时透传 enabled 与 start/rebind tls 参数', async () => {
  // 场景 A：lanDrop 未实现 setTls 时必须优雅降级返回 501
  const legacyLanDrop = {
    getStatus: () => ({ running: false }),
    stop: async () => ({ ok: true }),
  };
  await withIsolatedServer({ lanDrop: legacyLanDrop }, async ({ port }) => {
    const setupRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/setup',
      body: { password: 'TlsFallback#2026' },
    });
    const authHeaders = { 'x-vault-token': setupRes.json.token };

    const tlsRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/lan-drop/tls',
      headers: authHeaders,
      body: { enabled: true },
    });
    assert.equal(tlsRes.status, 501);
    assert.equal(tlsRes.json?.ok, false);
  });

  // 场景 B：注入支持 setTls 与 tls 参数的 lanDrop 桩对象，验证路由参数透传
  const calls = [];
  const mockLanDrop = {
    getStatus: () => ({ running: true, tls: true }),
    start: async (opts) => {
      calls.push(['start', opts]);
      return { running: true, tls: Boolean(opts?.tls) };
    },
    rebind: async (ip, opts) => {
      calls.push(['rebind', ip, opts]);
      return { running: true, ip, tls: Boolean(opts?.tls) };
    },
    setTls: async (enabled) => {
      calls.push(['setTls', enabled]);
      return { running: true, tls: enabled };
    },
    stop: async () => ({ ok: true }),
  };

  await withIsolatedServer({ lanDrop: mockLanDrop }, async ({ port }) => {
    const setupRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/setup',
      body: { password: 'TlsForward#2026' },
    });
    const authHeaders = { 'x-vault-token': setupRes.json.token };

    const startRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/lan-drop/start',
      headers: authHeaders,
      body: { ip: '192.168.1.10', tls: true },
    });
    assert.equal(startRes.status, 200);
    assert.equal(startRes.json?.tls, true);

    const rebindRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/lan-drop/rebind',
      headers: authHeaders,
      body: { ip: '192.168.1.20', tls: false },
    });
    assert.equal(rebindRes.status, 200);

    const tlsRes = await httpRequest(port, {
      method: 'POST',
      path: '/api/lan-drop/tls',
      headers: authHeaders,
      body: { enabled: true },
    });
    assert.equal(tlsRes.status, 200);
    assert.equal(tlsRes.json?.tls, true);

    assert.equal(calls[0][0], 'start');
    assert.equal(calls[0][1].tls, true);
    assert.equal(calls[1][0], 'rebind');
    assert.equal(calls[1][1], '192.168.1.20');
    assert.deepEqual(calls[1][2], { tls: false });
    assert.deepEqual(calls[2], ['setTls', true]);
  });
});
