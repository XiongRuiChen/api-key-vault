import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

import '../public/lan-crypto.js';
import '../public/qrcode-lite.js';
import { createLanDropManager } from '../src/lan-drop.mjs';
import { VaultManager } from '../src/vault.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');
const LanCrypto = globalThis.LanCrypto;
const QrLite = globalThis.QrLite;

/**
 * 辅助：通过 SPAKE2 完成设备配对并解包 256-bit roomKey
 */
async function pairDevice(base, pin, deviceName = '测试手机') {
  const infoRes = await fetch(`${base}/api/lan/info`);
  assert.equal(infoRes.status, 200);
  const info = await infoRes.json();

  const clientState = LanCrypto.spake2ClientInit(pin, info.sessionSalt);
  const startRes = await fetch(`${base}/api/lan/pair/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ deviceName, pA: clientState.pAHex }),
  });
  assert.equal(startRes.status, 200);
  const startJson = await startRes.json();
  assert.equal(startJson.ok, true);
  assert.equal(startJson.cB, undefined, 'pair/start 不得提前暴露 cB（防无计费在线 PIN 预言机）');

  const clientFinish = LanCrypto.spake2ClientFinish(
    clientState,
    startJson.sessionSalt,
    startJson.pB,
    null,
    { deferServerConfirm: true },
  );

  const finishRes = await fetch(`${base}/api/lan/pair/finish`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pairId: startJson.pairId, cA: clientFinish.cAHex }),
  });
  assert.equal(finishRes.status, 200);
  const finishJson = await finishRes.json();
  assert.equal(finishJson.ok, true);
  assert.equal(typeof finishJson.cB, 'string');
  LanCrypto.spake2VerifyServerConfirm(clientFinish.expectedCBHex, finishJson.cB);

  const unwrapped = LanCrypto.decryptWithRawKey(clientFinish.wrapKeyHex, finishJson.wrappedRoomKey);
  assert.match(unwrapped.roomKeyHex, /^[0-9a-f]{64}$/);

  return {
    sessionId: finishJson.sessionId,
    deviceName: finishJson.deviceName,
    authKeyHex: clientFinish.authKeyHex,
    wrapKeyHex: clientFinish.wrapKeyHex,
    roomKeyHex: unwrapped.roomKeyHex,
    sessionSalt: startJson.sessionSalt,
  };
}

/**
 * 辅助：构造带逐请求防重放 HMAC 签名的请求头并发送请求
 */
async function signedFetch(base, session, method, pathWithQuery, bodyObj = undefined, overrides = {}) {
  const bodyStr = bodyObj !== undefined ? JSON.stringify(bodyObj) : '';
  const ts = String(overrides.ts !== undefined ? overrides.ts : Date.now());
  const nonce = overrides.nonce !== undefined ? overrides.nonce : crypto.randomBytes(16).toString('hex');
  const sig = overrides.sig !== undefined
    ? overrides.sig
    : LanCrypto.signLanRequest(session.authKeyHex, method, pathWithQuery, ts, nonce, bodyStr);

  const headers = {
    'X-Lan-Session': overrides.sessionId !== undefined ? overrides.sessionId : session.sessionId,
    'X-Lan-Ts': ts,
    'X-Lan-Nonce': nonce,
    'X-Lan-Sig': sig,
  };
  if (bodyObj !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const init = { method, headers };
  if (bodyObj !== undefined) {
    init.body = bodyStr;
  }
  const res = await fetch(`${base}${pathWithQuery}`, init);
  return { res, headers, bodyStr };
}

test('LanCrypto 纯 JS PBKDF2-SHA256 + AES-256-GCM 与 v2 RAW-256 逐比特双向互通', async () => {
  const pin = '849201';
  const sessionSalt = 'a1b2c3d4e5f60708a1b2c3d4e5f60708';
  const payload = {
    text: 'sk-test-1234567890abcdef 中文密文测试 https://api.example.com/v1',
    attachment: { name: 'key.txt', type: 'text/plain', size: 12, dataBase64: 'aGVsbG8gd29ybGQ=' },
  };

  // 1. v1 PBKDF2 纯 JS 加密 -> 纯 JS 解密 & Node 原生解密
  const env = await LanCrypto.encryptPayload(payload, pin, sessionSalt);
  assert.equal(env.v, 1);
  assert.equal(env.alg, 'AES-256-GCM');

  const decJs = await LanCrypto.decryptPayload(env, pin, sessionSalt);
  assert.deepEqual(decJs, payload);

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

  // 3. v2 256-bit RAW-KEY 加密与 Node 原生 AES-256-GCM (AAD='akv-lan-drop-v2') 互通
  const rawKeyHex = crypto.randomBytes(32).toString('hex');
  const envV2 = LanCrypto.encryptWithRawKey(rawKeyHex, payload);
  assert.equal(envV2.v, 2);
  assert.equal(envV2.alg, 'AES-256-GCM');
  assert.deepEqual(LanCrypto.decryptWithRawKey(rawKeyHex, envV2), payload);

  const decipherV2 = crypto.createDecipheriv('aes-256-gcm', Buffer.from(rawKeyHex, 'hex'), Buffer.from(envV2.iv, 'base64'));
  decipherV2.setAAD(Buffer.from('akv-lan-drop-v2', 'utf8'));
  decipherV2.setAuthTag(Buffer.from(envV2.tag, 'base64'));
  const rawV2 = Buffer.concat([decipherV2.update(Buffer.from(envV2.ct, 'base64')), decipherV2.final()]);
  assert.deepEqual(JSON.parse(rawV2.toString('utf8')), payload);

  // 错误密钥必须解密失败
  assert.throws(() => LanCrypto.decryptWithRawKey(crypto.randomBytes(32).toString('hex'), envV2));
});

test('LanCrypto RFC 9382 SPAKE2 P-256 曲线点自检、握手一致性与错误 PIN 拒绝', () => {
  // 验证 RFC 9382 官方常量点 G、M、N 均满足 P-256 曲线方程
  assert.equal(LanCrypto._p256.isPointOnCurve(LanCrypto._p256.G), true);
  assert.equal(LanCrypto._p256.isPointOnCurve(LanCrypto._p256.M), true);
  assert.equal(LanCrypto._p256.isPointOnCurve(LanCrypto._p256.N_POINT), true);

  const pin = '394827';
  const salt = '0123456789abcdef0123456789abcdef';

  // 正确 PIN 双方派生完全一致的确认标签与密钥
  const clientState = LanCrypto.spake2ClientInit(pin, salt);
  const serverReply = LanCrypto.spake2ServerReply(pin, salt, clientState.pAHex);
  const clientFinish = LanCrypto.spake2ClientFinish(clientState, salt, serverReply.pBHex, serverReply.cBHex);

  assert.equal(clientFinish.cAHex, serverReply.expectedCAHex);
  assert.equal(clientFinish.authKeyHex, serverReply.authKeyHex);
  assert.equal(clientFinish.wrapKeyHex, serverReply.wrapKeyHex);

  // 错误 PIN 必须在客户端校验 cB 时抛出异常
  const wrongClient = LanCrypto.spake2ClientInit('999999', salt);
  const srvForWrong = LanCrypto.spake2ServerReply(pin, salt, wrongClient.pAHex);
  assert.throws(
    () => LanCrypto.spake2ClientFinish(wrongClient, salt, srvForWrong.pBHex, srvForWrong.cBHex),
    /PIN 码错误|确认失败/,
  );

  // 不在曲线上的非法公钥点必须被拒绝
  const fakeOffCurve = '04' + '00'.repeat(31) + '01' + '00'.repeat(31) + '02';
  assert.throws(() => LanCrypto.spake2ServerReply(pin, salt, fakeOffCurve));
});

test('LanCrypto RFC 9382 Appendix B SPAKE2-P256-SHA256-HKDF-HMAC 官方测试向量逐字节校验 + HKDF-SHA256 互通', () => {
  // 1. 验证纯 JS HKDF-SHA256 与 Node 原生 crypto.hkdfSync 逐字节一致
  const ikm = Buffer.from('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b', 'hex');
  const salt = Buffer.from('000102030405060708090a0b0c', 'hex');
  const info = Buffer.from('f0f1f2f3f4f5f6f7f8f9', 'hex');
  const jsHkdf = Buffer.from(LanCrypto.hkdfSha256(new Uint8Array(ikm), new Uint8Array(salt), new Uint8Array(info), 42));
  const nodeHkdf = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 42));
  assert.equal(jsHkdf.toString('hex'), nodeHkdf.toString('hex'));

  // 2. RFC 9382 Appendix B Vector 1 (A='server', B='client')
  const v1 = LanCrypto.spake2Rfc9382Eval({
    idA: 'server',
    idB: 'client',
    wHex: '2ee57912099d31560b3a44b1184b9b4866e904c49d12ac5042c97dca461b1a5f',
    xHex: '43dd0fd7215bdcb482879fca3220c6a968e66d70b1356cac18bb26c84a78d729',
    yHex: 'dcb60106f276b02606d8ef0a328c02e4b629f84f89786af5befb0bc75b6e66be',
    aad: '',
  });
  assert.equal(v1.pAHex, '04a56fa807caaa53a4d28dbb9853b9815c61a411118a6fe516a8798434751470f9010153ac33d0d5f2047ffdb1a3e42c9b4e6be662766e1eeb4116988ede5f912c');
  assert.equal(v1.pBHex, '0406557e482bd03097ad0cbaa5df82115460d951e3451962f1eaf4367a420676d09857ccbc522686c83d1852abfa8ed6e4a1155cf8f1543ceca528afb591a1e0b7');
  assert.equal(v1.KHex, '0412af7e89717850671913e6b469ace67bd90a4df8ce45c2af19010175e37eed69f75897996d539356e2fa6a406d528501f907e04d97515fbe83db277b715d3325');
  assert.equal(v1.KeHex, '0e0672dc86f8e45565d338b0540abe69');
  assert.equal(v1.KaHex, '15bdf72e2b35b5c9e5663168e960a91b');
  assert.equal(v1.KcAHex, '00c12546835755c86d8c0db7851ae86f');
  assert.equal(v1.KcBHex, 'a9fa3406c3b781b93d804485430ca27a');
  assert.equal(v1.cAHex, '58ad4aa88e0b60d5061eb6b5dd93e80d9c4f00d127c65b3b35b1b5281fee38f0');
  assert.equal(v1.cBHex, 'd3e2e547f1ae04f2dbdbf0fc4b79f8ecff2dff314b5d32fe9fcef2fb26dc459b');

  // 3. RFC 9382 Appendix B Vector 2 (A='', B='client')
  const v2 = LanCrypto.spake2Rfc9382Eval({
    idA: '',
    idB: 'client',
    wHex: '0548d8729f730589e579b0475a582c1608138ddf7054b73b5381c7e883e2efae',
    xHex: '403abbe3b1b4b9ba17e3032849759d723939a27a27b9d921c500edde18ed654b',
    yHex: '903023b6598908936ea7c929bd761af6039577a9c3f9581064187c3049d87065',
    aad: '',
  });
  assert.equal(v2.KeHex, '642f05c473c2cd79909f9a841e2f30a7');
  assert.equal(v2.KaHex, '0bf89b18180af97353ba198789c2b963');
  assert.equal(v2.KcAHex, 'c6be376fc7cd1301fd0a13adf3e7bffd');
  assert.equal(v2.KcBHex, 'b7243f4ae60440a49b3f8cab3c1fba07');
  assert.equal(v2.cAHex, '47d29e6666af1b7dd450d571233085d7a9866e4d49d2645e2df975489521232b');
  assert.equal(v2.cBHex, '3313c5cefc361d27fb16847a91c2a73b766ffa90a4839122a9b70a2f6bd1d6df');

  // 4. RFC 9382 Appendix B Vector 3 (A='server', B='')
  const v3 = LanCrypto.spake2Rfc9382Eval({
    idA: 'server',
    idB: '',
    wHex: '626e0cdc7b14c9db3e52a0b1b3a768c98e37852d5db30febe0497b14eae8c254',
    xHex: '07adb3db6bc623d3399726bfdbfd3d15a58ea776ab8a308b00392621291f9633',
    yHex: 'b6a4fc8dbb629d4ba51d6f91ed1532cf87adec98f25dd153a75accafafedec16',
    aad: '',
  });
  assert.equal(v3.KeHex, '005184ff460da2ce59062c87733c299c');
  assert.equal(v3.KaHex, '3521297d736598fc0a1127600efa1afb');
  assert.equal(v3.KcAHex, 'f3da53604f0aeecea5a33be7bddf6edf');
  assert.equal(v3.KcBHex, '9e3f86848736f159bd92b6e107ec6799');
  assert.equal(v3.cAHex, 'bc9f9bbe99f26d0b2260e6456e05a86196a3307ec6663a18bf6ac825736533b2');
  assert.equal(v3.cBHex, 'c2370e1bf813b086dff0d834e74425a06e6390f48f5411900276dcccc5a297ec');
});

test('SPAKE2 pair/start -> pair/finish 来源 IP 一致性校验：跨 IP 劫持返回 403 且销毁 pendingPair', async () => {
  const manager = createLanDropManager({ publicDir: PUBLIC_DIR });
  try {
    const status = await manager.start({ bindIp: '127.0.0.1' });
    const postJsonFromIp = (localAddress, reqPath, payload) =>
      new Promise((resolve, reject) => {
        const body = JSON.stringify(payload);
        const req = http.request(
          {
            host: '127.0.0.1',
            port: status.port,
            path: reqPath,
            method: 'POST',
            localAddress,
            headers: {
              'Content-Type': 'application/json',
              'Content-Length': Buffer.byteLength(body),
            },
          },
          (res) => {
            let raw = '';
            res.setEncoding('utf8');
            res.on('data', (chunk) => {
              raw += chunk;
            });
            res.on('end', () => {
              resolve({ statusCode: res.statusCode, json: JSON.parse(raw) });
            });
          },
        );
        req.on('error', reject);
        req.write(body);
        req.end();
      });

    // 1. 合法客户端从 127.0.0.1 发起 pair/start
    const clientState = LanCrypto.spake2ClientInit(status.pin, status.sessionSalt);
    const startRes = await postJsonFromIp('127.0.0.1', '/api/lan/pair/start', {
      deviceName: 'LegitPhone',
      pA: clientState.pAHex,
    });
    assert.equal(startRes.statusCode, 200);
    assert.equal(startRes.json.ok, true);

    const clientFinish = LanCrypto.spake2ClientFinish(
      clientState,
      startRes.json.sessionSalt,
      startRes.json.pB,
      null,
      { deferServerConfirm: true },
    );

    // 2. 攻击者从不同源 IP (127.0.0.2) 尝试携带合法 cA 完成配对 -> 必须返回 403
    const hijackRes = await postJsonFromIp('127.0.0.2', '/api/lan/pair/finish', {
      pairId: startRes.json.pairId,
      cA: clientFinish.cAHex,
    });
    assert.equal(hijackRes.statusCode, 403);
    assert.equal(hijackRes.json.ok, false);
    assert.match(hijackRes.json.error, /来源 IP 与发起端不一致/);

    // 3. 原 pendingPair 已被销毁，原 IP 再次提交同一 pairId 也必须返回 401
    const retryRes = await postJsonFromIp('127.0.0.1', '/api/lan/pair/finish', {
      pairId: startRes.json.pairId,
      cA: clientFinish.cAHex,
    });
    assert.equal(retryRes.statusCode, 401);
  } finally {
    await manager.stop();
  }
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

test('LAN Drop v2：单网卡绑定、SRI/CSP、SPAKE2 配对、防重放、设备吊销、阅后即焚与限流锁定', async () => {
  const manager = createLanDropManager({ publicDir: PUBLIC_DIR });
  try {
    assert.equal(manager.getStatus().running, false);

    // 1. 单网卡绑定校验：绑定 127.0.0.1 而非 0.0.0.0
    const status = await manager.start({ bindIp: '127.0.0.1' });
    assert.equal(status.running, true);
    assert.equal(status.bindIp, '127.0.0.1');
    assert.equal(status.protocolVersion, 2);
    assert.equal(status.authScheme, 'spake2-p256');
    assert.ok(status.port > 0);
    assert.match(status.pin, /^\d{6}$/);
    assert.match(status.roomKeyHex, /^[0-9a-f]{64}$/);

    const addr = manager.getServerAddress();
    assert.equal(addr.address, '127.0.0.1');
    assert.notEqual(addr.address, '0.0.0.0');

    const base = `http://127.0.0.1:${status.port}`;

    // 2. 静态白名单 + SHA-384 SRI 注入 + 严格 CSP 响应头
    const okHtml = await fetch(`${base}/`);
    assert.equal(okHtml.status, 200);
    const csp = okHtml.headers.get('content-security-policy') || '';
    assert.match(csp, /default-src 'self'/);
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /base-uri 'none'/);
    assert.match(csp, /form-action 'none'/);
    const htmlText = await okHtml.text();
    assert.match(htmlText, /<script src="\/lan-crypto\.js" integrity="sha384-[A-Za-z0-9+/=]+"><\/script>/);
    assert.match(htmlText, /<script src="\/lan-drop\.js" integrity="sha384-[A-Za-z0-9+/=]+"><\/script>/);

    const blockedVault = await fetch(`${base}/index.html`);
    assert.equal(blockedVault.status, 404);
    const blockedApp = await fetch(`${base}/app.js`);
    assert.equal(blockedApp.status, 404);

    // 3. 公开 info 接口返回 v2 元数据且绝不泄露 PIN 或 roomKey
    const infoRes = await fetch(`${base}/api/lan/info`);
    const info = await infoRes.json();
    assert.equal(info.ok, true);
    assert.equal(info.protocolVersion, 2);
    assert.equal(info.authScheme, 'spake2-p256');
    assert.equal(info.sessionSalt, status.sessionSalt);
    assert.equal(info.pin, undefined);
    assert.equal(info.roomKeyHex, undefined);

    // 4. 未授权请求（含旧版 X-Lan-Auth）一律 401
    const unauth = await fetch(`${base}/api/lan/messages`);
    assert.equal(unauth.status, 401);
    const legacyHeader = await fetch(`${base}/api/lan/messages`, {
      headers: { 'X-Lan-Auth': LanCrypto.derivePinAuth(status.sessionSalt, status.pin) },
    });
    assert.equal(legacyHeader.status, 401);

    // 5. SPAKE2 配对成功并解包出与服务端一致的 256-bit roomKey
    const deviceA = await pairDevice(base, status.pin, 'iPhone 16 Pro');
    assert.equal(deviceA.roomKeyHex, status.roomKeyHex);
    const deviceB = await pairDevice(base, status.pin, 'Pixel 9');
    assert.equal(manager.listDevices().length, 2);
    assert.equal(manager.getStatus().devices.length, 2);

    // 6. 逐请求 HMAC+TS+Nonce 鉴权、重放拦截（401）、过期时间戳拦截（401）
    const { res: okList, headers: capturedHeaders } = await signedFetch(base, deviceA, 'GET', '/api/lan/messages');
    assert.equal(okList.status, 200);

    // 原样重放刚才的签名请求 -> 必须返回 401 重放拦截
    const replayRes = await fetch(`${base}/api/lan/messages`, { headers: capturedHeaders });
    assert.equal(replayRes.status, 401);
    const replayJson = await replayRes.json();
    assert.match(replayJson.error, /重放/);

    // 过期时间戳（超过 60 秒）-> 401
    const { res: expiredRes } = await signedFetch(base, deviceA, 'GET', '/api/lan/messages', undefined, {
      ts: Date.now() - 120_000,
    });
    assert.equal(expiredRes.status, 401);

    // 7. 一次性 SSE 票据机制：获取票据 -> 首次连接成功 -> 二次复用 401
    const { res: ticketRes } = await signedFetch(base, deviceA, 'POST', '/api/lan/sse-ticket');
    assert.equal(ticketRes.status, 200);
    const ticketJson = await ticketRes.json();
    assert.ok(ticketJson.ticket);

    const sseAbort = new AbortController();
    const sse1 = await fetch(`${base}/api/lan/events?ticket=${encodeURIComponent(ticketJson.ticket)}`, {
      signal: sseAbort.signal,
    });
    assert.equal(sse1.status, 200);
    sseAbort.abort();

    const sseReuse = await fetch(`${base}/api/lan/events?ticket=${encodeURIComponent(ticketJson.ticket)}`);
    assert.equal(sseReuse.status, 401);

    // 8. 使用 256-bit roomKey 投递加密消息与阅后即焚
    const envelope = LanCrypto.encryptWithRawKey(deviceA.roomKeyHex, { text: 'sk-burn-after-read-v2-secret' });
    const { res: postRes } = await signedFetch(base, deviceA, 'POST', '/api/lan/messages', {
      envelope,
      sender: 'iPhone 16 Pro',
      burnAfterRead: true,
      ttlSeconds: 300,
      hasAttachment: false,
    });
    assert.equal(postRes.status, 201);
    const created = await postRes.json();
    assert.equal(created.ok, true);

    const { res: listRes } = await signedFetch(base, deviceB, 'GET', '/api/lan/messages');
    const listJson = await listRes.json();
    assert.equal(listJson.messages.length, 1);
    assert.equal(listJson.messages[0].envelope, undefined);

    const { res: consume1 } = await signedFetch(base, deviceB, 'POST', `/api/lan/messages/${created.message.id}/consume`);
    assert.equal(consume1.status, 200);
    const c1 = await consume1.json();
    const plain = LanCrypto.decryptWithRawKey(deviceB.roomKeyHex, c1.envelope);
    assert.equal(plain.text, 'sk-burn-after-read-v2-secret');
    // 桌面端同样可用 manager.decryptWithRoomKey 解密
    assert.deepEqual(manager.decryptWithRoomKey(c1.envelope), { text: 'sk-burn-after-read-v2-secret' });

    const { res: consume2 } = await signedFetch(base, deviceB, 'POST', `/api/lan/messages/${created.message.id}/consume`);
    assert.equal(consume2.status, 404);

    // 9. 设备吊销：revokeDevice(deviceB) 后立即拦截 deviceB，不影响 deviceA
    assert.equal(manager.revokeDevice(deviceB.sessionId), true);
    assert.equal(manager.revokeDevice('non-existent-id'), false);
    const { res: revokedCall } = await signedFetch(base, deviceB, 'GET', '/api/lan/messages');
    assert.equal(revokedCall.status, 401);
    const { res: deviceAStillOk } = await signedFetch(base, deviceA, 'GET', '/api/lan/messages');
    assert.equal(deviceAStillOk.status, 200);

    // 10. 轮换 PIN 后 roomKey 变化且旧会话失效
    const rotated = manager.rotatePin();
    assert.notEqual(rotated.sessionSalt, status.sessionSalt);
    assert.notEqual(rotated.roomKeyHex, status.roomKeyHex);
    const { res: staleRes } = await signedFetch(base, deviceA, 'GET', '/api/lan/messages');
    assert.equal(staleRes.status, 401);

    // 11. 错误 PIN 拒绝与 5 次失败触发 HTTP 429 限流锁定
    for (let i = 0; i < 5; i++) {
      const badInit = LanCrypto.spake2ClientInit('000000', rotated.sessionSalt);
      const badStart = await fetch(`${base}/api/lan/pair/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceName: 'Attacker', pA: badInit.pAHex }),
      });
      assert.equal(badStart.status, 200);
      const badStartJson = await badStart.json();
      const badFinish = await fetch(`${base}/api/lan/pair/finish`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pairId: badStartJson.pairId, cA: '00'.repeat(32) }),
      });
      if (i < 4) {
        assert.equal(badFinish.status, 401);
      } else {
        assert.equal(badFinish.status, 429);
        assert.ok(Number(badFinish.headers.get('retry-after')) > 0);
      }
    }

    // 锁定期间即使新发起 pair/start 也直接 429
    const lockedStart = await fetch(`${base}/api/lan/pair/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceName: 'Attacker', pA: LanCrypto.spake2ClientInit(rotated.pin, rotated.sessionSalt).pAHex }),
    });
    assert.equal(lockedStart.status, 429);

    // 12. 停服后状态与密钥彻底清零
    await manager.stop();
    assert.equal(manager.getStatus().running, false);
    assert.equal(manager.getStatus().pin, null);
    assert.equal(manager.getStatus().roomKeyHex, null);
    assert.equal(manager.getStatus().bindIp, null);
  } finally {
    await manager.stop();
  }
});

test('LAN v2 双向加密同步：SPAKE2 配对 + roomKey 加密提案 -> 桌面端合并发布 -> 移动端阅后即焚取回与桌面推送', async () => {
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
    desktopShared.updatedAt = '2026-01-01T10:00:00.000Z';

    vault.createEntry({
      name: '桌面独有站点',
      baseUrl: 'https://desktop-only.example.com',
      apiKey: 'sk-desktop-site-999',
      group: '备用',
    });

    // 2. 启动单网卡绑定的局域网快传服务并完成 SPAKE2 配对
    const status = await manager.start({ bindIp: '127.0.0.1' });
    const base = `http://127.0.0.1:${status.port}`;
    const mobile = await pairDevice(base, status.pin, 'Pixel 9 Pro');

    // 3. 移动端使用 256-bit roomKey 加密本地快照并发起同步提案
    const mobileNewerAt = new Date(Date.now() + 60_000).toISOString();
    const mobileSnapshot = {
      groups: ['主力', '移动端分组'],
      entries: [
        {
          id: 'mobile-different-id',
          name: '共享中转站（移动新版）',
          baseUrl: 'https://relay.example.com/v1/chat/completions',
          keys: [
            { label: '共同 Key', key: 'sk-common-key-001' },
            { label: '移动独有 Key', key: 'sk-mobile-only-003', note: '手机端新增' },
          ],
          group: '移动端分组',
          tags: ['移动标签', '高速'],
          notes: '',
          models: ['gpt-4o', 'claude-3-7-sonnet'],
          pinned: false,
          updatedAt: mobileNewerAt,
        },
        {
          id: 'mobile-new-site-id',
          name: '移动独有站点',
          baseUrl: 'https://mobile-only.example.com/v1',
          apiKey: 'sk-mobile-site-888',
          group: '移动端分组',
          tags: ['手机'],
          updatedAt: mobileNewerAt,
        },
      ],
    };

    const proposeEnvelope = LanCrypto.encryptWithRawKey(mobile.roomKeyHex, mobileSnapshot);
    const { res: proposeRes } = await signedFetch(base, mobile, 'POST', '/api/lan/sync/propose', {
      deviceName: 'Pixel 9 Pro',
      envelope: proposeEnvelope,
    });
    assert.equal(proposeRes.status, 201);
    const proposed = await proposeRes.json();
    assert.equal(proposed.ok, true);
    assert.ok(proposed.id);

    // 4. 在桌面端尚未发布结果前，移动端轮询返回 202 pending
    const { res: pollPending } = await signedFetch(base, mobile, 'GET', `/api/lan/sync/result/${proposed.id}`);
    assert.equal(pollPending.status, 202);
    assert.equal((await pollPending.json()).pending, true);

    const statusWithPending = manager.getStatus();
    assert.equal(statusWithPending.pendingSync.id, proposed.id);
    assert.equal(statusWithPending.pendingSync.deviceName, 'Pixel 9 Pro');
    assert.equal(statusWithPending.pendingSync.envelope, undefined);

    const pending = manager.getPendingSync();
    assert.equal(pending.id, proposed.id);

    // 5. 桌面端使用 roomKey 解密提案并执行无损合并
    const decryptedRemote = manager.decryptWithRoomKey(pending.envelope);
    const mergeResult = vault.mergeRemoteSnapshot(decryptedRemote.entries, decryptedRemote.groups);

    assert.equal(mergeResult.added, 1);
    assert.equal(mergeResult.updated, 1);
    assert.equal(mergeResult.mergedKeys, 1);
    assert.equal(mergeResult.totalEntries, 3);
    assert.ok(mergeResult.snapshot.groups.includes('移动端分组'));
    assert.ok(mergeResult.snapshot.groups.includes('主力'));

    const mergedShared = mergeResult.snapshot.entries.find((e) => e.id === desktopShared.id);
    assert.ok(mergedShared);
    assert.equal(mergedShared.name, '共享中转站（移动新版）');
    assert.equal(mergedShared.group, '移动端分组');
    assert.deepEqual(mergedShared.models, ['gpt-4o', 'claude-3-7-sonnet']);
    assert.equal(mergedShared.notes, '桌面原有说明');
    assert.deepEqual(new Set(mergedShared.tags), new Set(['桌面标签', '高速', '移动标签']));
    assert.deepEqual(
      mergedShared.keys.map((k) => k.key),
      ['sk-common-key-001', 'sk-desktop-only-002', 'sk-mobile-only-003'],
    );

    // 6. 桌面端使用 roomKey 加密合并后的全量快照并发布结果
    const mergedEnvelope = manager.encryptWithRoomKey(mergeResult.snapshot);
    const pub = manager.publishSyncResult(proposed.id, mergedEnvelope);
    assert.equal(pub.ok, true);
    assert.equal(manager.getPendingSync(), null);

    // 7. 移动端首次拉取成功并用 roomKey 解密
    const { res: res1 } = await signedFetch(base, mobile, 'GET', `/api/lan/sync/result/${proposed.id}`);
    assert.equal(res1.status, 200);
    const res1Json = await res1.json();
    const decryptedMerged = LanCrypto.decryptWithRawKey(mobile.roomKeyHex, res1Json.envelope);
    assert.equal(decryptedMerged.entries.length, 3);
    assert.ok(decryptedMerged.entries.some((e) => e.name === '桌面独有站点'));
    assert.ok(decryptedMerged.entries.some((e) => e.name === '移动独有站点'));

    // 8. 二次拉取返回 404（阅后即焚）
    const { res: res2 } = await signedFetch(base, mobile, 'GET', `/api/lan/sync/result/${proposed.id}`);
    assert.equal(res2.status, 404);

    // 9. 桌面端主动推送同步快照 -> 移动端拉取并解密
    const pushEnv = manager.encryptWithRoomKey({ entries: mergeResult.snapshot.entries, pushed: true });
    const pushed = manager.publishDesktopPush({ envelope: pushEnv, entryCount: 3 });
    assert.equal(pushed.ok, true);

    const { res: pullRes } = await signedFetch(base, mobile, 'POST', '/api/lan/sync/desktop-pull');
    assert.equal(pullRes.status, 200);
    const pulled = await pullRes.json();
    const decryptedPush = LanCrypto.decryptWithRawKey(mobile.roomKeyHex, pulled.envelope);
    assert.equal(decryptedPush.pushed, true);
    assert.equal(decryptedPush.entries.length, 3);

    // 二次拉取返回 404
    const { res: pullRes2 } = await signedFetch(base, mobile, 'POST', '/api/lan/sync/desktop-pull');
    assert.equal(pullRes2.status, 404);

    // 10. 拒绝同步提案返回 404
    const { res: rejectProposeRes } = await signedFetch(base, mobile, 'POST', '/api/lan/sync/propose', {
      deviceName: 'Test Phone',
      envelope: proposeEnvelope,
    });
    const rejectProposed = await rejectProposeRes.json();
    manager.rejectPendingSync(rejectProposed.id);
    assert.equal(manager.getPendingSync(), null);

    const { res: afterReject } = await signedFetch(base, mobile, 'GET', `/api/lan/sync/result/${rejectProposed.id}`);
    assert.equal(afterReject.status, 404);

    // 11. 验证手机删除墓碑同步与电脑端主密码二次校验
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

/**
 * 辅助：发送支持指定 localAddress / HTTP 或 HTTPS 的 JSON 请求（并返回 TLS peer 证书指纹）
 */
function rawRequestJson({ protocol = 'http:', host = '127.0.0.1', port, path: reqPath, method = 'GET', headers = {}, bodyObj, localAddress }) {
  return new Promise((resolve, reject) => {
    const bodyStr = bodyObj !== undefined ? JSON.stringify(bodyObj) : '';
    const reqHeaders = { ...headers };
    if (bodyObj !== undefined) {
      reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = Buffer.byteLength(bodyStr);
    }
    const mod = protocol === 'https:' ? https : http;
    const reqOpts = {
      host,
      port,
      path: reqPath,
      method,
      headers: reqHeaders,
      agent: false,
    };
    if (localAddress) reqOpts.localAddress = localAddress;
    if (protocol === 'https:') reqOpts.rejectUnauthorized = false;

    const req = mod.request(reqOpts, (res) => {
      const peerCert = protocol === 'https:' && res.socket?.getPeerCertificate
        ? res.socket.getPeerCertificate(true)
        : null;
      let raw = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => {
        raw += chunk;
      });
      res.on('end', () => {
        let json = null;
        try {
          json = JSON.parse(raw);
        } catch {}
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          json,
          raw,
          peerFingerprint: peerCert ? peerCert.fingerprint256 : null,
        });
      });
    });
    req.on('error', reject);
    if (bodyObj !== undefined) {
      req.write(bodyStr);
    }
    req.end();
  });
}

test('LAN Drop v0.1.7：默认 scrypt MHF 广播与配对、异步客户端初始化及 legacy pbkdf2-sha256 回退互通', async () => {
  const manager = createLanDropManager({ publicDir: PUBLIC_DIR });
  try {
    const status = await manager.start({ bindIp: '127.0.0.1' });
    assert.equal(status.mhf, 'scrypt');
    assert.deepEqual(status.mhfParams, { N: 16384, r: 8, p: 1 });
    assert.equal(status.tlsEnabled, false);
    assert.equal(status.certFingerprint, null);

    const base = `http://127.0.0.1:${status.port}`;

    // 1. /api/lan/info 正确声明 scrypt MHF 参数
    const infoRes = await fetch(`${base}/api/lan/info`);
    assert.equal(infoRes.status, 200);
    const info = await infoRes.json();
    assert.equal(info.mhf, 'scrypt');
    assert.deepEqual(info.mhfParams, { N: 16384, r: 8, p: 1 });
    assert.equal(info.tlsEnabled, false);
    assert.equal(info.certFingerprint, null);

    // 2. 使用异步 scrypt SPAKE2 完成配对（服务端原生 crypto.scryptSync <-> 客户端纯 JS scryptAsync）
    const asyncState = await LanCrypto.spake2ClientInitAsync(status.pin, info.sessionSalt, {
      mhf: info.mhf,
      mhfParams: info.mhfParams,
    });
    const scryptStartRes = await fetch(`${base}/api/lan/pair/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceName: 'ScryptPhone', pA: asyncState.pAHex, mhf: 'scrypt' }),
    });
    assert.equal(scryptStartRes.status, 200);
    const scryptStart = await scryptStartRes.json();
    assert.equal(scryptStart.mhf, 'scrypt');
    assert.deepEqual(scryptStart.mhfParams, { N: 16384, r: 8, p: 1 });

    const scryptClientFinish = LanCrypto.spake2ClientFinish(
      asyncState,
      scryptStart.sessionSalt,
      scryptStart.pB,
      null,
      { deferServerConfirm: true },
    );
    const scryptFinishRes = await fetch(`${base}/api/lan/pair/finish`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pairId: scryptStart.pairId, cA: scryptClientFinish.cAHex }),
    });
    assert.equal(scryptFinishRes.status, 200);
    const scryptFinish = await scryptFinishRes.json();
    LanCrypto.spake2VerifyServerConfirm(scryptClientFinish.expectedCBHex, scryptFinish.cB);
    const unwrappedScrypt = LanCrypto.decryptWithRawKey(scryptClientFinish.wrapKeyHex, scryptFinish.wrappedRoomKey);
    assert.equal(unwrappedScrypt.roomKeyHex, status.roomKeyHex);

    // 3. v0.1.8 安全加固：服务端锁定 scrypt 时，客户端请求 pbkdf2-sha256 降级必须返回 HTTP 400
    const legacyState = LanCrypto.spake2ClientInit(status.pin, info.sessionSalt, { mhf: 'pbkdf2-sha256' });
    const legacyStartRes = await fetch(`${base}/api/lan/pair/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceName: 'LegacyClient', pA: legacyState.pAHex, mhf: 'pbkdf2-sha256' }),
    });
    assert.equal(legacyStartRes.status, 400);
    const legacyStartErr = await legacyStartRes.json();
    assert.equal(legacyStartErr.ok, false);
    assert.match(legacyStartErr.error, /强制锁定配对算法|拒绝降级/);

    // 4. 未知 MHF 算法必须被拒绝（HTTP 400）
    const badMhfRes = await fetch(`${base}/api/lan/pair/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceName: 'BadMhf', pA: asyncState.pAHex, mhf: 'argon99' }),
    });
    assert.equal(badMhfRes.status, 400);
  } finally {
    await manager.stop();
  }
});

test('LAN Drop v0.1.7：跨 IP 分布式暴力猜解防护（全局 12 次失败自动轮换 PIN + sessionSalt、清空 pendingPairs 并记录审计事件）', async () => {
  const capturedAudits = [];
  const manager = createLanDropManager({
    publicDir: PUBLIC_DIR,
    globalFailThreshold: 12,
    onAudit: (ev) => capturedAudits.push(ev),
  });

  try {
    const initial = await manager.start({ bindIp: '127.0.0.1' });
    assert.equal(initial.pinAutoRotatedCount, 0);
    assert.equal(initial.lastAutoRotateAt, null);
    assert.equal(initial.lastAutoRotateReason, null);
    assert.equal(initial.globalFailCount, 0);
    assert.equal(initial.globalFailThreshold, 12);

    const oldPin = initial.pin;
    const oldSalt = initial.sessionSalt;

    // 在第 4 个独立来源 IP 上建立一个尚未完成的合法 pendingPair，用于验证自动轮换时被一并清空
    const inflightClient = LanCrypto.spake2ClientInit(oldPin, oldSalt);
    const inflightStart = await rawRequestJson({
      port: initial.port,
      path: '/api/lan/pair/start',
      method: 'POST',
      localAddress: '127.0.0.4',
      bodyObj: { deviceName: 'InflightDevice', pA: inflightClient.pAHex },
    });
    assert.equal(inflightStart.statusCode, 200);
    const inflightFinishCalc = LanCrypto.spake2ClientFinish(
      inflightClient,
      inflightStart.json.sessionSalt,
      inflightStart.json.pB,
      null,
      { deferServerConfirm: true },
    );

    // 3 个独立客户端 IP（127.0.0.1 / 127.0.0.2 / 127.0.0.3）各失败 4 次（均未触发单 IP 5 次封禁），合计达到全局 12 次阈值
    const attackerIps = ['127.0.0.1', '127.0.0.2', '127.0.0.3'];
    const wrongInit = LanCrypto.spake2ClientInit('000000', oldSalt);
    let totalFails = 0;

    for (const attackerIp of attackerIps) {
      for (let attempt = 0; attempt < 4; attempt++) {
        totalFails += 1;
        const startRes = await rawRequestJson({
          port: initial.port,
          path: '/api/lan/pair/start',
          method: 'POST',
          localAddress: attackerIp,
          bodyObj: { deviceName: `Bot-${attackerIp}`, pA: wrongInit.pAHex },
        });
        assert.equal(startRes.statusCode, 200, `IP ${attackerIp} 第 ${attempt + 1} 次 start 应成功`);

        const finishRes = await rawRequestJson({
          port: initial.port,
          path: '/api/lan/pair/finish',
          method: 'POST',
          localAddress: attackerIp,
          bodyObj: { pairId: startRes.json.pairId, cA: 'ff'.repeat(32) },
        });

        if (totalFails < 12) {
          assert.equal(finishRes.statusCode, 401, `全局第 ${totalFails} 次失败应返回 401`);
          assert.equal(finishRes.json.pinRotated, undefined);
        } else {
          // 第 12 次全局失败必须立即触发自动轮换并返回 429 + pinRotated: true
          assert.equal(finishRes.statusCode, 429);
          assert.equal(finishRes.json.ok, false);
          assert.equal(finishRes.json.pinRotated, true);
          assert.equal(finishRes.json.pinAutoRotatedCount, 1);
          assert.ok(finishRes.json.error.length > 0);
        }
      }
    }

    // 校验状态中 PIN、sessionSalt 已立即轮换且计数器、时间戳、原因、审计事件均已记录
    const afterStatus = manager.getStatus();
    assert.match(afterStatus.pin, /^\d{6}$/);
    assert.notEqual(afterStatus.pin, oldPin);
    assert.notEqual(afterStatus.sessionSalt, oldSalt);
    assert.equal(afterStatus.pinAutoRotatedCount, 1);
    assert.equal(typeof afterStatus.lastAutoRotateAt, 'number');
    assert.ok(afterStatus.lastAutoRotateAt > 0);
    assert.equal(afterStatus.lastAutoRotateReason, 'global_pair_fail_threshold');
    assert.equal(afterStatus.globalFailCount, 0);

    assert.equal(capturedAudits.length, 1);
    assert.equal(capturedAudits[0].type, 'pin_auto_rotated');
    assert.equal(capturedAudits[0].reason, 'global_pair_fail_threshold');
    assert.equal(capturedAudits[0].threshold, 12);
    assert.equal(capturedAudits[0].pinAutoRotatedCount, 1);
    assert.equal(manager.getAuditEvents().length, 1);

    // 之前挂起的 pendingPair 已被清空，提交合法 cA 也必须返回 401
    const stalePendingRes = await rawRequestJson({
      port: initial.port,
      path: '/api/lan/pair/finish',
      method: 'POST',
      localAddress: '127.0.0.4',
      bodyObj: { pairId: inflightStart.json.pairId, cA: inflightFinishCalc.cAHex },
    });
    assert.equal(stalePendingRes.statusCode, 401);

    // 使用新 PIN 与新 sessionSalt 从干净 IP 可正常配对成功
    const freshClient = LanCrypto.spake2ClientInit(afterStatus.pin, afterStatus.sessionSalt);
    const freshStart = await rawRequestJson({
      port: initial.port,
      path: '/api/lan/pair/start',
      method: 'POST',
      localAddress: '127.0.0.5',
      bodyObj: { deviceName: 'LegitAfterRotate', pA: freshClient.pAHex },
    });
    assert.equal(freshStart.statusCode, 200);
    const freshFinishCalc = LanCrypto.spake2ClientFinish(
      freshClient,
      freshStart.json.sessionSalt,
      freshStart.json.pB,
      null,
      { deferServerConfirm: true },
    );
    const freshFinish = await rawRequestJson({
      port: initial.port,
      path: '/api/lan/pair/finish',
      method: 'POST',
      localAddress: '127.0.0.5',
      bodyObj: { pairId: freshStart.json.pairId, cA: freshFinishCalc.cAHex },
    });
    assert.equal(freshFinish.statusCode, 200);
    assert.equal(freshFinish.json.ok, true);
    LanCrypto.spake2VerifyServerConfirm(freshFinishCalc.expectedCBHex, freshFinish.json.cB);
  } finally {
    await manager.stop();
  }
});

test('LAN Drop v0.1.7：可选本地自签名 HTTPS 模式（TLS 配对、加密收发、指纹校验与 setTls 动态切换）', async () => {
  const manager = createLanDropManager({ publicDir: PUBLIC_DIR });
  try {
    // 1. 以 tls: true 启动本地自签名 HTTPS 服务
    const status = await manager.start({ bindIp: '127.0.0.1', tls: true });
    assert.equal(status.running, true);
    assert.equal(status.tlsEnabled, true);
    assert.match(status.url, /^https:\/\/127\.0\.0\.1:\d+$/);
    assert.match(status.certFingerprint, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
    assert.equal(
      status.urlWithPin,
      `${status.url}/#pin=${encodeURIComponent(status.pin)}&fp=${encodeURIComponent(status.certFingerprint)}`,
    );

    // 2. 通过真实 HTTPS 连接请求 /api/lan/info 并核对 TLS 证书指纹与返回字段一致
    const infoRes = await rawRequestJson({
      protocol: 'https:',
      port: status.port,
      path: '/api/lan/info',
      method: 'GET',
    });
    assert.equal(infoRes.statusCode, 200);
    assert.equal(infoRes.peerFingerprint, status.certFingerprint);
    assert.equal(infoRes.json.tlsEnabled, true);
    assert.equal(infoRes.json.certFingerprint, status.certFingerprint);
    assert.equal(infoRes.json.mhf, 'scrypt');
    assert.deepEqual(infoRes.json.mhfParams, { N: 16384, r: 8, p: 1 });

    // 3. 在 HTTPS 通道上完成 SPAKE2 配对并解包 256-bit roomKey
    const clientState = LanCrypto.spake2ClientInit(status.pin, infoRes.json.sessionSalt);
    const startRes = await rawRequestJson({
      protocol: 'https:',
      port: status.port,
      path: '/api/lan/pair/start',
      method: 'POST',
      bodyObj: { deviceName: 'HttpsPhone', pA: clientState.pAHex },
    });
    assert.equal(startRes.statusCode, 200);

    const clientFinish = LanCrypto.spake2ClientFinish(
      clientState,
      startRes.json.sessionSalt,
      startRes.json.pB,
      null,
      { deferServerConfirm: true },
    );
    const finishRes = await rawRequestJson({
      protocol: 'https:',
      port: status.port,
      path: '/api/lan/pair/finish',
      method: 'POST',
      bodyObj: { pairId: startRes.json.pairId, cA: clientFinish.cAHex },
    });
    assert.equal(finishRes.statusCode, 200);
    LanCrypto.spake2VerifyServerConfirm(clientFinish.expectedCBHex, finishRes.json.cB);
    const unwrapped = LanCrypto.decryptWithRawKey(clientFinish.wrapKeyHex, finishRes.json.wrappedRoomKey);
    assert.equal(unwrapped.roomKeyHex, status.roomKeyHex);

    const session = {
      sessionId: finishRes.json.sessionId,
      authKeyHex: clientFinish.authKeyHex,
      roomKeyHex: unwrapped.roomKeyHex,
    };

    const signedHttpsRequest = (method, reqPath, bodyObj) => {
      const bodyStr = bodyObj !== undefined ? JSON.stringify(bodyObj) : '';
      const ts = String(Date.now());
      const nonce = crypto.randomBytes(16).toString('hex');
      const sig = LanCrypto.signLanRequest(session.authKeyHex, method, reqPath, ts, nonce, bodyStr);
      return rawRequestJson({
        protocol: 'https:',
        port: manager.getStatus().port,
        path: reqPath,
        method,
        headers: {
          'X-Lan-Session': session.sessionId,
          'X-Lan-Ts': ts,
          'X-Lan-Nonce': nonce,
          'X-Lan-Sig': sig,
        },
        bodyObj,
      });
    };

    // 4. 在 HTTPS 上投递并消费端到端加密消息
    const envelope = LanCrypto.encryptWithRawKey(session.roomKeyHex, { text: 'sk-https-e2ee-secret-v017' });
    const postRes = await signedHttpsRequest('POST', '/api/lan/messages', {
      envelope,
      sender: 'HttpsPhone',
      burnAfterRead: true,
      ttlSeconds: 300,
    });
    assert.equal(postRes.statusCode, 201);
    assert.equal(postRes.peerFingerprint, status.certFingerprint);

    const consumeRes = await signedHttpsRequest('POST', `/api/lan/messages/${postRes.json.message.id}/consume`);
    assert.equal(consumeRes.statusCode, 200);
    const decrypted = LanCrypto.decryptWithRawKey(session.roomKeyHex, consumeRes.json.envelope);
    assert.equal(decrypted.text, 'sk-https-e2ee-secret-v017');

    // 5. 动态 setTls(false) 切回 HTTP，既有会话保持有效
    const httpStatus = await manager.setTls(false);
    assert.equal(httpStatus.tlsEnabled, false);
    assert.equal(httpStatus.certFingerprint, null);
    assert.match(httpStatus.url, /^http:\/\/127\.0\.0\.1:\d+$/);
    assert.equal(httpStatus.urlWithPin, `${httpStatus.url}/#pin=${encodeURIComponent(httpStatus.pin)}`);

    const { res: httpListRes } = await signedFetch(httpStatus.url, session, 'GET', '/api/lan/messages');
    assert.equal(httpListRes.status, 200);

    // 6. 动态 setTls(true) 切回 HTTPS，生成全新自签名证书并可继续握手
    const tlsAgainStatus = await manager.setTls(true);
    assert.equal(tlsAgainStatus.tlsEnabled, true);
    assert.match(tlsAgainStatus.url, /^https:\/\/127\.0\.0\.1:\d+$/);
    assert.match(tlsAgainStatus.certFingerprint, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
    assert.notEqual(tlsAgainStatus.certFingerprint, status.certFingerprint);

    const infoAgain = await rawRequestJson({
      protocol: 'https:',
      port: tlsAgainStatus.port,
      path: '/api/lan/info',
      method: 'GET',
    });
    assert.equal(infoAgain.statusCode, 200);
    assert.equal(infoAgain.peerFingerprint, tlsAgainStatus.certFingerprint);
  } finally {
    await manager.stop();
  }
});

test('LAN Drop v0.1.8：MHF AAD 绑定、revokeDevice 轮换 roomKeyHex、多提案不覆盖及跨设备同步结果隔离（403）', async () => {
  const manager = createLanDropManager({ publicDir: PUBLIC_DIR });
  try {
    const status = await manager.start({ bindIp: '127.0.0.1' });
    const base = `http://127.0.0.1:${status.port}`;

    // 1. 验证 LanCrypto SPAKE2 MHF AAD 绑定：篡改 state.mhfTag 即使 w 相同也必须确认失败
    const cInit = LanCrypto.spake2ClientInit(status.pin, status.sessionSalt);
    assert.equal(cInit.mhfTag, 'scrypt:16384:8:1');
    const sReply = LanCrypto.spake2ServerReply(status.pin, status.sessionSalt, cInit.pAHex);
    assert.throws(
      () => LanCrypto.spake2ClientFinish({ ...cInit, mhfTag: 'pbkdf2-sha256:20000' }, status.sessionSalt, sReply.pBHex, sReply.cBHex),
      /确认失败/,
    );

    // 2. 配对两台独立设备 A 与 B
    const deviceA = await pairDevice(base, status.pin, 'Device-A');
    const deviceB = await pairDevice(base, status.pin, 'Device-B');

    // 3. 建立设备 A 与 B 的 SSE 连接以验证 sync_ready 仅定向发送给发起会话
    const readSseEvent = (url, targetEvent, timeoutMs = 1500) => {
      const controller = new AbortController();
      const events = [];
      let resolveTarget;
      const targetPromise = new Promise((resolve) => {
        resolveTarget = resolve;
      });
      const timer = setTimeout(() => resolveTarget(null), timeoutMs);
      const streamPromise = fetch(url, { signal: controller.signal })
        .then(async (res) => {
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buf = '';
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
            const blocks = buf.split('\n\n');
            buf = blocks.pop() || '';
            for (const block of blocks) {
              const evMatch = block.match(/^event:\s*(.+)$/m);
              if (evMatch) {
                const evName = evMatch[1].trim();
                events.push(evName);
                if (evName === targetEvent) {
                  clearTimeout(timer);
                  resolveTarget(block);
                }
              }
            }
          }
        })
        .catch(() => {});
      return {
        events,
        waitForTarget: () => targetPromise,
        close: async () => {
          clearTimeout(timer);
          controller.abort();
          await streamPromise;
        },
      };
    };

    const { res: tARes } = await signedFetch(base, deviceA, 'POST', '/api/lan/sse-ticket');
    const { res: tBRes } = await signedFetch(base, deviceB, 'POST', '/api/lan/sse-ticket');
    const ticketA = (await tARes.json()).ticket;
    const ticketB = (await tBRes.json()).ticket;
    const sseA = readSseEvent(`${base}/api/lan/events?ticket=${encodeURIComponent(ticketA)}`, 'sync_ready', 1000);
    const sseB = readSseEvent(`${base}/api/lan/events?ticket=${encodeURIComponent(ticketB)}`, 'sync_ready', 300);

    try {
      // 4. 多设备并发提交 pendingSyncs（保留最多 5 条，不互相覆盖，第 6 条返回 409）
      const envA = LanCrypto.encryptWithRawKey(deviceA.roomKeyHex, { from: 'A', entries: [] });
      const envB = LanCrypto.encryptWithRawKey(deviceB.roomKeyHex, { from: 'B', entries: [] });

      const { res: propARes } = await signedFetch(base, deviceA, 'POST', '/api/lan/sync/propose', {
        deviceName: 'Device-A',
        envelope: envA,
      });
      assert.equal(propARes.status, 201);
      const propA = await propARes.json();

      const { res: propBRes } = await signedFetch(base, deviceB, 'POST', '/api/lan/sync/propose', {
        deviceName: 'Device-B',
        envelope: envB,
      });
      assert.equal(propBRes.status, 201);
      const propB = await propBRes.json();

      // 两条提案共存，且 decryptPendingSync 可直接在服务端解密指定提案
      assert.equal(manager.listPendingSyncs().length, 2);
      assert.equal(manager.getPendingSync(propA.id).deviceName, 'Device-A');
      assert.equal(manager.getPendingSync(propB.id).deviceName, 'Device-B');
      assert.deepEqual(manager.decryptPendingSync(propA.id).payload, { from: 'A', entries: [] });

      // 再提交 3 条填满上限（共 5 条），第 6 条必须返回 409
      const extraIds = [];
      for (let i = 0; i < 3; i++) {
        const { res: r } = await signedFetch(base, deviceB, 'POST', '/api/lan/sync/propose', {
          deviceName: `Device-B-${i}`,
          envelope: envB,
        });
        assert.equal(r.status, 201);
        extraIds.push((await r.json()).id);
      }
      assert.equal(manager.listPendingSyncs().length, 5);
      const { res: overflowRes } = await signedFetch(base, deviceB, 'POST', '/api/lan/sync/propose', {
        deviceName: 'Overflow',
        envelope: envB,
      });
      assert.equal(overflowRes.status, 409);

      // 5. 设备 B 尝试轮询设备 A 尚未完成的提案 -> 必须返回 403
      const { res: stealPending } = await signedFetch(base, deviceB, 'GET', `/api/lan/sync/result/${propA.id}`);
      assert.equal(stealPending.status, 403);

      // 6. 发布设备 A 的同步结果：sync_ready 仅推送给设备 A，设备 B 窃取返回 403 且不销毁结果
      manager.publishSyncResult(propA.id, { mergedFor: 'A', entries: [{ id: '1' }] });
      const gotA = await sseA.waitForTarget();
      const gotB = await sseB.waitForTarget();
      assert.ok(gotA && gotA.includes(propA.id), '设备 A 应收到定向 sync_ready SSE');
      assert.equal(gotB, null, '设备 B 不应收到设备 A 的 sync_ready SSE');

      const { res: stealResult } = await signedFetch(base, deviceB, 'GET', `/api/lan/sync/result/${propA.id}`);
      assert.equal(stealResult.status, 403);
      const stealJson = await stealResult.json();
      assert.match(stealJson.error, /无权获取其他设备的同步结果/);

      // 设备 A 仍可正常一次性取回并解密自己的同步结果
      const { res: okResultA } = await signedFetch(base, deviceA, 'GET', `/api/lan/sync/result/${propA.id}`);
      assert.equal(okResultA.status, 200);
      const okResultAJson = await okResultA.json();
      assert.deepEqual(LanCrypto.decryptWithRawKey(deviceA.roomKeyHex, okResultAJson.envelope), {
        mergedFor: 'A',
        entries: [{ id: '1' }],
      });
    } finally {
      await sseA.close();
      await sseB.close();
    }

    // 7. revokeDevice(deviceB) 必须立即轮换 roomKeyHex、清空旧消息，且二次吊销不重复轮换
    const oldRoomKey = manager.getStatus().roomKeyHex;
    const msgEnv = LanCrypto.encryptWithRawKey(deviceA.roomKeyHex, { text: 'before-revoke' });
    const { res: postBeforeRevoke } = await signedFetch(base, deviceA, 'POST', '/api/lan/messages', {
      envelope: msgEnv,
      sender: 'Device-A',
    });
    assert.equal(postBeforeRevoke.status, 201);
    assert.equal(manager.getStatus().messageCount, 1);

    assert.equal(manager.revokeDevice(deviceB.sessionId), true);
    const afterRevokeStatus = manager.getStatus();
    assert.notEqual(afterRevokeStatus.roomKeyHex, oldRoomKey, '吊销活跃设备必须轮换 roomKeyHex');
    assert.equal(afterRevokeStatus.messageCount, 0, '吊销活跃设备必须清空旧 roomKey 下的消息');

    // 再次调用 revokeDevice(deviceB)（已吊销状态）不应再次轮换 roomKeyHex
    assert.equal(manager.revokeDevice(deviceB.sessionId), true);
    assert.equal(manager.getStatus().roomKeyHex, afterRevokeStatus.roomKeyHex);
  } finally {
    await manager.stop();
  }
});

test('LanCrypto 原生加速路径（WebCrypto Subtle / Node crypto）与纯 JS 实现 100% 逐字节互通及明文 HTTP 回退', async () => {
  // 1. SHA-256 三路径（纯 JS / Node 原生同步 / WebCrypto 异步）逐字节一致
  assert.equal(LanCrypto.hasWebCryptoSubtle(), true);
  const shaInputs = [
    new Uint8Array(0),
    new TextEncoder().encode('hello lan-crypto'),
    new TextEncoder().encode('中文密钥与多分组哈希校验-'.repeat(20)),
  ];
  for (const input of shaInputs) {
    const pureDigest = LanCrypto._pure.sha256(input);
    const syncDigest = LanCrypto.sha256(input);
    const asyncDigest = await LanCrypto.sha256Async(input);
    const nodeDigest = new Uint8Array(crypto.createHash('sha256').update(input).digest());
    assert.equal(LanCrypto.bytesToHex(syncDigest), LanCrypto.bytesToHex(pureDigest));
    assert.equal(LanCrypto.bytesToHex(asyncDigest), LanCrypto.bytesToHex(pureDigest));
    assert.equal(LanCrypto.bytesToHex(asyncDigest), LanCrypto.bytesToHex(nodeDigest));
  }

  // 2. AES-256-GCM 原语三路径（纯 JS / Node 原生同步 / WebCrypto 异步）密文与认证标签逐字节完全一致
  const key = new Uint8Array(crypto.randomBytes(32));
  const iv = new Uint8Array(crypto.randomBytes(12));
  const cases = [
    { plaintext: new Uint8Array(0), aad: new Uint8Array(0) },
    { plaintext: new TextEncoder().encode('short'), aad: new TextEncoder().encode('akv-lan-drop-v2') },
    { plaintext: new Uint8Array(crypto.randomBytes(4099)), aad: new TextEncoder().encode('aad-large-payload') },
  ];

  for (const c of cases) {
    const pureEnc = LanCrypto._pure.aesGcmEncrypt(key, iv, c.plaintext, c.aad);
    const syncEnc = LanCrypto.aesGcmEncrypt(key, iv, c.plaintext, c.aad);
    const asyncEnc = await LanCrypto.aesGcmEncryptAsync(key, iv, c.plaintext, c.aad);

    assert.equal(LanCrypto.bytesToHex(syncEnc.ciphertext), LanCrypto.bytesToHex(pureEnc.ciphertext));
    assert.equal(LanCrypto.bytesToHex(syncEnc.tag), LanCrypto.bytesToHex(pureEnc.tag));
    assert.equal(LanCrypto.bytesToHex(asyncEnc.ciphertext), LanCrypto.bytesToHex(pureEnc.ciphertext));
    assert.equal(LanCrypto.bytesToHex(asyncEnc.tag), LanCrypto.bytesToHex(pureEnc.tag));

    // 交叉解密验证
    const decPureFromAsync = LanCrypto._pure.aesGcmDecrypt(key, iv, asyncEnc.ciphertext, asyncEnc.tag, c.aad);
    const decAsyncFromPure = await LanCrypto.aesGcmDecryptAsync(key, iv, pureEnc.ciphertext, pureEnc.tag, c.aad);
    const decSyncFromAsync = LanCrypto.aesGcmDecrypt(key, iv, asyncEnc.ciphertext, asyncEnc.tag, c.aad);
    assert.equal(LanCrypto.bytesToHex(decPureFromAsync), LanCrypto.bytesToHex(c.plaintext));
    assert.equal(LanCrypto.bytesToHex(decAsyncFromPure), LanCrypto.bytesToHex(c.plaintext));
    assert.equal(LanCrypto.bytesToHex(decSyncFromAsync), LanCrypto.bytesToHex(c.plaintext));

    // 篡改 tag 必须三路径均抛出异常
    const badTag = new Uint8Array(pureEnc.tag);
    badTag[0] ^= 0xff;
    assert.throws(() => LanCrypto._pure.aesGcmDecrypt(key, iv, pureEnc.ciphertext, badTag, c.aad));
    assert.throws(() => LanCrypto.aesGcmDecrypt(key, iv, pureEnc.ciphertext, badTag, c.aad));
    await assert.rejects(() => LanCrypto.aesGcmDecryptAsync(key, iv, pureEnc.ciphertext, badTag, c.aad));
  }

  // 3. encryptWithRawKeyAsync / decryptWithRawKeyAsync 与同步版双向互通
  const rawKeyHex = crypto.randomBytes(32).toString('hex');
  const payload = { text: 'sk-async-webcrypto-interop-测试', count: 42, nested: [1, true, 'ok'] };

  const envAsync = await LanCrypto.encryptWithRawKeyAsync(rawKeyHex, payload);
  assert.equal(envAsync.v, 2);
  assert.equal(envAsync.alg, 'AES-256-GCM');
  assert.equal(envAsync.kdf, 'RAW-256');
  assert.deepEqual(LanCrypto.decryptWithRawKey(rawKeyHex, envAsync), payload);
  assert.deepEqual(await LanCrypto.decryptWithRawKeyAsync(rawKeyHex, envAsync), payload);

  const envSync = LanCrypto.encryptWithRawKey(rawKeyHex, payload);
  assert.deepEqual(await LanCrypto.decryptWithRawKeyAsync(rawKeyHex, envSync), payload);

  // 4. 模拟浏览器明文 HTTP 非安全上下文（无 globalThis.crypto.subtle、无 process/require），验证经典 <script> 加载与纯 JS 透明回退
  const scriptSrc = fs.readFileSync(path.join(PUBLIC_DIR, 'lan-crypto.js'), 'utf8');
  const browserSandbox = {
    window: null,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    Uint32Array,
    Int16Array,
    BigInt,
    setTimeout,
    crypto: {
      getRandomValues(arr) {
        return crypto.webcrypto.getRandomValues(arr);
      },
    },
  };
  browserSandbox.window = browserSandbox;
  browserSandbox.globalThis = browserSandbox;
  vm.runInNewContext(scriptSrc, browserSandbox, { filename: 'lan-crypto.js' });

  const BrowserLanCrypto = browserSandbox.LanCrypto;
  assert.ok(BrowserLanCrypto);
  assert.equal(BrowserLanCrypto.hasWebCryptoSubtle(), false);
  assert.equal(BrowserLanCrypto.hasNodeCrypto(), false);

  // 浏览器纯 JS 回退加密 -> Node WebCrypto 解密，以及反向解密
  const httpEnv = await BrowserLanCrypto.encryptWithRawKeyAsync(rawKeyHex, payload);
  assert.deepEqual(await LanCrypto.decryptWithRawKeyAsync(rawKeyHex, httpEnv), payload);
  const decInBrowser = await BrowserLanCrypto.decryptWithRawKeyAsync(rawKeyHex, envAsync);
  assert.deepEqual(JSON.parse(JSON.stringify(decInBrowser)), payload);

  const httpHash = await BrowserLanCrypto.sha256Async('fallback-check');
  assert.equal(
    BrowserLanCrypto.bytesToHex(httpHash),
    crypto.createHash('sha256').update('fallback-check').digest('hex'),
  );
});

test('红队回归：cA 先行防在线预言机、单 IP 并发握手限额、重复发布不降级会话绑定与吊销清理同步状态', async () => {
  const mgr = createLanDropManager({ publicDir: PUBLIC_DIR });
  const started = await mgr.start({ ip: '127.0.0.1' });
  const base = `http://127.0.0.1:${started.port}`;

  try {
    // 1. [CRITICAL-1] pair/start 绝不提前返回 cB，且单 IP 并发未完成握手超过 3 次触发 429
    const info = await (await fetch(`${base}/api/lan/info`)).json();
    const attackerState = LanCrypto.spake2ClientInit('999999', info.sessionSalt);
    for (let i = 0; i < 3; i += 1) {
      const r = await fetch(`${base}/api/lan/pair/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceName: `probe-${i}`, pA: attackerState.pAHex }),
      });
      assert.equal(r.status, 200);
      const body = await r.json();
      assert.equal(body.cB, undefined, 'pair/start 不得提前暴露 cB');
    }
    const fourth = await fetch(`${base}/api/lan/pair/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceName: 'probe-4', pA: attackerState.pAHex }),
    });
    assert.equal(fourth.status, 429, '单 IP 超过并发握手上限必须返回 429');

    // 轮换 PIN 清空 pendingPairs，测试正常设备 A 与设备 B 配对
    const rotated = mgr.rotatePin();
    const devA = await pairDevice(base, rotated.pin, 'Device-A');
    const devB = await pairDevice(base, rotated.pin, 'Device-B');

    // 2. [CRITICAL-1] 错误 cB 必须被 spake2VerifyServerConfirm 拒绝
    assert.throws(
      () => LanCrypto.spake2VerifyServerConfirm('a'.repeat(64), 'b'.repeat(64)),
      /服务端密钥确认失败/,
    );

    // 3. [HIGH-1] 重复发布 publishSyncResult 绝不把 ownerSessionId 覆盖为 null，设备 B 仍吃 403
    const propEnv = LanCrypto.encryptWithRawKey(devA.roomKeyHex, {
      entries: [{ id: 'mob-1', name: 'Mobile Only', baseUrl: 'https://m.example/v1', apiKey: 'sk-m1' }],
      groups: ['移动'],
      deletedIds: {},
    });
    const { res: propRes } = await signedFetch(base, devA, 'POST', '/api/lan/sync/propose', {
      deviceName: 'Device-A',
      envelope: propEnv,
      summary: { entryCount: 1, groupCount: 1 },
    });
    assert.equal(propRes.status, 201);
    const { id: syncId } = await propRes.json();

    // 第一次发布（服务端自动发布，消费 pendingSyncs 并绑定 devA.sessionId）
    mgr.publishSyncResult(syncId, { entries: [{ id: 'mob-1', name: 'Mobile Only' }], groups: ['移动'] });
    // 第二次重复发布同一 syncId：必须保留 devA.sessionId，绝不降级为 null
    mgr.publishSyncResult(syncId, { entries: [{ id: 'mob-1', name: 'Mobile Only v2' }], groups: ['移动'] });

    const { res: stealRes } = await signedFetch(base, devB, 'GET', `/api/lan/sync/result/${encodeURIComponent(syncId)}`);
    assert.equal(stealRes.status, 403, '设备 B 绝不能在二次发布后窃取设备 A 的同步结果');

    // 未知 syncId 禁止发布无归属结果
    assert.throws(
      () => mgr.publishSyncResult('nonexistent-sync-id', { entries: [], groups: [] }),
      /拒绝发布无归属同步结果/,
    );

    // 设备 A 本人可以正常取回一次（阅后即焚）
    const { res: legRes } = await signedFetch(base, devA, 'GET', `/api/lan/sync/result/${encodeURIComponent(syncId)}`);
    assert.equal(legRes.status, 200);

    // 4. [MEDIUM-4] revokeDevice 轮换 roomKeyHex 时必须清理遗留 pendingSyncs 与 syncResults
    const { res: prop2Res } = await signedFetch(base, devA, 'POST', '/api/lan/sync/propose', {
      deviceName: 'Device-A',
      envelope: propEnv,
      summary: { entryCount: 1, groupCount: 1 },
    });
    assert.equal(prop2Res.status, 201);
    assert.equal(mgr.listPendingSyncs().length, 1);

    mgr.revokeDevice(devA.sessionId);
    assert.equal(mgr.listPendingSyncs().length, 0, '吊销设备并轮换 roomKeyHex 后必须清空旧密钥下的 pendingSyncs');
  } finally {
    await mgr.stop();
  }
});
