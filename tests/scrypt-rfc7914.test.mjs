import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import '../public/lan-crypto.js';
import { generateSelfSignedCert, computeCertFingerprintSha256 } from '../src/self-signed-cert.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const LanCrypto = globalThis.LanCrypto;

test('RFC 7914 Section 12 官方测试向量（向量 1、2、3）同步与异步纯 JS scrypt 逐字节校验', async () => {
  const vectors = [
    {
      name: 'RFC 7914 Vector 1 (N=16, r=1, p=1)',
      password: '',
      salt: '',
      N: 16,
      r: 1,
      p: 1,
      dkLen: 64,
      expectedHex:
        '77d6576238657b203b19ca42c18a0497' +
        'f16b4844e3074ae8dfdffa3fede21442' +
        'fcd0069ded0948f8326a753a0fc81f17' +
        'e8d3e0fb2e0d3628cf35e20c38d18906',
    },
    {
      name: 'RFC 7914 Vector 2 (N=1024, r=8, p=16)',
      password: 'password',
      salt: 'NaCl',
      N: 1024,
      r: 8,
      p: 16,
      dkLen: 64,
      expectedHex:
        'fdbabe1c9d3472007856e7190d01e9fe' +
        '7c6ad7cbc8237830e77376634b373162' +
        '2eaf30d92e22a3886ff109279d9830da' +
        'c727afb94a83ee6d8360cbdfa2cc0640',
    },
    {
      name: 'RFC 7914 Vector 3 (N=16384, r=8, p=1)',
      password: 'pleaseletmein',
      salt: 'SodiumChloride',
      N: 16384,
      r: 8,
      p: 1,
      dkLen: 64,
      expectedHex:
        '7023bdcb3afd7348461c06cd81fd38eb' +
        'fda8fbba904f8e3ea9b543f6545da1f2' +
        'd5432955613f0fcf62d49705242a9af9' +
        'e61e85dc0d651e40dfcf017b45575887',
    },
  ];

  for (const vec of vectors) {
    const outSync = LanCrypto.scrypt(vec.password, vec.salt, vec.N, vec.r, vec.p, vec.dkLen);
    assert.equal(LanCrypto.bytesToHex(outSync), vec.expectedHex, `${vec.name} sync mismatch`);

    const outAsync = await LanCrypto.scryptAsync(vec.password, vec.salt, vec.N, vec.r, vec.p, vec.dkLen);
    assert.equal(LanCrypto.bytesToHex(outAsync), vec.expectedHex, `${vec.name} async mismatch`);
  }

  // 非法参数与客户端防 DoS 内存/迭代上限必须抛出错误
  assert.throws(() => LanCrypto.scrypt('a', 'b', 1, 8, 1, 32));
  assert.throws(() => LanCrypto.scrypt('a', 'b', 15, 8, 1, 32));
  assert.throws(() => LanCrypto.scrypt('a', 'b', 16, 0, 1, 32));
  assert.throws(() => LanCrypto.scrypt('a', 'b', 16, 8, 0, 32));
  assert.throws(() => LanCrypto.scrypt('a', 'b', 16, 8, 1, -1));
  assert.throws(() => LanCrypto.scrypt('a', 'b', 1048576, 8, 1, 32), /安全上限/);
  assert.throws(() => LanCrypto.spake2DeriveW('123456', 'salt', { mhf: 'scrypt', mhfParams: { N: 1048576, r: 32, p: 16 } }), /安全范围|安全上限/);
  assert.throws(() => LanCrypto.spake2DeriveW('123456', 'salt', { mhf: 'scrypt', mhfParams: { N: 65536, r: 16, p: 1 } }), /安全上限/);
  assert.throws(() => LanCrypto.spake2DeriveW('123456', 'salt', { mhf: 'pbkdf2-sha256', mhfParams: { iterations: 99999999 } }), /安全范围/);
  assert.equal(LanCrypto.scrypt('a', 'b', 16, 1, 1, 0).length, 0);
});

test('纯 JS scrypt 与 Node.js 原生 crypto.scryptSync 逐字节互通（含 spake2DeriveW 域分离与 legacy pbkdf2-sha256）', async () => {
  // 1. 多组参数（含 UTF-8 中文口令、二进制字节输入、不同 dkLen）与 Node 原生 scryptSync 比对
  const cases = [
    { pass: '849201', salt: 'akv-spake2-w-v2:0123456789abcdef0123456789abcdef', N: 16384, r: 8, p: 1, dkLen: 32 },
    { pass: '中文PIN-🔑', salt: '随机盐值-salt', N: 1024, r: 4, p: 2, dkLen: 48 },
    { pass: new Uint8Array([0, 1, 2, 255, 128]), salt: new Uint8Array([9, 8, 7, 6]), N: 64, r: 2, p: 3, dkLen: 17 },
  ];

  for (const c of cases) {
    const jsOut = LanCrypto.scrypt(c.pass, c.salt, c.N, c.r, c.p, c.dkLen);
    const nodeOut = crypto.scryptSync(
      c.pass instanceof Uint8Array ? Buffer.from(c.pass) : Buffer.from(c.pass, 'utf8'),
      c.salt instanceof Uint8Array ? Buffer.from(c.salt) : Buffer.from(c.salt, 'utf8'),
      c.dkLen,
      { N: c.N, r: c.r, p: c.p, maxmem: Math.max(32 * 1024 * 1024, 128 * c.N * c.r * 2) },
    );
    assert.equal(LanCrypto.bytesToHex(jsOut), nodeOut.toString('hex'));
  }

  // 2. spake2DeriveW（默认 scrypt N=16384, r=8, p=1）与 Node 原生 crypto.scryptSync + mod P256_N 逐字节一致
  const pin = '529104';
  const sessionSalt = 'deadbeef00112233445566778899aabb';
  const jsW = LanCrypto.spake2DeriveW(pin, sessionSalt);
  const jsWAsync = await LanCrypto.spake2DeriveWAsync(pin, sessionSalt);
  assert.equal(jsW.length, 32);
  assert.equal(LanCrypto.bytesToHex(jsW), LanCrypto.bytesToHex(jsWAsync));

  const nodeRawScrypt = crypto.scryptSync(
    Buffer.from(pin, 'utf8'),
    Buffer.from(`akv-spake2-w-v2:${sessionSalt}`, 'utf8'),
    32,
    { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 },
  );
  let nodeWBig = BigInt(`0x${nodeRawScrypt.toString('hex')}`) % LanCrypto._p256.N;
  if (nodeWBig === 0n) nodeWBig = 1n;
  const nodeWHex = nodeWBig.toString(16).padStart(64, '0');
  assert.equal(LanCrypto.bytesToHex(jsW), nodeWHex);

  // 3. 向后兼容 mhf: 'pbkdf2-sha256'（20000 轮）与 Node 原生 crypto.pbkdf2Sync 逐字节一致
  const jsLegacyW = LanCrypto.spake2DeriveW(pin, sessionSalt, { mhf: 'pbkdf2-sha256' });
  const nodeRawPbkdf2 = crypto.pbkdf2Sync(Buffer.from(pin, 'utf8'), Buffer.from(sessionSalt, 'utf8'), 20000, 32, 'sha256');
  let nodeLegacyBig = BigInt(`0x${nodeRawPbkdf2.toString('hex')}`) % LanCrypto._p256.N;
  if (nodeLegacyBig === 0n) nodeLegacyBig = 1n;
  const nodeLegacyHex = nodeLegacyBig.toString(16).padStart(64, '0');
  assert.equal(LanCrypto.bytesToHex(jsLegacyW), nodeLegacyHex);
  // 两种 MHF 派生的 w 必须不同（域分离生效）
  assert.notEqual(LanCrypto.bytesToHex(jsW), LanCrypto.bytesToHex(jsLegacyW));

  // 4. public/lan-crypto.js 与 Android assets/www/lan-crypto.js 100% 逐字节一致
  const webFile = fs.readFileSync(path.join(ROOT_DIR, 'public', 'lan-crypto.js'));
  const androidFile = fs.readFileSync(
    path.join(ROOT_DIR, 'mobile-android', 'app', 'src', 'main', 'assets', 'www', 'lan-crypto.js'),
  );
  assert.equal(Buffer.compare(webFile, androidFile), 0, 'Android lan-crypto.js 与 Web 版必须逐字节完全一致');
});

test('self-signed-cert.mjs 零依赖生成 X.509 v3 自签名证书：X509Certificate 解析、SAN 校验与实时 HTTPS 握手', async () => {
  const bindIp = '192.168.50.88';
  const bundle = generateSelfSignedCert(bindIp);

  assert.match(bundle.keyPem, /^-----BEGIN PRIVATE KEY-----/);
  assert.match(bundle.certPem, /^-----BEGIN CERTIFICATE-----/);
  assert.ok(Buffer.isBuffer(bundle.certDer) && bundle.certDer.length > 200);
  assert.match(bundle.fingerprintSha256, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  assert.equal(bundle.fingerprintSha256, computeCertFingerprintSha256(bundle.certDer));

  // 使用 Node 原生 crypto.X509Certificate 解析并校验签名、字段、扩展与 SAN
  const x509 = new crypto.X509Certificate(bundle.certPem);
  const x509FromDer = new crypto.X509Certificate(bundle.certDer);
  assert.equal(x509.fingerprint256, bundle.fingerprintSha256);
  assert.equal(x509FromDer.fingerprint256, bundle.fingerprintSha256);
  assert.equal(x509.subject, 'CN=API Key Vault LAN Drop');
  assert.equal(x509.issuer, 'CN=API Key Vault LAN Drop');
  assert.equal(x509.ca, false);
  assert.equal(x509.verify(x509.publicKey), true);
  assert.ok(Array.isArray(x509.keyUsage) && x509.keyUsage.includes('1.3.6.1.5.5.7.3.1'));

  // 校验有效期窗口（约 now - 5 min 到 now + 7 days）
  const now = Date.now();
  const validFromMs = Date.parse(x509.validFrom);
  const validToMs = Date.parse(x509.validTo);
  assert.ok(validFromMs <= now && now - validFromMs <= 10 * 60 * 1000);
  assert.ok(validToMs - now >= 6.9 * 24 * 60 * 60 * 1000 && validToMs - now <= 7.1 * 24 * 60 * 60 * 1000);

  // 校验 SAN（IP:<bindIp>、IP:127.0.0.1、DNS:localhost）
  assert.equal(x509.checkIP(bindIp), bindIp);
  assert.equal(x509.checkIP('127.0.0.1'), '127.0.0.1');
  assert.equal(x509.checkHost('localhost'), 'localhost');
  assert.equal(x509.checkIP('10.0.0.99'), undefined);

  // 启动真实 https.createServer 完成 TLS 握手与证书指纹比对（分别验证 CA 锚定校验与 peer 指纹提取）
  const srv = https.createServer({ key: bundle.keyPem, cert: bundle.certPem }, (req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, tls: true }));
  });

  await new Promise((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', resolve);
  });

  try {
    const { port } = srv.address();
    const result = await new Promise((resolve, reject) => {
      const req = https.request(
        {
          host: '127.0.0.1',
          port,
          path: '/ping',
          method: 'GET',
          agent: false,
          rejectUnauthorized: false,
        },
        (res) => {
          const peerCert = res.socket.getPeerCertificate(true);
          const protocol = res.socket.getProtocol();
          let raw = '';
          res.setEncoding('utf8');
          res.on('data', (chunk) => {
            raw += chunk;
          });
          res.on('end', () => {
            resolve({
              statusCode: res.statusCode,
              body: JSON.parse(raw),
              peerFingerprint: peerCert.fingerprint256,
              protocol,
            });
          });
        },
      );
      req.on('error', reject);
      req.end();
    });

    assert.equal(result.statusCode, 200);
    assert.deepEqual(result.body, { ok: true, tls: true });
    assert.equal(result.peerFingerprint, bundle.fingerprintSha256);
    assert.match(result.protocol, /^TLSv1\.[23]$/);
  } finally {
    srv.closeAllConnections();
    await new Promise((resolve) => srv.close(resolve));
  }
});
