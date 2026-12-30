/* 局域网端到端加密模块：纯 JS 实现 SHA-256、PBKDF2-HMAC-SHA256、RFC 7914 scrypt 与 AES-256-GCM
 * 兼容浏览器经典脚本（挂载 globalThis.LanCrypto）与 Node.js（module.exports），
 * 在非 HTTPS 的局域网 HTTP 环境下也能提供与 WebCrypto / Node crypto 完全一致的加密能力。
 */
(function (root) {
  'use strict';

  var PBKDF2_ITERATIONS = 20000;
  var SCRYPT_DEFAULT_N = 16384;
  var SCRYPT_DEFAULT_R = 8;
  var SCRYPT_DEFAULT_P = 1;
  var SPAKE2_SCRYPT_DOMAIN_PREFIX = 'akv-spake2-w-v2:';
  var KEY_LENGTH = 32;
  var SALT_LENGTH = 16;
  var IV_LENGTH = 12;
  var TAG_LENGTH = 16;
  var PROTOCOL_VERSION = 1;
  var AAD_STRING = 'akv-lan-drop-v1';

  // ==================== 原生加密能力探测（零顶层 import，兼容浏览器 <script> / Node ESM / CJS） ====================

  var NODE_CRYPTO = null;
  (function detectNodeCrypto() {
    try {
      if (typeof process !== 'undefined' && process && process.versions && process.versions.node) {
        if (typeof process.getBuiltinModule === 'function') {
          NODE_CRYPTO = process.getBuiltinModule('crypto') || null;
        } else if (typeof require === 'function') {
          NODE_CRYPTO = require('crypto') || null;
        }
      }
    } catch (_) {
      NODE_CRYPTO = null;
    }
  })();

  // 判断当前环境是否具备可用 WebCrypto SubtleCrypto（安全上下文 / HTTPS / localhost / Node 20+）
  function hasWebCryptoSubtle() {
    return (
      typeof globalThis !== 'undefined' &&
      !!globalThis.crypto &&
      !!globalThis.crypto.subtle &&
      typeof globalThis.crypto.subtle.importKey === 'function' &&
      typeof globalThis.crypto.subtle.encrypt === 'function' &&
      typeof globalThis.crypto.subtle.decrypt === 'function' &&
      typeof globalThis.crypto.subtle.digest === 'function'
    );
  }

  // ==================== 基础字节与编解码工具 ====================

  // 将字符串编码为 UTF-8 字节数组
  function utf8Encode(str) {
    var input = String(str);
    if (typeof TextEncoder !== 'undefined') {
      return new TextEncoder().encode(input);
    }
    var bytes = [];
    for (var i = 0; i < input.length; i++) {
      var code = input.charCodeAt(i);
      if (code < 0x80) {
        bytes.push(code);
      } else if (code < 0x800) {
        bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
      } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < input.length) {
        var next = input.charCodeAt(++i);
        var cp = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        bytes.push(
          0xf0 | (cp >> 18),
          0x80 | ((cp >> 12) & 0x3f),
          0x80 | ((cp >> 6) & 0x3f),
          0x80 | (cp & 0x3f)
        );
      } else {
        bytes.push(
          0xe0 | (code >> 12),
          0x80 | ((code >> 6) & 0x3f),
          0x80 | (code & 0x3f)
        );
      }
    }
    return new Uint8Array(bytes);
  }

  // 将 UTF-8 字节数组解码为字符串
  function utf8Decode(bytes) {
    if (typeof TextDecoder !== 'undefined') {
      return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    }
    var out = '';
    var i = 0;
    while (i < bytes.length) {
      var b0 = bytes[i++];
      if (b0 < 0x80) {
        out += String.fromCharCode(b0);
      } else if ((b0 & 0xe0) === 0xc0) {
        var b1 = bytes[i++];
        out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
      } else if ((b0 & 0xf0) === 0xe0) {
        var b1e = bytes[i++];
        var b2e = bytes[i++];
        out += String.fromCharCode(((b0 & 0x0f) << 12) | ((b1e & 0x3f) << 6) | (b2e & 0x3f));
      } else {
        var b1f = bytes[i++];
        var b2f = bytes[i++];
        var b3f = bytes[i++];
        var cp = (((b0 & 0x07) << 18) | ((b1f & 0x3f) << 12) | ((b2f & 0x3f) << 6) | (b3f & 0x3f)) - 0x10000;
        out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
      }
    }
    return out;
  }

  // 拼接多个 Uint8Array
  function concatBytes(parts) {
    var total = 0;
    for (var i = 0; i < parts.length; i++) {
      total += parts[i].length;
    }
    var out = new Uint8Array(total);
    var offset = 0;
    for (var j = 0; j < parts.length; j++) {
      out.set(parts[j], offset);
      offset += parts[j].length;
    }
    return out;
  }

  // 字节数组转小写十六进制字符串
  function bytesToHex(bytes) {
    var hex = '';
    for (var i = 0; i < bytes.length; i++) {
      var h = bytes[i].toString(16);
      hex += h.length === 1 ? '0' + h : h;
    }
    return hex;
  }

  // 十六进制字符串转字节数组（严格校验长度与字符）
  function hexToBytes(hex) {
    if (typeof hex !== 'string') {
      throw new Error('无效的十六进制字符串');
    }
    var clean = hex.trim();
    if (clean.length % 2 !== 0) {
      throw new Error('十六进制字符串长度必须为偶数');
    }
    var out = new Uint8Array(clean.length / 2);
    for (var i = 0; i < out.length; i++) {
      var hi = parseInt(clean.charAt(i * 2), 16);
      var lo = parseInt(clean.charAt(i * 2 + 1), 16);
      if (isNaN(hi) || isNaN(lo)) {
        throw new Error('包含非法的十六进制字符');
      }
      out[i] = (hi << 4) | lo;
    }
    return out;
  }

  var B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  var B64_LOOKUP = new Int16Array(128);
  for (var bi = 0; bi < 128; bi++) B64_LOOKUP[bi] = -1;
  for (var bj = 0; bj < B64_CHARS.length; bj++) B64_LOOKUP[B64_CHARS.charCodeAt(bj)] = bj;

  // 字节数组转标准 Base64
  function bytesToBase64(bytes) {
    var out = '';
    var len = bytes.length;
    for (var i = 0; i < len; i += 3) {
      var b0 = bytes[i];
      var b1 = i + 1 < len ? bytes[i + 1] : 0;
      var b2 = i + 2 < len ? bytes[i + 2] : 0;
      var trip = (b0 << 16) | (b1 << 8) | b2;
      out += B64_CHARS[(trip >> 18) & 0x3f];
      out += B64_CHARS[(trip >> 12) & 0x3f];
      out += i + 1 < len ? B64_CHARS[(trip >> 6) & 0x3f] : '=';
      out += i + 2 < len ? B64_CHARS[trip & 0x3f] : '=';
    }
    return out;
  }

  // 标准 Base64 转字节数组（严格校验格式）
  function base64ToBytes(str) {
    if (typeof str !== 'string') {
      throw new Error('密文字段格式无效：非 Base64 字符串');
    }
    var clean = str.replace(/\s+/g, '');
    if (clean.length === 0) return new Uint8Array(0);
    if (clean.length % 4 !== 0) {
      throw new Error('密文字段格式无效：Base64 长度不合法');
    }
    var pad = 0;
    if (clean.charCodeAt(clean.length - 1) === 61) pad++;
    if (clean.charCodeAt(clean.length - 2) === 61) pad++;
    var outLen = (clean.length / 4) * 3 - pad;
    var out = new Uint8Array(outLen);
    var outIdx = 0;

    for (var i = 0; i < clean.length; i += 4) {
      var c0 = clean.charCodeAt(i);
      var c1 = clean.charCodeAt(i + 1);
      var c2 = clean.charCodeAt(i + 2);
      var c3 = clean.charCodeAt(i + 3);
      var v0 = c0 < 128 ? B64_LOOKUP[c0] : -1;
      var v1 = c1 < 128 ? B64_LOOKUP[c1] : -1;
      var v2 = c2 === 61 ? 0 : (c2 < 128 ? B64_LOOKUP[c2] : -1);
      var v3 = c3 === 61 ? 0 : (c3 < 128 ? B64_LOOKUP[c3] : -1);
      if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
        throw new Error('密文字段格式无效：包含非法 Base64 字符');
      }
      var trip = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
      if (outIdx < outLen) out[outIdx++] = (trip >> 16) & 0xff;
      if (outIdx < outLen) out[outIdx++] = (trip >> 8) & 0xff;
      if (outIdx < outLen) out[outIdx++] = trip & 0xff;
    }
    return out;
  }

  // 生成加密安全的随机字节（仅允许 WebCrypto / Node crypto CSPRNG，严禁弱随机兜底）
  function randomBytes(length) {
    var buf = new Uint8Array(length);
    if (typeof globalThis !== 'undefined' && globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
      globalThis.crypto.getRandomValues(buf);
      return buf;
    }
    if (NODE_CRYPTO && typeof NODE_CRYPTO.randomBytes === 'function') {
      var nativeBuf = NODE_CRYPTO.randomBytes(length);
      for (var n = 0; n < length; n++) buf[n] = nativeBuf[n];
      return buf;
    }
    if (typeof require === 'function') {
      try {
        var nodeCrypto = require('crypto');
        var nodeBuf = nodeCrypto.randomBytes(length);
        for (var i = 0; i < length; i++) buf[i] = nodeBuf[i];
        return buf;
      } catch (_) {
        // Node crypto 不可用时统一在下方抛出安全异常
      }
    }
    throw new Error('缺少加密安全随机源（CSPRNG），已拒绝生成弱随机数');
  }

  // 常量时间字节数组比较（防时序侧信道）
  function constantTimeEqual(a, b) {
    if (a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff === 0;
  }

  // ==================== SHA-256 实现（FIPS 180-4） ====================

  var SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  var SHA256_INIT = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);

  var SHA256_W = new Uint32Array(64);

  // 对单个 64 字节分块执行 SHA-256 压缩（结束后立即擦除消息扩展表 W）
  function sha256Compress(state, block, offset) {
    var w = SHA256_W;
    try {
      for (var i = 0; i < 16; i++) {
        var o = offset + (i << 2);
        w[i] = ((block[o] << 24) | (block[o + 1] << 16) | (block[o + 2] << 8) | block[o + 3]) >>> 0;
      }
      for (var j = 16; j < 64; j++) {
        var w15 = w[j - 15];
        var w2 = w[j - 2];
        var s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
        var s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
      }

      var a = state[0];
      var b = state[1];
      var c = state[2];
      var d = state[3];
      var e = state[4];
      var f = state[5];
      var g = state[6];
      var h = state[7];

      for (var k = 0; k < 64; k++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var ch = (e & f) ^ (~e & g);
        var temp1 = (h + S1 + ch + SHA256_K[k] + w[k]) >>> 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var temp2 = (S0 + maj) >>> 0;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }

      state[0] = (state[0] + a) >>> 0;
      state[1] = (state[1] + b) >>> 0;
      state[2] = (state[2] + c) >>> 0;
      state[3] = (state[3] + d) >>> 0;
      state[4] = (state[4] + e) >>> 0;
      state[5] = (state[5] + f) >>> 0;
      state[6] = (state[6] + g) >>> 0;
      state[7] = (state[7] + h) >>> 0;
    } finally {
      w.fill(0);
    }
  }

  // 从指定初始状态继续计算 SHA-256（支持 HMAC 中间态复用）
  function sha256FromState(initState, prefixByteLen, data) {
    var state = new Uint32Array(initState);
    var len = data.length;
    var pos = 0;
    while (pos + 64 <= len) {
      sha256Compress(state, data, pos);
      pos += 64;
    }

    var rem = len - pos;
    var padLen = rem < 56 ? 64 : 128;
    var tail = new Uint8Array(padLen);
    tail.set(data.subarray(pos), 0);
    tail[rem] = 0x80;

    var totalBytes = prefixByteLen + len;
    var bitHigh = Math.floor(totalBytes / 0x20000000);
    var bitLow = (totalBytes << 3) >>> 0;
    tail[padLen - 8] = (bitHigh >>> 24) & 0xff;
    tail[padLen - 7] = (bitHigh >>> 16) & 0xff;
    tail[padLen - 6] = (bitHigh >>> 8) & 0xff;
    tail[padLen - 5] = bitHigh & 0xff;
    tail[padLen - 4] = (bitLow >>> 24) & 0xff;
    tail[padLen - 3] = (bitLow >>> 16) & 0xff;
    tail[padLen - 2] = (bitLow >>> 8) & 0xff;
    tail[padLen - 1] = bitLow & 0xff;

    sha256Compress(state, tail, 0);
    if (padLen === 128) {
      sha256Compress(state, tail, 64);
    }

    var out = new Uint8Array(32);
    for (var i = 0; i < 8; i++) {
      var word = state[i];
      out[i * 4] = (word >>> 24) & 0xff;
      out[i * 4 + 1] = (word >>> 16) & 0xff;
      out[i * 4 + 2] = (word >>> 8) & 0xff;
      out[i * 4 + 3] = word & 0xff;
    }
    return out;
  }

  // 计算字节数组的 SHA-256 摘要（纯 JS 实现）
  function sha256BytesPure(data) {
    return sha256FromState(SHA256_INIT, 0, data);
  }

  // 计算字节数组的 SHA-256 摘要（Node 环境下优先原生加速，否则回退纯 JS）
  function sha256Bytes(data) {
    if (NODE_CRYPTO && typeof NODE_CRYPTO.createHash === 'function') {
      var digest = NODE_CRYPTO.createHash('sha256').update(data).digest();
      return new Uint8Array(digest.buffer, digest.byteOffset, digest.byteLength).slice();
    }
    return sha256BytesPure(data);
  }

  // 异步计算 SHA-256 摘要（安全上下文优先 WebCrypto 硬件加速，否则自动回退同步实现）
  async function sha256Async(dataInput) {
    var bytes = dataInput instanceof Uint8Array ? dataInput : utf8Encode(String(dataInput));
    if (hasWebCryptoSubtle()) {
      var digestBuf = await globalThis.crypto.subtle.digest('SHA-256', bytes);
      return new Uint8Array(digestBuf);
    }
    return sha256Bytes(bytes);
  }

  // 计算字符串或字节数组的 SHA-256 小写十六进制摘要
  function sha256Hex(str) {
    var bytes = str instanceof Uint8Array ? str : utf8Encode(str);
    return bytesToHex(sha256Bytes(bytes));
  }

  // ==================== PBKDF2-HMAC-SHA256 实现（RFC 2898） ====================

  // 预计算 HMAC-SHA256 的内外填充状态，大幅加速 PBKDF2 迭代
  function createHmacSha256Context(keyBytes) {
    var keyBlock = new Uint8Array(64);
    if (keyBytes.length > 64) {
      keyBlock.set(sha256Bytes(keyBytes), 0);
    } else {
      keyBlock.set(keyBytes, 0);
    }
    var ipad = new Uint8Array(64);
    var opad = new Uint8Array(64);
    for (var i = 0; i < 64; i++) {
      ipad[i] = keyBlock[i] ^ 0x36;
      opad[i] = keyBlock[i] ^ 0x5c;
    }
    var innerState = new Uint32Array(SHA256_INIT);
    var outerState = new Uint32Array(SHA256_INIT);
    sha256Compress(innerState, ipad, 0);
    sha256Compress(outerState, opad, 0);
    return { innerState: innerState, outerState: outerState };
  }

  // 针对 32 字节输入的快速 HMAC-SHA256（无额外数组分配）
  function hmacSha256Fixed32(ctx, input32, out32, innerBuf, outerBuf, stateBuf) {
    // 内层：64 字节 ipad + 32 字节 input32 = 96 字节 = 768 bit (0x300)
    innerBuf.set(input32, 0);
    stateBuf.set(ctx.innerState);
    sha256Compress(stateBuf, innerBuf, 0);

    // 将内层结果写入外层缓冲前 32 字节
    for (var i = 0; i < 8; i++) {
      var w = stateBuf[i];
      outerBuf[i * 4] = (w >>> 24) & 0xff;
      outerBuf[i * 4 + 1] = (w >>> 16) & 0xff;
      outerBuf[i * 4 + 2] = (w >>> 8) & 0xff;
      outerBuf[i * 4 + 3] = w & 0xff;
    }

    // 外层：64 字节 opad + 32 字节 innerHash = 96 字节 = 768 bit (0x300)
    stateBuf.set(ctx.outerState);
    sha256Compress(stateBuf, outerBuf, 0);

    for (var j = 0; j < 8; j++) {
      var ow = stateBuf[j];
      out32[j * 4] = (ow >>> 24) & 0xff;
      out32[j * 4 + 1] = (ow >>> 16) & 0xff;
      out32[j * 4 + 2] = (ow >>> 8) & 0xff;
      out32[j * 4 + 3] = ow & 0xff;
    }
  }

  // 标准 PBKDF2-HMAC-SHA256 密钥派生
  function pbkdf2Sha256(passwordBytes, saltBytes, iterations, keyLen) {
    var ctx = createHmacSha256Context(passwordBytes);
    var blockCount = Math.ceil(keyLen / 32);
    var derived = new Uint8Array(blockCount * 32);

    // 预填充 96 字节消息的尾块（32 字节数据 + 0x80 + 0 填充 + 长度 0x00000300）
    var innerBuf = new Uint8Array(64);
    innerBuf[32] = 0x80;
    innerBuf[62] = 0x03;
    innerBuf[63] = 0x00;

    var outerBuf = new Uint8Array(64);
    outerBuf[32] = 0x80;
    outerBuf[62] = 0x03;
    outerBuf[63] = 0x00;

    var stateBuf = new Uint32Array(8);
    var u = new Uint8Array(32);
    var t = new Uint8Array(32);

    var saltBlock = new Uint8Array(saltBytes.length + 4);
    saltBlock.set(saltBytes, 0);

    for (var blockIdx = 1; blockIdx <= blockCount; blockIdx++) {
      saltBlock[saltBytes.length] = (blockIdx >>> 24) & 0xff;
      saltBlock[saltBytes.length + 1] = (blockIdx >>> 16) & 0xff;
      saltBlock[saltBytes.length + 2] = (blockIdx >>> 8) & 0xff;
      saltBlock[saltBytes.length + 3] = blockIdx & 0xff;

      // U1 = HMAC(password, salt || INT_32_BE(blockIdx))
      var innerHash = sha256FromState(ctx.innerState, 64, saltBlock);
      var firstU = sha256FromState(ctx.outerState, 64, innerHash);
      u.set(firstU);
      t.set(firstU);

      for (var iter = 1; iter < iterations; iter++) {
        hmacSha256Fixed32(ctx, u, u, innerBuf, outerBuf, stateBuf);
        for (var k = 0; k < 32; k++) {
          t[k] ^= u[k];
        }
      }
      derived.set(t, (blockIdx - 1) * 32);
    }

    return derived.subarray(0, keyLen);
  }

  // ==================== RFC 7914 scrypt 内存困难密钥派生 ====================

  var SCRYPT_MAX_MEM_BYTES = 128 * 1024 * 1024;
  var SPAKE2_SCRYPT_MIN_N = 1024;
  var SPAKE2_SCRYPT_MAX_N = 65536;
  var SPAKE2_SCRYPT_MAX_R = 16;
  var SPAKE2_SCRYPT_MAX_P = 4;
  var SPAKE2_SCRYPT_MAX_MEM_BYTES = 64 * 1024 * 1024;
  var SPAKE2_PBKDF2_MIN_ITERS = 1000;
  var SPAKE2_PBKDF2_MAX_ITERS = 200000;

  // 校验 scrypt 参数合法性（RFC 7914 Section 6 + 客户端内存防 DoS 上限）
  function validateScryptParams(N, r, p, dkLen) {
    if (typeof N !== 'number' || !isFinite(N) || Math.floor(N) !== N || N < 2 || N > 0x40000000 || (N & (N - 1)) !== 0) {
      throw new Error('scrypt 参数 N 必须为大于 1 的 2 的幂');
    }
    if (typeof r !== 'number' || !isFinite(r) || Math.floor(r) !== r || r < 1) {
      throw new Error('scrypt 参数 r 必须为正整数');
    }
    if (typeof p !== 'number' || !isFinite(p) || Math.floor(p) !== p || p < 1) {
      throw new Error('scrypt 参数 p 必须为正整数');
    }
    if (r * p >= 0x40000000) {
      throw new Error('scrypt 参数 r * p 超出 RFC 7914 上限');
    }
    if (128 * N * r > SCRYPT_MAX_MEM_BYTES) {
      throw new Error('scrypt 内存估算超出安全上限（最大 128 MiB）');
    }
    if (typeof dkLen !== 'number' || !isFinite(dkLen) || Math.floor(dkLen) !== dkLen || dkLen < 0) {
      throw new Error('scrypt 输出长度 dkLen 必须为非负整数');
    }
  }

  // RFC 7914 Section 3：Salsa20/8 Core（原地处理 16 个 32 位小端字）
  function salsa20_8(B, offset) {
    var b0  = B[offset],      b1  = B[offset + 1],  b2  = B[offset + 2],  b3  = B[offset + 3];
    var b4  = B[offset + 4],  b5  = B[offset + 5],  b6  = B[offset + 6],  b7  = B[offset + 7];
    var b8  = B[offset + 8],  b9  = B[offset + 9],  b10 = B[offset + 10], b11 = B[offset + 11];
    var b12 = B[offset + 12], b13 = B[offset + 13], b14 = B[offset + 14], b15 = B[offset + 15];

    var x0 = b0,   x1 = b1,   x2 = b2,   x3 = b3;
    var x4 = b4,   x5 = b5,   x6 = b6,   x7 = b7;
    var x8 = b8,   x9 = b9,   x10 = b10, x11 = b11;
    var x12 = b12, x13 = b13, x14 = b14, x15 = b15;
    var t;

    for (var i = 8; i > 0; i -= 2) {
      // 列轮（Column round）
      t = (x0 + x12) | 0;  x4  ^= (t << 7)  | (t >>> 25);
      t = (x4 + x0)  | 0;  x8  ^= (t << 9)  | (t >>> 23);
      t = (x8 + x4)  | 0;  x12 ^= (t << 13) | (t >>> 19);
      t = (x12 + x8) | 0;  x0  ^= (t << 18) | (t >>> 14);

      t = (x5 + x1)  | 0;  x9  ^= (t << 7)  | (t >>> 25);
      t = (x9 + x5)  | 0;  x13 ^= (t << 9)  | (t >>> 23);
      t = (x13 + x9) | 0;  x1  ^= (t << 13) | (t >>> 19);
      t = (x1 + x13) | 0;  x5  ^= (t << 18) | (t >>> 14);

      t = (x10 + x6)  | 0; x14 ^= (t << 7)  | (t >>> 25);
      t = (x14 + x10) | 0; x2  ^= (t << 9)  | (t >>> 23);
      t = (x2 + x14)  | 0; x6  ^= (t << 13) | (t >>> 19);
      t = (x6 + x2)   | 0; x10 ^= (t << 18) | (t >>> 14);

      t = (x15 + x11) | 0; x3  ^= (t << 7)  | (t >>> 25);
      t = (x3 + x15)  | 0; x7  ^= (t << 9)  | (t >>> 23);
      t = (x7 + x3)   | 0; x11 ^= (t << 13) | (t >>> 19);
      t = (x11 + x7)  | 0; x15 ^= (t << 18) | (t >>> 14);

      // 行轮（Row round）
      t = (x0 + x3)  | 0;  x1  ^= (t << 7)  | (t >>> 25);
      t = (x1 + x0)  | 0;  x2  ^= (t << 9)  | (t >>> 23);
      t = (x2 + x1)  | 0;  x3  ^= (t << 13) | (t >>> 19);
      t = (x3 + x2)  | 0;  x0  ^= (t << 18) | (t >>> 14);

      t = (x5 + x4)  | 0;  x6  ^= (t << 7)  | (t >>> 25);
      t = (x6 + x5)  | 0;  x7  ^= (t << 9)  | (t >>> 23);
      t = (x7 + x6)  | 0;  x4  ^= (t << 13) | (t >>> 19);
      t = (x4 + x7)  | 0;  x5  ^= (t << 18) | (t >>> 14);

      t = (x10 + x9)  | 0; x11 ^= (t << 7)  | (t >>> 25);
      t = (x11 + x10) | 0; x8  ^= (t << 9)  | (t >>> 23);
      t = (x8 + x11)  | 0; x9  ^= (t << 13) | (t >>> 19);
      t = (x9 + x8)   | 0; x10 ^= (t << 18) | (t >>> 14);

      t = (x15 + x14) | 0; x12 ^= (t << 7)  | (t >>> 25);
      t = (x12 + x15) | 0; x13 ^= (t << 9)  | (t >>> 23);
      t = (x13 + x12) | 0; x14 ^= (t << 13) | (t >>> 19);
      t = (x14 + x13) | 0; x15 ^= (t << 18) | (t >>> 14);
    }

    B[offset]      = (b0  + x0)  >>> 0;
    B[offset + 1]  = (b1  + x1)  >>> 0;
    B[offset + 2]  = (b2  + x2)  >>> 0;
    B[offset + 3]  = (b3  + x3)  >>> 0;
    B[offset + 4]  = (b4  + x4)  >>> 0;
    B[offset + 5]  = (b5  + x5)  >>> 0;
    B[offset + 6]  = (b6  + x6)  >>> 0;
    B[offset + 7]  = (b7  + x7)  >>> 0;
    B[offset + 8]  = (b8  + x8)  >>> 0;
    B[offset + 9]  = (b9  + x9)  >>> 0;
    B[offset + 10] = (b10 + x10) >>> 0;
    B[offset + 11] = (b11 + x11) >>> 0;
    B[offset + 12] = (b12 + x12) >>> 0;
    B[offset + 13] = (b13 + x13) >>> 0;
    B[offset + 14] = (b14 + x14) >>> 0;
    B[offset + 15] = (b15 + x15) >>> 0;
  }

  // RFC 7914 Section 4：scryptBlockMix（将 2r 个 64 字节块混合并按偶/奇重排）
  function scryptBlockMix(src, dst, r, tmp16) {
    var twoR = r * 2;
    var lastOff = (twoR - 1) * 16;
    var k;
    for (k = 0; k < 16; k++) {
      tmp16[k] = src[lastOff + k];
    }
    for (var i = 0; i < twoR; i++) {
      var srcOff = i * 16;
      for (k = 0; k < 16; k++) {
        tmp16[k] ^= src[srcOff + k];
      }
      salsa20_8(tmp16, 0);
      var dstBlock = (i & 1) === 0 ? (i >>> 1) : (r + (i >>> 1));
      var dstOff = dstBlock * 16;
      for (k = 0; k < 16; k++) {
        dst[dstOff + k] = tmp16[k];
      }
    }
  }

  // 将小端字节块读取为 Uint32Array
  function readLeWords(bytes, byteOffset, outWords, wordCount) {
    for (var i = 0; i < wordCount; i++) {
      var o = byteOffset + (i << 2);
      outWords[i] = (bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16) | (bytes[o + 3] << 24)) >>> 0;
    }
  }

  // 将 Uint32Array 写回小端字节块
  function writeLeWords(words, outBytes, byteOffset, wordCount) {
    for (var i = 0; i < wordCount; i++) {
      var w = words[i];
      var o = byteOffset + (i << 2);
      outBytes[o] = w & 0xff;
      outBytes[o + 1] = (w >>> 8) & 0xff;
      outBytes[o + 2] = (w >>> 16) & 0xff;
      outBytes[o + 3] = (w >>> 24) & 0xff;
    }
  }

  // RFC 7914 Section 5：scryptROMix 同步实现
  function scryptROMix(B, bOffset, r, N, V, X, Y, tmp16) {
    var blockWords = 32 * r;
    var mask = N - 1;
    var lastBlockWordIdx = (2 * r - 1) * 16;
    readLeWords(B, bOffset, X, blockWords);

    var cur = X;
    var next = Y;
    var tmp;
    for (var i = 0; i < N; i++) {
      V.set(cur, i * blockWords);
      scryptBlockMix(cur, next, r, tmp16);
      tmp = cur; cur = next; next = tmp;
    }

    for (var m = 0; m < N; m++) {
      var j = (cur[lastBlockWordIdx] >>> 0) & mask;
      var vOff = j * blockWords;
      for (var k = 0; k < blockWords; k++) {
        cur[k] ^= V[vOff + k];
      }
      scryptBlockMix(cur, next, r, tmp16);
      tmp = cur; cur = next; next = tmp;
    }

    writeLeWords(cur, B, bOffset, blockWords);
  }

  // RFC 7914 Section 6：纯 JS 同步 scrypt(password, salt, N, r, p, dkLen)
  function scrypt(passwordInput, saltInput, N, r, p, dkLen) {
    validateScryptParams(N, r, p, dkLen);
    var passwordBytes = passwordInput instanceof Uint8Array ? passwordInput : utf8Encode(String(passwordInput));
    var saltBytes = saltInput instanceof Uint8Array ? saltInput : utf8Encode(String(saltInput));
    if (dkLen === 0) return new Uint8Array(0);

    var blockBytes = 128 * r;
    var blockWords = 32 * r;
    var B = pbkdf2Sha256(passwordBytes, saltBytes, 1, p * blockBytes);

    var V = new Uint32Array(N * blockWords);
    var X = new Uint32Array(blockWords);
    var Y = new Uint32Array(blockWords);
    var tmp16 = new Uint32Array(16);

    try {
      for (var i = 0; i < p; i++) {
        scryptROMix(B, i * blockBytes, r, N, V, X, Y, tmp16);
      }
      return pbkdf2Sha256(passwordBytes, B, 1, dkLen);
    } finally {
      V.fill(0);
      X.fill(0);
      Y.fill(0);
      tmp16.fill(0);
      B.fill(0);
    }
  }

  // 让出事件循环一帧（避免浏览器主线程在移动端大 N 派生时卡顿）
  function yieldEventLoop() {
    return new Promise(function (resolve) {
      if (typeof setTimeout === 'function') {
        setTimeout(resolve, 0);
      } else {
        resolve();
      }
    });
  }

  // RFC 7914 Section 6：纯 JS 异步 scrypt（分片让出主线程，输出与同步 scrypt 逐字节一致）
  async function scryptAsync(passwordInput, saltInput, N, r, p, dkLen) {
    validateScryptParams(N, r, p, dkLen);
    var passwordBytes = passwordInput instanceof Uint8Array ? passwordInput : utf8Encode(String(passwordInput));
    var saltBytes = saltInput instanceof Uint8Array ? saltInput : utf8Encode(String(saltInput));
    if (dkLen === 0) return new Uint8Array(0);

    var blockBytes = 128 * r;
    var blockWords = 32 * r;
    var mask = N - 1;
    var lastBlockWordIdx = (2 * r - 1) * 16;
    var chunkSize = 1024;
    var B = pbkdf2Sha256(passwordBytes, saltBytes, 1, p * blockBytes);

    var V = new Uint32Array(N * blockWords);
    var X = new Uint32Array(blockWords);
    var Y = new Uint32Array(blockWords);
    var tmp16 = new Uint32Array(16);

    try {
      for (var lane = 0; lane < p; lane++) {
        var bOffset = lane * blockBytes;
        readLeWords(B, bOffset, X, blockWords);
        var cur = X;
        var next = Y;
        var tmp;

        for (var i = 0; i < N; i++) {
          V.set(cur, i * blockWords);
          scryptBlockMix(cur, next, r, tmp16);
          tmp = cur; cur = next; next = tmp;
          if ((i & (chunkSize - 1)) === chunkSize - 1) {
            await yieldEventLoop();
          }
        }

        for (var m = 0; m < N; m++) {
          var j = (cur[lastBlockWordIdx] >>> 0) & mask;
          var vOff = j * blockWords;
          for (var k = 0; k < blockWords; k++) {
            cur[k] ^= V[vOff + k];
          }
          scryptBlockMix(cur, next, r, tmp16);
          tmp = cur; cur = next; next = tmp;
          if ((m & (chunkSize - 1)) === chunkSize - 1) {
            await yieldEventLoop();
          }
        }

        writeLeWords(cur, B, bOffset, blockWords);
      }
      return pbkdf2Sha256(passwordBytes, B, 1, dkLen);
    } finally {
      V.fill(0);
      X.fill(0);
      Y.fill(0);
      tmp16.fill(0);
      B.fill(0);
    }
  }

  // ==================== AES-256 实现（FIPS 197） ====================

  var AES_SBOX = new Uint8Array([
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
  ]);

  var AES_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

  function aesSubWord(word) {
    return (
      (AES_SBOX[(word >>> 24) & 0xff] << 24) |
      (AES_SBOX[(word >>> 16) & 0xff] << 16) |
      (AES_SBOX[(word >>> 8) & 0xff] << 8) |
      AES_SBOX[word & 0xff]
    ) >>> 0;
  }

  // AES-256 密钥扩展：32 字节密钥 -> 240 字节轮密钥
  function aes256ExpandKey(key) {
    if (key.length !== 32) {
      throw new Error('AES-256 密钥长度必须为 32 字节');
    }
    var w = new Uint32Array(60);
    try {
      for (var i = 0; i < 8; i++) {
        w[i] = ((key[i * 4] << 24) | (key[i * 4 + 1] << 16) | (key[i * 4 + 2] << 8) | key[i * 4 + 3]) >>> 0;
      }
      for (var j = 8; j < 60; j++) {
        var temp = w[j - 1];
        if (j % 8 === 0) {
          temp = ((temp << 8) | (temp >>> 24)) >>> 0;
          temp = (aesSubWord(temp) ^ (AES_RCON[j / 8] << 24)) >>> 0;
        } else if (j % 8 === 4) {
          temp = aesSubWord(temp);
        }
        w[j] = (w[j - 8] ^ temp) >>> 0;
      }

      var roundKeys = new Uint8Array(240);
      for (var k = 0; k < 60; k++) {
        var word = w[k];
        roundKeys[k * 4] = (word >>> 24) & 0xff;
        roundKeys[k * 4 + 1] = (word >>> 16) & 0xff;
        roundKeys[k * 4 + 2] = (word >>> 8) & 0xff;
        roundKeys[k * 4 + 3] = word & 0xff;
      }
      return roundKeys;
    } finally {
      w.fill(0);
    }
  }

  function xtime(a) {
    return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff;
  }

  // AES-256 单块加密（16 字节输入 -> 16 字节输出）
  function aes256EncryptBlock(roundKeys, input, output) {
    var s = new Uint8Array(16);
    var i;
    for (i = 0; i < 16; i++) {
      s[i] = input[i] ^ roundKeys[i];
    }

    for (var round = 1; round <= 14; round++) {
      // SubBytes
      for (i = 0; i < 16; i++) {
        s[i] = AES_SBOX[s[i]];
      }

      // ShiftRows（列主序：s[r + 4*c]）
      var t1 = s[1];
      s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t1;

      var t2 = s[2]; var t6 = s[6];
      s[2] = s[10]; s[6] = s[14]; s[10] = t2; s[14] = t6;

      var t15 = s[15];
      s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t15;

      // MixColumns（最后一轮跳过）
      if (round < 14) {
        for (var col = 0; col < 16; col += 4) {
          var a0 = s[col];
          var a1 = s[col + 1];
          var a2 = s[col + 2];
          var a3 = s[col + 3];
          var xorAll = a0 ^ a1 ^ a2 ^ a3;
          s[col] = a0 ^ xorAll ^ xtime(a0 ^ a1);
          s[col + 1] = a1 ^ xorAll ^ xtime(a1 ^ a2);
          s[col + 2] = a2 ^ xorAll ^ xtime(a2 ^ a3);
          s[col + 3] = a3 ^ xorAll ^ xtime(a3 ^ a0);
        }
      }

      // AddRoundKey
      var rkOff = round * 16;
      for (i = 0; i < 16; i++) {
        s[i] ^= roundKeys[rkOff + i];
      }
    }

    for (i = 0; i < 16; i++) {
      output[i] = s[i];
    }
  }

  // ==================== AES-256-GCM 实现（NIST SP 800-38D） ====================

  // 16 字节转 4 个大端 uint32
  function bytes16ToWords(bytes, offset) {
    return [
      ((bytes[offset] << 24) | (bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3]) >>> 0,
      ((bytes[offset + 4] << 24) | (bytes[offset + 5] << 16) | (bytes[offset + 6] << 8) | bytes[offset + 7]) >>> 0,
      ((bytes[offset + 8] << 24) | (bytes[offset + 9] << 16) | (bytes[offset + 10] << 8) | bytes[offset + 11]) >>> 0,
      ((bytes[offset + 12] << 24) | (bytes[offset + 13] << 16) | (bytes[offset + 14] << 8) | bytes[offset + 15]) >>> 0
    ];
  }

  // GF(2^128) 乘法（多项式 x^128 + x^7 + x^2 + x + 1，按 NIST SP 800-38D 反射表示）
  function ghashMul(xWords, yWords) {
    var z0 = 0, z1 = 0, z2 = 0, z3 = 0;
    var v0 = yWords[0], v1 = yWords[1], v2 = yWords[2], v3 = yWords[3];

    for (var i = 0; i < 128; i++) {
      if ((xWords[i >>> 5] >>> (31 - (i & 31))) & 1) {
        z0 = (z0 ^ v0) >>> 0;
        z1 = (z1 ^ v1) >>> 0;
        z2 = (z2 ^ v2) >>> 0;
        z3 = (z3 ^ v3) >>> 0;
      }
      var lsb = v3 & 1;
      v3 = ((v3 >>> 1) | ((v2 & 1) << 31)) >>> 0;
      v2 = ((v2 >>> 1) | ((v1 & 1) << 31)) >>> 0;
      v1 = ((v1 >>> 1) | ((v0 & 1) << 31)) >>> 0;
      v0 = (v0 >>> 1) >>> 0;
      if (lsb) {
        v0 = (v0 ^ 0xe1000000) >>> 0;
      }
    }
    return [z0, z1, z2, z3];
  }

  // 将数据按 16 字节分组（不足补 0）喂入 GHASH 状态
  function ghashUpdate(stateWords, hWords, data) {
    var len = data.length;
    var block = new Uint8Array(16);
    for (var offset = 0; offset < len; offset += 16) {
      var chunkLen = Math.min(16, len - offset);
      if (chunkLen === 16) {
        var bw = bytes16ToWords(data, offset);
        stateWords[0] = (stateWords[0] ^ bw[0]) >>> 0;
        stateWords[1] = (stateWords[1] ^ bw[1]) >>> 0;
        stateWords[2] = (stateWords[2] ^ bw[2]) >>> 0;
        stateWords[3] = (stateWords[3] ^ bw[3]) >>> 0;
      } else {
        block.fill(0);
        block.set(data.subarray(offset, offset + chunkLen), 0);
        var pw = bytes16ToWords(block, 0);
        stateWords[0] = (stateWords[0] ^ pw[0]) >>> 0;
        stateWords[1] = (stateWords[1] ^ pw[1]) >>> 0;
        stateWords[2] = (stateWords[2] ^ pw[2]) >>> 0;
        stateWords[3] = (stateWords[3] ^ pw[3]) >>> 0;
      }
      stateWords = ghashMul(stateWords, hWords);
    }
    return stateWords;
  }

  // 计算 GHASH(H, AAD, ciphertext) 并返回 16 字节结果
  function computeGhash(hBytes, aad, ciphertext) {
    var hWords = bytes16ToWords(hBytes, 0);
    var state = [0, 0, 0, 0];
    state = ghashUpdate(state, hWords, aad);
    state = ghashUpdate(state, hWords, ciphertext);

    // 长度块：[len(AAD) in bits (64-bit BE)] || [len(C) in bits (64-bit BE)]
    var aadBitsHigh = Math.floor(aad.length / 0x20000000) >>> 0;
    var aadBitsLow = (aad.length << 3) >>> 0;
    var ctBitsHigh = Math.floor(ciphertext.length / 0x20000000) >>> 0;
    var ctBitsLow = (ciphertext.length << 3) >>> 0;

    state[0] = (state[0] ^ aadBitsHigh) >>> 0;
    state[1] = (state[1] ^ aadBitsLow) >>> 0;
    state[2] = (state[2] ^ ctBitsHigh) >>> 0;
    state[3] = (state[3] ^ ctBitsLow) >>> 0;
    state = ghashMul(state, hWords);

    var out = new Uint8Array(16);
    for (var i = 0; i < 4; i++) {
      var w = state[i];
      out[i * 4] = (w >>> 24) & 0xff;
      out[i * 4 + 1] = (w >>> 16) & 0xff;
      out[i * 4 + 2] = (w >>> 8) & 0xff;
      out[i * 4 + 3] = w & 0xff;
    }
    return out;
  }

  // 递增 16 字节计数器块低 32 位（大端）
  function inc32(counter) {
    var val = (((counter[12] << 24) | (counter[13] << 16) | (counter[14] << 8) | counter[15]) + 1) >>> 0;
    counter[12] = (val >>> 24) & 0xff;
    counter[13] = (val >>> 16) & 0xff;
    counter[14] = (val >>> 8) & 0xff;
    counter[15] = val & 0xff;
  }

  // GCTR 流加密/解密
  function gctrCrypt(roundKeys, initialCounter, input) {
    var out = new Uint8Array(input.length);
    var counter = new Uint8Array(initialCounter);
    var keystream = new Uint8Array(16);

    try {
      for (var offset = 0; offset < input.length; offset += 16) {
        aes256EncryptBlock(roundKeys, counter, keystream);
        var chunkLen = Math.min(16, input.length - offset);
        for (var i = 0; i < chunkLen; i++) {
          out[offset + i] = input[offset + i] ^ keystream[i];
        }
        inc32(counter);
      }
      return out;
    } finally {
      counter.fill(0);
      keystream.fill(0);
    }
  }

  // AES-256-GCM 加密（纯 JS 实现），返回 { ciphertext, tag }（结束后擦除轮密钥与敏感中间态）
  function aes256GcmEncryptPure(key, iv, plaintext, aad) {
    if (iv.length !== IV_LENGTH) {
      throw new Error('AES-256-GCM IV 长度必须为 12 字节');
    }
    var roundKeys = aes256ExpandKey(key);
    var zeroBlock = new Uint8Array(16);
    var h = new Uint8Array(16);
    var j0 = new Uint8Array(16);
    var icb = new Uint8Array(16);
    var eJ0 = new Uint8Array(16);
    var s = null;
    try {
      aes256EncryptBlock(roundKeys, zeroBlock, h);

      // J0 = IV || 0x00000001
      j0.set(iv, 0);
      j0[15] = 1;

      // 加密从 inc32(J0) 开始
      icb.set(j0);
      inc32(icb);
      var ciphertext = gctrCrypt(roundKeys, icb, plaintext);

      // Tag = GHASH(H, AAD, C) XOR AES_K(J0)
      s = computeGhash(h, aad, ciphertext);
      aes256EncryptBlock(roundKeys, j0, eJ0);

      var tag = new Uint8Array(TAG_LENGTH);
      for (var i = 0; i < TAG_LENGTH; i++) {
        tag[i] = s[i] ^ eJ0[i];
      }

      return { ciphertext: ciphertext, tag: tag };
    } finally {
      roundKeys.fill(0);
      h.fill(0);
      j0.fill(0);
      icb.fill(0);
      eJ0.fill(0);
      if (s) s.fill(0);
    }
  }

  // AES-256-GCM 加密（Node 环境下优先原生 OpenSSL 加速，否则回退纯 JS）
  function aes256GcmEncrypt(key, iv, plaintext, aad) {
    if (key.length !== KEY_LENGTH) {
      throw new Error('AES-256 密钥长度必须为 32 字节');
    }
    if (iv.length !== IV_LENGTH) {
      throw new Error('AES-256-GCM IV 长度必须为 12 字节');
    }
    if (NODE_CRYPTO && typeof NODE_CRYPTO.createCipheriv === 'function') {
      var cipher = NODE_CRYPTO.createCipheriv('aes-256-gcm', key, iv);
      if (aad && aad.length > 0) {
        cipher.setAAD(aad);
      }
      var part1 = cipher.update(plaintext);
      var part2 = cipher.final();
      var ct = new Uint8Array(part1.length + part2.length);
      ct.set(part1, 0);
      ct.set(part2, part1.length);
      var authTag = cipher.getAuthTag();
      var tag = new Uint8Array(authTag.buffer, authTag.byteOffset, authTag.byteLength).slice();
      return { ciphertext: ct, tag: tag };
    }
    return aes256GcmEncryptPure(key, iv, plaintext, aad);
  }

  // AES-256-GCM 解密（纯 JS 实现）并校验认证标签（结束后擦除轮密钥与敏感中间态）
  function aes256GcmDecryptPure(key, iv, ciphertext, tag, aad) {
    if (iv.length !== IV_LENGTH) {
      throw new Error('密文格式无效：IV 长度不正确');
    }
    if (tag.length !== TAG_LENGTH) {
      throw new Error('密文格式无效：认证标签长度不正确');
    }
    var roundKeys = aes256ExpandKey(key);
    var zeroBlock = new Uint8Array(16);
    var h = new Uint8Array(16);
    var j0 = new Uint8Array(16);
    var icb = new Uint8Array(16);
    var eJ0 = new Uint8Array(16);
    var expectedTag = new Uint8Array(TAG_LENGTH);
    var s = null;
    try {
      aes256EncryptBlock(roundKeys, zeroBlock, h);

      j0.set(iv, 0);
      j0[15] = 1;

      s = computeGhash(h, aad, ciphertext);
      aes256EncryptBlock(roundKeys, j0, eJ0);

      for (var i = 0; i < TAG_LENGTH; i++) {
        expectedTag[i] = s[i] ^ eJ0[i];
      }

      if (!constantTimeEqual(expectedTag, tag)) {
        throw new Error('解密失败：PIN 码错误或密文已被篡改');
      }

      icb.set(j0);
      inc32(icb);
      return gctrCrypt(roundKeys, icb, ciphertext);
    } finally {
      roundKeys.fill(0);
      h.fill(0);
      j0.fill(0);
      icb.fill(0);
      eJ0.fill(0);
      expectedTag.fill(0);
      if (s) s.fill(0);
    }
  }

  // AES-256-GCM 解密（Node 环境下优先原生 OpenSSL 加速，否则回退纯 JS）
  function aes256GcmDecrypt(key, iv, ciphertext, tag, aad) {
    if (key.length !== KEY_LENGTH) {
      throw new Error('AES-256 密钥长度必须为 32 字节');
    }
    if (iv.length !== IV_LENGTH) {
      throw new Error('密文格式无效：IV 长度不正确');
    }
    if (tag.length !== TAG_LENGTH) {
      throw new Error('密文格式无效：认证标签长度不正确');
    }
    if (NODE_CRYPTO && typeof NODE_CRYPTO.createDecipheriv === 'function') {
      var decipher = NODE_CRYPTO.createDecipheriv('aes-256-gcm', key, iv);
      if (aad && aad.length > 0) {
        decipher.setAAD(aad);
      }
      decipher.setAuthTag(tag);
      try {
        var part1 = decipher.update(ciphertext);
        var part2 = decipher.final();
        var plain = new Uint8Array(part1.length + part2.length);
        plain.set(part1, 0);
        plain.set(part2, part1.length);
        return plain;
      } catch (_) {
        throw new Error('解密失败：PIN 码错误或密文已被篡改');
      }
    }
    return aes256GcmDecryptPure(key, iv, ciphertext, tag, aad);
  }

  // 异步 AES-256-GCM 加密（安全上下文优先 WebCrypto 硬件加速，明文 HTTP 等非安全上下文自动回退同步实现）
  async function aes256GcmEncryptAsync(key, iv, plaintext, aad) {
    if (key.length !== KEY_LENGTH) {
      throw new Error('AES-256 密钥长度必须为 32 字节');
    }
    if (iv.length !== IV_LENGTH) {
      throw new Error('AES-256-GCM IV 长度必须为 12 字节');
    }
    if (hasWebCryptoSubtle()) {
      var subtle = globalThis.crypto.subtle;
      var cryptoKey = await subtle.importKey('raw', key, { name: 'AES-GCM' }, false, ['encrypt']);
      var params = { name: 'AES-GCM', iv: iv, tagLength: TAG_LENGTH * 8 };
      if (aad && aad.length > 0) {
        params.additionalData = aad;
      }
      var sealed = new Uint8Array(await subtle.encrypt(params, cryptoKey, plaintext));
      var splitAt = sealed.length - TAG_LENGTH;
      return {
        ciphertext: sealed.slice(0, splitAt),
        tag: sealed.slice(splitAt)
      };
    }
    return aes256GcmEncrypt(key, iv, plaintext, aad);
  }

  // 异步 AES-256-GCM 解密（安全上下文优先 WebCrypto 硬件加速，明文 HTTP 等非安全上下文自动回退同步实现）
  async function aes256GcmDecryptAsync(key, iv, ciphertext, tag, aad) {
    if (key.length !== KEY_LENGTH) {
      throw new Error('AES-256 密钥长度必须为 32 字节');
    }
    if (iv.length !== IV_LENGTH) {
      throw new Error('密文格式无效：IV 长度不正确');
    }
    if (tag.length !== TAG_LENGTH) {
      throw new Error('密文格式无效：认证标签长度不正确');
    }
    if (hasWebCryptoSubtle()) {
      var subtle = globalThis.crypto.subtle;
      var cryptoKey = await subtle.importKey('raw', key, { name: 'AES-GCM' }, false, ['decrypt']);
      var params = { name: 'AES-GCM', iv: iv, tagLength: TAG_LENGTH * 8 };
      if (aad && aad.length > 0) {
        params.additionalData = aad;
      }
      var combined = concatBytes([ciphertext, tag]);
      try {
        var plainBuf = await subtle.decrypt(params, cryptoKey, combined);
        return new Uint8Array(plainBuf);
      } catch (_) {
        throw new Error('解密失败：PIN 码错误或密文已被篡改');
      } finally {
        combined.fill(0);
      }
    }
    return aes256GcmDecrypt(key, iv, ciphertext, tag, aad);
  }

  // ==================== 业务层协议封装 ====================

  // 派生 PIN 认证哈希：sha256Hex('akv-lan-pin:' + sessionSalt + ':' + pin)
  function derivePinAuth(sessionSalt, pin) {
    return sha256Hex('akv-lan-pin:' + String(sessionSalt) + ':' + String(pin));
  }

  // 派生 AES-256 密钥：salt = utf8(sessionSalt + ':') || randomSalt
  function deriveSessionKey(pin, sessionSalt, randomSalt, iterations) {
    var passwordBytes = utf8Encode(String(pin));
    var prefixBytes = utf8Encode(String(sessionSalt) + ':');
    var fullSalt = concatBytes([prefixBytes, randomSalt]);
    return pbkdf2Sha256(passwordBytes, fullSalt, iterations, KEY_LENGTH);
  }

  // 加密 JSON 负载，输出标准信封对象
  async function encryptPayload(obj, pin, sessionSalt) {
    if (pin === undefined || pin === null || String(pin).length === 0) {
      throw new Error('PIN 码不能为空');
    }
    if (sessionSalt === undefined || sessionSalt === null || String(sessionSalt).length === 0) {
      throw new Error('会话盐值不能为空');
    }

    var jsonStr = JSON.stringify(obj);
    if (typeof jsonStr !== 'string') {
      throw new Error('待加密数据无法序列化为 JSON');
    }
    var plaintext = utf8Encode(jsonStr);
    var salt = randomBytes(SALT_LENGTH);
    var iv = randomBytes(IV_LENGTH);
    var key = deriveSessionKey(pin, sessionSalt, salt, PBKDF2_ITERATIONS);
    var aad = utf8Encode(AAD_STRING);
    var encrypted;
    try {
      encrypted = await aes256GcmEncryptAsync(key, iv, plaintext, aad);
    } finally {
      plaintext.fill(0);
      key.fill(0);
    }

    return {
      v: PROTOCOL_VERSION,
      alg: 'AES-256-GCM',
      kdf: 'PBKDF2-SHA256',
      iter: PBKDF2_ITERATIONS,
      salt: bytesToBase64(salt),
      iv: bytesToBase64(iv),
      tag: bytesToBase64(encrypted.tag),
      ct: bytesToBase64(encrypted.ciphertext)
    };
  }

  // 校验并解密信封对象，还原原始 JSON 数据
  async function decryptPayload(envelope, pin, sessionSalt) {
    if (!envelope || typeof envelope !== 'object') {
      throw new Error('密文信封无效：缺少信封对象');
    }
    if (envelope.v !== PROTOCOL_VERSION) {
      throw new Error('不支持的加密协议版本');
    }
    if (envelope.alg !== 'AES-256-GCM' || envelope.kdf !== 'PBKDF2-SHA256') {
      throw new Error('不支持的加密算法或密钥派生方式');
    }
    var iter = envelope.iter;
    if (typeof iter !== 'number' || !isFinite(iter) || Math.floor(iter) !== iter || iter < 1 || iter > 1000000) {
      throw new Error('密文信封无效：迭代次数不合法');
    }
    if (typeof envelope.salt !== 'string' || typeof envelope.iv !== 'string' ||
        typeof envelope.tag !== 'string' || typeof envelope.ct !== 'string') {
      throw new Error('密文信封无效：缺少必要的加密字段');
    }
    if (pin === undefined || pin === null || String(pin).length === 0) {
      throw new Error('PIN 码不能为空');
    }
    if (sessionSalt === undefined || sessionSalt === null || String(sessionSalt).length === 0) {
      throw new Error('会话盐值不能为空');
    }

    var salt = base64ToBytes(envelope.salt);
    var iv = base64ToBytes(envelope.iv);
    var tag = base64ToBytes(envelope.tag);
    var ct = base64ToBytes(envelope.ct);

    if (salt.length === 0 || iv.length !== IV_LENGTH || tag.length !== TAG_LENGTH) {
      throw new Error('密文信封无效：盐值、IV 或认证标签长度不正确');
    }

    var key = deriveSessionKey(pin, sessionSalt, salt, iter);
    var aad = utf8Encode(AAD_STRING);
    var plaintext = null;
    try {
      plaintext = await aes256GcmDecryptAsync(key, iv, ct, tag, aad);

      var jsonText;
      try {
        jsonText = utf8Decode(plaintext);
      } catch (_) {
        throw new Error('解密失败：明文 UTF-8 编码损坏');
      }
      try {
        return JSON.parse(jsonText);
      } catch (_) {
        throw new Error('解密失败：明文不是有效的 JSON 数据');
      }
    } finally {
      key.fill(0);
      if (plaintext) plaintext.fill(0);
    }
  }

  var AAD_STRING_V2 = 'akv-lan-drop-v2';
  var PROTOCOL_VERSION_V2 = 2;

  // 通用 HMAC-SHA256（输入支持 Uint8Array 或字符串，返回 32 字节 Uint8Array）
  function hmacSha256(keyInput, dataInput) {
    var keyBytes = keyInput instanceof Uint8Array ? keyInput : utf8Encode(String(keyInput));
    var dataBytes = dataInput instanceof Uint8Array ? dataInput : utf8Encode(String(dataInput));
    var ctx = createHmacSha256Context(keyBytes);
    var innerHash = sha256FromState(ctx.innerState, 64, dataBytes);
    return sha256FromState(ctx.outerState, 64, innerHash);
  }

  // 标准 RFC 5869 HKDF-SHA256 密钥派生
  function hkdfSha256(ikmInput, saltInput, infoInput, outLen) {
    if (typeof outLen !== 'number' || !isFinite(outLen) || Math.floor(outLen) !== outLen || outLen < 0 || outLen > 255 * 32) {
      throw new Error('HKDF-SHA256 输出长度不合法');
    }
    var ikmBytes = ikmInput instanceof Uint8Array ? ikmInput : utf8Encode(String(ikmInput || ''));
    var saltBytes;
    if (saltInput === undefined || saltInput === null) {
      saltBytes = new Uint8Array(32);
    } else if (saltInput instanceof Uint8Array) {
      saltBytes = saltInput.length > 0 ? saltInput : new Uint8Array(32);
    } else {
      var sBytes = utf8Encode(String(saltInput));
      saltBytes = sBytes.length > 0 ? sBytes : new Uint8Array(32);
    }
    var infoBytes;
    if (infoInput === undefined || infoInput === null) {
      infoBytes = new Uint8Array(0);
    } else if (infoInput instanceof Uint8Array) {
      infoBytes = infoInput;
    } else {
      infoBytes = utf8Encode(String(infoInput));
    }

    // Extract: PRK = HMAC-SHA256(salt, IKM)
    var prk = hmacSha256(saltBytes, ikmBytes);

    // Expand: T(1) || T(2) || ...
    var n = Math.ceil(outLen / 32);
    var okm = new Uint8Array(n * 32);
    var tPrev = new Uint8Array(0);
    for (var i = 1; i <= n; i++) {
      var counter = new Uint8Array(1);
      counter[0] = i;
      tPrev = hmacSha256(prk, concatBytes([tPrev, infoBytes, counter]));
      okm.set(tPrev, (i - 1) * 32);
    }
    return okm.subarray(0, outLen);
  }

  // 解析 32 字节原始密钥（支持 Uint8Array 或 64 位十六进制字符串）
  function normalizeRawKey(rawKey) {
    var keyBytes;
    if (rawKey instanceof Uint8Array) {
      keyBytes = rawKey;
    } else if (typeof rawKey === 'string') {
      keyBytes = hexToBytes(rawKey);
    } else {
      throw new Error('原始密钥格式无效：必须为 32 字节 Uint8Array 或 64 位十六进制字符串');
    }
    if (keyBytes.length !== KEY_LENGTH) {
      throw new Error('原始密钥长度必须为 32 字节');
    }
    return keyBytes;
  }

  // 使用 256-bit 高熵原始密钥执行 AES-256-GCM 加密（AAD = 'akv-lan-drop-v2'）
  function encryptWithRawKey(rawKeyBytes, payloadObj) {
    var key = normalizeRawKey(rawKeyBytes);
    var jsonStr = JSON.stringify(payloadObj);
    if (typeof jsonStr !== 'string') {
      throw new Error('待加密数据无法序列化为 JSON');
    }
    var plaintext = utf8Encode(jsonStr);
    var iv = randomBytes(IV_LENGTH);
    var aad = utf8Encode(AAD_STRING_V2);
    var encrypted;
    try {
      encrypted = aes256GcmEncrypt(key, iv, plaintext, aad);
    } finally {
      plaintext.fill(0);
    }

    return {
      v: PROTOCOL_VERSION_V2,
      alg: 'AES-256-GCM',
      kdf: 'RAW-256',
      iv: bytesToBase64(iv),
      tag: bytesToBase64(encrypted.tag),
      ct: bytesToBase64(encrypted.ciphertext)
    };
  }

  // 使用 256-bit 高熵原始密钥执行 AES-256-GCM 解密（AAD = 'akv-lan-drop-v2'）
  function decryptWithRawKey(rawKeyBytes, envelope) {
    var key = normalizeRawKey(rawKeyBytes);
    if (!envelope || typeof envelope !== 'object') {
      throw new Error('密文信封无效：缺少信封对象');
    }
    if (envelope.v !== PROTOCOL_VERSION_V2) {
      throw new Error('不支持的 v2 加密协议版本');
    }
    if (envelope.alg !== 'AES-256-GCM') {
      throw new Error('不支持的加密算法');
    }
    if (typeof envelope.iv !== 'string' || typeof envelope.tag !== 'string' || typeof envelope.ct !== 'string') {
      throw new Error('密文信封无效：缺少必要的加密字段');
    }

    var iv = base64ToBytes(envelope.iv);
    var tag = base64ToBytes(envelope.tag);
    var ct = base64ToBytes(envelope.ct);
    if (iv.length !== IV_LENGTH || tag.length !== TAG_LENGTH) {
      throw new Error('密文信封无效：IV 或认证标签长度不正确');
    }

    var aad = utf8Encode(AAD_STRING_V2);
    var plaintext = aes256GcmDecrypt(key, iv, ct, tag, aad);
    try {
      var jsonText;
      try {
        jsonText = utf8Decode(plaintext);
      } catch (_) {
        throw new Error('解密失败：明文 UTF-8 编码损坏');
      }
      try {
        return JSON.parse(jsonText);
      } catch (_) {
        throw new Error('解密失败：明文不是有效的 JSON 数据');
      }
    } finally {
      plaintext.fill(0);
    }
  }

  // 异步使用 256-bit 高熵原始密钥执行 AES-256-GCM 加密（安全上下文优先 WebCrypto 硬件加速，非安全上下文透明回退）
  async function encryptWithRawKeyAsync(rawKeyBytes, payloadObj) {
    var key = normalizeRawKey(rawKeyBytes);
    var jsonStr = JSON.stringify(payloadObj);
    if (typeof jsonStr !== 'string') {
      throw new Error('待加密数据无法序列化为 JSON');
    }
    var plaintext = utf8Encode(jsonStr);
    var iv = randomBytes(IV_LENGTH);
    var aad = utf8Encode(AAD_STRING_V2);
    var encrypted;
    try {
      encrypted = await aes256GcmEncryptAsync(key, iv, plaintext, aad);
    } finally {
      plaintext.fill(0);
    }

    return {
      v: PROTOCOL_VERSION_V2,
      alg: 'AES-256-GCM',
      kdf: 'RAW-256',
      iv: bytesToBase64(iv),
      tag: bytesToBase64(encrypted.tag),
      ct: bytesToBase64(encrypted.ciphertext)
    };
  }

  // 异步使用 256-bit 高熵原始密钥执行 AES-256-GCM 解密（安全上下文优先 WebCrypto 硬件加速，非安全上下文透明回退）
  async function decryptWithRawKeyAsync(rawKeyBytes, envelope) {
    var key = normalizeRawKey(rawKeyBytes);
    if (!envelope || typeof envelope !== 'object') {
      throw new Error('密文信封无效：缺少信封对象');
    }
    if (envelope.v !== PROTOCOL_VERSION_V2) {
      throw new Error('不支持的 v2 加密协议版本');
    }
    if (envelope.alg !== 'AES-256-GCM') {
      throw new Error('不支持的加密算法');
    }
    if (typeof envelope.iv !== 'string' || typeof envelope.tag !== 'string' || typeof envelope.ct !== 'string') {
      throw new Error('密文信封无效：缺少必要的加密字段');
    }

    var iv = base64ToBytes(envelope.iv);
    var tag = base64ToBytes(envelope.tag);
    var ct = base64ToBytes(envelope.ct);
    if (iv.length !== IV_LENGTH || tag.length !== TAG_LENGTH) {
      throw new Error('密文信封无效：IV 或认证标签长度不正确');
    }

    var aad = utf8Encode(AAD_STRING_V2);
    var plaintext = await aes256GcmDecryptAsync(key, iv, ct, tag, aad);
    try {
      var jsonText;
      try {
        jsonText = utf8Decode(plaintext);
      } catch (_) {
        throw new Error('解密失败：明文 UTF-8 编码损坏');
      }
      try {
        return JSON.parse(jsonText);
      } catch (_) {
        throw new Error('解密失败：明文不是有效的 JSON 数据');
      }
    } finally {
      plaintext.fill(0);
    }
  }

  // ==================== NIST P-256 纯 JS BigInt 椭圆曲线算术 ====================

  var P256_P = BigInt('0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff');
  var P256_B = BigInt('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b');
  var P256_N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
  var P256_GX = BigInt('0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296');
  var P256_GY = BigInt('0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5');
  var P256_SQRT_EXP = (P256_P + BigInt(1)) >> BigInt(2);
  var BIGINT_0 = BigInt(0);
  var BIGINT_1 = BigInt(1);
  var BIGINT_2 = BigInt(2);
  var BIGINT_3 = BigInt(3);
  var BIGINT_4 = BigInt(4);
  var BIGINT_8 = BigInt(8);

  function mod(a, m) {
    var r = a % m;
    return r >= BIGINT_0 ? r : r + m;
  }

  function modPow(base, exp, m) {
    var result = BIGINT_1;
    var b = mod(base, m);
    var e = exp;
    while (e > BIGINT_0) {
      if ((e & BIGINT_1) === BIGINT_1) {
        result = (result * b) % m;
      }
      b = (b * b) % m;
      e >>= BIGINT_1;
    }
    return result;
  }

  function modInv(a, m) {
    var a0 = mod(a, m);
    if (a0 === BIGINT_0) {
      throw new Error('模逆不存在：输入为 0');
    }
    var lm = BIGINT_1;
    var hm = BIGINT_0;
    var low = a0;
    var high = m;
    while (low > BIGINT_1) {
      var r = high / low;
      var nm = hm - lm * r;
      var nw = high - low * r;
      hm = lm;
      high = low;
      lm = nm;
      low = nw;
    }
    if (low !== BIGINT_1) {
      throw new Error('模逆不存在：与模数不互素');
    }
    return mod(lm, m);
  }

  function bytesToBigInt(bytes) {
    var hex = bytesToHex(bytes);
    return hex.length === 0 ? BIGINT_0 : BigInt('0x' + hex);
  }

  function bigIntToBytes32(val) {
    if (typeof val !== 'bigint' || val < BIGINT_0) {
      throw new Error('整数必须为非负 BigInt');
    }
    var hex = val.toString(16);
    if (hex.length > 64) {
      throw new Error('整数超出 32 字节范围');
    }
    while (hex.length < 64) {
      hex = '0' + hex;
    }
    return hexToBytes(hex);
  }

  function bigIntToHex32(val) {
    return bytesToHex(bigIntToBytes32(val));
  }

  function isPointOnCurve(pt) {
    if (!pt || typeof pt.x !== 'bigint' || typeof pt.y !== 'bigint') {
      return false;
    }
    if (pt.x < BIGINT_0 || pt.x >= P256_P || pt.y < BIGINT_0 || pt.y >= P256_P) {
      return false;
    }
    var lhs = mod(pt.y * pt.y, P256_P);
    var rhs = mod(pt.x * pt.x * pt.x - BIGINT_3 * pt.x + P256_B, P256_P);
    return lhs === rhs;
  }

  function jacDouble(p) {
    if (p.z === BIGINT_0 || p.y === BIGINT_0) {
      return { x: BIGINT_0, y: BIGINT_1, z: BIGINT_0 };
    }
    var delta = mod(p.z * p.z, P256_P);
    var gamma = mod(p.y * p.y, P256_P);
    var beta = mod(p.x * gamma, P256_P);
    var alpha = mod(BIGINT_3 * (p.x - delta) * (p.x + delta), P256_P);
    var x3 = mod(alpha * alpha - BIGINT_8 * beta, P256_P);
    var yPlusZ = p.y + p.z;
    var z3 = mod(yPlusZ * yPlusZ - gamma - delta, P256_P);
    var y3 = mod(alpha * (BIGINT_4 * beta - x3) - BIGINT_8 * gamma * gamma, P256_P);
    return { x: x3, y: y3, z: z3 };
  }

  function jacAdd(p1, p2) {
    if (p1.z === BIGINT_0) return p2;
    if (p2.z === BIGINT_0) return p1;

    var z1z1 = mod(p1.z * p1.z, P256_P);
    var z2z2 = mod(p2.z * p2.z, P256_P);
    var u1 = mod(p1.x * z2z2, P256_P);
    var u2 = mod(p2.x * z1z1, P256_P);
    var s1 = mod(p1.y * p2.z * z2z2, P256_P);
    var s2 = mod(p2.y * p1.z * z1z1, P256_P);
    var h = mod(u2 - u1, P256_P);
    var r = mod(s2 - s1, P256_P);

    if (h === BIGINT_0) {
      if (r === BIGINT_0) {
        return jacDouble(p1);
      }
      return { x: BIGINT_0, y: BIGINT_1, z: BIGINT_0 };
    }

    var hh = mod(h * h, P256_P);
    var hhh = mod(h * hh, P256_P);
    var v = mod(u1 * hh, P256_P);
    var x3 = mod(r * r - hhh - BIGINT_2 * v, P256_P);
    var y3 = mod(r * (v - x3) - s1 * hhh, P256_P);
    var z3 = mod(h * p1.z * p2.z, P256_P);
    return { x: x3, y: y3, z: z3 };
  }

  function jacToAffine(p) {
    if (p.z === BIGINT_0) return null;
    var zInv = modInv(p.z, P256_P);
    var zInv2 = mod(zInv * zInv, P256_P);
    var zInv3 = mod(zInv2 * zInv, P256_P);
    return {
      x: mod(p.x * zInv2, P256_P),
      y: mod(p.y * zInv3, P256_P)
    };
  }

  function pointAdd(p1, p2) {
    if (!p1) return p2;
    if (!p2) return p1;
    var j1 = { x: p1.x, y: p1.y, z: BIGINT_1 };
    var j2 = { x: p2.x, y: p2.y, z: BIGINT_1 };
    return jacToAffine(jacAdd(j1, j2));
  }

  function pointNeg(p) {
    if (!p) return null;
    return { x: p.x, y: p.y === BIGINT_0 ? BIGINT_0 : P256_P - p.y };
  }

  function pointSub(p1, p2) {
    return pointAdd(p1, pointNeg(p2));
  }

  // 常量迭代 Montgomery Ladder 标量乘（固定 256 轮，每轮均执行一次 jacAdd 与一次 jacDouble，无数据依赖跳过分支）
  function scalarMul(scalar, pt) {
    if (!pt) return null;
    var k = mod(scalar, P256_N);
    if (k === BIGINT_0) return null;
    var r0 = { x: BIGINT_0, y: BIGINT_1, z: BIGINT_0 };
    var r1 = { x: pt.x, y: pt.y, z: BIGINT_1 };
    for (var i = 255; i >= 0; i--) {
      var bit = Number((k >> BigInt(i)) & BIGINT_1);
      var sum = jacAdd(r0, r1);
      var dbl = jacDouble(bit ? r1 : r0);
      r0 = bit ? sum : dbl;
      r1 = bit ? dbl : sum;
    }
    return jacToAffine(r0);
  }

  // 编码为 65 字节非压缩点：0x04 || X(32) || Y(32)
  function encodePoint(pt) {
    if (!isPointOnCurve(pt)) {
      throw new Error('无效的 P-256 椭圆曲线点');
    }
    var out = new Uint8Array(65);
    out[0] = 0x04;
    out.set(bigIntToBytes32(pt.x), 1);
    out.set(bigIntToBytes32(pt.y), 33);
    return out;
  }

  // 解码 SEC1 非压缩（65 字节）或压缩（33 字节）点，并校验点在曲线上
  function decodePoint(input) {
    var bytes = input instanceof Uint8Array ? input : hexToBytes(String(input || ''));
    var pt;
    if (bytes.length === 65 && bytes[0] === 0x04) {
      var x = bytesToBigInt(bytes.subarray(1, 33));
      var y = bytesToBigInt(bytes.subarray(33, 65));
      pt = { x: x, y: y };
    } else if (bytes.length === 33 && (bytes[0] === 0x02 || bytes[0] === 0x03)) {
      var cx = bytesToBigInt(bytes.subarray(1, 33));
      if (cx < BIGINT_0 || cx >= P256_P) {
        throw new Error('P-256 点坐标超出有限域范围');
      }
      var rhs = mod(cx * cx * cx - BIGINT_3 * cx + P256_B, P256_P);
      var cy = modPow(rhs, P256_SQRT_EXP, P256_P);
      if (mod(cy * cy, P256_P) !== rhs) {
        throw new Error('P-256 压缩点不在曲线上');
      }
      var wantOdd = bytes[0] === 0x03;
      var isOdd = (cy & BIGINT_1) === BIGINT_1;
      if (wantOdd !== isOdd) {
        cy = P256_P - cy;
      }
      pt = { x: cx, y: cy };
    } else {
      throw new Error('不支持的 P-256 点编码格式');
    }

    if (!isPointOnCurve(pt)) {
      throw new Error('P-256 点校验失败：不在曲线上');
    }
    return pt;
  }

  // RFC 9382 官方 NIST P-256 基点 G 与公共点 M、N（加载时自检曲线方程）
  var P256_G = { x: P256_GX, y: P256_GY };
  var SPAKE2_M = decodePoint('02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f');
  var SPAKE2_N = decodePoint('03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49');
  if (!isPointOnCurve(P256_G) || !isPointOnCurve(SPAKE2_M) || !isPointOnCurve(SPAKE2_N)) {
    throw new Error('RFC 9382 P-256 常量点初始化自检失败');
  }

  // ==================== RFC 9382 SPAKE2 协议实现 ====================

  // 生成无模偏差的 P-256 随机标量（48 字节宽归约，统计偏差 < 2^-128）
  function randomScalarP256() {
    var buf = randomBytes(48);
    try {
      var rnd = bytesToBigInt(buf);
      return (rnd % (P256_N - BIGINT_1)) + BIGINT_1;
    } finally {
      buf.fill(0);
    }
  }

  // 解析 SPAKE2 PIN 派生参数（默认使用 RFC 7914 scrypt，兼容旧版 pbkdf2-sha256）
  function resolveSpake2MhfOpts(opts) {
    var o = opts && typeof opts === 'object' ? opts : {};
    var mhf = o.mhf ? String(o.mhf) : 'scrypt';
    var mp = o.mhfParams && typeof o.mhfParams === 'object' ? o.mhfParams : {};
    if (mhf === 'pbkdf2-sha256') {
      var rawIters = o.iterations !== undefined ? o.iterations : mp.iterations;
      var iterations = rawIters !== undefined ? Number(rawIters) : PBKDF2_ITERATIONS;
      if (!isFinite(iterations) || Math.floor(iterations) !== iterations || iterations < SPAKE2_PBKDF2_MIN_ITERS || iterations > SPAKE2_PBKDF2_MAX_ITERS) {
        throw new Error('SPAKE2 PBKDF2 迭代次数超出安全范围（' + SPAKE2_PBKDF2_MIN_ITERS + '-' + SPAKE2_PBKDF2_MAX_ITERS + '）');
      }
      return {
        mhf: 'pbkdf2-sha256',
        iterations: iterations
      };
    }
    if (mhf === 'scrypt') {
      var rawN = o.N !== undefined ? o.N : mp.N;
      var rawR = o.r !== undefined ? o.r : mp.r;
      var rawP = o.p !== undefined ? o.p : mp.p;
      var N = rawN !== undefined ? Number(rawN) : SCRYPT_DEFAULT_N;
      var r = rawR !== undefined ? Number(rawR) : SCRYPT_DEFAULT_R;
      var p = rawP !== undefined ? Number(rawP) : SCRYPT_DEFAULT_P;
      if (!isFinite(N) || Math.floor(N) !== N || N < SPAKE2_SCRYPT_MIN_N || N > SPAKE2_SCRYPT_MAX_N || (N & (N - 1)) !== 0) {
        throw new Error('SPAKE2 scrypt 参数 N 超出安全范围（' + SPAKE2_SCRYPT_MIN_N + '-' + SPAKE2_SCRYPT_MAX_N + ' 且为 2 的幂）');
      }
      if (!isFinite(r) || Math.floor(r) !== r || r < 1 || r > SPAKE2_SCRYPT_MAX_R) {
        throw new Error('SPAKE2 scrypt 参数 r 超出安全范围（1-' + SPAKE2_SCRYPT_MAX_R + '）');
      }
      if (!isFinite(p) || Math.floor(p) !== p || p < 1 || p > SPAKE2_SCRYPT_MAX_P) {
        throw new Error('SPAKE2 scrypt 参数 p 超出安全范围（1-' + SPAKE2_SCRYPT_MAX_P + '）');
      }
      if (128 * N * r > SPAKE2_SCRYPT_MAX_MEM_BYTES) {
        throw new Error('SPAKE2 scrypt 内存预算超出客户端安全上限（最大 64 MiB）');
      }
      return {
        mhf: 'scrypt',
        N: N,
        r: r,
        p: p,
        scryptFn: typeof o.scryptFn === 'function' ? o.scryptFn : null
      };
    }
    throw new Error('不支持的 SPAKE2 MHF 算法：' + mhf);
  }

  // 将 32 字节原始派生结果归约到 P-256 群阶 [1, N-1]
  function reduceWBytesToScalar(rawBytes) {
    var bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
    var w = bytesToBigInt(bytes) % P256_N;
    if (w === BIGINT_0) {
      w = BIGINT_1;
    }
    return w;
  }

  // 派生 SPAKE2 标量 w（32 字节大端 Uint8Array）：默认 scrypt(N=16384,r=8,p=1) + 域分离盐，兼容 pbkdf2-sha256
  function spake2DeriveW(pin, sessionSalt, opts) {
    if (pin === undefined || pin === null || String(pin).length === 0) {
      throw new Error('PIN 码不能为空');
    }
    if (sessionSalt === undefined || sessionSalt === null || String(sessionSalt).length === 0) {
      throw new Error('会话盐值不能为空');
    }
    var cfg = resolveSpake2MhfOpts(opts);
    var pinBytes = utf8Encode(String(pin));
    var wBytes;
    if (cfg.mhf === 'pbkdf2-sha256') {
      wBytes = pbkdf2Sha256(pinBytes, utf8Encode(String(sessionSalt)), cfg.iterations, 32);
    } else {
      var scryptSalt = utf8Encode(SPAKE2_SCRYPT_DOMAIN_PREFIX + String(sessionSalt));
      wBytes = cfg.scryptFn
        ? cfg.scryptFn(pinBytes, scryptSalt, cfg.N, cfg.r, cfg.p, 32)
        : scrypt(pinBytes, scryptSalt, cfg.N, cfg.r, cfg.p, 32);
    }
    return bigIntToBytes32(reduceWBytesToScalar(wBytes));
  }

  // 异步派生 SPAKE2 标量 w（32 字节大端 Uint8Array，适用于移动端浏览器非阻塞解算）
  async function spake2DeriveWAsync(pin, sessionSalt, opts) {
    if (pin === undefined || pin === null || String(pin).length === 0) {
      throw new Error('PIN 码不能为空');
    }
    if (sessionSalt === undefined || sessionSalt === null || String(sessionSalt).length === 0) {
      throw new Error('会话盐值不能为空');
    }
    var cfg = resolveSpake2MhfOpts(opts);
    var pinBytes = utf8Encode(String(pin));
    var wBytes;
    if (cfg.mhf === 'pbkdf2-sha256') {
      wBytes = pbkdf2Sha256(pinBytes, utf8Encode(String(sessionSalt)), cfg.iterations, 32);
    } else {
      var scryptSalt = utf8Encode(SPAKE2_SCRYPT_DOMAIN_PREFIX + String(sessionSalt));
      wBytes = cfg.scryptFn
        ? await cfg.scryptFn(pinBytes, scryptSalt, cfg.N, cfg.r, cfg.p, 32)
        : await scryptAsync(pinBytes, scryptSalt, cfg.N, cfg.r, cfg.p, 32);
    }
    return bigIntToBytes32(reduceWBytesToScalar(wBytes));
  }

  function deriveSpake2W(pin, sessionSalt, opts) {
    return bytesToBigInt(spake2DeriveW(pin, sessionSalt, opts));
  }

  // 8 字节小端长度前缀编码（RFC 9382 Section 4）
  function encodeLenPrefixed(bytes) {
    var lenBuf = new Uint8Array(8);
    var len = bytes.length;
    for (var i = 0; i < 8; i++) {
      lenBuf[i] = len & 0xff;
      len = Math.floor(len / 256);
    }
    return concatBytes([lenBuf, bytes]);
  }

  var SPAKE2_LAN_ID_A = 'akv-lan-client';
  var SPAKE2_LAN_ID_B = 'akv-lan-desktop';

  function toBytesOptional(input) {
    if (input === undefined || input === null) {
      return new Uint8Array(0);
    }
    return input instanceof Uint8Array ? input : utf8Encode(String(input));
  }

  // RFC 9382 SPAKE2-P256-SHA256-HKDF-HMAC 核心转录与密钥派生
  function evalSpake2Schedule(idAInput, idBInput, pABytes, pBBytes, kBytes, wBytes, aadInput) {
    var idABytes = toBytesOptional(idAInput);
    var idBBytes = toBytesOptional(idBInput);
    var aadBytes = toBytesOptional(aadInput);

    var tt = concatBytes([
      encodeLenPrefixed(idABytes),
      encodeLenPrefixed(idBBytes),
      encodeLenPrefixed(pABytes),
      encodeLenPrefixed(pBBytes),
      encodeLenPrefixed(kBytes),
      encodeLenPrefixed(wBytes)
    ]);

    var hashTT = sha256Bytes(tt);
    var ke = hashTT.subarray(0, 16);
    var ka = hashTT.subarray(16, 32);

    var info = concatBytes([utf8Encode('ConfirmationKeys'), aadBytes]);
    var kc = hkdfSha256(ka, new Uint8Array(0), info, 32);
    var kcA = kc.subarray(0, 16);
    var kcB = kc.subarray(16, 32);

    var cA = hmacSha256(kcA, tt);
    var cB = hmacSha256(kcB, tt);

    return {
      tt: tt,
      hashTT: hashTT,
      ke: ke,
      ka: ka,
      kcA: kcA,
      kcB: kcB,
      cA: cA,
      cB: cB
    };
  }

  // 规范化 SPAKE2 MHF 绑定标签（用于绑定到转录 AAD，防止配对降级）
  function formatSpake2MhfTag(opts) {
    if (opts && typeof opts === 'object' && typeof opts.mhfTag === 'string' && opts.mhfTag.trim()) {
      return opts.mhfTag.trim();
    }
    var cfg = resolveSpake2MhfOpts(opts);
    if (cfg.mhf === 'pbkdf2-sha256') {
      return 'pbkdf2-sha256:' + String(cfg.iterations);
    }
    return 'scrypt:' + String(cfg.N) + ':' + String(cfg.r) + ':' + String(cfg.p);
  }

  // 构造 LAN Drop v2 的 SPAKE2 密钥派生（基于 RFC 9382 Ke 经 HKDF-SHA256 派生 authKey / wrapKey，并将 MHF 参数绑定至 AAD）
  function deriveSpake2Keys(sessionSalt, pABytes, pBBytes, zBytes, wBytes, mhfInfo) {
    var saltStr = String(sessionSalt);
    var saltBytes = utf8Encode(saltStr);
    var aadBytes = mhfInfo ? utf8Encode(saltStr + '|mhf=' + String(mhfInfo)) : saltBytes;
    var sched = evalSpake2Schedule(
      SPAKE2_LAN_ID_A,
      SPAKE2_LAN_ID_B,
      pABytes,
      pBBytes,
      zBytes,
      wBytes,
      aadBytes
    );

    var authKey = hkdfSha256(sched.ke, saltBytes, utf8Encode('akv-lan-drop-v2-auth'), 32);
    var wrapKey = hkdfSha256(sched.ke, saltBytes, utf8Encode('akv-lan-drop-v2-wrap'), 32);

    return {
      cAHex: bytesToHex(sched.cA),
      cBHex: bytesToHex(sched.cB),
      authKeyHex: bytesToHex(authKey),
      wrapKeyHex: bytesToHex(wrapKey)
    };
  }

  // 确定性 RFC 9382 SPAKE2-P256-SHA256-HKDF-HMAC 评估函数（用于官方测试向量逐字节验证）
  function spake2Rfc9382Eval(params) {
    if (!params || typeof params !== 'object') {
      throw new Error('RFC 9382 评估参数无效');
    }
    var w = bytesToBigInt(hexToBytes(params.wHex));
    var x = bytesToBigInt(hexToBytes(params.xHex));
    var y = bytesToBigInt(hexToBytes(params.yHex));

    var pA = pointAdd(scalarMul(x, P256_G), scalarMul(w, SPAKE2_M));
    var pB = pointAdd(scalarMul(y, P256_G), scalarMul(w, SPAKE2_N));
    if (!pA || !pB) {
      throw new Error('SPAKE2 盲化公钥点计算失败');
    }
    var kFromA = scalarMul(x, pointSub(pB, scalarMul(w, SPAKE2_N)));
    var kFromB = scalarMul(y, pointSub(pA, scalarMul(w, SPAKE2_M)));
    if (!kFromA || !kFromB || kFromA.x !== kFromB.x || kFromA.y !== kFromB.y) {
      throw new Error('SPAKE2 共享点 K 一致性校验失败');
    }

    var pABytes = encodePoint(pA);
    var pBBytes = encodePoint(pB);
    var kBytes = encodePoint(kFromA);
    var wBytes = bigIntToBytes32(w);
    var sched = evalSpake2Schedule(
      params.idA !== undefined ? params.idA : '',
      params.idB !== undefined ? params.idB : '',
      pABytes,
      pBBytes,
      kBytes,
      wBytes,
      params.aad !== undefined ? params.aad : ''
    );

    return {
      pAHex: bytesToHex(pABytes),
      pBHex: bytesToHex(pBBytes),
      KHex: bytesToHex(kBytes),
      TTHex: bytesToHex(sched.tt),
      hashTTHex: bytesToHex(sched.hashTT),
      KeHex: bytesToHex(sched.ke),
      KaHex: bytesToHex(sched.ka),
      KcAHex: bytesToHex(sched.kcA),
      KcBHex: bytesToHex(sched.kcB),
      cAHex: bytesToHex(sched.cA),
      cBHex: bytesToHex(sched.cB)
    };
  }

  // 客户端发起 SPAKE2：生成随机标量 x 与盲化公钥 pA = x*G + w*M
  function spake2ClientInit(pin, sessionSalt, opts) {
    var mhfTag = formatSpake2MhfTag(opts);
    var w = deriveSpake2W(pin, sessionSalt, opts);
    var x = randomScalarP256();
    var pA = pointAdd(scalarMul(x, P256_G), scalarMul(w, SPAKE2_M));
    if (!pA) {
      throw new Error('SPAKE2 客户端盲化点生成异常');
    }
    return {
      xHex: bigIntToHex32(x),
      wHex: bigIntToHex32(w),
      pAHex: bytesToHex(encodePoint(pA)),
      mhfTag: mhfTag
    };
  }

  // 客户端异步发起 SPAKE2（使用异步 scrypt，避免阻塞前端 UI）
  async function spake2ClientInitAsync(pin, sessionSalt, opts) {
    var mhfTag = formatSpake2MhfTag(opts);
    var wBytes = await spake2DeriveWAsync(pin, sessionSalt, opts);
    var w = bytesToBigInt(wBytes);
    var x = randomScalarP256();
    var pA = pointAdd(scalarMul(x, P256_G), scalarMul(w, SPAKE2_M));
    if (!pA) {
      throw new Error('SPAKE2 客户端盲化点生成异常');
    }
    return {
      xHex: bigIntToHex32(x),
      wHex: bigIntToHex32(w),
      pAHex: bytesToHex(encodePoint(pA)),
      mhfTag: mhfTag
    };
  }

  // 服务端响应 SPAKE2：校验 pA，计算 pB = y*G + w*N、共享点 Z = y*(pA - w*M) 与派生密钥
  function spake2ServerReply(pin, sessionSalt, pAHex, opts) {
    var pA = decodePoint(pAHex);
    var mhfTag = formatSpake2MhfTag(opts);
    var w;
    if (opts && opts.wBytes instanceof Uint8Array && opts.wBytes.length === 32) {
      w = reduceWBytesToScalar(opts.wBytes);
    } else if (opts && typeof opts.wHex === 'string' && opts.wHex.length === 64) {
      w = reduceWBytesToScalar(hexToBytes(opts.wHex));
    } else {
      w = deriveSpake2W(pin, sessionSalt, opts);
    }
    var y = randomScalarP256();
    var pB = pointAdd(scalarMul(y, P256_G), scalarMul(w, SPAKE2_N));
    var unblindedA = pointSub(pA, scalarMul(w, SPAKE2_M));
    var z = scalarMul(y, unblindedA);
    if (!pB || !z) {
      throw new Error('SPAKE2 服务端共享密钥计算失败');
    }

    var pABytes = encodePoint(pA);
    var pBBytes = encodePoint(pB);
    var zBytes = encodePoint(z);
    var wBytes = bigIntToBytes32(w);
    var keys = deriveSpake2Keys(sessionSalt, pABytes, pBBytes, zBytes, wBytes, mhfTag);

    return {
      pBHex: bytesToHex(pBBytes),
      cBHex: keys.cBHex,
      expectedCAHex: keys.cAHex,
      authKeyHex: keys.authKeyHex,
      wrapKeyHex: keys.wrapKeyHex
    };
  }

  // 常量时间校验服务端确认标签 cB（用于 cA 先行确认流程：收到服务端 pair/finish 响应后核验 cB）
  function spake2VerifyServerConfirm(expectedCBHex, providedCBHex) {
    var providedCB;
    try {
      providedCB = hexToBytes(String(providedCBHex || ''));
    } catch (_) {
      throw new Error('SPAKE2 服务端确认标签格式无效');
    }
    var expectedCB = hexToBytes(String(expectedCBHex || ''));
    if (providedCB.length !== 32 || expectedCB.length !== 32 || !constantTimeEqual(providedCB, expectedCB)) {
      throw new Error('SPAKE2 服务端密钥确认失败：PIN 码错误或握手已被篡改');
    }
    return true;
  }

  // 客户端完成 SPAKE2：校验 pB，计算 Z = x*(pB - w*N)；若提供 cBHex 则立即校验，否则返回 expectedCBHex 供 pair/finish 阶段双向核验
  function spake2ClientFinish(state, sessionSalt, pBHex, cBHex, opts) {
    if (!state || typeof state.xHex !== 'string' || typeof state.wHex !== 'string' || typeof state.pAHex !== 'string') {
      throw new Error('SPAKE2 客户端状态无效');
    }
    var mhfTag = (opts && typeof opts.mhfTag === 'string' && opts.mhfTag.trim())
      ? opts.mhfTag.trim()
      : (typeof state.mhfTag === 'string' && state.mhfTag.trim()
        ? state.mhfTag.trim()
        : (opts ? formatSpake2MhfTag(opts) : 'scrypt:' + String(SCRYPT_DEFAULT_N) + ':' + String(SCRYPT_DEFAULT_R) + ':' + String(SCRYPT_DEFAULT_P)));
    var pA = decodePoint(state.pAHex);
    var pB = decodePoint(pBHex);
    var x = bytesToBigInt(hexToBytes(state.xHex));
    var w = bytesToBigInt(hexToBytes(state.wHex));

    var unblindedB = pointSub(pB, scalarMul(w, SPAKE2_N));
    var z = scalarMul(x, unblindedB);
    if (!z) {
      throw new Error('SPAKE2 客户端共享密钥计算失败');
    }

    var pABytes = encodePoint(pA);
    var pBBytes = encodePoint(pB);
    var zBytes = encodePoint(z);
    var wBytes = bigIntToBytes32(w);
    var keys = deriveSpake2Keys(sessionSalt, pABytes, pBBytes, zBytes, wBytes, mhfTag);

    var deferConfirm = Boolean(opts && opts.deferServerConfirm === true);
    if (!deferConfirm) {
      spake2VerifyServerConfirm(keys.cBHex, cBHex);
    }

    return {
      cAHex: keys.cAHex,
      expectedCBHex: keys.cBHex,
      authKeyHex: keys.authKeyHex,
      wrapKeyHex: keys.wrapKeyHex
    };
  }

  // ==================== 逐请求防重放 HMAC 签名 ====================

  // 计算请求签名：HMAC-SHA256(authKey, METHOD\nPATH_WITH_QUERY\nTS\nNONCE\nSHA256(BODY))
  function signLanRequest(authKeyHex, method, pathWithQuery, timestampMs, nonceHex, bodyStr) {
    var authKey = normalizeRawKey(authKeyHex);
    var bodyHash = sha256Hex(bodyStr || '');
    var canonical =
      String(method || 'GET').toUpperCase() + '\n' +
      String(pathWithQuery || '/') + '\n' +
      String(timestampMs) + '\n' +
      String(nonceHex) + '\n' +
      bodyHash;
    return bytesToHex(hmacSha256(authKey, utf8Encode(canonical)));
  }

  var api = {
    // 兼容既有导出
    sha256Hex: sha256Hex,
    derivePinAuth: derivePinAuth,
    encryptPayload: encryptPayload,
    decryptPayload: decryptPayload,
    // 基础原语与编解码导出
    sha256: sha256Bytes,
    sha256Async: sha256Async,
    hmacSha256: hmacSha256,
    hkdfSha256: hkdfSha256,
    pbkdf2Sha256: pbkdf2Sha256,
    scrypt: scrypt,
    scryptAsync: scryptAsync,
    SCRYPT_DEFAULT_PARAMS: {
      N: SCRYPT_DEFAULT_N,
      r: SCRYPT_DEFAULT_R,
      p: SCRYPT_DEFAULT_P
    },
    aesGcmEncrypt: aes256GcmEncrypt,
    aesGcmDecrypt: aes256GcmDecrypt,
    aesGcmEncryptAsync: aes256GcmEncryptAsync,
    aesGcmDecryptAsync: aes256GcmDecryptAsync,
    deriveKey: deriveSessionKey,
    encryptMessage: encryptPayload,
    decryptMessage: decryptPayload,
    bytesToHex: bytesToHex,
    hexToBytes: hexToBytes,
    bytesToBase64: bytesToBase64,
    base64ToBytes: base64ToBytes,
    randomBytes: randomBytes,
    constantTimeEqual: constantTimeEqual,
    // v2 高熵密钥加密与 SPAKE2 PAKE 协议
    encryptWithRawKey: encryptWithRawKey,
    decryptWithRawKey: decryptWithRawKey,
    encryptWithRawKeyAsync: encryptWithRawKeyAsync,
    decryptWithRawKeyAsync: decryptWithRawKeyAsync,
    spake2DeriveW: spake2DeriveW,
    spake2DeriveWAsync: spake2DeriveWAsync,
    spake2ClientInit: spake2ClientInit,
    spake2ClientInitAsync: spake2ClientInitAsync,
    spake2ServerReply: spake2ServerReply,
    spake2ClientFinish: spake2ClientFinish,
    spake2VerifyServerConfirm: spake2VerifyServerConfirm,
    spake2Rfc9382Eval: spake2Rfc9382Eval,
    signLanRequest: signLanRequest,
    // 原生加速能力探测与纯 JS 对照原语（便于跨路径逐字节互通测试）
    hasWebCryptoSubtle: hasWebCryptoSubtle,
    hasNodeCrypto: function () { return !!NODE_CRYPTO; },
    _pure: {
      sha256: sha256BytesPure,
      aesGcmEncrypt: aes256GcmEncryptPure,
      aesGcmDecrypt: aes256GcmDecryptPure
    },
    // P-256 曲线校验辅助（便于测试验证）
    _p256: {
      P: P256_P,
      B: P256_B,
      N: P256_N,
      G: P256_G,
      M: SPAKE2_M,
      N_POINT: SPAKE2_N,
      isPointOnCurve: isPointOnCurve,
      encodePoint: encodePoint,
      decodePoint: decodePoint
    }
  };

  if (typeof globalThis !== 'undefined') {
    globalThis.LanCrypto = api;
  } else if (root) {
    root.LanCrypto = api;
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof window !== 'undefined' ? window : this);
