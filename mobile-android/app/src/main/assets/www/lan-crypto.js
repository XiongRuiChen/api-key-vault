/* 局域网端到端加密模块：纯 JS 实现 SHA-256、PBKDF2-HMAC-SHA256 与 AES-256-GCM
 * 兼容浏览器经典脚本（挂载 globalThis.LanCrypto）与 Node.js（module.exports），
 * 在非 HTTPS 的局域网 HTTP 环境下也能提供与 WebCrypto / Node crypto 完全一致的加密能力。
 */
(function (root) {
  'use strict';

  var PBKDF2_ITERATIONS = 20000;
  var KEY_LENGTH = 32;
  var SALT_LENGTH = 16;
  var IV_LENGTH = 12;
  var TAG_LENGTH = 16;
  var PROTOCOL_VERSION = 1;
  var AAD_STRING = 'akv-lan-drop-v1';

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

  // 生成加密安全的随机字节（优先使用 WebCrypto / Node crypto，带兜底）
  function randomBytes(length) {
    var buf = new Uint8Array(length);
    if (typeof globalThis !== 'undefined' && globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
      globalThis.crypto.getRandomValues(buf);
      return buf;
    }
    if (typeof require === 'function') {
      try {
        var nodeCrypto = require('crypto');
        var nodeBuf = nodeCrypto.randomBytes(length);
        for (var i = 0; i < length; i++) buf[i] = nodeBuf[i];
        return buf;
      } catch (_) {
        // 忽略并在下方使用兜底方案
      }
    }
    // 极端环境兜底：混合时间戳与 Math.random 后经 SHA-256 扩散
    var seed = utf8Encode(String(Date.now()) + ':' + String(Math.random()) + ':' + String(Math.random()));
    var digest = sha256Bytes(seed);
    for (var j = 0; j < length; j++) {
      buf[j] = digest[j % digest.length] ^ ((Math.random() * 256) | 0);
    }
    return buf;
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

  // 对单个 64 字节分块执行 SHA-256 压缩
  function sha256Compress(state, block, offset) {
    var w = SHA256_W;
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

  // 计算字节数组的 SHA-256 摘要
  function sha256Bytes(data) {
    return sha256FromState(SHA256_INIT, 0, data);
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

    for (var offset = 0; offset < input.length; offset += 16) {
      aes256EncryptBlock(roundKeys, counter, keystream);
      var chunkLen = Math.min(16, input.length - offset);
      for (var i = 0; i < chunkLen; i++) {
        out[offset + i] = input[offset + i] ^ keystream[i];
      }
      inc32(counter);
    }
    return out;
  }

  // AES-256-GCM 加密，返回 { ciphertext, tag }
  function aes256GcmEncrypt(key, iv, plaintext, aad) {
    if (iv.length !== IV_LENGTH) {
      throw new Error('AES-256-GCM IV 长度必须为 12 字节');
    }
    var roundKeys = aes256ExpandKey(key);
    var zeroBlock = new Uint8Array(16);
    var h = new Uint8Array(16);
    aes256EncryptBlock(roundKeys, zeroBlock, h);

    // J0 = IV || 0x00000001
    var j0 = new Uint8Array(16);
    j0.set(iv, 0);
    j0[15] = 1;

    // 加密从 inc32(J0) 开始
    var icb = new Uint8Array(j0);
    inc32(icb);
    var ciphertext = gctrCrypt(roundKeys, icb, plaintext);

    // Tag = GHASH(H, AAD, C) XOR AES_K(J0)
    var s = computeGhash(h, aad, ciphertext);
    var eJ0 = new Uint8Array(16);
    aes256EncryptBlock(roundKeys, j0, eJ0);

    var tag = new Uint8Array(TAG_LENGTH);
    for (var i = 0; i < TAG_LENGTH; i++) {
      tag[i] = s[i] ^ eJ0[i];
    }

    return { ciphertext: ciphertext, tag: tag };
  }

  // AES-256-GCM 解密并校验认证标签
  function aes256GcmDecrypt(key, iv, ciphertext, tag, aad) {
    if (iv.length !== IV_LENGTH) {
      throw new Error('密文格式无效：IV 长度不正确');
    }
    if (tag.length !== TAG_LENGTH) {
      throw new Error('密文格式无效：认证标签长度不正确');
    }
    var roundKeys = aes256ExpandKey(key);
    var zeroBlock = new Uint8Array(16);
    var h = new Uint8Array(16);
    aes256EncryptBlock(roundKeys, zeroBlock, h);

    var j0 = new Uint8Array(16);
    j0.set(iv, 0);
    j0[15] = 1;

    var s = computeGhash(h, aad, ciphertext);
    var eJ0 = new Uint8Array(16);
    aes256EncryptBlock(roundKeys, j0, eJ0);

    var expectedTag = new Uint8Array(TAG_LENGTH);
    for (var i = 0; i < TAG_LENGTH; i++) {
      expectedTag[i] = s[i] ^ eJ0[i];
    }

    if (!constantTimeEqual(expectedTag, tag)) {
      throw new Error('解密失败：PIN 码错误或密文已被篡改');
    }

    var icb = new Uint8Array(j0);
    inc32(icb);
    return gctrCrypt(roundKeys, icb, ciphertext);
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

    var encrypted = aes256GcmEncrypt(key, iv, plaintext, aad);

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
    var plaintext = aes256GcmDecrypt(key, iv, ct, tag, aad);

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
  }

  var api = {
    sha256Hex: sha256Hex,
    derivePinAuth: derivePinAuth,
    encryptPayload: encryptPayload,
    decryptPayload: decryptPayload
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
