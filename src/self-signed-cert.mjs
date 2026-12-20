import crypto from 'node:crypto';

// X.509 v3 相关 OID 定义
const OID_ECDSA_WITH_SHA256 = '1.2.840.10045.4.3.2';
const OID_COMMON_NAME = '2.5.4.3';
const OID_KEY_USAGE = '2.5.29.15';
const OID_SUBJECT_ALT_NAME = '2.5.29.17';
const OID_BASIC_CONSTRAINTS = '2.5.29.19';
const OID_EXT_KEY_USAGE = '2.5.29.37';
const OID_SERVER_AUTH = '1.3.6.1.5.5.7.3.1';

const DEFAULT_COMMON_NAME = 'API Key Vault LAN Drop';
const CLOCK_SKEW_PAST_MS = 5 * 60 * 1000; // 提前 5 分钟生效，兼容轻度时钟偏差
const DEFAULT_VALIDITY_DAYS = 7;

/**
 * ASN.1 DER 长度编码
 */
function derLength(len) {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const bytes = [];
  let remaining = len;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

/**
 * 通用 ASN.1 DER Tag-Length-Value 封装
 */
function derTlv(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(content);
  return Buffer.concat([Buffer.from([tag]), derLength(buf.length), buf]);
}

function derSequence(items) {
  return derTlv(0x30, Buffer.concat(items));
}

function derSet(items) {
  return derTlv(0x31, Buffer.concat(items));
}

function derBoolean(value) {
  return derTlv(0x01, Buffer.from([value ? 0xff : 0x00]));
}

/**
 * DER 非负 INTEGER 编码（满足最小长度与符号位前导 0 规范）
 */
function derInteger(value) {
  let bytes;
  if (typeof value === 'number') {
    if (!Number.isInteger(value) || value < 0) {
      throw new Error('DER INTEGER 仅支持非负整数');
    }
    if (value === 0) {
      bytes = Buffer.from([0x00]);
    } else {
      const arr = [];
      let v = value;
      while (v > 0) {
        arr.unshift(v & 0xff);
        v = Math.floor(v / 256);
      }
      bytes = Buffer.from(arr);
    }
  } else {
    bytes = Buffer.from(value);
    if (bytes.length === 0) {
      bytes = Buffer.from([0x00]);
    }
  }

  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0x00) {
    start++;
  }
  bytes = bytes.subarray(start);

  if (bytes[0] & 0x80) {
    bytes = Buffer.concat([Buffer.from([0x00]), bytes]);
  }
  return derTlv(0x02, bytes);
}

/**
 * DER BIT STRING 编码
 */
function derBitString(content, unusedBits = 0) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(content);
  return derTlv(0x03, Buffer.concat([Buffer.from([unusedBits & 0xff]), buf]));
}

function derOctetString(content) {
  return derTlv(0x04, content);
}

/**
 * DER OBJECT IDENTIFIER 编码
 */
function derOid(oidStr) {
  const parts = String(oidStr).split('.').map((n) => Number(n));
  if (parts.length < 2 || parts.some((n) => !Number.isInteger(n) || n < 0)) {
    throw new Error(`非法 OID: ${oidStr}`);
  }
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    if (val < 128) {
      out.push(val);
    } else {
      const encoded = [];
      encoded.unshift(val & 0x7f);
      val = Math.floor(val / 128);
      while (val > 0) {
        encoded.unshift((val & 0x7f) | 0x80);
        val = Math.floor(val / 128);
      }
      out.push(...encoded);
    }
  }
  return derTlv(0x06, Buffer.from(out));
}

function derUtf8String(str) {
  return derTlv(0x0c, Buffer.from(String(str), 'utf8'));
}

/**
 * DER 时间编码（RFC 5280：1950-2049 用 UTCTime，2050 及以后用 GeneralizedTime）
 */
function derTime(date) {
  const d = date instanceof Date ? date : new Date(date);
  const year = d.getUTCFullYear();
  const pad2 = (n) => String(n).padStart(2, '0');
  const mm = pad2(d.getUTCMonth() + 1);
  const dd = pad2(d.getUTCDate());
  const hh = pad2(d.getUTCHours());
  const mi = pad2(d.getUTCMinutes());
  const ss = pad2(d.getUTCSeconds());

  if (year >= 1950 && year <= 2049) {
    const yy = pad2(year % 100);
    return derTlv(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
  }
  return derTlv(0x18, Buffer.from(`${String(year).padStart(4, '0')}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function derContextExplicit(tagNumber, innerDer) {
  return derTlv(0xa0 | (tagNumber & 0x1f), innerDer);
}

function derContextImplicit(tagNumber, content) {
  return derTlv(0x80 | (tagNumber & 0x1f), content);
}

/**
 * 解析 IPv4 字符串为 4 字节网络序 Buffer，非合法 IPv4 返回 null
 */
function parseIpv4Bytes(ipStr) {
  const trimmed = String(ipStr || '').trim();
  const parts = trimmed.split('.');
  if (parts.length !== 4) return null;
  const out = Buffer.alloc(4);
  for (let i = 0; i < 4; i++) {
    if (!/^\d{1,3}$/.test(parts[i])) return null;
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

/**
 * 解析 IPv6 字符串为 16 字节网络序 Buffer，非合法 IPv6 返回 null
 */
function parseIpv6Bytes(ipStr) {
  const raw = String(ipStr || '').trim().split('%')[0];
  if (!raw || !raw.includes(':')) return null;

  const doubleColonParts = raw.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseGroups = (seg) => {
    if (!seg) return [];
    const tokens = seg.split(':');
    const groups = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (i === tokens.length - 1 && tok.includes('.')) {
        const v4 = parseIpv4Bytes(tok);
        if (!v4) return null;
        groups.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        groups.push(parseInt(tok, 16));
      }
    }
    return groups;
  };

  let words;
  if (doubleColonParts.length === 2) {
    const left = parseGroups(doubleColonParts[0]);
    const right = parseGroups(doubleColonParts[1]);
    if (!left || !right || left.length + right.length >= 8) return null;
    const zeros = new Array(8 - left.length - right.length).fill(0);
    words = [...left, ...zeros, ...right];
  } else {
    words = parseGroups(raw);
    if (!words || words.length !== 8) return null;
  }

  const out = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    out.writeUInt16BE(words[i], i * 2);
  }
  return out;
}

/**
 * 将 DER 字节编码为标准 PEM 证书文本
 */
function derToPem(label, derBuf) {
  const b64 = derBuf.toString('base64');
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

/**
 * 计算证书 DER 的大写冒号分隔 SHA-256 指纹
 */
export function computeCertFingerprintSha256(certDer) {
  const hex = crypto.createHash('sha256').update(certDer).digest('hex').toUpperCase();
  return hex.match(/.{2}/g).join(':');
}

/**
 * 构造 X.509 v3 Extension 结构（DER 规范要求 critical 为 false 时省略该字段）
 */
function buildExtension(oidStr, critical, extnValueDer) {
  const fields = [derOid(oidStr)];
  if (critical) {
    fields.push(derBoolean(true));
  }
  fields.push(derOctetString(extnValueDer));
  return derSequence(fields);
}

/**
 * 零依赖生成临时 ECDSA P-256 自签名 X.509 v3 服务器证书
 * @param {string} [bindIp] 当前局域网绑定 IP（如 192.168.1.10）
 * @param {{ commonName?: string, validityDays?: number }} [opts]
 * @returns {{ keyPem: string, certPem: string, certDer: Buffer, fingerprintSha256: string }}
 */
export function generateSelfSignedCert(bindIp, opts = {}) {
  const commonName = String(opts.commonName || DEFAULT_COMMON_NAME);
  const validityDays = Number(opts.validityDays) > 0 ? Number(opts.validityDays) : DEFAULT_VALIDITY_DAYS;

  // 1. 生成临时 ECDSA P-256 密钥对
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });

  // 2. 构造正随机序列号（16 字节，确保首位非负且非零）
  const serialBytes = crypto.randomBytes(16);
  serialBytes[0] = (serialBytes[0] & 0x7f) || 0x01;

  // 3. 签名算法标识：ecdsa-with-SHA256（RFC 5758 规定省略 parameters）
  const sigAlgDer = derSequence([derOid(OID_ECDSA_WITH_SHA256)]);

  // 4. Subject / Issuer：CN=API Key Vault LAN Drop
  const nameDer = derSequence([
    derSet([
      derSequence([derOid(OID_COMMON_NAME), derUtf8String(commonName)]),
    ]),
  ]);

  // 5. 有效期：now - 5 min 至 now + 7 days
  const nowMs = Date.now();
  const notBefore = new Date(nowMs - CLOCK_SKEW_PAST_MS);
  const notAfter = new Date(nowMs + validityDays * 24 * 60 * 60 * 1000);
  const validityDer = derSequence([derTime(notBefore), derTime(notAfter)]);

  // 6. 构造 SubjectAltName：IP:<bindIp>（若有）、IP:127.0.0.1、DNS:localhost
  const sanEntries = [];
  const seenSanKeys = new Set();

  const addIpSan = (ipCandidate) => {
    const clean = String(ipCandidate || '').trim();
    if (!clean) return;
    const ipBytes = parseIpv4Bytes(clean) || parseIpv6Bytes(clean);
    if (!ipBytes) return;
    const key = `ip:${ipBytes.toString('hex')}`;
    if (seenSanKeys.has(key)) return;
    seenSanKeys.add(key);
    // GeneralName.iPAddress = [7] IMPLICIT OCTET STRING
    sanEntries.push(derContextImplicit(7, ipBytes));
  };

  const addDnsSan = (dnsCandidate) => {
    const clean = String(dnsCandidate || '').trim().toLowerCase();
    if (!clean) return;
    const key = `dns:${clean}`;
    if (seenSanKeys.has(key)) return;
    seenSanKeys.add(key);
    // GeneralName.dNSName = [2] IMPLICIT IA5String
    sanEntries.push(derContextImplicit(2, Buffer.from(clean, 'ascii')));
  };

  if (bindIp) {
    const trimmedBind = String(bindIp).trim();
    if (parseIpv4Bytes(trimmedBind) || parseIpv6Bytes(trimmedBind)) {
      addIpSan(trimmedBind);
    } else if (/^[a-zA-Z0-9.-]+$/.test(trimmedBind)) {
      addDnsSan(trimmedBind);
    }
  }
  addIpSan('127.0.0.1');
  addDnsSan('localhost');

  // 7. 构造 X.509 v3 扩展集合
  const extensions = [
    // BasicConstraints: CA:FALSE（critical）
    buildExtension(OID_BASIC_CONSTRAINTS, true, derSequence([])),
    // KeyUsage: digitalSignature（bit 0 = 1 -> 0x80，7 个未用位，critical）
    buildExtension(OID_KEY_USAGE, true, derBitString(Buffer.from([0x80]), 7)),
    // ExtendedKeyUsage: serverAuth
    buildExtension(OID_EXT_KEY_USAGE, false, derSequence([derOid(OID_SERVER_AUTH)])),
    // SubjectAltName
    buildExtension(OID_SUBJECT_ALT_NAME, false, derSequence(sanEntries)),
  ];

  // 8. 组装 TBSCertificate
  const tbsCertificate = derSequence([
    derContextExplicit(0, derInteger(2)), // version = v3 (2)
    derInteger(serialBytes),
    sigAlgDer,
    nameDer, // issuer
    validityDer,
    nameDer, // subject
    spkiDer,
    derContextExplicit(3, derSequence(extensions)),
  ]);

  // 9. 使用 ECDSA P-256 + SHA-256 对 TBSCertificate 签名
  const signatureDer = crypto.sign('sha256', tbsCertificate, privateKey);

  // 10. 组装完整 Certificate DER 与 PEM
  const certDer = derSequence([
    tbsCertificate,
    sigAlgDer,
    derBitString(signatureDer, 0),
  ]);
  const certPem = derToPem('CERTIFICATE', certDer);
  const fingerprintSha256 = computeCertFingerprintSha256(certDer);

  return {
    keyPem,
    certPem,
    certDer,
    fingerprintSha256,
  };
}
