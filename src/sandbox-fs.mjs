import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const APP_ROOT_REAL = fs.realpathSync(path.resolve(__dirname, '..'));
const IS_WIN = process.platform === 'win32';

const MAX_READ_BYTES = 256 * 1024;
const MAX_WRITE_BYTES = 1024 * 1024;
const MAX_LIST_ENTRIES = 160;
const BACKUP_DIR_NAME = '.akv-backups';
const IGNORED_DIRS = new Set(['node_modules', '.git', '.hg', '.svn', 'dist', '.next', BACKUP_DIR_NAME]);

const SENSITIVE_FILE_ERROR = '安全限制：默认禁止模型访问敏感凭据或密钥文件（如 .env、私钥、证书）';
const RESERVED_BACKUP_ERROR = '安全限制：禁止直接访问内部备份目录 .akv-backups';
const BACKUP_ID_RE = /^[a-zA-Z0-9._-]+\.bak$/;

const SENSITIVE_EXACT_NAMES = new Set([
  '.env',
  '.git-credentials',
  'id_rsa',
  'id_ed25519',
  'vault.enc.json',
  'credentials.json',
  'application-prod.yml',
  'application-prod.yaml',
  'application-prod.properties',
  'database.yml',
  'database.yaml',
  'database-local.yml',
  'database-local.yaml',
  'kubeconfig',
  'docker-config.json',
  'auth.json',
  '.npmrc',
  '.netrc',
  '.pypirc',
  'tokens.txt',
]);
const SENSITIVE_EXTENSIONS_RE = /\.(pem|key|p12|pfx|jks|keystore|kdbx|crt|p8|mobileprovision|ppk|ovpn)$/i;
const SENSITIVE_CREDENTIALS_JSON_RE = /credentials.*\.json$/i;
const SENSITIVE_SECRET_DATA_RE = /secret.*\.(json|ya?ml)$/i;
const SENSITIVE_DATABASE_CFG_RE = /^database(?:[-_].*)?\.(ya?ml|properties|json)$/i;
const SENSITIVE_REL_PATH_RES = [
  /(?:^|\/)\.kube\/config$/i,
  /(?:^|\/)\.docker\/config\.json$/i,
  /(?:^|\/)\.aws\/credentials$/i,
  /(?:^|\/)\.ssh\/config$/i,
];

const O_NOFOLLOW = fs.constants.O_NOFOLLOW || 0;

/**
 * 判断单个路径分量是否命中敏感凭据/密钥文件黑名单（大小写不敏感）
 * @param {string} segment
 * @returns {boolean}
 */
function isSensitiveSegment(segment) {
  const lower = String(segment || '').trim().toLowerCase();
  if (!lower) return false;
  if (SENSITIVE_EXACT_NAMES.has(lower)) return true;
  if (lower.startsWith('.env.')) return true;
  if (lower.startsWith('id_rsa.')) return true;
  if (lower.startsWith('id_ed25519.')) return true;
  if (lower.startsWith('id_ecdsa')) return true;
  if (lower.startsWith('kubeconfig.')) return true;
  if (SENSITIVE_EXTENSIONS_RE.test(lower)) return true;
  if (SENSITIVE_CREDENTIALS_JSON_RE.test(lower)) return true;
  if (SENSITIVE_SECRET_DATA_RE.test(lower)) return true;
  if (SENSITIVE_DATABASE_CFG_RE.test(lower)) return true;
  return false;
}

/**
 * 若路径指向或经过内部保留备份目录 .akv-backups 则直接拒绝
 * @param {string} relNormalized
 */
function assertNotReservedBackupPath(relNormalized) {
  const normalized = String(relNormalized || '').replace(/\\/g, '/');
  if (!normalized) return;
  const segments = normalized.split('/').filter(Boolean);
  for (const seg of segments) {
    if (seg.toLowerCase() === BACKUP_DIR_NAME) {
      throw new Error(RESERVED_BACKUP_ERROR);
    }
  }
}

/**
 * 判断规范化相对路径（含任意父目录分量、文件名及多段组合路径）是否命中敏感文件黑名单
 * @param {string} relNormalized
 * @returns {boolean}
 */
function isSensitiveFilePath(relNormalized) {
  const normalized = String(relNormalized || '').replace(/\\/g, '/');
  if (!normalized) return false;
  if (SENSITIVE_REL_PATH_RES.some((re) => re.test(normalized))) {
    return true;
  }
  const segments = normalized.split('/').filter(Boolean);
  for (const seg of segments) {
    if (isSensitiveSegment(seg)) return true;
  }
  return false;
}

/**
 * 若路径命中敏感文件黑名单则直接拒绝
 * @param {string} relNormalized
 */
function assertNotSensitivePath(relNormalized) {
  if (isSensitiveFilePath(relNormalized)) {
    throw new Error(SENSITIVE_FILE_ERROR);
  }
}

/**
 * 安全调用 lstatSync：不存在返回 null，不跟随符号链接（避免 existsSync 漏检悬空链接）
 * @param {string} targetPath
 * @param {{ bigint?: boolean }} [opts]
 */
function tryLstatSync(targetPath, opts = undefined) {
  try {
    return opts ? fs.lstatSync(targetPath, opts) : fs.lstatSync(targetPath);
  } catch (err) {
    if (err?.code === 'ENOENT') return null;
    throw err;
  }
}

/**
 * 判断 target 是否等于 base 或位于 base 内部（Windows 下兼容大小写不敏感）
 * @param {string} base
 * @param {string} target
 */
function isPathInsideOrSame(base, target) {
  const b = IS_WIN ? base.toLowerCase() : base;
  const t = IS_WIN ? target.toLowerCase() : target;
  const rel = path.relative(b, t);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/**
 * 逐段校验从 rootReal 到 candidate 路径上所有已存在的目录/文件分量均非符号链接（含悬空符号链接与 NTFS junction）
 * @param {string} rootReal
 * @param {string} candidate
 */
function assertNoSymlinkComponents(rootReal, candidate) {
  const rel = path.relative(rootReal, candidate);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error('拒绝访问：路径超出沙箱目录范围');
  }
  if (!rel) return;

  const segments = rel.split(path.sep).filter(Boolean);
  let cursor = rootReal;
  for (const seg of segments) {
    cursor = path.join(cursor, seg);
    const lstat = tryLstatSync(cursor);
    if (!lstat) {
      break;
    }
    if (lstat.isSymbolicLink()) {
      throw new Error('拒绝访问：沙箱内禁止遍历或操作符号链接');
    }
  }
}

/**
 * 校验并解析沙箱根目录（禁止指向盘符根目录、系统目录或本程序自身/加密库目录）
 * @param {string} rawRoot
 * @returns {string}
 */
export function resolveSandboxRoot(rawRoot) {
  const trimmed = String(rawRoot || '').trim();
  if (!trimmed) {
    throw new Error('请先填写沙箱工作目录路径');
  }
  const abs = path.resolve(trimmed);
  if (!fs.existsSync(abs)) {
    throw new Error(`沙箱目录不存在: ${abs}`);
  }
  const stat = fs.statSync(abs);
  if (!stat.isDirectory()) {
    throw new Error(`沙箱路径不是文件夹: ${abs}`);
  }
  const rootReal = fs.realpathSync(abs);

  // 禁止将磁盘根目录设为沙箱
  if (path.parse(rootReal).root === rootReal) {
    throw new Error('安全限制：禁止将磁盘根目录设为沙箱工作目录，请指定独立子文件夹');
  }

  // 禁止包含本程序目录或位于本程序目录内部（保护源码与 data/vault.enc.json）
  if (isPathInsideOrSame(APP_ROOT_REAL, rootReal) || isPathInsideOrSame(rootReal, APP_ROOT_REAL)) {
    throw new Error('安全限制：禁止将 API Key Vault 程序目录或其上级/子目录设为沙箱');
  }

  // 禁止 Windows 系统关键目录
  if (IS_WIN) {
    const blockedEnvDirs = [
      process.env.SystemRoot,
      process.env.ProgramFiles,
      process.env['ProgramFiles(x86)'],
    ].filter(Boolean);
    for (const dir of blockedEnvDirs) {
      try {
        const realBlocked = fs.realpathSync(dir);
        if (isPathInsideOrSame(realBlocked, rootReal) || isPathInsideOrSame(rootReal, realBlocked)) {
          throw new Error('安全限制：禁止将系统关键目录设为沙箱');
        }
      } catch (err) {
        if (err?.message?.startsWith('安全限制')) throw err;
      }
    }
  }

  return rootReal;
}

/**
 * 校验目标路径严格位于沙箱根目录内（防止 ../ 穿越、符号链接逃逸与 Windows ADS 流）
 * @param {string} rootReal
 * @param {string} relPath
 * @param {{ mustExist?: boolean }} [opts]
 * @returns {{ absPath: string, relNormalized: string }}
 */
function resolveSafeTarget(rootReal, relPath, { mustExist = false } = {}) {
  const cleanRel = String(relPath || '').trim().replace(/\\/g, '/').replace(/^\/+/, '');
  if (cleanRel.includes('\0')) {
    throw new Error('拒绝访问：路径包含非法空字节');
  }
  if (IS_WIN && cleanRel.includes(':')) {
    throw new Error('拒绝访问：禁止使用盘符路径或 Windows 备用数据流');
  }

  const candidate = path.resolve(rootReal, cleanRel);
  if (!isPathInsideOrSame(rootReal, candidate)) {
    throw new Error('拒绝访问：路径超出沙箱目录范围');
  }

  assertNoSymlinkComponents(rootReal, candidate);

  const candLstat = tryLstatSync(candidate);
  if (candLstat) {
    if (candLstat.isSymbolicLink()) {
      throw new Error('拒绝访问：沙箱内禁止操作符号链接');
    }
    const realTarget = fs.realpathSync(candidate);
    if (!isPathInsideOrSame(rootReal, realTarget)) {
      throw new Error('拒绝访问：符号链接指向沙箱目录外部');
    }
    return {
      absPath: realTarget,
      relNormalized: path.relative(rootReal, realTarget).replace(/\\/g, '/'),
    };
  }

  if (mustExist) {
    throw new Error(`文件或目录不存在: ${cleanRel || '.'}`);
  }

  // 对待创建路径，校验其最近存在的祖先目录仍在沙箱内
  let cursor = path.dirname(candidate);
  while (!tryLstatSync(cursor)) {
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
  const cursorLstat = tryLstatSync(cursor);
  if (cursorLstat) {
    if (cursorLstat.isSymbolicLink()) {
      throw new Error('拒绝访问：父目录为符号链接');
    }
    const realParent = fs.realpathSync(cursor);
    if (!isPathInsideOrSame(rootReal, realParent)) {
      throw new Error('拒绝访问：父目录指向沙箱外部');
    }
  }

  return {
    absPath: candidate,
    relNormalized: path.relative(rootReal, candidate).replace(/\\/g, '/'),
  };
}

/**
 * 在沙箱内逐段校验并创建目录（绝不在校验前递归 mkdir）
 * @param {string} rootReal
 * @param {string} targetDir
 * @returns {string}
 */
function ensureSafeDirectory(rootReal, targetDir) {
  const rel = path.relative(rootReal, targetDir);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error('拒绝访问：目标目录超出沙箱范围');
  }
  if (!rel) return rootReal;

  const segments = rel.split(path.sep).filter(Boolean);
  let cursor = rootReal;
  for (const seg of segments) {
    cursor = path.join(cursor, seg);
    const lstat = tryLstatSync(cursor);
    if (!lstat) {
      fs.mkdirSync(cursor);
      continue;
    }
    if (lstat.isSymbolicLink()) {
      throw new Error('拒绝访问：沙箱内禁止穿越符号链接目录');
    }
    if (!lstat.isDirectory()) {
      throw new Error('目标父路径不是目录');
    }
  }

  const realDir = fs.realpathSync(cursor);
  if (!isPathInsideOrSame(rootReal, realDir)) {
    throw new Error('拒绝访问：目标目录超出沙箱范围');
  }
  return realDir;
}

/**
 * 基于文件句柄安全读取原始字节（使用 O_NOFOLLOW + BigInt dev/ino 一致性校验，防 TOCTOU）
 * @param {string} rootReal
 * @param {string} absPath
 * @param {number} maxBytes
 * @returns {{ buffer: Buffer, size: number }}
 */
function safeReadBufferByHandle(rootReal, absPath, maxBytes) {
  assertNoSymlinkComponents(rootReal, absPath);
  const preLstat = tryLstatSync(absPath, { bigint: true });
  if (!preLstat) {
    throw new Error('文件不存在');
  }
  if (preLstat.isSymbolicLink()) {
    throw new Error('拒绝访问：禁止读取符号链接');
  }
  if (!preLstat.isFile()) {
    throw new Error('目标不是普通文件');
  }

  let fd;
  try {
    fd = fs.openSync(absPath, fs.constants.O_RDONLY | O_NOFOLLOW);
  } catch (err) {
    if (err?.code === 'ELOOP') {
      throw new Error('拒绝访问：禁止读取符号链接');
    }
    throw err;
  }

  try {
    const fstat = fs.fstatSync(fd, { bigint: true });
    if (!fstat.isFile()) {
      throw new Error('目标不是普通文件');
    }
    if (fstat.dev !== preLstat.dev || fstat.ino !== preLstat.ino) {
      throw new Error('拒绝访问：检测到并发文件替换，已中止读取');
    }
    const fileSize = Number(fstat.size);
    if (!Number.isSafeInteger(fileSize) || fileSize > maxBytes) {
      throw new Error(`文件过大（${Math.round(fileSize / 1024)} KB），单次最多读取 ${Math.round(maxBytes / 1024)} KB`);
    }
    const buf = Buffer.alloc(fileSize);
    let offset = 0;
    while (offset < fileSize) {
      const bytesRead = fs.readSync(fd, buf, offset, fileSize - offset, offset);
      if (bytesRead <= 0) break;
      offset += bytesRead;
    }
    return {
      buffer: buf.subarray(0, offset),
      size: offset,
      dev: fstat.dev,
      ino: fstat.ino,
    };
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * 基于文件句柄安全读取 UTF-8 文本内容
 * @param {string} rootReal
 * @param {string} absPath
 * @returns {{ content: string, size: number }}
 */
function safeReadFileByHandle(rootReal, absPath) {
  const { buffer, size } = safeReadBufferByHandle(rootReal, absPath, MAX_READ_BYTES);
  return {
    content: buffer.toString('utf8'),
    size,
  };
}

/**
 * 基于逐段安全建目录 + 独占临时文件句柄 + 原子替换写入原始字节（防 TOCTOU 符号链接覆盖）
 * @param {string} rootReal
 * @param {string} absPath
 * @param {Buffer} data
 */
function safeWriteBufferByHandle(rootReal, absPath, data) {
  const realDir = ensureSafeDirectory(rootReal, path.dirname(absPath));
  const finalTarget = path.join(realDir, path.basename(absPath));

  const targetLstat = tryLstatSync(finalTarget);
  if (targetLstat) {
    if (targetLstat.isSymbolicLink()) {
      throw new Error('拒绝访问：禁止覆写符号链接');
    }
    if (!targetLstat.isFile()) {
      throw new Error('拒绝访问：目标不是普通文件');
    }
  }

  const tmpName = `.akv-tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  const tmpPath = path.join(realDir, tmpName);
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW;

  let fd;
  let writeFailed = false;
  try {
    fd = fs.openSync(tmpPath, flags, 0o600);
    let written = 0;
    while (written < data.length) {
      written += fs.writeSync(fd, data, written, data.length - written);
    }
    fs.fsyncSync(fd);
  } catch (err) {
    writeFailed = true;
    throw err;
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
    if (writeFailed) {
      try {
        if (tryLstatSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {}
    }
  }

  try {
    // 原子替换前再次复核目标路径分量无符号链接
    assertNoSymlinkComponents(rootReal, finalTarget);
    fs.renameSync(tmpPath, finalTarget);
  } catch (err) {
    try {
      if (tryLstatSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    throw err;
  }
}

/**
 * 基于逐段安全建目录 + 独占临时文件句柄 + 原子替换写入 UTF-8 文本文件
 * @param {string} rootReal
 * @param {string} absPath
 * @param {string} content
 */
function safeWriteFileByHandle(rootReal, absPath, content) {
  safeWriteBufferByHandle(rootReal, absPath, Buffer.from(content, 'utf8'));
}

/**
 * 在覆盖或删除已有普通文件前，将其当前内容与归属元数据安全备份至 <rootReal>/.akv-backups/
 * @param {string} rootReal
 * @param {string} absPath
 * @param {string} relNormalized
 * @returns {{ backupId: string, dev: bigint, ino: bigint }} 备份文件名与原文件设备/inode 标识
 */
function createFileBackup(rootReal, absPath, relNormalized) {
  const { buffer, dev, ino } = safeReadBufferByHandle(rootReal, absPath, MAX_WRITE_BYTES);
  const rawBase = path.basename(absPath);
  const safeBase = rawBase
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .replace(/\.{2,}/g, '_')
    .slice(0, 64) || 'file';
  const backupId = `${Date.now()}-${crypto.randomBytes(4).toString('hex')}-${safeBase}.bak`;
  const backupAbsPath = path.join(rootReal, BACKUP_DIR_NAME, backupId);
  const metaAbsPath = path.join(rootReal, BACKUP_DIR_NAME, `${backupId}.meta.json`);
  const normalizedPath = String(relNormalized || path.relative(rootReal, absPath)).replace(/\\/g, '/');
  safeWriteBufferByHandle(rootReal, backupAbsPath, buffer);
  safeWriteFileByHandle(
    rootReal,
    metaAbsPath,
    JSON.stringify({ relPath: normalizedPath, createdAt: new Date().toISOString() }),
  );
  return { backupId, dev, ino };
}

/**
 * 安全删除单个普通文件：unlinkSync 前执行父目录 realpath 复核 + lstat + O_NOFOLLOW open/fstat dev+ino 一致性校验
 * 最大限度收窄跨平台 Node.js 下的 TOCTOU 竞争窗口
 * @param {string} rootReal
 * @param {string} absPath
 * @param {{ dev: bigint, ino: bigint } | null} [expectedIdentity]
 */
function safeDeleteFileByHandle(rootReal, absPath, expectedIdentity = null) {
  assertNoSymlinkComponents(rootReal, absPath);
  const parentDir = path.dirname(absPath);
  const realParent = fs.realpathSync(parentDir);
  if (!isPathInsideOrSame(rootReal, realParent)) {
    throw new Error('拒绝访问：父目录指向沙箱外部');
  }
  const safeTargetPath = path.join(realParent, path.basename(absPath));
  assertNoSymlinkComponents(rootReal, safeTargetPath);

  const preLstat = tryLstatSync(safeTargetPath, { bigint: true });
  if (!preLstat) {
    throw new Error('文件不存在');
  }
  if (preLstat.isSymbolicLink()) {
    throw new Error('拒绝访问：禁止删除符号链接');
  }
  if (!preLstat.isFile()) {
    throw new Error('安全限制：仅允许删除单个文件，不支持删除目录');
  }
  if (expectedIdentity && (preLstat.dev !== expectedIdentity.dev || preLstat.ino !== expectedIdentity.ino)) {
    throw new Error('拒绝访问：检测到并发文件替换，已中止删除');
  }

  let fd;
  try {
    fd = fs.openSync(safeTargetPath, fs.constants.O_RDONLY | O_NOFOLLOW);
  } catch (err) {
    if (err?.code === 'ELOOP') {
      throw new Error('拒绝访问：禁止删除符号链接');
    }
    throw err;
  }

  let verifiedFstat;
  try {
    verifiedFstat = fs.fstatSync(fd, { bigint: true });
    if (!verifiedFstat.isFile()) {
      throw new Error('安全限制：仅允许删除单个文件，不支持删除目录');
    }
    if (verifiedFstat.dev !== preLstat.dev || verifiedFstat.ino !== preLstat.ino) {
      throw new Error('拒绝访问：检测到并发文件替换，已中止删除');
    }
  } finally {
    fs.closeSync(fd);
  }

  // unlinkSync 前最后一次复核路径无符号链接、父目录仍在沙箱内且目标 dev/ino 未漂移
  assertNoSymlinkComponents(rootReal, safeTargetPath);
  const finalRealParent = fs.realpathSync(path.dirname(safeTargetPath));
  if (!isPathInsideOrSame(rootReal, finalRealParent)) {
    throw new Error('拒绝访问：父目录指向沙箱外部');
  }
  const finalTarget = path.join(finalRealParent, path.basename(safeTargetPath));
  const postLstat = tryLstatSync(finalTarget, { bigint: true });
  if (!postLstat) {
    throw new Error('文件不存在');
  }
  if (postLstat.isSymbolicLink()) {
    throw new Error('拒绝访问：禁止删除符号链接');
  }
  if (!postLstat.isFile()) {
    throw new Error('安全限制：仅允许删除单个文件，不支持删除目录');
  }
  if (postLstat.dev !== verifiedFstat.dev || postLstat.ino !== verifiedFstat.ino) {
    throw new Error('拒绝访问：检测到并发文件替换，已中止删除');
  }

  fs.unlinkSync(finalTarget);
}

/**
 * 执行受控沙箱文件操作
 * @param {{ rootDir: string, action: 'list'|'stat'|'read'|'write'|'delete'|'restore', path?: string, content?: string, backupId?: string }} payload
 */
export function executeSandboxFs(payload) {
  const rootReal = resolveSandboxRoot(payload?.rootDir);
  const action = String(payload?.action || '').trim().toLowerCase();

  if (action === 'stat') {
    const targetPath = String(payload?.path || '').trim();
    if (!targetPath) throw new Error('请提供要检查的文件路径');
    const { absPath, relNormalized } = resolveSafeTarget(rootReal, targetPath, { mustExist: false });
    assertNotReservedBackupPath(relNormalized);
    assertNotSensitivePath(relNormalized);
    const stat = tryLstatSync(absPath);
    if (!stat) {
      return {
        ok: true,
        action: 'stat',
        path: relNormalized,
        exists: false,
        isFile: false,
        size: 0,
        readable: false,
      };
    }
    if (stat.isSymbolicLink()) {
      throw new Error('拒绝访问：沙箱内禁止操作符号链接');
    }
    const isFile = stat.isFile();
    const size = isFile ? stat.size : 0;
    return {
      ok: true,
      action: 'stat',
      path: relNormalized,
      exists: true,
      isFile,
      size,
      readable: isFile && size <= MAX_READ_BYTES,
    };
  }

  if (action === 'list') {
    const rawListPath = String(payload?.path || '').trim();
    const { absPath, relNormalized } = resolveSafeTarget(rootReal, rawListPath, { mustExist: false });
    assertNotReservedBackupPath(relNormalized);
    assertNotSensitivePath(relNormalized);
    const stat = tryLstatSync(absPath);
    if (!stat) {
      throw new Error(`文件或目录不存在: ${rawListPath || '.'}`);
    }
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new Error('目标路径不是有效目录');
    }
    const dirents = fs.readdirSync(absPath, { withFileTypes: true });
    const items = [];
    let truncated = false;
    for (const d of dirents) {
      if (d.isSymbolicLink()) continue;
      if (d.name.toLowerCase() === BACKUP_DIR_NAME) continue;
      if (d.isDirectory() && IGNORED_DIRS.has(d.name)) continue;
      const full = path.join(absPath, d.name);
      const itemRelPath = path.relative(rootReal, full).replace(/\\/g, '/');
      if (isSensitiveFilePath(itemRelPath)) continue;
      if (items.length >= MAX_LIST_ENTRIES) {
        truncated = true;
        break;
      }
      let size = 0;
      let mtime = '';
      try {
        const s = fs.lstatSync(full);
        if (s.isSymbolicLink()) continue;
        size = s.isFile() ? s.size : 0;
        mtime = s.mtime.toISOString();
      } catch {
        // 忽略无权限单文件
      }
      items.push({
        name: d.name,
        relPath: itemRelPath,
        isDir: d.isDirectory(),
        size,
        mtime,
      });
    }
    items.sort((a, b) => {
      if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
      return a.name.localeCompare(b.name, 'zh-CN');
    });
    return {
      ok: true,
      action: 'list',
      rootDir: rootReal,
      path: relNormalized,
      items,
      truncated,
    };
  }

  if (action === 'read') {
    const targetPath = String(payload?.path || '').trim();
    if (!targetPath) throw new Error('请提供要读取的文件路径');
    const { absPath, relNormalized } = resolveSafeTarget(rootReal, targetPath, { mustExist: false });
    assertNotReservedBackupPath(relNormalized);
    assertNotSensitivePath(relNormalized);
    if (!tryLstatSync(absPath)) {
      throw new Error(`文件或目录不存在: ${targetPath}`);
    }
    const { content, size } = safeReadFileByHandle(rootReal, absPath);
    return {
      ok: true,
      action: 'read',
      path: relNormalized,
      size,
      content,
    };
  }

  if (action === 'write') {
    const targetPath = String(payload?.path || '').trim();
    if (!targetPath) throw new Error('请提供要写入的文件路径');
    const content = typeof payload?.content === 'string' ? payload.content : String(payload?.content ?? '');
    const byteLen = Buffer.byteLength(content, 'utf8');
    if (byteLen > MAX_WRITE_BYTES) {
      throw new Error(`写入内容过大（${Math.round(byteLen / 1024)} KB），单次最多写入 1024 KB`);
    }
    const { absPath, relNormalized } = resolveSafeTarget(rootReal, targetPath, { mustExist: false });
    if (absPath === rootReal) {
      throw new Error('不能覆盖沙箱根目录本身');
    }
    assertNotReservedBackupPath(relNormalized);
    assertNotSensitivePath(relNormalized);

    let backupId = null;
    let hadPrevious = false;
    const existingLstat = tryLstatSync(absPath);
    if (existingLstat) {
      if (existingLstat.isSymbolicLink()) {
        throw new Error('拒绝访问：禁止覆写符号链接');
      }
      if (!existingLstat.isFile()) {
        throw new Error('拒绝访问：目标不是普通文件');
      }
      backupId = createFileBackup(rootReal, absPath, relNormalized).backupId;
      hadPrevious = true;
    }

    safeWriteFileByHandle(rootReal, absPath, content);
    return {
      ok: true,
      action: 'write',
      path: relNormalized,
      bytes: byteLen,
      hadPrevious,
      ...(backupId ? { backupId } : {}),
    };
  }

  if (action === 'delete') {
    const targetPath = String(payload?.path || '').trim();
    if (!targetPath) throw new Error('请提供要删除的文件路径');
    const { absPath, relNormalized } = resolveSafeTarget(rootReal, targetPath, { mustExist: false });
    if (absPath === rootReal) {
      throw new Error('不能删除沙箱根目录');
    }
    assertNotReservedBackupPath(relNormalized);
    assertNotSensitivePath(relNormalized);
    assertNoSymlinkComponents(rootReal, absPath);
    const stat = tryLstatSync(absPath);
    if (!stat) {
      throw new Error(`文件或目录不存在: ${targetPath}`);
    }
    if (stat.isSymbolicLink()) {
      throw new Error('拒绝访问：禁止删除符号链接');
    }
    if (!stat.isFile()) {
      throw new Error('安全限制：仅允许删除单个文件，不支持删除目录');
    }
    const backup = createFileBackup(rootReal, absPath, relNormalized);
    safeDeleteFileByHandle(rootReal, absPath, { dev: backup.dev, ino: backup.ino });
    return {
      ok: true,
      action: 'delete',
      path: relNormalized,
      hadPrevious: true,
      backupId: backup.backupId,
    };
  }

  if (action === 'restore') {
    const targetPath = String(payload?.path || '').trim();
    if (!targetPath) throw new Error('请提供要恢复的文件路径');
    const backupId = String(payload?.backupId || '').trim();
    if (!backupId || !BACKUP_ID_RE.test(backupId) || backupId.includes('..')) {
      throw new Error('拒绝访问：无效的备份标识 backupId');
    }
    const { absPath, relNormalized } = resolveSafeTarget(rootReal, targetPath, { mustExist: false });
    if (absPath === rootReal) {
      throw new Error('不能覆盖沙箱根目录本身');
    }
    assertNotReservedBackupPath(relNormalized);
    assertNotSensitivePath(relNormalized);

    const backupRel = `${BACKUP_DIR_NAME}/${backupId}`;
    const metaRel = `${BACKUP_DIR_NAME}/${backupId}.meta.json`;
    const { absPath: backupAbsPath } = resolveSafeTarget(rootReal, backupRel, { mustExist: true });

    // 校验备份元数据归属路径，防止跨文件恢复篡改其他目标文件
    let meta = null;
    try {
      const { absPath: metaAbsPath } = resolveSafeTarget(rootReal, metaRel, { mustExist: true });
      const { content: metaRaw } = safeReadFileByHandle(rootReal, metaAbsPath);
      meta = JSON.parse(metaRaw);
    } catch {
      throw new Error('拒绝恢复：备份文件与目标路径不匹配');
    }
    const metaRelPath = String(meta?.relPath || '').replace(/\\/g, '/');
    const pathMatches = IS_WIN
      ? metaRelPath.toLowerCase() === relNormalized.toLowerCase()
      : metaRelPath === relNormalized;
    if (!metaRelPath || !pathMatches) {
      throw new Error('拒绝恢复：备份文件与目标路径不匹配');
    }

    const { buffer, size } = safeReadBufferByHandle(rootReal, backupAbsPath, MAX_WRITE_BYTES);

    // 恢复覆写前自动对当前目标文件创建安全备份，避免误恢复导致内容丢失
    let safetyBackupId = null;
    const existingTarget = tryLstatSync(absPath);
    if (existingTarget) {
      if (existingTarget.isSymbolicLink()) {
        throw new Error('拒绝访问：禁止覆写符号链接');
      }
      if (!existingTarget.isFile()) {
        throw new Error('拒绝访问：目标不是普通文件');
      }
      safetyBackupId = createFileBackup(rootReal, absPath, relNormalized).backupId;
    }

    safeWriteBufferByHandle(rootReal, absPath, buffer);
    return {
      ok: true,
      action: 'restore',
      path: relNormalized,
      backupId,
      bytes: size,
      ...(safetyBackupId ? { safetyBackupId } : {}),
    };
  }

  throw new Error(`不支持的沙箱文件操作: ${action}`);
}
