import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const APP_ROOT_REAL = fs.realpathSync(path.resolve(__dirname, '..'));
const IS_WIN = process.platform === 'win32';

const MAX_READ_BYTES = 256 * 1024;
const MAX_WRITE_BYTES = 1024 * 1024;
const MAX_LIST_ENTRIES = 160;
const IGNORED_DIRS = new Set(['node_modules', '.git', '.hg', '.svn', 'dist', '.next']);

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
 * 校验并解析沙箱根目录（禁止指向盘符根目录、系统目录或本程序自身/加密库目录）
 * @param {string} rawRoot
 * @returns {string}
 */
function resolveSandboxRoot(rawRoot) {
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
 * 校验目标路径严格位于沙箱根目录内（防止 ../ 穿越与符号链接逃逸）
 * @param {string} rootReal
 * @param {string} relPath
 * @param {{ mustExist?: boolean }} [opts]
 * @returns {{ absPath: string, relNormalized: string }}
 */
function resolveSafeTarget(rootReal, relPath, { mustExist = false } = {}) {
  const cleanRel = String(relPath || '').trim().replace(/^[/\\]+/, '');
  const candidate = path.resolve(rootReal, cleanRel);
  if (!isPathInsideOrSame(rootReal, candidate)) {
    throw new Error('拒绝访问：路径超出沙箱目录范围');
  }

  if (fs.existsSync(candidate)) {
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
  while (!fs.existsSync(cursor)) {
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
  if (fs.existsSync(cursor)) {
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
 * 执行受控沙箱文件操作
 * @param {{ rootDir: string, action: 'list'|'read'|'write'|'delete', path?: string, content?: string }} payload
 */
export function executeSandboxFs(payload) {
  const rootReal = resolveSandboxRoot(payload?.rootDir);
  const action = String(payload?.action || '').trim().toLowerCase();

  if (action === 'list') {
    const { absPath, relNormalized } = resolveSafeTarget(rootReal, payload?.path || '', { mustExist: true });
    const stat = fs.statSync(absPath);
    if (!stat.isDirectory()) {
      throw new Error('目标路径不是目录');
    }
    const dirents = fs.readdirSync(absPath, { withFileTypes: true });
    const items = [];
    for (const d of dirents) {
      if (d.isDirectory() && IGNORED_DIRS.has(d.name)) continue;
      if (items.length >= MAX_LIST_ENTRIES) break;
      const full = path.join(absPath, d.name);
      let size = 0;
      let mtime = '';
      try {
        const s = fs.statSync(full);
        size = s.isFile() ? s.size : 0;
        mtime = s.mtime.toISOString();
      } catch {
        // 忽略无权限单文件
      }
      items.push({
        name: d.name,
        relPath: path.relative(rootReal, full).replace(/\\/g, '/'),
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
      truncated: dirents.length > items.length,
    };
  }

  if (action === 'read') {
    const targetPath = String(payload?.path || '').trim();
    if (!targetPath) throw new Error('请提供要读取的文件路径');
    const { absPath, relNormalized } = resolveSafeTarget(rootReal, targetPath, { mustExist: true });
    const stat = fs.statSync(absPath);
    if (!stat.isFile()) throw new Error('目标不是普通文件');
    if (stat.size > MAX_READ_BYTES) {
      throw new Error(`文件过大（${Math.round(stat.size / 1024)} KB），单次最多读取 256 KB`);
    }
    const content = fs.readFileSync(absPath, 'utf8');
    return {
      ok: true,
      action: 'read',
      path: relNormalized,
      size: stat.size,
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
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    fs.writeFileSync(absPath, content, 'utf8');
    return {
      ok: true,
      action: 'write',
      path: relNormalized,
      bytes: byteLen,
    };
  }

  if (action === 'delete') {
    const targetPath = String(payload?.path || '').trim();
    if (!targetPath) throw new Error('请提供要删除的文件路径');
    const { absPath, relNormalized } = resolveSafeTarget(rootReal, targetPath, { mustExist: true });
    if (absPath === rootReal) {
      throw new Error('不能删除沙箱根目录');
    }
    const stat = fs.statSync(absPath);
    if (!stat.isFile()) {
      throw new Error('安全限制：仅允许删除单个文件，不支持删除目录');
    }
    fs.unlinkSync(absPath);
    return {
      ok: true,
      action: 'delete',
      path: relNormalized,
    };
  }

  throw new Error(`不支持的沙箱文件操作: ${action}`);
}
