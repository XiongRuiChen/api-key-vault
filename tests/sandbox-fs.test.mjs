import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { executeSandboxFs } from '../src/sandbox-fs.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const APP_ROOT = path.resolve(__dirname, '..');

test('沙箱内正常写入、读取、列目录、删除全流程', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-sb-ok-'));
  try {
    const w = executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'sub/demo.txt', content: 'hello vault' });
    assert.equal(w.ok, true);
    assert.equal(w.path, 'sub/demo.txt');

    const r = executeSandboxFs({ rootDir: tmpDir, action: 'read', path: 'sub/demo.txt' });
    assert.equal(r.ok, true);
    assert.equal(r.content, 'hello vault');

    const l = executeSandboxFs({ rootDir: tmpDir, action: 'list', path: 'sub' });
    assert.equal(l.ok, true);
    assert.equal(l.items.length, 1);
    assert.equal(l.items[0].name, 'demo.txt');

    const d = executeSandboxFs({ rootDir: tmpDir, action: 'delete', path: 'sub/demo.txt' });
    assert.equal(d.ok, true);
    assert.equal(fs.existsSync(path.join(tmpDir, 'sub/demo.txt')), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('拦截 ../ 路径穿越与超限文件大小', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-sb-trav-'));
  try {
    assert.throws(
      () => executeSandboxFs({ rootDir: tmpDir, action: 'read', path: '../outside.txt' }),
      /拒绝访问/,
    );
    assert.throws(
      () => executeSandboxFs({ rootDir: tmpDir, action: 'write', path: '../../evil.txt', content: 'x' }),
      /拒绝访问/,
    );
    assert.throws(
      () => executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'huge.txt', content: 'a'.repeat(1024 * 1024 + 10) }),
      /写入内容过大/,
    );
    if (process.platform === 'win32') {
      assert.throws(
        () => executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'note.txt:hidden', content: 'ads' }),
        /拒绝访问/,
      );
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('拦截危险根目录：磁盘根目录、本程序目录及其父子目录、系统目录', () => {
  const rootDrive = path.parse(APP_ROOT).root;
  assert.throws(() => executeSandboxFs({ rootDir: rootDrive, action: 'list' }), /磁盘根目录/);
  assert.throws(() => executeSandboxFs({ rootDir: APP_ROOT, action: 'list' }), /安全限制/);
  assert.throws(() => executeSandboxFs({ rootDir: path.join(APP_ROOT, 'src'), action: 'list' }), /安全限制/);
  assert.throws(() => executeSandboxFs({ rootDir: path.dirname(APP_ROOT), action: 'list' }), /安全限制/);

  if (process.platform === 'win32' && process.env.SystemRoot) {
    assert.throws(() => executeSandboxFs({ rootDir: process.env.SystemRoot, action: 'list' }), /系统关键目录/);
  }
});

test('拦截指向外部的符号链接 / 目录联接（防符号链接逃逸与列表泄露）', (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-sb-sym-'));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-sb-out-'));
  const outsideFile = path.join(outsideDir, 'secret.txt');
  fs.writeFileSync(outsideFile, 'secret-data', 'utf8');

  const linkDir = path.join(tmpDir, 'escape-dir');
  try {
    // Windows 上 junction 不需要管理员权限即可创建，最适合测试目录链接拦截
    fs.symlinkSync(outsideDir, linkDir, process.platform === 'win32' ? 'junction' : 'dir');
  } catch (err) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
    t.skip(`当前环境不支持创建符号链接: ${err.code || err.message}`);
    return;
  }

  try {
    // 列目录时自动过滤符号链接
    const listRes = executeSandboxFs({ rootDir: tmpDir, action: 'list' });
    assert.equal(listRes.items.some((it) => it.name === 'escape-dir'), false);

    // 读取、写入、删除经由符号链接的路径必须全部拦截
    assert.throws(
      () => executeSandboxFs({ rootDir: tmpDir, action: 'read', path: 'escape-dir/secret.txt' }),
      /拒绝访问/,
    );
    assert.throws(
      () => executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'escape-dir/pwn.txt', content: 'x' }),
      /拒绝访问/,
    );
    assert.throws(
      () => executeSandboxFs({ rootDir: tmpDir, action: 'delete', path: 'escape-dir/secret.txt' }),
      /拒绝访问/,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});
