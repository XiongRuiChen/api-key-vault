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

test('默认隐藏并拦截敏感凭据与密钥文件（list 隐藏，read/write/delete/restore 拦截）', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-sb-sens-'));
  try {
    const sensitiveFiles = [
      '.env',
      '.env.production',
      'private.pem',
      'id_rsa',
      'application-prod.yml',
      'sub/credentials.json',
      'sub/app-secret.yaml',
      '.npmrc',
    ];
    fs.mkdirSync(path.join(tmpDir, 'sub'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'normal.txt'), 'ok', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'sub/readme.md'), 'hi', 'utf8');
    for (const rel of sensitiveFiles) {
      fs.writeFileSync(path.join(tmpDir, rel), 'SENSITIVE', 'utf8');
    }

    // list 隐藏根目录与子目录下的敏感文件
    const rootList = executeSandboxFs({ rootDir: tmpDir, action: 'list' });
    const rootNames = rootList.items.map((it) => it.name);
    assert.deepEqual(rootNames, ['sub', 'normal.txt']);

    const subList = executeSandboxFs({ rootDir: tmpDir, action: 'list', path: 'sub' });
    assert.deepEqual(subList.items.map((it) => it.name), ['readme.md']);

    // read / write / delete / restore 全部拦截敏感文件
    const expectedErr = /安全限制：默认禁止模型访问敏感凭据或密钥文件/;
    for (const rel of sensitiveFiles) {
      assert.throws(
        () => executeSandboxFs({ rootDir: tmpDir, action: 'read', path: rel }),
        expectedErr,
      );
      assert.throws(
        () => executeSandboxFs({ rootDir: tmpDir, action: 'write', path: rel, content: 'overwrite' }),
        expectedErr,
      );
      assert.throws(
        () => executeSandboxFs({ rootDir: tmpDir, action: 'delete', path: rel }),
        expectedErr,
      );
      assert.throws(
        () => executeSandboxFs({ rootDir: tmpDir, action: 'restore', path: rel, backupId: '1-abcd-demo.bak' }),
        expectedErr,
      );
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('内部备份目录 .akv-backups 禁止直接 list/stat/read/write/delete，且大文件 stat 准确区分存在性与可读性', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-sb-iso-'));
  try {
    // 1. 生成一份真实备份后，验证 .akv-backups 对所有直接文件操作完全隔离
    executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'doc.txt', content: 'v1' });
    const ow = executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'doc.txt', content: 'v2' });
    assert.ok(ow.backupId);

    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'list', path: '.akv-backups' }), /内部备份目录/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'stat', path: `.akv-backups/${ow.backupId}` }), /内部备份目录/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'read', path: `.akv-backups/${ow.backupId}` }), /内部备份目录/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'write', path: '.akv-backups/evil.bak', content: 'x' }), /内部备份目录/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'delete', path: `.akv-backups/${ow.backupId}` }), /内部备份目录/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'restore', path: '.akv-backups/out.txt', backupId: ow.backupId }), /内部备份目录/);

    // 2. 验证 >256KB 大文件 stat 返回 exists: true, readable: false（防覆盖审批误判为新建）
    const bigContent = 'A'.repeat(300 * 1024);
    executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'large.txt', content: bigContent });
    const st = executeSandboxFs({ rootDir: tmpDir, action: 'stat', path: 'large.txt' });
    assert.equal(st.exists, true);
    assert.equal(st.isFile, true);
    assert.equal(st.readable, false);
    assert.equal(st.size, 300 * 1024);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'read', path: 'large.txt' }), /文件过大/);

    // 3. 验证新增敏感文件规则（.git-credentials / database-local.yml）
    fs.writeFileSync(path.join(tmpDir, '.git-credentials'), 'https://user:token@github.com', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'database-local.yml'), 'password: 123', 'utf8');
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'read', path: '.git-credentials' }), /敏感凭据/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'stat', path: 'database-local.yml' }), /敏感凭据/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('覆盖写入与删除前自动创建 .akv-backups 备份，并支持 restore 回滚与非法 backupId 拦截', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-sb-bak-'));
  try {
    // 首次新建文件不触发旧版本备份
    const w1 = executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'notes/doc.txt', content: 'version-1' });
    assert.equal(w1.ok, true);
    assert.equal(w1.hadPrevious, false);
    assert.equal(w1.backupId, undefined);

    // 覆盖已有文件：自动备份 version-1
    const w2 = executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'notes/doc.txt', content: 'version-2' });
    assert.equal(w2.ok, true);
    assert.equal(w2.hadPrevious, true);
    assert.match(w2.backupId, /^[a-zA-Z0-9._-]+\.bak$/);
    assert.equal(fs.existsSync(path.join(tmpDir, '.akv-backups', w2.backupId)), true);

    // .akv-backups 目录在 list 中隐藏
    const rootList = executeSandboxFs({ rootDir: tmpDir, action: 'list' });
    assert.equal(rootList.items.some((it) => it.name === '.akv-backups'), false);

    // 删除文件：自动备份 version-2
    const del = executeSandboxFs({ rootDir: tmpDir, action: 'delete', path: 'notes/doc.txt' });
    assert.equal(del.ok, true);
    assert.equal(del.hadPrevious, true);
    assert.match(del.backupId, /^[a-zA-Z0-9._-]+\.bak$/);
    assert.equal(fs.existsSync(path.join(tmpDir, '.akv-backups', del.backupId)), true);
    assert.equal(fs.existsSync(path.join(tmpDir, 'notes/doc.txt')), false);

    // 通过 restore 从删除备份恢复 version-2
    const r2 = executeSandboxFs({ rootDir: tmpDir, action: 'restore', path: 'notes/doc.txt', backupId: del.backupId });
    assert.equal(r2.ok, true);
    assert.equal(r2.action, 'restore');
    assert.equal(r2.path, 'notes/doc.txt');
    assert.equal(r2.backupId, del.backupId);
    assert.equal(r2.bytes, Buffer.byteLength('version-2', 'utf8'));
    assert.equal(executeSandboxFs({ rootDir: tmpDir, action: 'read', path: 'notes/doc.txt' }).content, 'version-2');

    // 通过 restore 从覆盖前备份回滚到 version-1
    const r1 = executeSandboxFs({ rootDir: tmpDir, action: 'restore', path: 'notes/doc.txt', backupId: w2.backupId });
    assert.equal(r1.ok, true);
    assert.equal(executeSandboxFs({ rootDir: tmpDir, action: 'read', path: 'notes/doc.txt' }).content, 'version-1');

    // 非法 backupId 必须被拦截
    const invalidIds = ['../outside.bak', '..\\outside.bak', 'sub/foo.bak', 'evil..bak', 'noext.txt', ''];
    for (const badId of invalidIds) {
      assert.throws(
        () => executeSandboxFs({ rootDir: tmpDir, action: 'restore', path: 'notes/doc.txt', backupId: badId }),
        /拒绝访问/,
      );
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
