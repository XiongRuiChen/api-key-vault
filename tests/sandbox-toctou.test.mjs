import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { executeSandboxFs } from '../src/sandbox-fs.mjs';

/**
 * 计算 Buffer 的 SHA-256 十六进制摘要，用于字节级还原一致性校验
 * @param {Buffer} buf
 * @returns {string}
 */
function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/**
 * 构造指定字节长度的确定性 UTF-8 测试内容
 * @param {number} totalBytes
 * @returns {string}
 */
function buildDeterministicText(totalBytes) {
  const chunks = [];
  let remaining = totalBytes;
  let lineNo = 0;
  while (remaining > 0) {
    const line = `line-${String(lineNo++).padStart(6, '0')}:apikey-vault-sandbox-integrity-check-0123456789abcdef\n`;
    if (line.length <= remaining) {
      chunks.push(line);
      remaining -= line.length;
    } else {
      chunks.push(line.slice(0, remaining));
      remaining = 0;
    }
  }
  const text = chunks.join('');
  assert.equal(Buffer.byteLength(text, 'utf8'), totalBytes);
  return text;
}

test('内部备份目录 .akv-backups 的直接 list/stat/read/write/delete/restore 全部被拒绝', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-toctou-bakdir-'));
  try {
    // 目录尚未创建前即拒绝所有直接访问（防存在性探测）
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'list', path: '.akv-backups' }), /内部备份目录/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'stat', path: '.akv-backups' }), /内部备份目录/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'read', path: '.akv-backups/none.bak' }), /内部备份目录/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'write', path: '.akv-backups/new.bak', content: 'x' }), /内部备份目录/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'delete', path: '.akv-backups/none.bak' }), /内部备份目录/);

    // 触发真实备份生成后，再次校验所有直接操作及大小写变体均被拦截
    executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'note.txt', content: 'orig' });
    const overwriteRes = executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'note.txt', content: 'next' });
    assert.ok(overwriteRes.backupId);

    const rootList = executeSandboxFs({ rootDir: tmpDir, action: 'list' });
    assert.equal(rootList.items.some((item) => item.name.toLowerCase() === '.akv-backups'), false);

    const targets = [
      '.akv-backups',
      '.AKV-BACKUPS',
      `.akv-backups/${overwriteRes.backupId}`,
      `.AKV-BACKUPS/${overwriteRes.backupId}`,
      '.akv-backups/nested/fake.bak',
    ];
    for (const target of targets) {
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'list', path: target }), /内部备份目录/);
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'stat', path: target }), /内部备份目录/);
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'read', path: target }), /内部备份目录/);
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'write', path: target, content: 'pwn' }), /内部备份目录/);
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'delete', path: target }), /内部备份目录/);
      assert.throws(
        () => executeSandboxFs({ rootDir: tmpDir, action: 'restore', path: target, backupId: overwriteRes.backupId }),
        /内部备份目录/,
      );
    }

    // 但合法内部 restore 到普通文件路径仍然正常可用
    const restored = executeSandboxFs({ rootDir: tmpDir, action: 'restore', path: 'note.txt', backupId: overwriteRes.backupId });
    assert.equal(restored.ok, true);
    assert.equal(executeSandboxFs({ rootDir: tmpDir, action: 'read', path: 'note.txt' }).content, 'orig');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('扩展敏感文件黑名单在 read/write/delete/stat/restore 全拦截且在 list 中隐藏', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-toctou-sens-'));
  try {
    const blockedFiles = [
      '.git-credentials',
      'database-local.yml',
      'database-local.yaml',
      'database.yml',
      'release.jks',
      'upload.keystore',
      'secrets.kdbx',
      'AuthKey_ABCDEF1234.p8',
      'enterprise.mobileprovision',
      'kubeconfig',
      '.kube/config',
      'docker-config.json',
      'auth.json',
      '.docker/config.json',
    ];

    fs.mkdirSync(path.join(tmpDir, '.docker'), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, '.kube'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'safe.txt'), 'allowed-root', 'utf8');
    fs.writeFileSync(path.join(tmpDir, '.docker', 'readme.txt'), 'allowed-docker-note', 'utf8');
    fs.writeFileSync(path.join(tmpDir, '.kube', 'readme.txt'), 'allowed-kube-note', 'utf8');

    for (const rel of blockedFiles) {
      const fullPath = path.join(tmpDir, rel);
      fs.mkdirSync(path.dirname(fullPath), { recursive: true });
      fs.writeFileSync(fullPath, `SENSITIVE:${rel}`, 'utf8');
    }

    // 根目录、.docker、.kube 的 list 均不得泄露任何敏感文件
    const rootList = executeSandboxFs({ rootDir: tmpDir, action: 'list' });
    const rootNames = rootList.items.map((it) => it.name);
    assert.equal(rootNames.includes('safe.txt'), true);
    for (const topBlocked of [
      '.git-credentials',
      'database-local.yml',
      'database-local.yaml',
      'database.yml',
      'release.jks',
      'upload.keystore',
      'secrets.kdbx',
      'AuthKey_ABCDEF1234.p8',
      'enterprise.mobileprovision',
      'kubeconfig',
      'docker-config.json',
      'auth.json',
    ]) {
      assert.equal(rootNames.includes(topBlocked), false, `根目录 list 不应暴露敏感文件: ${topBlocked}`);
    }

    const dockerList = executeSandboxFs({ rootDir: tmpDir, action: 'list', path: '.docker' });
    assert.deepEqual(dockerList.items.map((it) => it.name), ['readme.txt']);

    const kubeList = executeSandboxFs({ rootDir: tmpDir, action: 'list', path: '.kube' });
    assert.deepEqual(kubeList.items.map((it) => it.name), ['readme.txt']);

    // 所有敏感文件在 read / write / delete / stat / restore 上均被安全策略拒绝
    const sensitiveErr = /安全限制：默认禁止模型访问敏感凭据或密钥文件/;
    for (const rel of blockedFiles) {
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'read', path: rel }), sensitiveErr);
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'write', path: rel, content: 'overwrite' }), sensitiveErr);
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'delete', path: rel }), sensitiveErr);
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'stat', path: rel }), sensitiveErr);
      assert.throws(
        () => executeSandboxFs({ rootDir: tmpDir, action: 'restore', path: rel, backupId: '1-abcd-demo.bak' }),
        sensitiveErr,
      );
      // 确认未被意外修改或删除
      assert.equal(fs.readFileSync(path.join(tmpDir, rel), 'utf8'), `SENSITIVE:${rel}`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('目录联接/父目录符号链接逃逸拦截（Windows 无需管理员权限的 junction + 有权限时的常规符号链接）', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-toctou-symdir-'));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-toctou-out-'));
  try {
    const outsideNestedDir = path.join(outsideDir, 'nested');
    fs.mkdirSync(outsideNestedDir, { recursive: true });
    const outsideFile = path.join(outsideNestedDir, 'target.txt');
    fs.writeFileSync(outsideFile, 'outside-untouched', 'utf8');

    // 1. 使用目录联接（Windows junction / POSIX dir symlink）构造父目录逃逸
    const escapeParent = path.join(tmpDir, 'linked-parent');
    fs.symlinkSync(outsideDir, escapeParent, process.platform === 'win32' ? 'junction' : 'dir');

    // list 根目录自动隐藏目录联接
    const rootList = executeSandboxFs({ rootDir: tmpDir, action: 'list' });
    assert.equal(rootList.items.some((it) => it.name === 'linked-parent'), false);

    // 经由父目录联接的 list/stat/read/write/delete/restore 全部拦截
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'list', path: 'linked-parent' }), /拒绝访问/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'list', path: 'linked-parent/nested' }), /拒绝访问/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'stat', path: 'linked-parent/nested/target.txt' }), /拒绝访问/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'read', path: 'linked-parent/nested/target.txt' }), /拒绝访问/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'linked-parent/nested/new.txt', content: 'x' }), /拒绝访问/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'delete', path: 'linked-parent/nested/target.txt' }), /拒绝访问/);
    assert.equal(fs.readFileSync(outsideFile, 'utf8'), 'outside-untouched');

    // 2. 尝试创建常规文件符号链接（Windows 未开启开发者模式/管理员权限时可能返回 EPERM，优雅跳过该子检查）
    const fileLinkPath = path.join(tmpDir, 'escape-file.txt');
    let regularFileSymlinkCreated = false;
    try {
      fs.symlinkSync(outsideFile, fileLinkPath, 'file');
      regularFileSymlinkCreated = true;
    } catch (err) {
      if (process.platform === 'win32' && (err?.code === 'EPERM' || err?.code === 'EACCES')) {
        regularFileSymlinkCreated = false;
      } else {
        throw err;
      }
    }

    if (regularFileSymlinkCreated) {
      const listAfterLink = executeSandboxFs({ rootDir: tmpDir, action: 'list' });
      assert.equal(listAfterLink.items.some((it) => it.name === 'escape-file.txt'), false);
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'stat', path: 'escape-file.txt' }), /拒绝访问/);
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'read', path: 'escape-file.txt' }), /拒绝访问/);
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'escape-file.txt', content: 'pwn' }), /拒绝访问/);
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'delete', path: 'escape-file.txt' }), /拒绝访问/);
      assert.equal(fs.readFileSync(outsideFile, 'utf8'), 'outside-untouched');
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test('320 KB 大文件 stat 准确上报 unreadable，且覆盖写入自动备份并可字节级无损 restore', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-toctou-large-'));
  try {
    const targetBytes = 320 * 1024;
    const originalContent = buildDeterministicText(targetBytes);
    const originalBuf = Buffer.from(originalContent, 'utf8');
    const originalHash = sha256Hex(originalBuf);

    // 初始写入 320 KB 文件
    const w1 = executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'data/big.log', content: originalContent });
    assert.equal(w1.ok, true);
    assert.equal(w1.bytes, targetBytes);
    assert.equal(w1.hadPrevious, false);

    // stat 准确报告 exists=true, isFile=true, size=327680, readable=false
    const st = executeSandboxFs({ rootDir: tmpDir, action: 'stat', path: 'data/big.log' });
    assert.equal(st.ok, true);
    assert.equal(st.exists, true);
    assert.equal(st.isFile, true);
    assert.equal(st.size, targetBytes);
    assert.equal(st.readable, false);

    // read 超过 256 KB 上限时拒绝读取
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'read', path: 'data/big.log' }), /文件过大/);

    // 覆盖写入 320 KB 文件会先在 .akv-backups 创建完整备份
    const w2 = executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'data/big.log', content: 'short-replacement' });
    assert.equal(w2.ok, true);
    assert.equal(w2.hadPrevious, true);
    assert.match(w2.backupId, /^[a-zA-Z0-9._-]+\.bak$/);
    assert.equal(fs.readFileSync(path.join(tmpDir, 'data', 'big.log'), 'utf8'), 'short-replacement');

    // 通过 restore 无损还原原始 320 KB 文件并做字节级比对
    const restored = executeSandboxFs({
      rootDir: tmpDir,
      action: 'restore',
      path: 'data/big.log',
      backupId: w2.backupId,
    });
    assert.equal(restored.ok, true);
    assert.equal(restored.bytes, targetBytes);

    const restoredBuf = fs.readFileSync(path.join(tmpDir, 'data', 'big.log'));
    assert.equal(restoredBuf.length, targetBytes);
    assert.equal(Buffer.compare(restoredBuf, originalBuf), 0);
    assert.equal(sha256Hex(restoredBuf), originalHash);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('delete 加固流程的备份与 restore 往返完整性，以及目录/不存在文件删除拦截', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-toctou-del-'));
  try {
    const utf8Text = '第一行：API Key Vault 沙箱删除回滚校验\nline-2: ASCII + 中文多字节混合内容\nline-3: end\n';
    const utf8Buf = Buffer.from(utf8Text, 'utf8');
    const utf8Hash = sha256Hex(utf8Buf);

    executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'work/report.md', content: utf8Text });

    // 删除普通文件：完成 O_NOFOLLOW/fstat 校验、备份并 unlink
    const delRes = executeSandboxFs({ rootDir: tmpDir, action: 'delete', path: 'work/report.md' });
    assert.equal(delRes.ok, true);
    assert.equal(delRes.action, 'delete');
    assert.equal(delRes.path, 'work/report.md');
    assert.equal(delRes.hadPrevious, true);
    assert.match(delRes.backupId, /^[a-zA-Z0-9._-]+\.bak$/);
    assert.equal(fs.existsSync(path.join(tmpDir, 'work', 'report.md')), false);

    // 确认 stat 显示已不存在
    const afterDelStat = executeSandboxFs({ rootDir: tmpDir, action: 'stat', path: 'work/report.md' });
    assert.equal(afterDelStat.exists, false);

    // restore 恢复并验证字节级一致
    const restoreRes = executeSandboxFs({
      rootDir: tmpDir,
      action: 'restore',
      path: 'work/report.md',
      backupId: delRes.backupId,
    });
    assert.equal(restoreRes.ok, true);
    assert.equal(restoreRes.bytes, utf8Buf.length);

    const recoveredBuf = fs.readFileSync(path.join(tmpDir, 'work', 'report.md'));
    assert.equal(Buffer.compare(recoveredBuf, utf8Buf), 0);
    assert.equal(sha256Hex(recoveredBuf), utf8Hash);

    // 禁止删除目录与不存在的文件
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'delete', path: 'work' }), /仅允许删除单个文件/);
    assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'delete', path: 'work/missing.txt' }), /文件或目录不存在/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('restore 禁止跨文件恢复 backupId，且覆写恢复前自动为当前文件创建安全备份', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-toctou-cross-'));
  try {
    executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'a.txt', content: 'A-v1' });
    const wA = executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'a.txt', content: 'A-v2' });
    executeSandboxFs({ rootDir: tmpDir, action: 'write', path: 'b.txt', content: 'B-v1' });

    // 使用 a.txt 的 backupId 试图恢复到 b.txt 必须被拒绝
    assert.throws(
      () => executeSandboxFs({ rootDir: tmpDir, action: 'restore', path: 'b.txt', backupId: wA.backupId }),
      /拒绝恢复：备份文件与目标路径不匹配/,
    );
    assert.equal(executeSandboxFs({ rootDir: tmpDir, action: 'read', path: 'b.txt' }).content, 'B-v1');

    // 正常恢复 a.txt 会自动为当前的 A-v2 创建 safetyBackupId
    const restoredA = executeSandboxFs({ rootDir: tmpDir, action: 'restore', path: 'a.txt', backupId: wA.backupId });
    assert.equal(restoredA.ok, true);
    assert.ok(restoredA.safetyBackupId);
    assert.equal(executeSandboxFs({ rootDir: tmpDir, action: 'read', path: 'a.txt' }).content, 'A-v1');

    // 可通过 safetyBackupId 再恢复回 A-v2
    const undoRestore = executeSandboxFs({ rootDir: tmpDir, action: 'restore', path: 'a.txt', backupId: restoredA.safetyBackupId });
    assert.equal(undoRestore.ok, true);
    assert.equal(executeSandboxFs({ rootDir: tmpDir, action: 'read', path: 'a.txt' }).content, 'A-v2');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('新增敏感文件黑名单（.aws/credentials、.ssh/config、*.ppk、*.ovpn、tokens.txt）全拦截且隐藏', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'akv-toctou-sens2-'));
  try {
    const extraBlocked = [
      '.aws/credentials',
      '.ssh/config',
      'keys/server.ppk',
      'vpn/corp.ovpn',
      'tokens.txt',
    ];
    fs.writeFileSync(path.join(tmpDir, 'ok.txt'), 'safe', 'utf8');
    for (const rel of extraBlocked) {
      const full = path.join(tmpDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, `SECRET:${rel}`, 'utf8');
    }

    const rootList = executeSandboxFs({ rootDir: tmpDir, action: 'list' });
    assert.equal(rootList.items.some((i) => i.name === 'tokens.txt'), false);

    const sensitiveErr = /安全限制：默认禁止模型访问敏感凭据或密钥文件/;
    for (const rel of extraBlocked) {
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'read', path: rel }), sensitiveErr);
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'write', path: rel, content: 'x' }), sensitiveErr);
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'delete', path: rel }), sensitiveErr);
      assert.throws(() => executeSandboxFs({ rootDir: tmpDir, action: 'stat', path: rel }), sensitiveErr);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
