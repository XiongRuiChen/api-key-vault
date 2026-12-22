#!/usr/bin/env node
/**
 * 双端共享前端脚本同步与漂移校验工具（零外部依赖）
 *
 * 用法：
 *   node scripts/sync-shared.mjs          # 将 public/ 权威文件同步复制到 Android assets/www/
 *   node scripts/sync-shared.mjs --check  # 严格比对 SHA-256，存在任何漂移或缺失时以退出码 1 报错
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

// 双端共用文件清单（以 public/ 为唯一权威源）
const SHARED_FILES = [
  {
    src: 'public/lan-crypto.js',
    dest: 'mobile-android/app/src/main/assets/www/lan-crypto.js',
  },
];

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function main() {
  const args = new Set(process.argv.slice(2));
  const checkOnly = args.has('--check');

  let driftCount = 0;
  let syncedCount = 0;

  for (const item of SHARED_FILES) {
    const srcAbs = path.join(ROOT_DIR, item.src);
    const destAbs = path.join(ROOT_DIR, item.dest);

    if (!fs.existsSync(srcAbs)) {
      console.error(`[FAIL] 权威源文件缺失: ${item.src}`);
      process.exit(1);
    }

    const srcBuf = fs.readFileSync(srcAbs);
    const srcHash = sha256Buffer(srcBuf);
    const destExists = fs.existsSync(destAbs);
    const destBuf = destExists ? fs.readFileSync(destAbs) : null;
    const destHash = destBuf ? sha256Buffer(destBuf) : null;

    if (destExists && srcHash === destHash) {
      console.log(`[OK]   ${item.src} == ${item.dest} (sha256:${srcHash.slice(0, 12)})`);
      continue;
    }

    if (checkOnly) {
      driftCount += 1;
      console.error(`[DRIFT] 共享脚本不一致:`);
      console.error(`  权威源: ${item.src} (${srcBuf.length} bytes, sha256:${srcHash})`);
      if (destExists) {
        console.error(`  目标端: ${item.dest} (${destBuf.length} bytes, sha256:${destHash})`);
      } else {
        console.error(`  目标端: ${item.dest} (文件缺失)`);
      }
    } else {
      fs.mkdirSync(path.dirname(destAbs), { recursive: true });
      fs.writeFileSync(destAbs, srcBuf);
      syncedCount += 1;
      console.log(`[SYNC] ${item.src} -> ${item.dest} (${srcBuf.length} bytes, sha256:${srcHash.slice(0, 12)})`);
    }
  }

  if (checkOnly) {
    if (driftCount > 0) {
      console.error(`\n校验失败：发现 ${driftCount} 个双端共享文件发生漂移。请运行 "npm run sync:shared" 同步。`);
      process.exit(1);
    }
    console.log(`\n校验通过：全部 ${SHARED_FILES.length} 个双端共享文件 SHA-256 完全一致。`);
  } else {
    console.log(`\n同步完成：共检查 ${SHARED_FILES.length} 个文件，更新 ${syncedCount} 个。`);
  }
}

main();
