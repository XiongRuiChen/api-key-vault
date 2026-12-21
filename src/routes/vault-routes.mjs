import { MIN_PASSWORD_LENGTH } from '../vault.mjs';

const THEME_META = {
  obsidian: { themeColor: '#140e0c', bgColor: '#140e0c' },
  porcelain: { themeColor: '#f5f1ea', bgColor: '#f5f1ea' },
  gpt: { themeColor: '#141414', bgColor: '#141414' },
  aurora: { themeColor: '#071318', bgColor: '#071318' },
};

/**
 * 构造动态 Web App Manifest（供桌面端 --app 模式标题栏读取主题色）
 * @param {string} theme
 */
export function buildWebManifest(theme) {
  const t = THEME_META[theme] || THEME_META.obsidian;
  return {
    name: 'API Key Vault',
    short_name: 'Key Vault',
    start_url: '/',
    display: 'standalone',
    theme_color: t.themeColor,
    background_color: t.bgColor,
    icons: [
      { src: '/favicon.svg', sizes: 'any', type: 'image/svg+xml' },
      { src: '/favicon.ico', sizes: '256x256', type: 'image/x-icon' },
    ],
  };
}

/**
 * 处理无需预先解锁或自带认证校验的保险库/界面路由
 * @param {object} ctx 请求上下文
 * @returns {Promise<boolean>} 是否已匹配并处理
 */
export async function handlePublicVaultRoutes(ctx) {
  const { req, res, pathname, method, vault, lanDrop, sendJson, readJsonBody, requireAuth, clearAuthorizedSandboxRoot } = ctx;

  if (pathname === '/api/status' && method === 'GET') {
    const token = req.headers['x-vault-token'];
    sendJson(res, 200, {
      ok: true,
      app: 'api-key-vault',
      initialized: vault.isInitialized(),
      unlocked: vault.verifyToken(token),
      idleMinutes: vault.idleMinutes,
      minPasswordLength: MIN_PASSWORD_LENGTH,
    });
    return true;
  }

  if (pathname === '/api/setup' && method === 'POST') {
    const body = await readJsonBody(req);
    const token = vault.setup(body.password);
    sendJson(res, 200, { ok: true, token });
    return true;
  }

  if (pathname === '/api/unlock' && method === 'POST') {
    const body = await readJsonBody(req);
    const token = vault.unlock(body.password);
    sendJson(res, 200, { ok: true, token });
    return true;
  }

  // 注意：desktop/Launcher.cs 退出时会不带 token 调用 POST /api/lock 以确保后端立即上锁
  if (pathname === '/api/lock' && method === 'POST') {
    vault.lock();
    clearAuthorizedSandboxRoot?.();
    lanDrop.stop().catch(() => {});
    sendJson(res, 200, { ok: true });
    return true;
  }

  if (pathname === '/api/password' && method === 'POST') {
    if (!requireAuth(req, res)) return true;
    const body = await readJsonBody(req);
    const newToken = vault.changePassword(body.currentPassword, body.newPassword);
    sendJson(res, 200, { ok: true, token: newToken || vault.sessionToken });
    return true;
  }

  return false;
}

/**
 * 处理已认证的保险库会话、分组、条目与备份路由
 * @param {object} ctx 请求上下文
 * @returns {Promise<boolean>} 是否已匹配并处理
 */
export async function handleProtectedVaultRoutes(ctx) {
  const { req, res, pathname, method, urlObj, vault, sendJson, readJsonBody, setUiTheme } = ctx;

  // 通知桌面启动器同步原生标题栏主题色（需已认证）
  if (pathname === '/api/ui/theme' && method === 'POST') {
    const body = await readJsonBody(req);
    const theme = Object.prototype.hasOwnProperty.call(THEME_META, body.theme) ? body.theme : 'obsidian';
    setUiTheme(theme);
    console.log(`VAULT_THEME=${theme}`);
    sendJson(res, 200, { ok: true, theme });
    return true;
  }

  // 前端有交互时续期会话（requireAuth 已刷新活动时间）
  if (pathname === '/api/session/touch' && method === 'POST') {
    sendJson(res, 200, { ok: true });
    return true;
  }

  // 分组管理
  if (pathname === '/api/groups' && method === 'GET') {
    sendJson(res, 200, { ok: true, groups: vault.listGroups() });
    return true;
  }

  if (pathname === '/api/groups' && method === 'POST') {
    const body = await readJsonBody(req);
    sendJson(res, 200, { ok: true, groups: vault.addGroup(body.name) });
    return true;
  }

  const groupNameMatch = pathname.match(/^\/api\/groups\/([^/]+)$/);
  if (groupNameMatch) {
    const name = decodeURIComponent(groupNameMatch[1]);
    if (method === 'PUT') {
      const body = await readJsonBody(req);
      sendJson(res, 200, { ok: true, ...vault.renameGroup(name, body.name) });
      return true;
    }
    if (method === 'DELETE') {
      sendJson(res, 200, { ok: true, ...vault.deleteGroup(name) });
      return true;
    }
  }

  // 条目 CRUD 与同站合并
  if (pathname === '/api/entries' && method === 'GET') {
    sendJson(res, 200, { ok: true, entries: vault.listEntries(), groups: vault.listGroups() });
    return true;
  }

  if (pathname === '/api/entries' && method === 'POST') {
    const body = await readJsonBody(req);
    const entry = vault.createEntry(body);
    sendJson(res, 201, { ok: true, entry });
    return true;
  }

  if (pathname === '/api/entries/merge-preview' && method === 'POST') {
    sendJson(res, 200, { ok: true, ...vault.previewMergeBySite() });
    return true;
  }

  if (pathname === '/api/entries/merge-by-site' && method === 'POST') {
    sendJson(res, 200, { ok: true, ...vault.mergeBySite() });
    return true;
  }

  const entryIdMatch = pathname.match(/^\/api\/entries\/([^/]+)$/);
  if (entryIdMatch) {
    const id = decodeURIComponent(entryIdMatch[1]);
    if (method === 'PUT' || method === 'PATCH') {
      const body = await readJsonBody(req);
      const entry = vault.updateEntry(id, body);
      sendJson(res, 200, { ok: true, entry });
      return true;
    }
    if (method === 'DELETE') {
      const removed = vault.deleteEntry(id);
      sendJson(res, 200, { ok: true, removed });
      return true;
    }
  }

  const addKeyMatch = pathname.match(/^\/api\/entries\/([^/]+)\/keys$/);
  if (addKeyMatch && method === 'POST') {
    const id = decodeURIComponent(addKeyMatch[1]);
    const body = await readJsonBody(req);
    const entry = vault.addKeyToEntry(id, {
      label: body.label,
      key: body.key,
      note: body.note,
    });
    sendJson(res, 200, { ok: true, entry });
    return true;
  }

  // 备份导入导出（GET 仅允许加密备份；明文备份必须走 POST 并通过主密码校验）
  if (pathname === '/api/backup/export' && method === 'GET') {
    const requestedMode = urlObj.searchParams.get('mode');
    if (requestedMode === 'plain') {
      sendJson(res, 400, { ok: false, error: '导出明文备份必须通过 POST /api/backup/export 并验证主密码' });
      return true;
    }
    const data = vault.exportBackup('encrypted');
    sendJson(res, 200, { ok: true, mode: 'encrypted', data });
    return true;
  }

  if (pathname === '/api/backup/export' && method === 'POST') {
    const body = await readJsonBody(req);
    const mode = body.mode === 'plain' ? 'plain' : 'encrypted';
    const data = vault.exportBackup(mode, body.password);
    sendJson(res, 200, { ok: true, mode, data });
    return true;
  }

  if (pathname === '/api/backup/import' && method === 'POST') {
    const body = await readJsonBody(req);
    if (!body.password) {
      sendJson(res, 400, { ok: false, error: '导入备份必须验证当前主密码' });
      return true;
    }
    vault.verifyMasterPassword(String(body.password));
    const summary = vault.importBackup(body.data, {
      mode: body.mode,
      backupPassword: body.backupPassword,
      recordSnapshot: true,
    });
    sendJson(res, 200, {
      ok: true,
      summary,
      entries: vault.listEntries(),
      groups: vault.listGroups(),
      history: vault.listSyncHistory(),
    });
    return true;
  }

  return false;
}
