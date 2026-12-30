/**
 * 处理局域网密传（Ephemeral LAN Drop）及端到端加密双向同步控制路由
 * @param {object} ctx 请求上下文
 * @returns {Promise<boolean>} 是否已匹配并处理
 */
export async function handleLanRoutes(ctx) {
  const { req, res, pathname, method, vault, lanDrop, sendJson, readJsonBody } = ctx;

  if (!pathname.startsWith('/api/lan-drop/')) {
    return false;
  }

  if (pathname === '/api/lan-drop/status' && method === 'GET') {
    sendJson(res, 200, { ok: true, ...lanDrop.getStatus() });
    return true;
  }

  if (pathname === '/api/lan-drop/start' && method === 'POST') {
    const body = await readJsonBody(req);
    const targetIp = body.ip || body.bindIp;
    const startOptions = {
      ...body,
      ...(targetIp ? { ip: targetIp, bindIp: targetIp } : {}),
      ...(body.tls !== undefined ? { tls: Boolean(body.tls) } : {}),
    };
    const status = await lanDrop.start(startOptions);
    sendJson(res, 200, { ok: true, ...status });
    return true;
  }

  if (pathname === '/api/lan-drop/rebind' && method === 'POST') {
    const body = await readJsonBody(req);
    const targetIp = body.ip || body.bindIp;
    if (!targetIp) {
      sendJson(res, 400, { ok: false, error: '请提供要切换绑定的局域网 IP 地址' });
      return true;
    }
    if (typeof lanDrop.rebind !== 'function') {
      sendJson(res, 501, { ok: false, error: '当前局域网服务不支持动态切换网卡' });
      return true;
    }
    if (body.tls !== undefined) {
      await lanDrop.rebind(targetIp, { tls: Boolean(body.tls) });
    } else {
      await lanDrop.rebind(targetIp);
    }
    sendJson(res, 200, { ok: true, ...lanDrop.getStatus() });
    return true;
  }

  if (pathname === '/api/lan-drop/tls' && method === 'POST') {
    const body = await readJsonBody(req);
    if (typeof lanDrop.setTls !== 'function') {
      sendJson(res, 501, { ok: false, error: '当前局域网服务不支持 TLS 切换' });
      return true;
    }
    const status = await lanDrop.setTls(Boolean(body.enabled));
    sendJson(res, 200, { ok: true, ...(status && typeof status === 'object' ? status : lanDrop.getStatus()) });
    return true;
  }

  if (pathname === '/api/lan-drop/devices' && method === 'GET') {
    sendJson(res, 200, {
      ok: true,
      devices: typeof lanDrop.listDevices === 'function' ? lanDrop.listDevices() : [],
    });
    return true;
  }

  if (pathname === '/api/lan-drop/devices/revoke' && method === 'POST') {
    const body = await readJsonBody(req);
    const sessionId = String(body.sessionId || '').trim();
    if (!sessionId) {
      sendJson(res, 400, { ok: false, error: '缺少设备会话 ID' });
      return true;
    }
    if (typeof lanDrop.revokeDevice !== 'function') {
      sendJson(res, 501, { ok: false, error: '当前局域网服务不支持撤销设备会话' });
      return true;
    }
    const revoked = Boolean(lanDrop.revokeDevice(sessionId));
    const devices = typeof lanDrop.listDevices === 'function' ? lanDrop.listDevices() : [];
    sendJson(res, 200, { ok: true, revoked, devices });
    return true;
  }

  if (pathname === '/api/lan-drop/stop' && method === 'POST') {
    await lanDrop.stop();
    sendJson(res, 200, { ok: true, ...lanDrop.getStatus() });
    return true;
  }

  if (pathname === '/api/lan-drop/rotate-pin' && method === 'POST') {
    const status = lanDrop.rotatePin();
    sendJson(res, 200, { ok: true, ...status });
    return true;
  }

  if (pathname === '/api/lan-drop/clear' && method === 'POST') {
    lanDrop.clearMessages();
    sendJson(res, 200, { ok: true, ...lanDrop.getStatus() });
    return true;
  }

  // 局域网端到端加密双向同步控制接口
  if (pathname === '/api/lan-drop/sync/pending' && method === 'GET') {
    sendJson(res, 200, { ok: true, pendingSync: lanDrop.getPendingSync() });
    return true;
  }

  if (pathname === '/api/lan-drop/sync/apply' && method === 'POST') {
    const body = await readJsonBody(req);
    if (!body.password) {
      sendJson(res, 400, { ok: false, error: '手机同步写入电脑端保险库必须验证电脑端主密码' });
      return true;
    }
    await vault.verifyMasterPasswordAsync(String(body.password));

    const requestedId = typeof body.id === 'string' ? body.id.trim() : '';
    const pending = typeof lanDrop.getPendingSync === 'function'
      ? lanDrop.getPendingSync(requestedId || undefined)
      : null;
    const syncId = String(requestedId || pending?.id || '').trim();
    const hasMatchingPending = Boolean(pending && (!requestedId || pending.id === requestedId));

    let remoteEntries = body.entries;
    let remoteGroups = body.groups;
    let remoteDeletedIds = body.deletedIds;
    let decryptedOnServer = false;

    // 优先使用服务端密文直接解密，防止浏览器明文篡改与跨提案审批竞态
    if (typeof lanDrop.decryptPendingSync === 'function') {
      if (!hasMatchingPending) {
        sendJson(res, 404, { ok: false, error: '待处理的同步提案不存在或已过期，请刷新后重试' });
        return true;
      }
      const decrypted = lanDrop.decryptPendingSync(pending.id);
      const payload = decrypted?.payload && typeof decrypted.payload === 'object' ? decrypted.payload : decrypted;
      remoteEntries = Array.isArray(payload?.entries) ? payload.entries : [];
      remoteGroups = Array.isArray(payload?.groups) ? payload.groups : [];
      remoteDeletedIds = payload?.deletedIds && typeof payload.deletedIds === 'object' ? payload.deletedIds : {};
      decryptedOnServer = true;
    }

    const source = pending?.deviceName || body.deviceName || 'LAN 手机端';
    const result = vault.mergeRemoteSnapshot(remoteEntries, remoteGroups, remoteDeletedIds, { source });

    let publishedId = null;
    if ((body.autoPublish || (decryptedOnServer && body.autoPublish !== false)) && syncId && typeof lanDrop.publishSyncResult === 'function') {
      const published = lanDrop.publishSyncResult(syncId, {
        entries: vault.listEntries(),
        groups: vault.listGroups(),
      });
      publishedId = published?.id || syncId;
    }

    sendJson(res, 200, {
      ok: true,
      ...result,
      snapshotId: result.snapshotId,
      decryptedOnServer,
      ...(publishedId ? { publishedId } : {}),
      entriesList: vault.listEntries(),
      groups: vault.listGroups(),
      history: vault.listSyncHistory(),
    });
    return true;
  }

  if (pathname === '/api/lan-drop/sync/history' && method === 'GET') {
    sendJson(res, 200, { ok: true, history: vault.listSyncHistory() });
    return true;
  }

  if (pathname === '/api/lan-drop/sync/rollback' && method === 'POST') {
    const body = await readJsonBody(req);
    if (!body.password) {
      sendJson(res, 400, { ok: false, error: '回滚同步快照必须验证电脑端主密码' });
      return true;
    }
    await vault.verifyMasterPasswordAsync(String(body.password));
    const result = vault.rollbackSyncSnapshot(body.snapshotId);
    sendJson(res, 200, {
      ok: true,
      ...result,
      entries: vault.listEntries(),
      groups: vault.listGroups(),
      history: vault.listSyncHistory(),
    });
    return true;
  }

  if (pathname === '/api/lan-drop/sync/publish' && method === 'POST') {
    const body = await readJsonBody(req);
    const published = lanDrop.publishSyncResult(body.id, body.envelope);
    sendJson(res, 200, { ok: true, id: published.id });
    return true;
  }

  if (pathname === '/api/lan-drop/sync/push' && method === 'POST') {
    const body = await readJsonBody(req);
    if (!body.password) {
      sendJson(res, 400, { ok: false, error: '推送桌面端保险库到手机必须验证电脑端主密码' });
      return true;
    }
    await vault.verifyMasterPasswordAsync(String(body.password));
    const entries = vault.listEntries();
    const pushed = lanDrop.publishDesktopPush({
      envelope: body.envelope,
      payload: body.envelope ? undefined : { version: 1, entries, groups: vault.listGroups(), syncedAt: Date.now() },
      entryCount: body.entryCount !== undefined ? body.entryCount : entries.length,
    });
    sendJson(res, 200, pushed);
    return true;
  }

  if (pathname === '/api/lan-drop/sync/reject' && method === 'POST') {
    const body = await readJsonBody(req);
    lanDrop.rejectPendingSync(body.id);
    sendJson(res, 200, { ok: true });
    return true;
  }

  return false;
}
