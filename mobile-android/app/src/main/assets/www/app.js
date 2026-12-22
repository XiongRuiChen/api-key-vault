/* =========================================================
   API Key Vault · Android 移动端主入口编排器（ES Module）
   全中文注释，英文变量名，零外部依赖
   ========================================================= */

import {
  TAB_TITLES,
  appHooks,
  state,
  dom,
  loadSavedLanUrl,
  applyTheme,
  enhanceMobileSelects
} from './js/bridge.js';

import {
  refreshAuthView,
  lockVault,
  renderVaultTab,
  openEntryModal,
  renderSettingsInfo,
  initAutoLockWatcher,
  bindVaultEvents
} from './js/vault-ui.js';

import {
  populateProbeSelectors,
  testSiteSpeedAndModels,
  checkSiteBalance,
  resetProbeOnLock,
  bindProbeEvents
} from './js/probe-ui.js';

import {
  syncLanFpFieldState,
  renderSyncUndoControl,
  refreshLanMessages,
  resetLanOnLock,
  bindLanEvents
} from './js/lan-ui.js';

// ==================== 供 Android MainActivity.onStop() 调用的后台自动锁库回调 ====================
window.__onAppBackground = function () {
  if (state.unlocked) {
    lockVault('应用已切入后台，保险库已自动锁定');
  }
};

// ==================== 导航与全局视图渲染 ====================
function switchTab(tabId) {
  if (!TAB_TITLES[tabId]) return;
  state.activeTab = tabId;
  dom.topBarTitle.textContent = TAB_TITLES[tabId];

  const panels = document.querySelectorAll('.tab-panel');
  for (let i = 0; i < panels.length; i++) {
    panels[i].classList.toggle('is-active', panels[i].id === 'tab-' + tabId);
  }
  const navItems = document.querySelectorAll('.nav-item');
  for (let j = 0; j < navItems.length; j++) {
    const active = navItems[j].getAttribute('data-tab') === tabId;
    navItems[j].classList.toggle('is-active', active);
    navItems[j].setAttribute('aria-selected', active ? 'true' : 'false');
  }

  if (tabId === 'probe') {
    populateProbeSelectors();
  } else if (tabId === 'settings') {
    renderSettingsInfo();
  } else if (tabId === 'sync') {
    renderSyncUndoControl();
    if (state.lan.paired) {
      refreshLanMessages(true);
    }
  }
}

function renderAll() {
  renderVaultTab();
  populateProbeSelectors();
  renderSettingsInfo();
  renderSyncUndoControl();
}

// 注册跨模块钩子，保持无循环依赖的清晰分层
appHooks.renderAll = renderAll;
appHooks.switchTab = switchTab;
appHooks.openProbeForKey = function (entryId, keyId) {
  switchTab('probe');
  populateProbeSelectors(entryId, keyId);
};
appHooks.openEntryModal = openEntryModal;
appHooks.testSiteSpeedAndModels = testSiteSpeedAndModels;
appHooks.checkSiteBalance = checkSiteBalance;
appHooks.onLockVault = function () {
  resetProbeOnLock();
  resetLanOnLock();
};

// ==================== 通用壳层事件绑定 ====================
function bindShellEvents() {
  // 密码可见切换
  document.querySelectorAll('[data-toggle-pw]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      const target = document.getElementById(btn.getAttribute('data-toggle-pw'));
      if (!target) return;
      target.type = target.type === 'password' ? 'text' : 'password';
    });
  });

  // 底部 4 标签导航
  document.querySelectorAll('.nav-item').forEach(function (btn) {
    btn.addEventListener('click', function () {
      switchTab(btn.getAttribute('data-tab'));
    });
  });
}

// ==================== 启动入口 ====================
function init() {
  applyTheme(state.theme, false);
  bindShellEvents();
  bindVaultEvents();
  bindLanEvents();
  bindProbeEvents();
  enhanceMobileSelects();

  // 回填上次记住的局域网地址（兼容旧键平滑迁移）
  const savedLan = loadSavedLanUrl();
  if (savedLan && dom.lanUrlInput && !dom.lanUrlInput.value) {
    dom.lanUrlInput.value = savedLan;
  }
  syncLanFpFieldState();
  initAutoLockWatcher();
  refreshAuthView();
}

init();
