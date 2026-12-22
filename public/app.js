import {
  NO_BACKDROP_CLOSE_MODALS,
  NO_ESC_CLOSE_MODALS,
  $,
  isSelectOpen,
  closeAllSelects,
  enhanceSelects,
  initSelectEvents,
  copyText,
  setOnCloseModal,
  closeModal,
  settleConfirm,
  initConfirmModalEvents,
  shakeModal,
} from './js/state.js';
import {
  configureApiHooks,
  bootstrap,
  bindAuthEvents,
} from './js/api.js';
import {
  getFilteredEntries,
  renderAlertStrip,
  syncViewSwitcher,
  patchEntry,
  renderAll,
  replaceLocalEntry,
  switchEntryTab,
  openEntryModal,
  openPalette,
  bindVaultEvents,
} from './js/vault-ui.js';
import {
  configureProbeHooks,
  bindProbeEvents,
} from './js/probe-ui.js';
import {
  configureLanHooks,
  getLanDropUrl,
  stopLanDropPolling,
  resetLanDropState,
  bindLanEvents,
} from './js/lan-ui.js';

// 1. 注入跨模块回调，保持严格无环依赖
setOnCloseModal((id) => {
  if (id === 'lan-drop-modal') {
    stopLanDropPolling();
  }
});

configureApiHooks({
  onRenderAll: renderAll,
  onLanDropReset: resetLanDropState,
  getLanDropUrl,
});

configureProbeHooks({
  getFilteredEntries,
  patchEntry,
  replaceLocalEntry,
  renderAlertStrip,
});

configureLanHooks({
  renderAll,
  openEntryModal,
  switchEntryTab,
});

// 2. 全局弹窗关闭、复制与键盘快捷键
let backdropMouseDownTarget = null;
document.addEventListener('mousedown', (e) => {
  backdropMouseDownTarget = e.target;
});

document.addEventListener('click', (e) => {
  const closeBtn = e.target.closest('[data-close-modal]');
  if (closeBtn) {
    backdropMouseDownTarget = null;
    return closeModal(closeBtn.dataset.closeModal);
  }
  if (e.target.classList.contains('modal-backdrop')) {
    const sameTarget = backdropMouseDownTarget === e.target;
    backdropMouseDownTarget = null;
    if (!sameTarget) return;
    if (NO_BACKDROP_CLOSE_MODALS.has(e.target.id)) {
      return shakeModal(e.target);
    }
    return closeModal(e.target.id);
  }
  backdropMouseDownTarget = null;
  const copyBtn = e.target.closest('[data-copy-target]');
  if (copyBtn) {
    const target = $(copyBtn.dataset.copyTarget);
    if (target) copyText(target.value, '环境变量');
  }
});

document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && !$('main-screen').classList.contains('hidden')) {
    e.preventDefault();
    if (!$('palette-modal').classList.contains('hidden')) {
      closeModal('palette-modal');
    } else {
      openPalette('');
    }
    return;
  }
  if (e.key === 'Escape') {
    if (isSelectOpen()) {
      e.preventDefault();
      closeAllSelects();
      return;
    }
    const open = Array.from(document.querySelectorAll('.modal-backdrop:not(.hidden)')).pop();
    if (open) {
      if (open.id === 'confirm-modal') return settleConfirm(false);
      if (NO_ESC_CLOSE_MODALS.has(open.id)) return;
      closeModal(open.id);
    } else {
      document.body.classList.remove('sidebar-open');
    }
  }
});

// 3. 绑定各功能域事件并启动初始化
initSelectEvents();
initConfirmModalEvents();
bindAuthEvents();
bindVaultEvents();
bindProbeEvents();
bindLanEvents();

syncViewSwitcher();
enhanceSelects();
bootstrap();
