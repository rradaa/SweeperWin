import { api } from './api.js';
import { getDict } from './i18n.js';
import { icons } from './icons.js';
import { emit, escapeHtml, LOGO_MAP, navigate, showToast, state } from './state.js';
import { resolveEffectiveMode } from './theme.js';
import { openLeftoversModal } from './views/leftoversModal.js';

const MAIN_NAV = [
  { id: 'dashboard', icon: 'dashboard' },
  { id: 'programs', icon: 'programs' },
  { id: 'shredder', icon: 'shredder' },
  { id: 'tools', icon: 'tools' },
  { id: 'scheduler', icon: 'scheduler' },
  { id: 'reports', icon: 'reports' },
  { id: 'backup', icon: 'backup' },
];

const NAV_ACTIVE_CLS =
  'flex items-center gap-md px-md py-sm rounded-full bg-light-primary/12 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary transition-colors duration-state-change w-full text-left';
const NAV_IDLE_CLS =
  'flex items-center gap-md px-md py-sm rounded-full text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface hover:bg-light-surface-container/60 dark:hover:bg-dark-surface-container-high/50 transition-colors duration-state-change w-full text-left';

// ---------------------------------------------------------------------------
// Centralized ModalStack (Esc top-most priority, Focus Trap, Focus Restore)
// ---------------------------------------------------------------------------
const modalStack = [];
let modalKeyListenerBound = false;

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

function resolveEntryContainer(entry) {
  if (!entry) return null;
  if (typeof entry.getContainerEl === 'function') return entry.getContainerEl();
  return entry.containerEl || null;
}

function getFocusableElements(container) {
  if (!container) return [];
  return Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR)).filter(
    (el) => el instanceof HTMLElement && (el.offsetParent !== null || el.getClientRects().length > 0),
  );
}

function focusIntoModal(entry) {
  const container = resolveEntryContainer(entry);
  if (!container || !container.isConnected) return;
  if (entry.initialFocusEl instanceof HTMLElement && entry.initialFocusEl.isConnected) {
    entry.initialFocusEl.focus({ preventScroll: true });
    return;
  }
  const auto = container.querySelector('[autofocus]');
  if (auto instanceof HTMLElement) {
    auto.focus({ preventScroll: true });
    return;
  }
  const focusables = getFocusableElements(container);
  if (focusables.length > 0) {
    focusables[0].focus({ preventScroll: true });
    return;
  }
  if (!container.hasAttribute('tabindex')) {
    container.setAttribute('tabindex', '-1');
  }
  container.focus({ preventScroll: true });
}

function handleModalKeydown(e) {
  if (modalStack.length === 0) return;
  const top = modalStack[modalStack.length - 1];
  if (!top) return;

  if (e.key === 'Escape') {
    if (typeof top.canClose === 'function' && top.canClose() === false) {
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    e.preventDefault();
    e.stopPropagation();
    unregisterModal(top.id, { restoreFocus: true });
    try {
      top.onClose?.();
    } catch (err) {
      console.error('[ModalStack.onClose]', err);
    }
    return;
  }

  if (e.key === 'Tab') {
    const container = resolveEntryContainer(top);
    if (!container || !container.isConnected) return;
    const focusables = getFocusableElements(container);
    if (focusables.length === 0) {
      e.preventDefault();
      if (!container.hasAttribute('tabindex')) container.setAttribute('tabindex', '-1');
      container.focus({ preventScroll: true });
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement;
    if (!container.contains(active)) {
      e.preventDefault();
      (e.shiftKey ? last : first).focus({ preventScroll: true });
      return;
    }
    if (e.shiftKey && active === first) {
      e.preventDefault();
      last.focus({ preventScroll: true });
    } else if (!e.shiftKey && active === last) {
      e.preventDefault();
      first.focus({ preventScroll: true });
    }
  }
}

function ensureModalKeyListener() {
  if (modalKeyListenerBound || typeof document === 'undefined') return;
  document.addEventListener('keydown', handleModalKeydown, true);
  modalKeyListenerBound = true;
}

export function registerModal(idOrOpts, maybeOpts = {}) {
  ensureModalKeyListener();
  const opts = typeof idOrOpts === 'string'
    ? { ...maybeOpts, id: idOrOpts }
    : (idOrOpts || {});
  const id = String(opts.id || `modal_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`);

  const existingIdx = modalStack.findIndex((m) => m.id === id);
  if (existingIdx !== -1) {
    modalStack.splice(existingIdx, 1);
  }

  const restoreFocusEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const entry = {
    id,
    containerEl: opts.containerEl || null,
    getContainerEl: typeof opts.getContainerEl === 'function' ? opts.getContainerEl : null,
    initialFocusEl: opts.initialFocusEl || null,
    onClose: typeof opts.onClose === 'function' ? opts.onClose : null,
    canClose: typeof opts.canClose === 'function' ? opts.canClose : null,
    restoreFocusEl,
  };
  modalStack.push(entry);

  requestAnimationFrame(() => {
    if (modalStack[modalStack.length - 1] === entry) {
      focusIntoModal(entry);
    }
  });

  return () => unregisterModal(id);
}

export function unregisterModal(id, { restoreFocus = true } = {}) {
  const idx = modalStack.findIndex((m) => m.id === id);
  if (idx === -1) return;
  const [removed] = modalStack.splice(idx, 1);
  if (restoreFocus && removed?.restoreFocusEl && removed.restoreFocusEl.isConnected) {
    try {
      removed.restoreFocusEl.focus({ preventScroll: true });
    } catch (_) {}
  }
}

export function isModalOpen() {
  return modalStack.length > 0;
}

export function closeAllModals(force = true) {
  const snapshot = modalStack.slice().reverse();
  for (const entry of snapshot) {
    if (!force && typeof entry.canClose === 'function' && entry.canClose() === false) {
      continue;
    }
    unregisterModal(entry.id, { restoreFocus: false });
    try {
      entry.onClose?.();
    } catch (err) {
      console.error('[ModalStack.closeAllModals]', err);
    }
  }
  if (force || modalStack.length === 0) {
    const modalRoot = document.getElementById('modal-root');
    if (modalRoot) modalRoot.innerHTML = '';
    const hunterRoot = document.getElementById('hunter-root');
    if (hunterRoot) hunterRoot.innerHTML = '';
  }
}

// ---------------------------------------------------------------------------
// Shell & Navigation
// ---------------------------------------------------------------------------
export function updateSidebarNavActive() {
  const sidebar = document.getElementById('nav-sidebar');
  if (!sidebar) return;
  sidebar.querySelectorAll('[data-nav]').forEach((btn) => {
    const id = btn.getAttribute('data-nav');
    const active = id === state.activeView;
    btn.className = active ? NAV_ACTIVE_CLS : NAV_IDLE_CLS;
    if (active) btn.setAttribute('aria-current', 'page');
    else btn.removeAttribute('aria-current');
  });
}

export function renderShellHtml() {
  const dict = getDict(state.lang);
  const effMode = resolveEffectiveMode(state.settings?.themeMode || state.theme);
  const logoSrc = effMode === 'light' ? (LOGO_MAP.beyaz || LOGO_MAP.siyah) : (LOGO_MAP.siyah || LOGO_MAP.beyaz);

  const navLinks = MAIN_NAV.map((item) => {
    const active = state.activeView === item.id;
    const cls = active ? NAV_ACTIVE_CLS : NAV_IDLE_CLS;
    return `<button type="button" data-nav="${item.id}" ${active ? 'aria-current="page"' : ''} class="${cls}">
      ${icons[item.icon]()}
      <span class="font-label text-label-lg truncate">${escapeHtml(dict.nav[item.id])}</span>
    </button>`;
  }).join('');

  const settingsActive = state.activeView === 'settings';
  const settingsCls = settingsActive ? NAV_ACTIVE_CLS : NAV_IDLE_CLS;

  return `
    <div class="sw-ambient flex min-h-screen">
      <!-- Floating Translucent Left Rail (244px, 8 items) -->
      <aside id="nav-sidebar" class="sw-rail w-[244px] shrink-0 m-md mr-0 rounded-lg flex flex-col justify-between p-lg sticky top-md h-[calc(100vh-24px)]">
        <div class="flex flex-col gap-xl min-h-0">
          <div class="flex items-center gap-md px-sm pt-xs">
            <img id="brand-logo" src="${logoSrc}" alt="SweeperWin" class="w-8 h-8 rounded-sm object-cover shrink-0" />
            <span class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">SweeperWin</span>
          </div>

          <nav class="flex flex-col gap-xs overflow-y-auto" aria-label="Ana Menü">
            ${navLinks}
          </nav>
        </div>

        <div class="pt-md">
          <button type="button" data-nav="settings" ${settingsActive ? 'aria-current="page"' : ''} class="${settingsCls}">
            ${icons.settings()}
            <span class="font-label text-label-lg truncate">${escapeHtml(dict.nav.settings)}</span>
          </button>
        </div>
      </aside>

      <!-- Borderless Studio Canvas (Zero Top Bar) -->
      <div class="flex-1 flex flex-col min-w-0 min-h-0">
        <div id="pending-scan-banner-root" class="shrink-0 px-lg xl:px-2xl pt-lg xl:pt-xl max-w-[1440px] w-full mx-auto empty:hidden"></div>
        <main id="view-root" class="flex-1 min-h-0 px-lg xl:px-2xl py-lg xl:py-xl flex flex-col justify-start gap-lg max-w-[1440px] w-full mx-auto"></main>
      </div>
    </div>

    <div id="toast-root" aria-live="polite" class="fixed bottom-xl right-xl z-50 flex flex-col gap-sm pointer-events-none max-w-[360px]"></div>
    <div id="update-toast-root" class="fixed bottom-20 right-xl xl:bottom-xl xl:left-[272px] xl:right-auto z-40 pointer-events-none max-w-[calc(100vw-288px)] xl:max-w-md"></div>
    <div id="modal-root"></div>
    <div id="hunter-root"></div>
  `;
}

export function bindShellEvents() {
  document.querySelectorAll('[data-nav]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const view = btn.getAttribute('data-nav');
      if (view) navigate(view);
    });
  });
}

export function renderToast() {
  const root = document.getElementById('toast-root');
  if (!root) return;
  if (!state.toast) {
    root.innerHTML = '';
    return;
  }
  const color =
    state.toast.kind === 'error'
      ? 'text-destructive'
      : state.toast.kind === 'success'
        ? 'text-light-primary dark:text-dark-primary'
        : 'text-light-on-surface dark:text-dark-on-surface';
  root.innerHTML = `
    <div role="status" class="sw-glass sw-enter pointer-events-none select-none px-lg py-md rounded-full flex items-center gap-sm">
      <span class="w-2 h-2 rounded-full bg-current shrink-0 ${color}"></span>
      <span class="font-label text-label-lg text-light-on-surface dark:text-dark-on-surface break-words">${escapeHtml(state.toast.message)}</span>
    </div>
  `;
}

export function renderUpdateToast() {
  const root = document.getElementById('update-toast-root');
  if (!root) return;
  if (state.updateDismissed || state.updateResult?.status !== 'update_available') {
    root.innerHTML = '';
    return;
  }
  root.innerHTML = `
    <div class="sw-glass sw-enter pointer-events-auto px-lg py-md rounded-lg flex items-center justify-between gap-lg">
      <div class="flex flex-col min-w-0">
        <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface truncate">Yeni Sürüm: ${escapeHtml(state.updateResult.latestVersion || '')}</span>
        <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Güncelleme indirip kurulmaya hazır.</span>
      </div>
      <div class="flex items-center gap-sm shrink-0">
        <button id="upd-toast-install" type="button" class="px-md py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm">Güncelle</button>
        <button id="upd-toast-dismiss" type="button" aria-label="Güncelleme bildirimini kapat" class="text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">${icons.close('w-4 h-4')}</button>
      </div>
    </div>
  `;
  document.getElementById('upd-toast-dismiss')?.addEventListener('click', () => {
    state.updateDismissed = true;
    renderUpdateToast();
  });
  document.getElementById('upd-toast-install')?.addEventListener('click', async () => {
    try {
      showToast('Güncelleme başlatıldı...');
      const res = await api.installUpdate();
      state.updateInstallStatus = res;
      if (res?.phase === 'error') {
        showToast(res.error || res.message || 'Güncelleme başarısız.', 'error');
      } else if (res?.phase === 'relaunching' || res?.phase === 'installing') {
        showToast(res.message || 'Güncelleme kurulumu başlatıldı.', 'success');
      } else if (res?.phase === 'ready') {
        showToast(res.message || 'Güncelleme indirildi ve doğrulandı.', 'success');
      } else {
        showToast(res?.message || 'SweeperWin zaten güncel.', 'info');
        if (res?.phase === 'idle') {
          state.updateResult = { ...(state.updateResult || {}), status: 'up_to_date' };
          renderUpdateToast();
        }
      }
    } catch (err) {
      showToast(err.message || 'Güncelleme başarısız.', 'error');
    }
  });
}

export function renderPendingScanBanner() {
  const root = document.getElementById('pending-scan-banner-root');
  if (!root) return;
  const list = Array.isArray(state.pendingScans) ? state.pendingScans : [];
  if (state.pendingBannerDismissed || list.length === 0) {
    root.innerHTML = '';
    return;
  }

  const first = list[0];
  const extraCount = list.length - 1;
  const label = extraCount > 0
    ? `${first.programName} ve ${extraCount} program daha için yeniden başlatma sonrası bekleyen kalıntı taraması var.`
    : `${first.programName} için yeniden başlatma sonrası bekleyen kalıntı taraması var.`;

  root.innerHTML = `
    <div class="sw-glass sw-enter px-lg py-sm rounded-lg flex items-center justify-between gap-md flex-wrap">
      <div class="flex items-center gap-sm min-w-0">
        <span class="text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">${icons.search('w-4 h-4')}</span>
        <span class="font-body text-body-md text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(label)}</span>
      </div>
      <div class="flex items-center gap-sm shrink-0">
        <button id="pending-scan-now-btn" type="button" class="px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm hover:opacity-90 transition-opacity duration-state-change">Şimdi Tara</button>
        <button id="pending-scan-dismiss-btn" type="button" aria-label="Bekleyen tarama bildirimini kapat" class="p-xs text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">${icons.close('w-4 h-4')}</button>
      </div>
    </div>
  `;

  document.getElementById('pending-scan-now-btn')?.addEventListener('click', () => {
    openLeftoversModal(
      {
        id: first.programId || '',
        name: first.programName || '',
        publisher: first.publisher || '',
        installLocation: first.installLocation || '',
        uninstallString: first.uninstallString || '',
        registryPath: first.registryPath || '',
        kind: first.kind || 'desktop',
        browser: first.browser || '',
        profile: first.profile || '',
      },
      {
        pendingScanId: first.id,
        onResolved: () => {
          emit('pending');
        },
      },
    );
  });

  document.getElementById('pending-scan-dismiss-btn')?.addEventListener('click', () => {
    state.pendingBannerDismissed = true;
    renderPendingScanBanner();
  });
}
