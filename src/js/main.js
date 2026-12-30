import { api } from './api.js';
import {
  bindShellEvents,
  closeAllModals,
  renderPendingScanBanner,
  renderShellHtml,
  renderToast,
  renderUpdateToast,
  updateSidebarNavActive,
} from './shell.js';
import {
  applyLanguage,
  escapeHtml,
  isReload,
  navigate,
  notifyDataMutated,
  rememberTab,
  restoreTab,
  showToast,
  state,
  subscribe,
} from './state.js';
import { resolveInitialSelectedCategories } from './operationModel.js';
import { applyAppearance, loadCachedAppearance } from './theme.js';
import { renderBackup } from './views/backup.js';
import { renderDashboard } from './views/dashboard.js';
import { renderPrograms } from './views/programs.js';
import { renderReports } from './views/reports.js';
import { renderScheduler } from './views/scheduler.js';
import { renderSettings } from './views/settings.js';
import { renderShredder } from './views/shredder.js';
import { renderTools } from './views/tools.js';

// Global error guards so unexpected runtime issues never leave the UI frozen silently
window.addEventListener('error', (event) => {
  if (event?.message && !String(event.message).includes('ResizeObserver')) {
    console.error('[window.error]', event.error || event.message);
    showToast('Beklenmeyen bir arayüz hatası oluştu.', 'error');
  }
});

window.addEventListener('unhandledrejection', (event) => {
  const reason = event?.reason;
  let msg = '';
  if (reason instanceof Error) {
    msg = reason.message || String(reason);
  } else if (typeof reason === 'string') {
    msg = reason;
  } else if (reason && typeof reason === 'object' && 'message' in reason) {
    msg = String(reason.message || '');
  } else if (reason !== undefined && reason !== null) {
    try {
      msg = JSON.stringify(reason);
    } catch (_) {
      msg = String(reason);
    }
  }
  console.error('[unhandledrejection]', reason);
  showToast(msg || 'Beklenmeyen bir işlem hatası oluştu.', 'error');
});

const VIEW_RENDERERS = {
  dashboard: renderDashboard,
  programs: renderPrograms,
  shredder: renderShredder,
  tools: renderTools,
  scheduler: renderScheduler,
  reports: renderReports,
  backup: renderBackup,
  settings: renderSettings,
};

function renderCurrentView() {
  const root = document.getElementById('view-root');
  if (!root) return;
  document.getElementById('app')?.setAttribute('data-active-view', state.activeView);
  const renderer = VIEW_RENDERERS[state.activeView] || renderDashboard;
  try {
    renderer(root);
  } catch (err) {
    console.error('[renderCurrentView]', state.activeView, err);
    const detail = err instanceof Error ? err.message : String(err || 'Bilinmeyen hata');
    root.innerHTML = `
      <div class="sw-glass sw-enter p-2xl rounded-lg flex flex-col items-start gap-lg max-w-xl">
        <div class="flex flex-col gap-xs">
          <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Görünüm yüklenemedi</h2>
          <p class="font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">Bu sekme çizilirken beklenmeyen bir hata oluştu. Yeniden deneyebilir veya ana sayfaya dönebilirsiniz.</p>
          <span class="font-mono text-mono-sm text-destructive break-all">${escapeHtml(detail)}</span>
        </div>
        <div class="flex items-center gap-sm flex-wrap">
          <button id="view-err-retry" type="button" class="px-lg py-sm rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg hover:opacity-90">Yeniden Dene</button>
          <button id="view-err-home" type="button" class="px-lg py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg hover:opacity-90">Ana Sayfaya Dön</button>
        </div>
      </div>
    `;
    document.getElementById('view-err-retry')?.addEventListener('click', () => renderCurrentView());
    document.getElementById('view-err-home')?.addEventListener('click', () => navigate('dashboard'));
  }
}

function mountApp() {
  closeAllModals(true);
  const appEl = document.getElementById('app');
  if (!appEl) return;
  appEl.innerHTML = renderShellHtml();
  bindShellEvents();
  renderPendingScanBanner();
  renderCurrentView();
  renderToast();
  renderUpdateToast();
}

subscribe((event) => {
  if (event === 'navigate') {
    closeAllModals(true);
    document.getElementById('app')?.removeAttribute('data-restored-view');
    updateSidebarNavActive();
    renderCurrentView();
  } else if (event === 'lang' && document.getElementById('view-root')) {
    mountApp();
  } else if (event === 'toast') {
    renderToast();
  } else if (event === 'update') {
    renderUpdateToast();
  } else if (event === 'pending') {
    renderPendingScanBanner();
  } else if (event === 'data-mutated') {
    // Data invalidation only: never cancels running jobs or clears results.
    if (state.activeView === 'dashboard') {
      const root = document.getElementById('view-root');
      if (root) renderDashboard(root);
    }
  }
});

let tauriEventsBound = false;
function bindTauriEvents() {
  if (tauriEventsBound) return;
  const listen = window.__TAURI__?.event?.listen;
  if (typeof listen !== 'function') return;
  tauriEventsBound = true;
  listen('data-mutated', () => {
    notifyDataMutated();
  }).catch((err) => {
    tauriEventsBound = false;
    console.error('[tauri.listen data-mutated]', err);
  });
}

async function bootstrap() {
  // Apply cached appearance immediately for zero-flicker startup
  try {
    const cached = loadCachedAppearance();
    state.settings = { ...state.settings, ...cached };
    applyAppearance(cached, false);
  } catch (_) {}

  const views = Object.keys(VIEW_RENDERERS);
  const restoredView = restoreTab('view', views, null);
  let boot;

  try {
    const [bootData, shred] = await Promise.all([
      api.bootstrap(),
      api.listShredFiles().catch(() => ({ files: [] })),
    ]);
    boot = bootData;

    state.system = boot.system;
    state.appState = boot.state;
    if (boot.appSettings) {
      state.settings = { ...state.settings, ...boot.appSettings };
      applyAppearance(state.settings, true);
    }
    state.scanResult = boot.latestBackgroundScan || boot.state?.lastScanSnapshot || null;
    state.shredQueue = shred.files || [];
    state.updateInstallStatus = boot.updateInstallStatus || null;
    state.pendingScans = Array.isArray(boot.pendingScans) ? boot.pendingScans : [];

    state.selectedCategories = resolveInitialSelectedCategories(
      boot.state?.preferences?.selectedCategories,
    );
    if (boot.state?.preferences?.language) {
      applyLanguage(boot.state.preferences.language, false);
    }
  } catch (_) {
    // The standalone frontend can run without the desktop backend.
  }

  const startupTab = state.settings.startupTab;
  state.activeView = restoredView ?? (views.includes(startupTab) ? startupTab : 'dashboard');
  rememberTab('view', state.activeView);
  document.getElementById('app')?.toggleAttribute('data-restored-view', isReload);
  mountApp();
  bindTauriEvents();

  if (boot) {
    // Auto-check GitHub releases in background
    if (boot.state?.updater?.autoCheckOnStartup) {
      api.checkUpdates({
        githubOwner: boot.state.updater.githubOwner,
        githubRepo: boot.state.updater.githubRepo,
        includePrereleases: boot.state.updater.includePrereleases,
      }).then((res) => {
        state.updateResult = res;
        if (res.status === 'update_available') {
          state.updateDismissed = false;
          renderUpdateToast();
        }
      }).catch(() => {});
    }
  }
}

void bootstrap();
