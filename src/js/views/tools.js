import { api, isTauri } from '../api.js';
import { icons } from '../icons.js';
import * as shell from '../shell.js';
import { debounce, escapeHtml, formatBytes, notifyDataMutated, showToast, state, subscribe } from '../state.js';

let overview = null;
let overviewError = null;
let loading = false;
let thresholdMb = 500;
let threshLoading = false;
let diagDone = false;
let runningDiag = false;
let repairingRegistry = false;
let cleaningBrowser = false;
let cleaningDupes = false;
let cleaningLarge = false;
let activeModalCleanup = null;
let modalSessionId = 0;
let activeToolScanCount = 0;
let threshSeq = 0;
let overviewSeq = 0;
let pendingLargeCount = null; // { thresh, count }

subscribe((event) => {
  if (event === 'data-mutated') {
    overview = null;
    overviewError = null;
    pendingLargeCount = null;
  }
});

function getLiveToolsContainer(fallback) {
  if (fallback && fallback.isConnected) return fallback;
  return document.getElementById('view-root') || fallback;
}

function getFocusableElements(container) {
  if (!container) return [];
  return Array.from(
    container.querySelectorAll(
      'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])',
    ),
  ).filter((el) => el.offsetParent !== null || el === document.activeElement);
}

function closeActiveModal() {
  modalSessionId += 1;
  if (activeToolScanCount > 0) {
    api.cancelToolScans().catch(() => {});
  }
  if (activeModalCleanup) {
    activeModalCleanup();
    activeModalCleanup = null;
  }
  const root = document.getElementById('modal-root');
  if (root) root.innerHTML = '';
}

function mountModal(maxWidthClass, innerHtml) {
  const root = document.getElementById('modal-root');
  if (!root) return null;

  const previousActiveEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;

  // Clean up only the previous DOM listeners/registration; do NOT increment modalSessionId here.
  if (activeModalCleanup) {
    activeModalCleanup(false);
    activeModalCleanup = null;
  }

  root.innerHTML = `
    <div id="tool-modal-backdrop" class="fixed inset-0 z-50 flex items-center justify-center bg-black/55 backdrop-blur-md p-xl">
      <div id="tool-modal-dialog" role="dialog" aria-modal="true" class="sw-glass sw-enter w-full ${maxWidthClass} max-h-[calc(100vh-48px)] overflow-y-auto rounded-lg p-xl flex flex-col gap-lg">
        ${innerHtml}
      </div>
    </div>
  `;

  const dialog = document.getElementById('tool-modal-dialog');
  let registeredInStack = false;
  let cleaned = false;

  const onKey = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      closeActiveModal();
      return;
    }
    if (e.key === 'Tab' && dialog) {
      const focusables = getFocusableElements(dialog);
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  };

  if (typeof shell.registerModal === 'function') {
    try {
      shell.registerModal({
        id: 'tools-modal',
        containerEl: dialog,
        getContainerEl: () => document.getElementById('tool-modal-dialog'),
        onClose: closeActiveModal,
      });
      registeredInStack = true;
    } catch (_) {
      registeredInStack = false;
    }
  }
  if (!registeredInStack) {
    document.addEventListener('keydown', onKey);
  }

  activeModalCleanup = (restoreFocus = true) => {
    if (cleaned) return;
    cleaned = true;
    if (registeredInStack && typeof shell.unregisterModal === 'function') {
      try {
        shell.unregisterModal('tools-modal', { restoreFocus });
      } catch (_) {}
      registeredInStack = false;
    }
    document.removeEventListener('keydown', onKey);
    if (!registeredInStack && restoreFocus && previousActiveEl && previousActiveEl.isConnected) {
      try {
        previousActiveEl.focus();
      } catch (_) {}
    }
  };

  document.getElementById('tool-modal-close')?.addEventListener('click', closeActiveModal);
  document.getElementById('tool-modal-ok')?.addEventListener('click', closeActiveModal);
  document.getElementById('tool-modal-backdrop')?.addEventListener('click', (e) => {
    if (e.target.id === 'tool-modal-backdrop') closeActiveModal();
  });

  if (dialog) {
    const focusables = getFocusableElements(dialog);
    if (focusables.length > 0 && !dialog.contains(document.activeElement)) {
      focusables[0].focus();
    }
  }

  return root;
}

function extractCommandExecutable(cmd) {
  const raw = String(cmd || '').trim();
  if (!raw) return '';
  if (raw.startsWith('"')) {
    const end = raw.indexOf('"', 1);
    if (end > 1) return raw.slice(1, end);
  }
  const low = raw.toLowerCase();
  for (const ext of ['.exe', '.bat', '.cmd', '.lnk', '.msi']) {
    const idx = low.indexOf(ext);
    if (idx !== -1) return raw.slice(0, idx + ext.length).trim();
  }
  return raw;
}

function openLocationWithFeedback(targetPath) {
  if (!targetPath) return;
  api.openLocation(targetPath).catch((err) => {
    showToast(err?.message || 'Konum açılamadı.', 'error');
  });
}

async function refreshOverviewAfterMutation(thresh) {
  const myOverviewSeq = ++overviewSeq;
  try {
    const nextOv = await api.getToolsOverview(thresh, { refresh: true });
    if (myOverviewSeq === overviewSeq) {
      overview = nextOv;
      overviewError = null;
      pendingLargeCount = null;
    }
  } catch (refreshErr) {
    if (myOverviewSeq === overviewSeq) {
      overviewError = refreshErr?.message || 'Sistem araçları verileri yenilenemedi.';
    }
  }
}

export function renderTools(container) {
  const isOverviewLoading = !overview && loading;
  const startupCount = overview?.startupCount ?? 0;
  const dupBytes = overview?.duplicateBytes ?? 0;
  const regIssues = overview?.registryIssues ?? 0;
  const largeCount = pendingLargeCount && pendingLargeCount.thresh === thresholdMb
    ? pendingLargeCount.count
    : (overview?.largeFilesCount ?? 0);
  const browserBytes = overview?.browserTracesBytes ?? 0;
  const ctxCount = overview?.contextMenuCount ?? 0;

  const totalPotential = dupBytes + browserBytes;
  const thresholdLabel = thresholdMb >= 1024 ? '1 GB' : `${thresholdMb} MB`;

  const pillCls = (val) =>
    thresholdMb === val
      ? 'px-md py-xs rounded-full font-label text-label-sm bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary transition-colors duration-state-change'
      : 'px-md py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant transition-colors duration-state-change';

  const errorBannerHtml = overviewError
    ? `
      <section class="sw-glass rounded-lg p-lg flex items-center justify-between gap-md flex-wrap border border-destructive/30">
        <div class="flex flex-col min-w-0">
          <span class="font-title text-title-md text-destructive">Sistem araçları verileri yüklenemedi</span>
          <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant break-words">${escapeHtml(overviewError)}</span>
        </div>
        <button id="btn-tools-retry" type="button" class="px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm shrink-0">Tekrar Dene</button>
      </section>
    `
    : '';

  container.innerHTML = `
    <div class="sw-enter flex flex-col gap-lg w-full">
      ${errorBannerHtml}
      <!-- Top 2-Column Diagnostic Stage -->
      <section class="w-full grid grid-cols-1 xl:grid-cols-12 gap-lg items-stretch">
        <div class="xl:col-span-5 sw-glass relative overflow-hidden p-xl rounded-lg flex flex-col justify-between gap-lg">
          <div class="sw-halo absolute inset-0 pointer-events-none"></div>
          <div class="relative z-10 flex items-center gap-md">
            <div class="w-11 h-11 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary flex items-center justify-center shrink-0">
              ${icons.tools('w-5 h-5')}
            </div>
            <div class="flex flex-col min-w-0">
              <span class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Sistem Araçları</span>
              <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${isOverviewLoading ? 'Modüller taranıyor...' : (overviewError && !overview ? 'Modül verileri alınamadı' : (diagDone ? 'Tüm modüller güncel' : `6 modül hazır • ${formatBytes(totalPotential)} potansiyel`))}</span>
            </div>
          </div>

          <button id="btn-run-all-tools" type="button" ${runningDiag ? 'disabled' : ''} class="relative z-10 w-full inline-flex items-center justify-center gap-sm px-xl py-md rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary hover:opacity-90 transition-opacity duration-state-change ${runningDiag ? 'opacity-60' : ''}">
            ${icons.play('w-4 h-4')}
            <span class="font-label text-label-lg">${runningDiag ? 'Temizleniyor...' : (diagDone ? 'Temizlik Tamamlandı' : 'Hızlı Sistem Temizliği')}</span>
          </button>
        </div>

        <div class="xl:col-span-7 sw-glass p-xl rounded-lg flex flex-col justify-between gap-lg">
          <div class="grid grid-cols-3 gap-md">
            <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex flex-col gap-xs min-w-0">
              <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">Başlangıç Etkisi</span>
              <span class="font-headline text-headline-md tabular-nums text-light-on-surface dark:text-dark-on-surface">${isOverviewLoading ? '...' : `${startupCount} Öğe`}</span>
            </div>
            <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex flex-col gap-xs min-w-0">
              <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">Yinelenen Dosya</span>
              <span class="font-headline text-headline-md tabular-nums text-light-primary dark:text-dark-primary">${isOverviewLoading ? '...' : formatBytes(dupBytes)}</span>
            </div>
            <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex flex-col gap-xs min-w-0">
              <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">Kayıt Defteri</span>
              <span class="font-headline text-headline-md tabular-nums text-light-on-surface dark:text-dark-on-surface">${isOverviewLoading ? '...' : `${regIssues} Hata`}</span>
            </div>
          </div>

          <div class="flex items-center justify-between gap-md flex-wrap">
            <span class="font-label text-label-lg text-light-on-surface-variant dark:text-dark-on-surface-variant">Büyük Dosya Eşiği</span>
            <div class="flex items-center flex-wrap gap-xs bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 p-xs rounded-full">
              <button type="button" data-thresh="100" class="${pillCls(100)}">&gt; 100 MB</button>
              <button type="button" data-thresh="250" class="${pillCls(250)}">&gt; 250 MB</button>
              <button type="button" data-thresh="500" class="${pillCls(500)}">&gt; 500 MB</button>
              <button type="button" data-thresh="1024" class="${pillCls(1024)}">&gt; 1 GB</button>
            </div>
          </div>
        </div>
      </section>

      <!-- 6-Card Interactive Tool Studio Grid -->
      <section class="w-full grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-lg">
        <!-- Tool 1: Duplicate Finder -->
        <div class="sw-glass p-xl rounded-lg flex flex-col justify-between gap-lg">
          <div class="flex items-start justify-between gap-md">
            <div class="w-10 h-10 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary flex items-center justify-center shrink-0">${icons.copy('w-5 h-5')}</div>
            <span class="font-mono text-mono-sm tabular-nums px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface">${isOverviewLoading ? 'Yükleniyor...' : formatBytes(dupBytes)}</span>
          </div>
          <div class="flex flex-col gap-xs">
            <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">Yinelenen Dosya Bulucu</span>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">SHA-256 içerik eşleştirme</span>
          </div>
          <button type="button" id="tool-btn-dupes" class="w-full py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg hover:bg-light-primary hover:text-light-on-primary dark:hover:bg-dark-primary dark:hover:text-dark-on-primary transition-colors duration-state-change">Tara ve İncele</button>
        </div>

        <!-- Tool 2: Startup Manager -->
        <div class="sw-glass p-xl rounded-lg flex flex-col justify-between gap-lg">
          <div class="flex items-start justify-between gap-md">
            <div class="w-10 h-10 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary flex items-center justify-center shrink-0">${icons.bolt('w-5 h-5')}</div>
            <span class="font-mono text-mono-sm tabular-nums px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface">${isOverviewLoading ? 'Yükleniyor...' : `${startupCount} öğe`}</span>
          </div>
          <div class="flex flex-col gap-xs">
            <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">Başlangıç Yöneticisi</span>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Run, Startup &amp; Görev Zamanlayıcı</span>
          </div>
          <button type="button" id="tool-btn-autorun" class="w-full py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg hover:bg-light-primary hover:text-light-on-primary dark:hover:bg-dark-primary dark:hover:text-dark-on-primary transition-colors duration-state-change">Yönet</button>
        </div>

        <!-- Tool 3: Large File Hunter -->
        <div class="sw-glass p-xl rounded-lg flex flex-col justify-between gap-lg">
          <div class="flex items-start justify-between gap-md">
            <div class="w-10 h-10 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary flex items-center justify-center shrink-0">${icons.search('w-5 h-5')}</div>
            <span id="tool-large-badge" class="font-mono text-mono-sm tabular-nums px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface">${isOverviewLoading || threshLoading ? 'Taranıyor...' : `${largeCount} dosya`}</span>
          </div>
          <div class="flex flex-col gap-xs">
            <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">Büyük Dosya Avcısı</span>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Eşik: &gt; ${thresholdLabel} • Klasör/Sürücü seçimi</span>
          </div>
          <button type="button" id="tool-btn-large" class="w-full py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg hover:bg-light-primary hover:text-light-on-primary dark:hover:bg-dark-primary dark:hover:text-dark-on-primary transition-colors duration-state-change">Dosyaları Tara</button>
        </div>

        <!-- Tool 4: Registry Repair -->
        <div class="sw-glass p-xl rounded-lg flex flex-col justify-between gap-lg">
          <div class="flex items-start justify-between gap-md">
            <div class="w-10 h-10 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary flex items-center justify-center shrink-0">${icons.typeKey('w-5 h-5')}</div>
            <span class="font-mono text-mono-sm tabular-nums px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface">${isOverviewLoading ? 'Yükleniyor...' : `${regIssues} anahtar`}</span>
          </div>
          <div class="flex flex-col gap-xs">
            <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">Kayıt Defteri Onarımı</span>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Otomatik yedekli</span>
          </div>
          <button type="button" id="tool-btn-registry" ${repairingRegistry ? 'disabled' : ''} class="w-full py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg hover:bg-light-primary hover:text-light-on-primary dark:hover:bg-dark-primary dark:hover:text-dark-on-primary transition-colors duration-state-change ${repairingRegistry ? 'opacity-60' : ''}">${repairingRegistry ? 'Onarılıyor...' : 'Onar'}</button>
        </div>

        <!-- Tool 5: Browser Traces -->
        <div class="sw-glass p-xl rounded-lg flex flex-col justify-between gap-lg">
          <div class="flex items-start justify-between gap-md">
            <div class="w-10 h-10 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary flex items-center justify-center shrink-0">${icons.globe('w-5 h-5')}</div>
            <span class="font-mono text-mono-sm tabular-nums px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface">${isOverviewLoading ? 'Yükleniyor...' : formatBytes(browserBytes)}</span>
          </div>
          <div class="flex flex-col gap-xs">
            <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">Tarayıcı Önbelleği</span>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Güvenli HTTP önbelleği</span>
          </div>
          <button type="button" id="tool-btn-browser" ${cleaningBrowser ? 'disabled' : ''} class="w-full py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg hover:bg-light-primary hover:text-light-on-primary dark:hover:bg-dark-primary dark:hover:text-dark-on-primary transition-colors duration-state-change ${cleaningBrowser ? 'opacity-60' : ''}">${cleaningBrowser ? 'Temizleniyor...' : 'Önbelleği Temizle'}</button>
        </div>

        <!-- Tool 6: Context Menu -->
        <div class="sw-glass p-xl rounded-lg flex flex-col justify-between gap-lg">
          <div class="flex items-start justify-between gap-md">
            <div class="w-10 h-10 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary flex items-center justify-center shrink-0">${icons.list('w-5 h-5')}</div>
            <span class="font-mono text-mono-sm tabular-nums px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface">${isOverviewLoading ? 'Yükleniyor...' : `${ctxCount} öğe`}</span>
          </div>
          <div class="flex flex-col gap-xs">
            <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">Sağ Tık Menüsü</span>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Dosya ve masaüstü sağ tık menüsü kısayolları</span>
          </div>
          <button type="button" id="tool-btn-ctx" class="w-full py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg hover:bg-light-primary hover:text-light-on-primary dark:hover:bg-dark-primary dark:hover:text-dark-on-primary transition-colors duration-state-change">İncele</button>
        </div>
      </section>
    </div>
  `;

  document.getElementById('btn-tools-retry')?.addEventListener('click', () => {
    overviewError = null;
    overview = null;
    if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
  });

  // Threshold pills: refresh ONLY the Large File Hunter scan (not all 6 modules).
  container.querySelectorAll('[data-thresh]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const nextThresh = Number(btn.getAttribute('data-thresh')) || 500;
      thresholdMb = nextThresh;
      threshLoading = true;
      const mySeq = ++threshSeq;
      if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
      try {
        await api.cancelToolScans().catch(() => {});
        const lf = await api.scanLargeFiles(nextThresh, null);
        if (mySeq !== threshSeq) return;
        const nextCount = (lf?.items || []).length;
        pendingLargeCount = { thresh: nextThresh, count: nextCount };
        if (overview) {
          overview.largeFilesCount = nextCount;
          overview.largeFiles = lf;
        }
      } catch (err) {
        if (mySeq === threshSeq) {
          showToast(err.message || 'Büyük dosya eşiği güncellenemedi.', 'error');
        }
      } finally {
        if (mySeq === threshSeq) {
          threshLoading = false;
          if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
        }
      }
    });
  });

  // Quick diagnostics (performs real cleanup — show transparent summary first)
  document.getElementById('btn-run-all-tools')?.addEventListener('click', async () => {
    if (runningDiag) return;
    const confirmed = window.confirm(
      `Hızlı Sistem Temizliği şunları yapacak:\n• Yinelenen kopyalar Çöp Kutusu'na taşınır\n• Bozuk HKCU kaldırma kayıtları (.reg yedeği alınarak) temizlenir\n• Tarayıcı HTTP önbelleği Çöp Kutusu'na taşınır\n\nDevam etmek istiyor musunuz?`,
    );
    if (!confirmed) return;
    runningDiag = true;
    if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
    try {
      showToast('Hızlı sistem temizliği çalışıyor...');
      const res = await api.runDiagnostics();
      diagDone = true;
      notifyDataMutated();
      showToast(
        `Tamamlandı: ${res.duplicatesRemoved} yinelenen, ${res.browserTracesRemoved} önbellek, ${res.registryRepaired} kayıt (${formatBytes(res.duplicatesFreed + res.browserTracesFreed)})`,
        'success',
      );
      await refreshOverviewAfterMutation(thresholdMb);
    } catch (err) {
      showToast(err.message || 'Temizlik başarısız.', 'error');
    } finally {
      runningDiag = false;
      if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
    }
  });

  // ── 1. Duplicate File Finder Modal ─────────────────────────────────────────
  const openDuplicatesModal = async () => {
    const mySession = ++modalSessionId;
    let scanResult = null;
    let dupeScanError = null;
    let loadingDupes = true;
    const selectedPaths = new Set();
    const bytesByPath = new Map();
    let selectedBytes = 0;

    const renderDupes = () => {
      if (mySession !== modalSessionId) return;
      const groups = scanResult?.groups || [];
      const scanned = scanResult?.scannedPaths || [];
      const scannedText = scanned.length > 0 ? scanned.join(' • ') : 'Kullanıcı klasörleri';

      let bodyHtml = '';
      if (loadingDupes) {
        bodyHtml = `<div class="py-2xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">Yinelenen dosyalar SHA-256 ile taranıyor...</div>`;
      } else if (dupeScanError) {
        bodyHtml = `<div class="py-2xl text-center font-body text-body-md text-destructive">Tarama başarısız: ${escapeHtml(dupeScanError)}</div>`;
      } else if (groups.length === 0) {
        bodyHtml = `<div class="py-2xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">Yinelenen dosya bulunamadı.</div>`;
      } else {
        bodyHtml = groups.map((g, gIdx) => {
          const shortHash = String(g.sha256 || '').slice(0, 10);
          const filesHtml = (g.paths || []).map((filePath, fIdx) => {
            const isOriginal = fIdx === 0;
            const fileName = String(filePath).split(/[\\/]/).pop() || filePath;
            const checked = selectedPaths.has(filePath);
            return `
              <div class="flex items-center justify-between gap-md px-sm py-xs rounded-sm hover:bg-light-surface-container-high/50 dark:hover:bg-dark-surface-container-highest/40">
                <label class="flex items-center gap-sm min-w-0 cursor-pointer flex-1">
                  <input type="checkbox" data-dup-cb="${escapeHtml(filePath)}" data-dup-size="${Number(g.sizeBytes) || 0}" ${checked ? 'checked' : ''} class="w-4 h-4 rounded-sm accent-[var(--sw-accent)] shrink-0" />
                  <div class="flex flex-col min-w-0">
                    <div class="flex items-center gap-xs">
                      <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(fileName)}</span>
                      ${isOriginal ? '<span class="px-xs py-0.5 rounded-full bg-light-surface-container-highest dark:bg-dark-surface-container-highest font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">Orijinal</span>' : ''}
                    </div>
                    <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${escapeHtml(filePath)}</span>
                  </div>
                </label>
                <button type="button" data-dup-loc="${escapeHtml(filePath)}" class="px-sm py-xs rounded-full bg-light-surface-container-high dark:bg-dark-surface-container-highest font-label text-label-sm text-light-on-surface dark:text-dark-on-surface shrink-0">Konum</button>
              </div>
            `;
          }).join('');

          return `
            <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex flex-col gap-xs">
              <div class="flex items-center justify-between gap-md pb-xs border-b border-light-outline-variant/40 dark:border-dark-outline-variant/60">
                <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Grup ${gIdx + 1} • ${g.paths.length} kopya • SHA-256 ${escapeHtml(shortHash)}</span>
                <span class="font-mono text-mono-sm tabular-nums text-light-primary dark:text-dark-primary">${formatBytes(g.sizeBytes)} / dosya</span>
              </div>
              <div class="flex flex-col gap-xs">${filesHtml}</div>
            </div>
          `;
        }).join('');
      }

      bytesByPath.clear();
      selectedBytes = 0;
      for (const g of groups) {
        for (const p of g.paths || []) {
          const size = Number(g.sizeBytes) || 0;
          bytesByPath.set(p, (bytesByPath.get(p) || 0) + size);
          if (selectedPaths.has(p)) selectedBytes += size;
        }
      }

      const subtitleText = loadingDupes
        ? 'Taranıyor...'
        : dupeScanError
          ? 'Tarama başarısız'
          : scanResult
            ? `${groups.length} grup • ${scanResult.duplicateCount} kopya • ${formatBytes(scanResult.reclaimableBytes)}`
            : 'Sonuç yok';

      const cleanBtnDisabled = selectedPaths.size === 0 || loadingDupes || cleaningDupes;
      const root = mountModal('max-w-[820px]', `
        <div class="flex items-center justify-between gap-md">
          <div class="flex flex-col min-w-0">
            <h3 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Yinelenen Dosyalar</h3>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${subtitleText}</span>
          </div>
          <button id="tool-modal-close" type="button" aria-label="Kapat" class="text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">${icons.close('w-5 h-5')}</button>
        </div>

        <div class="px-md py-xs rounded-sm bg-light-surface-container/60 dark:bg-dark-surface-container-high/40 font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">Taranan klasörler: ${escapeHtml(scannedText)}</div>

        <div class="max-h-[380px] overflow-y-auto flex flex-col gap-sm pr-xs">${bodyHtml}</div>

        <div class="flex items-center justify-between gap-md pt-sm border-t border-light-outline-variant/50 dark:border-dark-outline-variant/60 flex-wrap">
          <button id="tool-modal-ok" type="button" class="px-lg py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg">Kapat</button>
          <button id="dup-clean-btn" type="button" ${cleanBtnDisabled ? 'disabled' : ''} class="px-xl py-sm rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg hover:opacity-90 ${cleanBtnDisabled ? 'opacity-50' : ''}">
            <span id="dup-clean-lbl">${cleaningDupes ? 'Temizleniyor...' : `Seçilenleri Çöp Kutusuna Taşı (${selectedPaths.size} • ${formatBytes(selectedBytes)})`}</span>
          </button>
        </div>
      `);
      if (!root) return;

      const syncDupBtn = () => {
        const lbl = document.getElementById('dup-clean-lbl');
        const btn = document.getElementById('dup-clean-btn');
        if (lbl) {
          lbl.textContent = cleaningDupes
            ? 'Temizleniyor...'
            : `Seçilenleri Çöp Kutusuna Taşı (${selectedPaths.size} • ${formatBytes(selectedBytes)})`;
        }
        if (btn) {
          btn.disabled = selectedPaths.size === 0 || loadingDupes || cleaningDupes;
          btn.classList.toggle('opacity-50', btn.disabled);
        }
      };

      root.querySelectorAll('[data-dup-cb]').forEach((cb) => {
        cb.addEventListener('change', () => {
          const p = cb.getAttribute('data-dup-cb');
          if (cb.checked !== selectedPaths.has(p)) {
            selectedBytes += (cb.checked ? 1 : -1) * (bytesByPath.get(p) || 0);
          }
          if (cb.checked) selectedPaths.add(p);
          else selectedPaths.delete(p);
          syncDupBtn();
        });
      });

      root.querySelectorAll('[data-dup-loc]').forEach((b) => {
        b.addEventListener('click', () => {
          openLocationWithFeedback(b.getAttribute('data-dup-loc'));
        });
      });

      document.getElementById('dup-clean-btn')?.addEventListener('click', async () => {
        if (cleaningDupes) return;
        const paths = Array.from(selectedPaths);
        if (paths.length === 0) return;
        cleaningDupes = true;
        syncDupBtn();
        try {
          const res = await api.cleanDuplicates(paths);
          notifyDataMutated();
          showToast(`${res.removed} dosya Çöp Kutusuna taşındı (${formatBytes(res.bytesFreed)}).`, 'success');
          if (mySession !== modalSessionId) return;

          const nextOv = await api.getToolsOverview(thresholdMb, { refresh: true }).catch(() => overview);
          if (mySession !== modalSessionId) return;
          overview = nextOv;
          pendingLargeCount = null;
          if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));

          selectedPaths.clear();
          dupeScanError = null;
          scanResult = null;
          loadingDupes = true;
          renderDupes();
          activeToolScanCount += 1;
          try {
            const rescanned = await api.scanDuplicates();
            if (mySession !== modalSessionId) return;
            scanResult = rescanned;
            for (const g of scanResult.groups || []) {
              for (const p of (g.paths || []).slice(1)) selectedPaths.add(p);
            }
          } catch (scanErr) {
            if (mySession !== modalSessionId) return;
            dupeScanError = scanErr?.message || 'Yeniden tarama başarısız.';
            scanResult = null;
            showToast(dupeScanError, 'error');
          } finally {
            activeToolScanCount = Math.max(0, activeToolScanCount - 1);
            if (mySession === modalSessionId) {
              loadingDupes = false;
              renderDupes();
            }
          }
        } catch (err) {
          showToast(err.message || 'Temizlik başarısız.', 'error');
        } finally {
          cleaningDupes = false;
          if (mySession === modalSessionId) syncDupBtn();
        }
      });
    };

    renderDupes();
    activeToolScanCount += 1;
    try {
      scanResult = await api.scanDuplicates();
      if (mySession !== modalSessionId) return;
      for (const g of scanResult.groups || []) {
        for (const p of (g.paths || []).slice(1)) selectedPaths.add(p);
      }
      if (overview) {
        overview.duplicateBytes = scanResult.reclaimableBytes;
      }
    } catch (err) {
      if (mySession !== modalSessionId) return;
      dupeScanError = err?.message || 'Yinelenen dosyalar taranamadı.';
      scanResult = null;
      showToast(dupeScanError, 'error');
    } finally {
      activeToolScanCount = Math.max(0, activeToolScanCount - 1);
      if (mySession === modalSessionId) {
        loadingDupes = false;
        renderDupes();
      }
    }
  };

  document.getElementById('tool-btn-dupes')?.addEventListener('click', openDuplicatesModal);

  // ── 2. Startup / Autorun Manager Modal ─────────────────────────────────────
  const openAutorunModal = async () => {
    const mySession = ++modalSessionId;
    let items = [];
    let filterType = 'all';
    let query = '';
    let loadingAr = true;
    const busyAutorunIds = new Set();

    const buildArListHtml = () => {
      const q = query.trim().toLowerCase();
      const filtered = items.filter((it) => {
        if (filterType !== 'all' && it.sourceType !== filterType) return false;
        if (!q) return true;
        return `${it.name || ''} ${it.command || ''} ${it.location || ''}`.toLowerCase().includes(q);
      });

      if (loadingAr) {
        return '<div class="py-2xl text-center font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Başlangıç öğeleri yükleniyor...</div>';
      }
      if (filtered.length === 0) {
        return '<div class="py-lg text-center font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Eşleşen başlangıç öğesi bulunamadı.</div>';
      }
      return filtered.map((it) => {
        const exePath = extractCommandExecutable(it.command);
        const on = Boolean(it.enabled);
        const busy = busyAutorunIds.has(it.id);
        return `
          <div class="flex items-center justify-between px-md py-sm rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 gap-md sw-row-opt">
            <div class="flex flex-col min-w-0">
              <div class="flex items-center gap-xs">
                <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(it.name)}</span>
                <span class="px-xs py-0.5 rounded-full bg-light-surface-container-highest dark:bg-dark-surface-container-highest font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">${escapeHtml(it.location)}</span>
              </div>
              <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${escapeHtml(it.command || '—')}</span>
            </div>
            <div class="flex items-center gap-sm shrink-0">
              ${exePath ? `<button type="button" data-ar-loc="${escapeHtml(exePath)}" class="px-sm py-xs rounded-full bg-light-surface-container-high dark:bg-dark-surface-container-highest font-label text-label-sm text-light-on-surface dark:text-dark-on-surface">Konum</button>` : ''}
              <button type="button" role="switch" aria-checked="${on}" aria-label="${escapeHtml(it.name)}" ${busy ? 'disabled' : ''} data-ar-id="${escapeHtml(it.id)}" data-ar-name="${escapeHtml(it.name)}" data-ar-next="${!on}" class="w-11 h-6 rounded-full ${on ? 'bg-light-primary dark:bg-dark-primary justify-end' : 'bg-light-surface-container-highest dark:bg-dark-surface-container-highest justify-start'} p-1 transition-colors duration-state-change flex items-center shrink-0 ${busy ? 'opacity-60' : ''}">
                <span class="w-4 h-4 rounded-full ${on ? 'bg-light-on-primary dark:bg-dark-on-primary' : 'bg-light-on-surface-variant dark:bg-dark-on-surface-variant'}"></span>
              </button>
            </div>
          </div>
        `;
      }).join('');
    };

    const bindArListEvents = (listRoot) => {
      if (!listRoot) return;
      listRoot.querySelectorAll('[data-ar-loc]').forEach((b) => {
        b.addEventListener('click', () => {
          openLocationWithFeedback(b.getAttribute('data-ar-loc'));
        });
      });

      listRoot.querySelectorAll('[data-ar-id]').forEach((b) => {
        b.addEventListener('click', async () => {
          const id = b.getAttribute('data-ar-id');
          if (!id || busyAutorunIds.has(id)) return;
          busyAutorunIds.add(id);
          b.disabled = true;
          try {
            const res = await api.toggleAutorun(
              id,
              b.getAttribute('data-ar-name'),
              b.getAttribute('data-ar-next') === 'true',
            );
            if (mySession !== modalSessionId) return;
            if (res?.ok === false) {
              showToast('Başlangıç ayarı değiştirilemedi (yönetici izni gerekebilir).', 'error');
              return;
            }
            if (Array.isArray(res?.items)) {
              items = res.items;
              if (overview) overview.startupCount = items.length;
            }
            state.telemetry = null;
            showToast('Başlangıç ayarı güncellendi.', 'success');
            if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
          } catch (err) {
            if (mySession === modalSessionId) {
              showToast(err.message || 'Başlangıç ayarı güncellenemedi.', 'error');
            }
          } finally {
            busyAutorunIds.delete(id);
            if (mySession === modalSessionId) renderAr();
          }
        });
      });
    };

    const renderAr = () => {
      if (mySession !== modalSessionId) return;
      const enabledCount = items.filter((it) => it.enabled).length;
      const disabledCount = items.length - enabledCount;

      const tabCls = (t) =>
        filterType === t
          ? 'px-md py-xs rounded-full font-label text-label-sm bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary'
          : 'px-md py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant';

      const root = mountModal('max-w-[780px]', `
        <div class="flex items-center justify-between gap-md">
          <div class="flex flex-col">
            <h3 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Başlangıç Öğeleri</h3>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${items.length} öğe • ${enabledCount} etkin, ${disabledCount} devre dışı</span>
          </div>
          <button id="tool-modal-close" type="button" aria-label="Kapat" class="text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">${icons.close('w-5 h-5')}</button>
        </div>

        <div class="flex items-center justify-between gap-md flex-wrap">
          <div class="flex items-center gap-xs flex-wrap">
            <button type="button" data-ar-tab="all" class="${tabCls('all')}">Tümü (${items.length})</button>
            <button type="button" data-ar-tab="registry" class="${tabCls('registry')}">Kayıt Defteri</button>
            <button type="button" data-ar-tab="startup_folder" class="${tabCls('startup_folder')}">Klasör</button>
            <button type="button" data-ar-tab="scheduled_task" class="${tabCls('scheduled_task')}">Görev Zamanlayıcı</button>
          </div>
          <input id="ar-search" type="text" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" role="searchbox" aria-autocomplete="none" value="${escapeHtml(query)}" placeholder="Ara..." class="sw-pill-bar rounded-full px-md py-xs text-body-sm text-light-on-surface dark:text-dark-on-surface placeholder-light-on-surface-variant dark:placeholder-dark-on-surface-variant w-[180px] focus:outline-none" />
        </div>

        <div id="ar-list" class="max-h-[360px] overflow-y-auto flex flex-col gap-xs pr-xs">${buildArListHtml()}</div>

        <div class="flex justify-end">
          <button id="tool-modal-ok" type="button" class="px-lg py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg">Kapat</button>
        </div>
      `);
      if (!root) return;

      root.querySelectorAll('[data-ar-tab]').forEach((b) => {
        b.addEventListener('click', () => {
          filterType = b.getAttribute('data-ar-tab') || 'all';
          renderAr();
        });
      });

      const applyArSearch = debounce((val) => {
        query = val;
        const listEl = document.getElementById('ar-list');
        if (listEl) {
          listEl.innerHTML = buildArListHtml();
          bindArListEvents(listEl);
        }
      }, 120);

      document.getElementById('ar-search')?.addEventListener('input', (e) => {
        applyArSearch(e.target.value);
      });

      bindArListEvents(document.getElementById('ar-list'));
    };

    renderAr();
    try {
      const res = await api.getAutorun();
      if (mySession !== modalSessionId) return;
      items = res.items || [];
      if (overview) overview.startupCount = items.length;
    } catch (err) {
      if (mySession !== modalSessionId) return;
      showToast(err.message || 'Başlangıç öğeleri alınamadı.', 'error');
    } finally {
      if (mySession === modalSessionId) {
        loadingAr = false;
        renderAr();
      }
    }
  };

  document.getElementById('tool-btn-autorun')?.addEventListener('click', openAutorunModal);

  // ── 3. Large File Hunter Modal ─────────────────────────────────────────────
  const openLargeFilesModal = async () => {
    const mySession = ++modalSessionId;
    let scanSeq = 0;
    let drives = [];
    let selectedPath = null; // null = user profile
    let modalThresh = thresholdMb;
    let loadingLarge = true;
    let largeScanError = null;
    let scanRes = { items: [], scannedPaths: [], filesScanned: 0 };
    const selectedLargePaths = new Set();

    const syncMainLargeCountAfterDelete = (prevOverview) => {
      if (!selectedPath && modalThresh === thresholdMb) {
        const nextCount = (scanRes.items || []).length;
        pendingLargeCount = { thresh: thresholdMb, count: nextCount };
        if (prevOverview) {
          overview = { ...prevOverview, largeFilesCount: nextCount };
        }
        if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
      } else {
        if (prevOverview) {
          overview = prevOverview;
        }
        const myOverviewSeq = ++overviewSeq;
        api.getToolsOverview(thresholdMb, { refresh: true })
          .then((nextOv) => {
            if (myOverviewSeq !== overviewSeq) return;
            overview = nextOv;
            overviewError = null;
            pendingLargeCount = null;
            if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
          })
          .catch(() => {});
      }
    };

    const syncBulkDeleteBtn = () => {
      const items = scanRes?.items || [];
      let totalBytes = 0;
      let count = 0;
      for (const it of items) {
        if (selectedLargePaths.has(it.path)) {
          totalBytes += Number(it.sizeBytes) || 0;
          count += 1;
        }
      }
      const lbl = document.getElementById('lf-bulk-lbl');
      const btn = document.getElementById('lf-bulk-del');
      if (lbl) {
        lbl.textContent = cleaningLarge
          ? 'Taşınıyor...'
          : `Seçilenleri Çöp Kutusuna Taşı (${count} • ${formatBytes(totalBytes)})`;
      }
      if (btn) {
        const dis = count === 0 || loadingLarge || cleaningLarge;
        btn.disabled = dis;
        btn.classList.toggle('opacity-50', dis);
      }
    };

    const runLargeScan = async () => {
      const mySeq = ++scanSeq;
      if (activeToolScanCount > 0) {
        await api.cancelToolScans().catch(() => {});
      }
      if (mySession !== modalSessionId || mySeq !== scanSeq) return;
      loadingLarge = true;
      selectedLargePaths.clear();
      largeScanError = null;
      scanRes = { items: [], scannedPaths: [], filesScanned: 0 };
      renderLarge();
      activeToolScanCount += 1;
      try {
        const res = await api.scanLargeFiles(modalThresh, selectedPath);
        if (mySession !== modalSessionId || mySeq !== scanSeq) return;
        scanRes = res;
        if (!selectedPath && modalThresh === thresholdMb) {
          const nextCount = (scanRes.items || []).length;
          pendingLargeCount = { thresh: thresholdMb, count: nextCount };
          if (overview) {
            overview.largeFilesCount = nextCount;
          }
          if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
        }
      } catch (err) {
        if (mySession !== modalSessionId || mySeq !== scanSeq) return;
        largeScanError = err?.message || 'Büyük dosyalar taranamadı.';
        scanRes = { items: [], scannedPaths: [], filesScanned: 0 };
        showToast(largeScanError, 'error');
      } finally {
        activeToolScanCount = Math.max(0, activeToolScanCount - 1);
        if (mySession === modalSessionId && mySeq === scanSeq) {
          loadingLarge = false;
          renderLarge();
        }
      }
    };

    const renderLarge = () => {
      if (mySession !== modalSessionId) return;
      const items = scanRes?.items || [];
      const scannedLabel = (scanRes?.scannedPaths || []).length > 0
        ? scanRes.scannedPaths.join(' • ')
        : (selectedPath || 'Kullanıcı Profili');
      const tLabel = modalThresh >= 1024 ? '1 GB' : `${modalThresh} MB`;

      const locPill = (pathVal, label) => {
        const active = selectedPath === pathVal;
        return `<button type="button" data-lf-path="${pathVal === null ? '__USER__' : escapeHtml(pathVal)}" class="px-sm py-xs rounded-full font-label text-label-sm ${active ? 'bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary' : 'bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant'}">${escapeHtml(label)}</button>`;
      };

      const thrPill = (val, label) => {
        const active = modalThresh === val;
        return `<button type="button" data-lf-thr="${val}" class="px-sm py-xs rounded-full font-label text-label-sm ${active ? 'bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary' : 'text-light-on-surface-variant dark:text-dark-on-surface-variant'}">${label}</button>`;
      };

      const headerSubtitle = loadingLarge
        ? 'Dosyalar taranıyor...'
        : largeScanError
          ? 'Tarama başarısız'
          : `${items.length} dosya bulundu • ${scanRes.filesScanned || 0} dosya incelendi`;

      const bodyHtml = loadingLarge
        ? `<div class="py-2xl text-center font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Dosyalar taranıyor...</div>`
        : largeScanError
          ? `<div class="py-2xl text-center font-body text-body-sm text-destructive">Tarama başarısız: ${escapeHtml(largeScanError)}</div>`
          : items.length === 0
            ? `<div class="py-2xl text-center font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">&gt; ${tLabel} üzerinde dosya bulunamadı (${scanRes.filesScanned || 0} dosya tarandı).</div>`
            : items.map((f, idx) => {
                const checked = selectedLargePaths.has(f.path);
                return `
                  <div class="flex items-center justify-between px-md py-sm rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 gap-md sw-row-opt">
                    <label class="flex items-center gap-sm min-w-0 cursor-pointer flex-1">
                      <input type="checkbox" data-lf-cb="${idx}" ${checked ? 'checked' : ''} class="w-4 h-4 rounded-sm accent-[var(--sw-accent)] shrink-0" />
                      <div class="flex flex-col min-w-0">
                        <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(f.name || f.path)}</span>
                        <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${escapeHtml(f.path)}</span>
                      </div>
                    </label>
                    <div class="flex items-center gap-xs shrink-0">
                      <span class="font-mono text-mono-sm tabular-nums text-light-primary dark:text-dark-primary mr-xs">${formatBytes(f.sizeBytes)}</span>
                      <button type="button" data-large-loc="${idx}" class="px-sm py-xs rounded-full bg-light-surface-container-high dark:bg-dark-surface-container-highest font-label text-label-sm text-light-on-surface dark:text-dark-on-surface">Konum</button>
                      <button type="button" data-large-del="${idx}" ${cleaningLarge ? 'disabled' : ''} class="px-sm py-xs rounded-full bg-light-surface-container-high dark:bg-dark-surface-container-highest font-label text-label-sm text-destructive ${cleaningLarge ? 'opacity-50' : ''}">Çöp Kutusu</button>
                    </div>
                  </div>
                `;
              }).join('');

      const root = mountModal('max-w-[860px]', `
        <div class="flex items-center justify-between gap-md">
          <div class="flex flex-col min-w-0">
            <h3 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Büyük Dosya Avcısı (&gt; ${tLabel})</h3>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${headerSubtitle}</span>
          </div>
          <button id="tool-modal-close" type="button" aria-label="Kapat" class="text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">${icons.close('w-5 h-5')}</button>
        </div>

        <div class="flex items-center justify-between gap-sm flex-wrap">
          <div class="flex items-center gap-xs flex-wrap">
            ${locPill(null, 'Kullanıcı Profili')}
            ${drives.map((d) => locPill(d.rootPath, `${d.letter}:\\`)).join('')}
            ${isTauri() ? `<button type="button" id="lf-pick-folder" class="px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface dark:text-dark-on-surface">Klasör Seç...</button>` : ''}
          </div>
          <div class="flex items-center gap-xs bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 p-xs rounded-full">
            ${thrPill(100, '> 100 MB')}
            ${thrPill(250, '> 250 MB')}
            ${thrPill(500, '> 500 MB')}
            ${thrPill(1024, '> 1 GB')}
          </div>
        </div>

        <div class="px-md py-xs rounded-sm bg-light-surface-container/60 dark:bg-dark-surface-container-high/40 font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">Taranan konum: ${escapeHtml(scannedLabel)}</div>

        <div class="max-h-[340px] overflow-y-auto flex flex-col gap-xs pr-xs">${bodyHtml}</div>

        <div class="flex items-center justify-between gap-md pt-sm border-t border-light-outline-variant/50 dark:border-dark-outline-variant/60 flex-wrap">
          <button id="tool-modal-ok" type="button" class="px-lg py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg">Kapat</button>
          <button id="lf-bulk-del" type="button" disabled class="px-xl py-sm rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg hover:opacity-90 opacity-50">
            <span id="lf-bulk-lbl">Seçilenleri Çöp Kutusuna Taşı (0 • 0 B)</span>
          </button>
        </div>
      `);
      if (!root) return;
      syncBulkDeleteBtn();

      root.querySelectorAll('[data-lf-path]').forEach((b) => {
        b.addEventListener('click', () => {
          const val = b.getAttribute('data-lf-path');
          selectedPath = val === '__USER__' ? null : val;
          void runLargeScan();
        });
      });

      root.querySelectorAll('[data-lf-thr]').forEach((b) => {
        b.addEventListener('click', () => {
          modalThresh = Number(b.getAttribute('data-lf-thr')) || 500;
          void runLargeScan();
        });
      });

      document.getElementById('lf-pick-folder')?.addEventListener('click', async () => {
        const picked = await api.pickSingleFolderNative().catch(() => null);
        if (picked && mySession === modalSessionId) {
          selectedPath = picked;
          void runLargeScan();
        }
      });

      root.querySelectorAll('[data-lf-cb]').forEach((cb) => {
        cb.addEventListener('change', () => {
          const item = items[Number(cb.getAttribute('data-lf-cb'))];
          if (!item?.path) return;
          if (cb.checked) selectedLargePaths.add(item.path);
          else selectedLargePaths.delete(item.path);
          syncBulkDeleteBtn();
        });
      });

      root.querySelectorAll('[data-large-loc]').forEach((b) => {
        b.addEventListener('click', () => {
          const item = items[Number(b.getAttribute('data-large-loc'))];
          if (item?.path) openLocationWithFeedback(item.path);
        });
      });

      root.querySelectorAll('[data-large-del]').forEach((b) => {
        b.addEventListener('click', async () => {
          if (cleaningLarge) return;
          const idx = Number(b.getAttribute('data-large-del'));
          const item = items[idx];
          if (!item?.path) return;
          const prevOverview = overview;
          let deleted = false;
          cleaningLarge = true;
          b.disabled = true;
          syncBulkDeleteBtn();
          try {
            await api.deletePath(item.path);
            deleted = true;
            notifyDataMutated();
            if (mySession !== modalSessionId) return;
            selectedLargePaths.delete(item.path);
            scanRes.items = items.filter((_, i) => i !== idx);
            syncMainLargeCountAfterDelete(prevOverview);
            showToast(`${item.name} Çöp Kutusuna taşındı.`, 'success');
          } catch (err) {
            if (mySession === modalSessionId) {
              showToast(err.message || 'Silme başarısız.', 'error');
              b.disabled = false;
            }
          } finally {
            cleaningLarge = false;
            if (mySession === modalSessionId) {
              if (deleted) renderLarge();
              else syncBulkDeleteBtn();
            }
          }
        });
      });

      document.getElementById('lf-bulk-del')?.addEventListener('click', async () => {
        if (cleaningLarge) return;
        const targets = items.filter((it) => selectedLargePaths.has(it.path));
        if (targets.length === 0) return;
        const prevOverview = overview;
        let shouldRender = false;
        cleaningLarge = true;
        syncBulkDeleteBtn();
        let moved = 0;
        let freed = 0;
        const failed = [];
        const removedPaths = new Set();
        try {
          for (const it of targets) {
            if (mySession !== modalSessionId) break;
            try {
              await api.deletePath(it.path);
              moved += 1;
              freed += Number(it.sizeBytes) || 0;
              selectedLargePaths.delete(it.path);
              removedPaths.add(it.path);
            } catch (_) {
              failed.push(it.name);
            }
          }
          if (moved > 0) {
            notifyDataMutated();
          }
          if (mySession !== modalSessionId) return;
          scanRes.items = items.filter((it) => !removedPaths.has(it.path));
          if (moved > 0) {
            syncMainLargeCountAfterDelete(prevOverview);
          }
          showToast(
            failed.length > 0
              ? `${moved} dosya taşındı, ${failed.length} dosya taşınamadı.`
              : `${moved} dosya Çöp Kutusuna taşındı (${formatBytes(freed)}).`,
            failed.length > 0 ? 'info' : 'success',
          );
          shouldRender = true;
        } finally {
          cleaningLarge = false;
          if (mySession === modalSessionId) {
            if (shouldRender) renderLarge();
            else syncBulkDeleteBtn();
          }
        }
      });
    };

    renderLarge();
    api.getDrives().then((res) => {
      if (mySession !== modalSessionId) return;
      drives = Array.isArray(res) ? res : [];
      if (!loadingLarge) renderLarge();
    }).catch(() => {});
    void runLargeScan();
  };

  document.getElementById('tool-btn-large')?.addEventListener('click', openLargeFilesModal);

  // ── 4. Registry Repair ─────────────────────────────────────────────────────
  document.getElementById('tool-btn-registry')?.addEventListener('click', async () => {
    if (repairingRegistry) return;
    repairingRegistry = true;
    if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
    try {
      const scanRes = await api.scanRegistryIssues();
      const items = Array.isArray(scanRes?.items) ? scanRes.items : [];
      const scanId = scanRes?.scanId || '';
      const selectableIds = items.filter((it) => it && it.selectable === true).map((it) => it.id);
      if (items.length === 0) {
        showToast('Sorunlu anahtar bulunamadı.', 'info');
      } else if (selectableIds.length === 0 || !scanId) {
        showToast(`${items.length} kayıt incelendi. Eksik dosya tek başına silme kanıtı değildir; yalnızca raporlandı.`, 'info');
      } else {
        const res = await api.repairRegistry(scanId, selectableIds);
        notifyDataMutated();
        showToast(res.repaired > 0 ? `${res.repaired} kayıt defteri anahtarı onarıldı.` : 'Doğrulanmış silme yapılamadı.', 'success');
        await refreshOverviewAfterMutation(thresholdMb);
      }
    } catch (err) {
      showToast(err.message || 'Kayıt defteri onarımı başarısız.', 'error');
    } finally {
      repairingRegistry = false;
      if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
    }
  });

  // ── 5. Browser Cache Traces ────────────────────────────────────────────────
  document.getElementById('tool-btn-browser')?.addEventListener('click', async () => {
    if (cleaningBrowser) return;
    cleaningBrowser = true;
    if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
    try {
      const res = await api.cleanBrowserTraces();
      notifyDataMutated();
      showToast(`Tarayıcı önbelleği temizlendi (${formatBytes(res.bytesFreed)})`, 'success');
      await refreshOverviewAfterMutation(thresholdMb);
    } catch (err) {
      showToast(err.message || 'Tarayıcı önbelleği temizlenemedi.', 'error');
    } finally {
      cleaningBrowser = false;
      if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
    }
  });

  // ── 6. Context Menu Manager Modal ──────────────────────────────────────────
  const openContextMenuModal = async () => {
    const mySession = ++modalSessionId;
    let items = [];
    let scopeFilter = 'all';
    let loadingCtx = true;

    const renderCtx = () => {
      if (mySession !== modalSessionId) return;
      const filtered = scopeFilter === 'all'
        ? items
        : items.filter((c) => c.scope === scopeFilter);

      const sBtn = (val, label) => {
        const active = scopeFilter === val;
        return `<button type="button" data-ctx-scope="${escapeHtml(val)}" class="px-sm py-xs rounded-full font-label text-label-sm ${active ? 'bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary' : 'text-light-on-surface-variant dark:text-dark-on-surface-variant'}">${escapeHtml(label)}</button>`;
      };

      const bodyHtml = loadingCtx
        ? '<div class="py-2xl text-center font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Sağ tık menü girdileri okunuyor...</div>'
        : filtered.length === 0
          ? '<div class="py-lg text-center font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Bu kapsamda sağ tık öğesi bulunamadı.</div>'
          : filtered.map((c) => `
              <div class="flex items-center justify-between gap-md px-md py-sm rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60">
                <div class="flex flex-col min-w-0">
                  <div class="flex items-center gap-xs flex-wrap">
                    <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(c.name)}</span>
                    ${c.entryType ? `<span class="px-xs py-0.5 rounded-full bg-light-primary/12 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary font-label text-label-sm shrink-0">${escapeHtml(c.entryType)}</span>` : ''}
                    ${c.scope ? `<span class="px-xs py-0.5 rounded-full bg-light-surface-container-highest dark:bg-dark-surface-container-highest font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">${escapeHtml(c.scope)}</span>` : ''}
                    ${c.hive ? `<span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">${escapeHtml(c.hive)}</span>` : ''}
                  </div>
                  <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${escapeHtml(c.command || c.keyPath)}</span>
                </div>
                <button type="button" data-ctx-reg="${escapeHtml(c.keyPath)}" class="px-sm py-xs rounded-full bg-light-surface-container-high dark:bg-dark-surface-container-highest font-label text-label-sm text-light-on-surface dark:text-dark-on-surface shrink-0">Kayıt Defteri</button>
              </div>
            `).join('');

      const root = mountModal('max-w-[820px]', `
        <div class="flex items-center justify-between gap-md">
          <div class="flex flex-col">
            <h3 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Sağ Tık Menüsü Uzantıları</h3>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${items.length} girdi tespit edildi</span>
          </div>
          <button id="tool-modal-close" type="button" aria-label="Kapat" class="text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">${icons.close('w-5 h-5')}</button>
        </div>

        <div class="px-md py-sm rounded-md bg-light-surface-container/60 dark:bg-dark-surface-container-high/40 font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
          Uygulamaların Windows sağ tık menüsüne (Dosya, Klasör, Masaüstü) eklediği komut ve kabuk uzantılarını görüntüler.
        </div>

        <div class="flex items-center gap-xs flex-wrap">
          ${sBtn('all', `Tümü (${items.length})`)}
          ${sBtn('Dosyalar', 'Dosyalar')}
          ${sBtn('Klasörler', 'Klasörler')}
          ${sBtn('Masaüstü / Arka Plan', 'Masaüstü / Arka Plan')}
          ${sBtn('Tüm Klasörler', 'Tüm Klasörler')}
        </div>

        <div class="max-h-[340px] overflow-y-auto flex flex-col gap-xs pr-xs">${bodyHtml}</div>

        <div class="flex justify-end">
          <button id="tool-modal-ok" type="button" class="px-lg py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg">Kapat</button>
        </div>
      `);
      if (!root) return;

      root.querySelectorAll('[data-ctx-scope]').forEach((b) => {
        b.addEventListener('click', () => {
          scopeFilter = b.getAttribute('data-ctx-scope') || 'all';
          renderCtx();
        });
      });

      root.querySelectorAll('[data-ctx-reg]').forEach((b) => {
        b.addEventListener('click', () => {
          const kp = b.getAttribute('data-ctx-reg');
          if (kp) api.openRegistry(kp).catch(() => showToast('Kayıt defteri açılamadı.', 'error'));
        });
      });
    };

    renderCtx();
    try {
      const res = await api.getContextMenu();
      if (mySession !== modalSessionId) return;
      items = res.items || [];
      if (overview) overview.contextMenuCount = items.length;
    } catch (err) {
      if (mySession !== modalSessionId) return;
      showToast(err.message || 'Sağ tık menüsü okunamadı.', 'error');
    } finally {
      if (mySession === modalSessionId) {
        loadingCtx = false;
        renderCtx();
      }
    }
  };

  document.getElementById('tool-btn-ctx')?.addEventListener('click', openContextMenuModal);

  if (!overview && !loading && !overviewError) {
    loading = true;
    const myOverviewSeq = ++overviewSeq;
    const fetchThresh = thresholdMb;
    if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
    api.getToolsOverview(fetchThresh)
      .then((res) => {
        if (myOverviewSeq !== overviewSeq) return;
        overview = res;
        overviewError = null;
        if (pendingLargeCount && pendingLargeCount.thresh === thresholdMb) {
          overview.largeFilesCount = pendingLargeCount.count;
        }
      })
      .catch((err) => {
        if (myOverviewSeq !== overviewSeq) return;
        overviewError = err?.message || 'Sistem araçları verileri alınamadı.';
        showToast(overviewError, 'error');
      })
      .finally(() => {
        if (myOverviewSeq !== overviewSeq) return;
        loading = false;
        if (state.activeView === 'tools') renderTools(getLiveToolsContainer(container));
      });
  }
}
