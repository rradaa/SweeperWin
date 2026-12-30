import { api } from '../api.js';
import { icons } from '../icons.js';
import {
  CATEGORY_LABELS,
  getTileSelectionState,
  isUncertainWriteError,
  resolveDashboardActionState,
  sanitizeDashboardCategories,
} from '../operationModel.js';
import {
  escapeHtml,
  formatBytes,
  formatShortDate,
  notifyDataMutated,
  showToast,
  state,
  subscribe,
} from '../state.js';

let telemetryError = false;
let telemetryLoading = false;
let telemetrySeq = 0;
let prefSaveSeq = 0;

// Maps the 4 sculptural dashboard tiles to backend JunkCategoryIds
const TILE_DEFS = [
  {
    key: 'win_temp',
    label: 'Windows Geçici',
    icon: 'monitor',
    ids: ['windows_temp', 'user_temp'],
  },
  {
    key: 'browser_cache',
    label: 'Tarayıcı Önbelleği',
    icon: 'globe',
    ids: ['browser_cache'],
  },
  {
    key: 'windows_update',
    label: 'Update Önbelleği',
    icon: 'download',
    ids: ['windows_update'],
  },
  {
    key: 'recycle_other',
    label: 'Çökme dökümleri ve Prefetch',
    icon: 'trash',
    ids: ['crash_dumps', 'prefetch_logs'],
  },
];

let isScanning = false;
let isCleaning = false;
let isBoosting = false;
let autoSweepBusy = false;
let reviewSnapshot = null; // { ids: string[], bytes: number } | null
let dataMutatedUnsub = null;

function getLiveDashboardContainer(fallback) {
  if (fallback && fallback.isConnected) return fallback;
  return document.getElementById('view-root') || fallback;
}

function getCategoryBytes(ids) {
  const cats = state.scanResult?.categories || [];
  const allowed = new Set(ids);
  let sum = 0;
  for (const c of cats) {
    if (allowed.has(c.id)) sum += Number(c.totalBytes) || 0;
  }
  return sum;
}

function getSelectedCategoryIds() {
  return sanitizeDashboardCategories(Array.from(state.selectedCategories));
}

function getSelectedBytes(selectedIds = getSelectedCategoryIds()) {
  return getCategoryBytes(selectedIds);
}

function closeReviewPanel() {
  reviewSnapshot = null;
}

function ensureDataMutatedListener() {
  if (dataMutatedUnsub) return;
  dataMutatedUnsub = subscribe((event) => {
    if (event === 'data-mutated' && reviewSnapshot) {
      closeReviewPanel();
      if (state.activeView === 'dashboard') {
        const root = document.getElementById('view-root');
        if (root) updateDashboardInPlace(root);
      }
    }
  });
}

function computeDashboardModel() {
  const hasScan = state.scanResult !== null && state.scanResult !== undefined;
  const totalJunkBytes = Number(state.scanResult?.totalBytes) || 0;
  const selectedIds = getSelectedCategoryIds();
  const selectedBytes = getSelectedBytes(selectedIds);
  const lastScanTime = hasScan ? formatShortDate(state.scanResult?.completedAt) : null;

  const rawDisk = state.telemetry?.disk || null;
  const diskLoaded = Boolean(rawDisk);
  const diskAvailable = Boolean(rawDisk && rawDisk.available !== false && Number(rawDisk.totalBytes) > 0);
  const disk = rawDisk || {
    driveLetter: '—',
    totalBytes: 0,
    usedBytes: 0,
    freeBytes: 0,
    usedPercent: 0,
    appsBytes: 0,
    systemBytes: 0,
    junkBytes: totalJunkBytes,
    available: false,
  };
  const mem = state.telemetry?.memory || null;

  const safeTotal = diskAvailable ? Number(disk.totalBytes) : 0;
  const safeUsed = diskAvailable ? Math.max(0, Number(disk.usedBytes) || 0) : 0;
  const safeApps = diskAvailable ? Math.max(0, Number(disk.appsBytes) || 0) : 0;
  const safeSys = diskAvailable ? Math.max(0, Number(disk.systemBytes) || 0) : 0;

  const usedPct = diskAvailable
    ? Math.max(
        0,
        Math.min(
          100,
          Number.isFinite(Number(disk.usedPercent))
            ? Number(disk.usedPercent)
            : (safeUsed / safeTotal) * 100,
        ),
      )
    : 0;

  let appsPct = 0;
  let sysPct = 0;
  let junkPct = 0;
  if (diskAvailable && usedPct > 0) {
    const rawApps = (safeApps / safeTotal) * 100;
    const rawSys = (safeSys / safeTotal) * 100;
    const rawJunk = hasScan && !state.dashboardScanInvalidated && totalJunkBytes > 0
      ? Math.min(usedPct, (totalJunkBytes / safeTotal) * 100)
      : 0;
    const sumRaw = rawApps + rawSys + rawJunk;
    if (sumRaw > usedPct && sumRaw > 0) {
      const scale = usedPct / sumRaw;
      appsPct = rawApps * scale;
      sysPct = rawSys * scale;
      junkPct = rawJunk * scale;
    } else {
      appsPct = rawApps;
      sysPct = rawSys;
      junkPct = rawJunk;
    }
  }

  const bgEnabled = Boolean(state.appState?.backgroundScan?.enabled);
  const autoCleanOn = Boolean(state.appState?.backgroundScan?.autoCleanSafeCategories);
  const autoSweepOn = bgEnabled && autoCleanOn;

  const lastReport = (state.appState?.reports || [])[0];
  const nextSched = (state.appState?.schedules || [])
    .filter((s) => s && s.enabled)
    .slice()
    .sort((a, b) => {
      const ta = Date.parse(a.nextRunAt);
      const tb = Date.parse(b.nextRunAt);
      if (Number.isNaN(ta) && Number.isNaN(tb)) return 0;
      if (Number.isNaN(ta)) return 1;
      if (Number.isNaN(tb)) return -1;
      return ta - tb;
    })[0];
  const schedLabel = nextSched
    ? (nextSched.cadence === 'on_idle' ? 'Boştayken' : `${nextSched.timeOfDay || '03:00'}`)
    : 'Planlanmış görev yok';
  const lastCleanLabel = lastReport ? formatBytes(lastReport.totalBytesFreed) : '—';

  const memUsedPct = mem
    ? (Number.isFinite(Number(mem.usedPercent))
        ? Math.max(0, Math.min(100, Math.round(Number(mem.usedPercent))))
        : (Number(mem.totalGb) > 0
            ? Math.max(0, Math.min(100, Math.round((Number(mem.usedGb) / Number(mem.totalGb)) * 100)))
            : 0))
    : 0;

  return {
    hasScan,
    scanStaleAfterClean: state.dashboardScanInvalidated,
    lastScanTime,
    totalJunkBytes,
    selectedIds,
    selectedBytes,
    disk,
    diskLoaded,
    diskAvailable,
    usedPct,
    mem,
    memUsedPct,
    appsPct,
    sysPct,
    junkPct,
    bgEnabled,
    autoSweepOn,
    schedLabel,
    lastCleanLabel,
  };
}

function renderInlineReviewHtml() {
  if (!reviewSnapshot || isCleaning || isScanning) return '';
  const names = reviewSnapshot.ids.map((id) => CATEGORY_LABELS[id] || id).join(', ');
  return `
    <div id="hero-review-panel" class="relative z-10 w-full max-w-[600px] rounded-md bg-light-surface-container/80 dark:bg-dark-surface-container-high/80 p-lg flex flex-col gap-md">
      <div class="flex flex-col gap-xs">
        <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">${escapeHtml(names)}</span>
        <span class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant">Son tarama tahmini: ${formatBytes(reviewSnapshot.bytes)}</span>
        <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">İşlem sırasında bu kategorilerdeki uygun dosyalar silinir. SweeperWin bu işlemi geri alamaz.</span>
      </div>
      <div class="flex items-center justify-end gap-sm flex-wrap">
        <button id="btn-review-cancel" type="button" class="px-lg py-xs rounded-full bg-light-surface-container-high dark:bg-dark-surface-container-highest text-light-on-surface dark:text-dark-on-surface font-label text-label-lg hover:opacity-90">Vazgeç</button>
        <button id="btn-review-confirm" type="button" class="px-lg py-xs rounded-full bg-light-primary-container text-light-on-primary-container dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg hover:opacity-90">Seçili kategorileri temizle</button>
      </div>
    </div>
  `;
}

function renderInlineResultHtml() {
  const res = state.dashboardResult;
  if (!res || isCleaning || isScanning) return '';
  const textCls = res.kind === 'error'
    ? 'text-destructive'
    : 'text-light-on-surface dark:text-dark-on-surface';
  return `
    <div id="hero-result-panel" role="status" class="relative z-10 w-full max-w-[600px] rounded-md bg-light-surface-container/80 dark:bg-dark-surface-container-high/80 px-lg py-md flex items-center justify-between gap-md flex-wrap">
      <div class="flex flex-col gap-xs min-w-0">
        <span class="font-title text-title-md ${textCls}">${escapeHtml(res.title)}</span>
        ${res.detail ? `<span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${escapeHtml(res.detail)}</span>` : ''}
      </div>
      <div class="flex items-center gap-sm shrink-0">
        ${res.offerRescan ? '<button id="btn-result-rescan" type="button" class="px-md py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm hover:opacity-90">Tekrar tara</button>' : ''}
        <button id="btn-result-dismiss" type="button" aria-label="Sonucu kapat" class="px-md py-xs rounded-full bg-light-surface-container-high dark:bg-dark-surface-container-highest text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:opacity-90">Kapat</button>
      </div>
    </div>
  `;
}

function bindHeroDynamicHandlers(container) {
  const root = getLiveDashboardContainer(container);
  if (!root) return;

  root.querySelector('#btn-review-cancel')?.addEventListener('click', () => {
    closeReviewPanel();
    updateDashboardInPlace(root);
    root.querySelector('#btn-hero-primary')?.focus({ preventScroll: true });
  });

  root.querySelector('#btn-review-confirm')?.addEventListener('click', () => {
    void executeConfirmedClean(root);
  });

  root.querySelector('#btn-result-dismiss')?.addEventListener('click', () => {
    state.dashboardResult = null;
    updateDashboardInPlace(root);
  });

  root.querySelector('#btn-result-rescan')?.addEventListener('click', () => {
    void executeScan(root);
  });
}

function updateDashboardInPlace(container) {
  const root = getLiveDashboardContainer(container);
  if (!root) return;
  const m = computeDashboardModel();

  const heroTotal = root.querySelector('#hero-total-size');
  if (heroTotal) {
    if (isScanning) {
      heroTotal.textContent = 'Taranıyor...';
    } else if (isCleaning) {
      heroTotal.textContent = 'Temizleniyor...';
    } else if (!m.hasScan) {
      heroTotal.textContent = '—';
    } else if (m.scanStaleAfterClean) {
      heroTotal.textContent = 'Yenileme gerekli';
    } else {
      heroTotal.textContent = formatBytes(m.selectedBytes);
    }
  }

  const scanMeta = root.querySelector('#hero-scan-meta');
  if (scanMeta) {
    if (isScanning || isCleaning) {
      scanMeta.textContent = isScanning ? 'Seçili alanlar hesaplanıyor' : 'Seçili kategoriler temizleniyor';
    } else if (!m.hasScan) {
      scanMeta.textContent = 'Henüz tarama yapılmadı';
    } else if (m.scanStaleAfterClean) {
      scanMeta.textContent = 'Son tarama güncelliğini yitirdi';
    } else {
      scanMeta.textContent = `Son tarama: ${m.lastScanTime} • Seçili: ${formatBytes(m.selectedBytes)}`;
    }
  }

  const primaryBtn = root.querySelector('#btn-hero-primary');
  const primaryLbl = root.querySelector('#btn-hero-primary-label');
  const rescanBtn = root.querySelector('#btn-rescan');
  const rescanLbl = root.querySelector('#btn-rescan-label');

  const { primaryMode, canWrite } = resolveDashboardActionState({
    hasScan: m.hasScan,
    scanInvalidated: m.scanStaleAfterClean,
    selectedIds: m.selectedIds,
    selectedBytes: m.selectedBytes,
    isScanning,
    isCleaning,
  });

  if (primaryBtn && primaryLbl) {
    primaryBtn.setAttribute('data-mode', primaryMode);
    if (isScanning) {
      primaryBtn.disabled = true;
      primaryBtn.classList.add('opacity-50');
      primaryLbl.textContent = 'Taranıyor...';
    } else if (isCleaning) {
      primaryBtn.disabled = true;
      primaryBtn.classList.add('opacity-50');
      primaryLbl.textContent = 'Temizleniyor...';
    } else if (primaryMode === 'scan') {
      primaryBtn.disabled = false;
      primaryBtn.classList.remove('opacity-50');
      primaryLbl.textContent = 'Tara';
    } else if (primaryMode === 'empty') {
      primaryBtn.disabled = true;
      primaryBtn.classList.add('opacity-50');
      primaryLbl.textContent = 'Kategori seçin';
    } else if (primaryMode === 'rescan') {
      primaryBtn.disabled = false;
      primaryBtn.classList.remove('opacity-50');
      primaryLbl.textContent = 'Yeniden tara';
    } else {
      primaryBtn.disabled = !canWrite;
      primaryBtn.classList.toggle('opacity-50', !canWrite);
      primaryLbl.textContent = 'Temizliği gözden geçir';
    }
  }

  if (rescanBtn) {
    const showSecondaryRescan = primaryMode === 'review';
    rescanBtn.hidden = !showSecondaryRescan;
    rescanBtn.classList.toggle('hidden', !showSecondaryRescan);
    rescanBtn.classList.toggle('inline-flex', showSecondaryRescan);
    rescanBtn.disabled = isScanning || isCleaning;
    if (rescanLbl) rescanLbl.textContent = isScanning ? 'Taranıyor...' : 'Yeniden tara';
  }

  const slot = root.querySelector('#hero-inline-slot');
  if (slot) {
    slot.innerHTML = reviewSnapshot ? renderInlineReviewHtml() : renderInlineResultHtml();
    bindHeroDynamicHandlers(root);
  }

  const setText = (sel, val) => {
    const el = root.querySelector(sel);
    if (el) el.textContent = val;
  };

  setText('#disk-drive-letter', m.disk.driveLetter || '—');

  if (!m.diskLoaded) {
    setText('#disk-used-pct', telemetryError ? 'Okunamadı' : 'Yükleniyor...');
    setText('#disk-free-headline', telemetryError ? 'Disk bilgisi okunamadı' : 'Ölçülüyor...');
    setText('#disk-total-headline', '');
    setText('#disk-apps-val', '—');
    setText('#disk-sys-val', '—');
    setText('#disk-junk-val', m.hasScan && !m.scanStaleAfterClean ? formatBytes(m.totalJunkBytes) : '—');
    setText('#disk-free-val', '—');
  } else if (!m.diskAvailable) {
    setText('#disk-used-pct', 'Erişilemedi');
    setText('#disk-free-headline', 'Disk bilgisi okunamadı');
    setText('#disk-total-headline', '');
    setText('#disk-apps-val', '—');
    setText('#disk-sys-val', '—');
    setText('#disk-junk-val', m.hasScan && !m.scanStaleAfterClean ? formatBytes(m.totalJunkBytes) : '—');
    setText('#disk-free-val', '—');
  } else {
    setText('#disk-used-pct', `%${Math.round(m.usedPct)} Dolu`);
    setText('#disk-free-headline', `${formatBytes(m.disk.freeBytes)} Boş`);
    setText('#disk-total-headline', `/ ${formatBytes(m.disk.totalBytes)}`);
    setText('#disk-apps-val', formatBytes(m.disk.appsBytes));
    setText('#disk-sys-val', formatBytes(m.disk.systemBytes));
    setText('#disk-junk-val', m.hasScan && !m.scanStaleAfterClean ? formatBytes(m.totalJunkBytes) : '—');
    setText('#disk-free-val', formatBytes(m.disk.freeBytes));
  }

  const appsBar = root.querySelector('#disk-bar-apps');
  const sysBar = root.querySelector('#disk-bar-sys');
  const junkBar = root.querySelector('#disk-bar-junk');
  if (appsBar) appsBar.style.width = `${m.appsPct.toFixed(2)}%`;
  if (sysBar) sysBar.style.width = `${m.sysPct.toFixed(2)}%`;
  if (junkBar) junkBar.style.width = `${m.junkPct.toFixed(2)}%`;

  for (const tile of TILE_DEFS) {
    const btn = root.querySelector(`[data-tile-key="${tile.key}"]`);
    if (!btn) continue;
    const tState = getTileSelectionState(tile.ids, state.selectedCategories);
    const activeVisual = tState.status !== 'none';
    const tileBytes = m.hasScan && !m.scanStaleAfterClean
      ? getCategoryBytes(tState.selectedSubIds.length > 0 ? tState.selectedSubIds : tile.ids)
      : 0;

    btn.setAttribute('aria-checked', tState.ariaChecked);
    btn.classList.toggle('sw-tile-active', activeVisual);
    btn.classList.toggle('sw-tile', !activeVisual);

    const iconWrap = btn.querySelector('[data-tile-icon]');
    if (iconWrap) {
      iconWrap.className = `w-9 h-9 rounded-full ${
        activeVisual
          ? 'bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary'
          : 'bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant'
      } flex items-center justify-center`;
    }
    const checkWrap = btn.querySelector('[data-tile-check]');
    if (checkWrap) {
      checkWrap.className = `w-5 h-5 rounded-full ${
        activeVisual
          ? 'bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary'
          : 'bg-light-surface-container-high dark:bg-dark-surface-container-highest'
      } flex items-center justify-center`;
      checkWrap.innerHTML = tState.status === 'all'
        ? icons.check('w-3 h-3')
        : (tState.status === 'mixed' ? '<span aria-hidden="true" class="w-2.5 h-0.5 rounded-full bg-current block"></span>' : '');
    }
    const bytesEl = btn.querySelector('[data-tile-bytes]');
    if (bytesEl) {
      bytesEl.textContent = m.hasScan && !m.scanStaleAfterClean ? formatBytes(tileBytes) : '—';
    }
    const subEl = btn.querySelector('[data-tile-sub]');
    if (subEl) {
      if (tState.status === 'mixed') {
        const subNames = tState.selectedSubIds.map((id) => CATEGORY_LABELS[id] || id).join(', ');
        subEl.textContent = subNames;
        subEl.classList.remove('hidden');
      } else {
        subEl.textContent = '';
        subEl.classList.add('hidden');
      }
    }
  }

  setText(
    '#pulse-mem-val',
    m.mem
      ? `${m.mem.usedGb} / ${m.mem.totalGb} GB RAM (%${m.memUsedPct})`
      : (telemetryError ? 'Okunamadı' : 'Yükleniyor...'),
  );
  setText('#pulse-startup-val', m.mem ? `${m.mem.startupCount} Başlangıç` : '—');

  const boostBtn = root.querySelector('#btn-ram-boost');
  const boostLbl = root.querySelector('#btn-ram-boost-label');
  if (boostBtn) {
    boostBtn.disabled = isBoosting;
    boostBtn.classList.toggle('opacity-60', isBoosting);
  }
  if (boostLbl) boostLbl.textContent = isBoosting ? 'Bellek optimize ediliyor…' : 'Belleği Optimize Et';

  setText('#autosweep-sched', m.schedLabel);
  setText('#autosweep-last', `Son: ${m.lastCleanLabel}`);

  const bgHint = root.querySelector('#autosweep-bg-hint');
  if (bgHint) {
    bgHint.classList.toggle('hidden', m.autoSweepOn || m.bgEnabled);
  }

  const toggleBtn = root.querySelector('#toggle-auto-sweep');
  const toggleThumb = root.querySelector('#toggle-auto-sweep-thumb');
  if (toggleBtn) {
    toggleBtn.disabled = autoSweepBusy;
    toggleBtn.setAttribute('aria-checked', String(m.autoSweepOn));
    toggleBtn.className = `w-12 h-7 rounded-full ${
      m.autoSweepOn
        ? 'bg-light-primary dark:bg-dark-primary justify-end'
        : 'bg-light-surface-container-highest dark:bg-dark-surface-container-highest justify-start'
    } ${autoSweepBusy ? 'opacity-60' : ''} p-1 transition-colors duration-state-change flex items-center shrink-0`;
  }
  if (toggleThumb) {
    toggleThumb.className = `w-5 h-5 rounded-full ${
      m.autoSweepOn
        ? 'bg-light-on-primary dark:bg-dark-on-primary'
        : 'bg-light-on-surface-variant dark:bg-dark-on-surface-variant'
    }`;
  }
}

async function fetchTelemetryGuarded(container, force = false) {
  if (telemetryLoading && !force) return;
  const mySeq = ++telemetrySeq;
  telemetryLoading = true;
  try {
    const t = await api.getTelemetry();
    if (mySeq !== telemetrySeq) return;
    telemetryError = false;
    state.telemetry = t;
    if (state.activeView === 'dashboard') {
      updateDashboardInPlace(container);
    }
  } catch (_) {
    if (mySeq !== telemetrySeq) return;
    telemetryError = true;
    if (state.activeView === 'dashboard') {
      updateDashboardInPlace(container);
    }
  } finally {
    if (mySeq === telemetrySeq) {
      telemetryLoading = false;
    }
  }
}

async function executeScan(container) {
  if (isScanning || isCleaning) return;
  closeReviewPanel();
  state.dashboardResult = null;
  isScanning = true;
  updateDashboardInPlace(container);
  try {
    const res = await api.startScan();
    state.scanResult = res;
    state.dashboardScanInvalidated = false;
    state.dashboardResult = {
      kind: 'success',
      title: `Tarama tamamlandı • ${formatBytes(res.totalBytes)}`,
      detail: `${Number(res.totalFiles) || 0} dosya bulundu`,
      offerRescan: false,
    };
    void fetchTelemetryGuarded(container, true);
  } catch (err) {
    state.dashboardResult = {
      kind: 'error',
      title: 'Tarama tamamlanamadı',
      detail: err?.message || 'Lütfen yeniden deneyin.',
      offerRescan: true,
    };
  } finally {
    isScanning = false;
    if (state.activeView === 'dashboard') updateDashboardInPlace(container);
  }
}

async function executeConfirmedClean(container) {
  if (!reviewSnapshot || isCleaning || isScanning || state.dashboardScanInvalidated) return;
  const categoryIds = sanitizeDashboardCategories(reviewSnapshot.ids);
  if (categoryIds.length === 0) {
    closeReviewPanel();
    updateDashboardInPlace(container);
    return;
  }
  closeReviewPanel();
  state.dashboardResult = null;
  isCleaning = true;
  updateDashboardInPlace(container);
  try {
    const res = await api.clean({ categoryIds });
    const warnings = Array.isArray(res?.warnings) ? res.warnings : [];
    const reportSaveFailed = warnings.includes('report_save_failed');
    const scanRefreshFailed = warnings.includes('scan_refresh_failed');

    if (res?.scanResult !== null && res?.scanResult !== undefined) {
      state.scanResult = res.scanResult;
      state.dashboardScanInvalidated = false;
    } else if (scanRefreshFailed || res?.scanResult === null || res?.scanResult === undefined) {
      state.dashboardScanInvalidated = true;
    }

    if (state.appState) {
      if (Array.isArray(res?.reports)) {
        state.appState.reports = res.reports;
      }
      if (res?.backgroundScan !== null && res?.backgroundScan !== undefined) {
        state.appState.backgroundScan = res.backgroundScan;
      }
    }

    notifyDataMutated();
    void fetchTelemetryGuarded(container, true);

    const freed = Number(res?.report?.totalBytesFreed) || 0;
    const removed = Number(res?.report?.totalFilesRemoved) || 0;
    const errors = Number(res?.report?.errorsCount) || 0;

    const notes = [];
    if (errors > 0) notes.push(`${errors} dosya atlandı`);
    if (reportSaveFailed) notes.push('Rapor geçmişe kaydedilemedi');
    if (scanRefreshFailed) notes.push('Tarama özeti yenilenemedi');

    state.dashboardResult = {
      kind: warnings.length > 0 || errors > 0 ? 'warning' : 'success',
      title: removed > 0 || freed > 0
        ? `${removed} dosya temizlendi (${formatBytes(freed)})`
        : (errors > 0 ? 'Hiçbir dosya temizlenemedi' : 'Temizlik tamamlandı'),
      detail: notes.join(' • '),
      offerRescan: scanRefreshFailed || state.dashboardScanInvalidated,
    };
  } catch (err) {
    if (err?.status === 409 && err?.code === 'cleanup_busy') {
      state.dashboardResult = {
        kind: 'error',
        title: 'Temizlik şu anda meşgul',
        detail: err.message || 'Devam eden temizlik işleminin bitmesini bekleyin.',
        offerRescan: false,
      };
    } else if (isUncertainWriteError(err)) {
      state.dashboardScanInvalidated = true;
      reviewSnapshot = null;
      state.dashboardResult = {
        kind: 'error',
        uncertain: true,
        title: 'Sonuç doğrulanamadı',
        detail: 'İşlem yanıtı alınamadı. Yeniden temizlemeden önce tarama yapın.',
        offerRescan: true,
      };
    } else {
      state.dashboardResult = {
        kind: 'error',
        title: 'Temizlik başlatılamadı',
        detail: err?.message || 'Lütfen seçimi kontrol edin.',
        offerRescan: false,
      };
    }
  } finally {
    isCleaning = false;
    if (state.activeView === 'dashboard') updateDashboardInPlace(container);
  }
}

export function renderDashboard(container) {
  ensureDataMutatedListener();

  if (container.querySelector('#dashboard-root')) {
    updateDashboardInPlace(container);
    if (!state.telemetry && !telemetryLoading) {
      void fetchTelemetryGuarded(container, false);
    }
    return;
  }

  const m = computeDashboardModel();

  const tilesHtml = TILE_DEFS.map((tile) => {
    const tState = getTileSelectionState(tile.ids, state.selectedCategories);
    const activeVisual = tState.status !== 'none';
    const tileBytes = m.hasScan && !m.scanStaleAfterClean
      ? getCategoryBytes(tState.selectedSubIds.length > 0 ? tState.selectedSubIds : tile.ids)
      : 0;
    const cardCls = activeVisual ? 'sw-tile-active' : 'sw-tile';
    const iconBg = activeVisual
      ? 'bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary'
      : 'bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant';
    const checkCls = activeVisual
      ? 'bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary'
      : 'bg-light-surface-container-high dark:bg-dark-surface-container-highest';
    const checkInner = tState.status === 'all'
      ? icons.check('w-3 h-3')
      : (tState.status === 'mixed' ? '<span aria-hidden="true" class="w-2.5 h-0.5 rounded-full bg-current block"></span>' : '');
    const subText = tState.status === 'mixed'
      ? tState.selectedSubIds.map((id) => CATEGORY_LABELS[id] || id).join(', ')
      : '';

    return `
      <button type="button" role="checkbox" aria-checked="${tState.ariaChecked}" data-tile-key="${tile.key}" class="${cardCls} p-xl rounded-md flex flex-col justify-between gap-xl text-left transition-all duration-state-change">
        <div class="flex items-center justify-between w-full">
          <div data-tile-icon class="w-9 h-9 rounded-full ${iconBg} flex items-center justify-center">
            ${icons[tile.icon]('w-4 h-4')}
          </div>
          <span data-tile-check class="w-5 h-5 rounded-full ${checkCls} flex items-center justify-center">
            ${checkInner}
          </span>
        </div>
        <div class="flex flex-col gap-xs">
          <span data-tile-bytes class="font-headline text-headline-lg tabular-nums text-light-on-surface dark:text-dark-on-surface">${m.hasScan && !m.scanStaleAfterClean ? formatBytes(tileBytes) : '—'}</span>
          <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${escapeHtml(tile.label)}</span>
          <span data-tile-sub class="font-label text-label-sm text-light-primary dark:text-dark-primary ${subText ? '' : 'hidden'}">${escapeHtml(subText)}</span>
        </div>
      </button>
    `;
  }).join('');

  const diskPctText = !m.diskLoaded
    ? (telemetryError ? 'Okunamadı' : 'Yükleniyor...')
    : (!m.diskAvailable ? 'Erişilemedi' : `%${Math.round(m.usedPct)} Dolu`);
  const diskFreeHeadline = !m.diskLoaded
    ? (telemetryError ? 'Disk bilgisi okunamadı' : 'Ölçülüyor...')
    : (!m.diskAvailable ? 'Disk bilgisi okunamadı' : `${formatBytes(m.disk.freeBytes)} Boş`);
  const diskTotalHeadline = m.diskAvailable ? `/ ${formatBytes(m.disk.totalBytes)}` : '';

  container.innerHTML = `
    <div id="dashboard-root" class="sw-enter flex flex-col gap-lg w-full">
      <!-- Luminous Hero Focal Stage -->
      <section id="hero-sweep-card" class="sw-glass relative w-full rounded-lg p-2xl flex flex-col items-center justify-center gap-xl overflow-hidden">
        <div class="sw-halo absolute inset-0 pointer-events-none"></div>

        <div class="relative z-10 flex flex-col items-center gap-xs pt-xs text-center">
          <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Seçili Tahmini Boyut</span>
          <div id="hero-total-size" class="font-display text-display-lg tabular-nums text-light-on-surface dark:text-dark-on-surface">—</div>
          <span id="hero-scan-meta" class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant"></span>
        </div>

        <div class="relative z-10 flex items-center gap-md flex-wrap justify-center">
          <button id="btn-hero-primary" type="button" class="inline-flex items-center gap-sm px-xl py-md rounded-full bg-light-primary-container text-light-on-primary-container dark:bg-dark-primary dark:text-dark-on-primary hover:opacity-90 transition-opacity duration-state-change">
            ${icons.sparkle('w-4 h-4')}
            <span id="btn-hero-primary-label" class="font-label text-label-lg">Tara</span>
          </button>

          <button id="btn-rescan" type="button" hidden class="hidden items-center gap-sm px-xl py-md rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface hover:bg-light-surface-container-high dark:hover:bg-dark-surface-container-highest transition-colors duration-state-change">
            ${icons.refresh('w-4 h-4')}
            <span id="btn-rescan-label" class="font-label text-label-lg">Yeniden tara</span>
          </button>
        </div>

        <div id="hero-inline-slot" class="relative z-10 w-full flex justify-center empty:hidden"></div>
      </section>

      <!-- Apple-Style Storage Card -->
      <section class="sw-glass w-full rounded-lg p-xl flex flex-col gap-lg">
        <div class="flex items-center justify-between gap-md flex-wrap">
          <div class="flex items-center gap-md">
            <div id="disk-drive-letter" class="w-9 h-9 rounded-sm bg-light-surface-container dark:bg-dark-surface-container-high flex items-center justify-center font-mono text-mono-sm font-semibold text-light-primary dark:text-dark-primary">${escapeHtml(m.disk.driveLetter || '—')}</div>
            <div class="flex items-center gap-sm">
              <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">Yerel Disk</span>
              <span id="disk-used-pct" class="px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${escapeHtml(diskPctText)}</span>
            </div>
          </div>
          <div class="flex items-baseline gap-xs">
            <span id="disk-free-headline" class="font-title text-title-md tabular-nums text-light-on-surface dark:text-dark-on-surface">${escapeHtml(diskFreeHeadline)}</span>
            <span id="disk-total-headline" class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant">${escapeHtml(diskTotalHeadline)}</span>
          </div>
        </div>

        <div class="w-full h-4 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high overflow-hidden flex gap-1 p-0.5">
          <div id="disk-bar-apps" style="width: ${m.appsPct.toFixed(2)}%" class="h-full rounded-full bg-light-primary dark:bg-dark-primary"></div>
          <div id="disk-bar-sys" style="width: ${m.sysPct.toFixed(2)}%" class="h-full rounded-full bg-light-secondary dark:bg-dark-secondary"></div>
          <div id="disk-bar-junk" style="width: ${m.junkPct.toFixed(2)}%" class="h-full rounded-full bg-light-tertiary dark:bg-dark-tertiary transition-all duration-300"></div>
        </div>

        <div class="grid grid-cols-2 xl:grid-cols-4 gap-md">
          <div class="flex items-center gap-sm min-w-0">
            <span class="w-2.5 h-2.5 rounded-full bg-light-primary dark:bg-dark-primary shrink-0"></span>
            <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">Uygulamalar</span>
            <span id="disk-apps-val" class="font-mono text-mono-sm tabular-nums text-light-on-surface dark:text-dark-on-surface shrink-0">${m.diskAvailable ? formatBytes(m.disk.appsBytes) : '—'}</span>
          </div>
          <div class="flex items-center gap-sm min-w-0">
            <span class="w-2.5 h-2.5 rounded-full bg-light-secondary dark:bg-dark-secondary shrink-0"></span>
            <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">Sistem</span>
            <span id="disk-sys-val" class="font-mono text-mono-sm tabular-nums text-light-on-surface dark:text-dark-on-surface shrink-0">${m.diskAvailable ? formatBytes(m.disk.systemBytes) : '—'}</span>
          </div>
          <div class="flex items-center gap-sm min-w-0">
            <span class="w-2.5 h-2.5 rounded-full bg-light-tertiary dark:bg-dark-tertiary shrink-0"></span>
            <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">Kalıntılar</span>
            <span id="disk-junk-val" class="font-mono text-mono-sm tabular-nums text-light-on-surface dark:text-dark-on-surface shrink-0">${m.hasScan && !m.scanStaleAfterClean ? formatBytes(m.totalJunkBytes) : '—'}</span>
          </div>
          <div class="flex items-center gap-sm min-w-0 xl:justify-end">
            <span class="w-2.5 h-2.5 rounded-full bg-light-surface-container-highest dark:bg-dark-surface-container-highest shrink-0"></span>
            <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">Boş Alan</span>
            <span id="disk-free-val" class="font-mono text-mono-sm tabular-nums text-light-on-surface dark:text-dark-on-surface shrink-0">${m.diskAvailable ? formatBytes(m.disk.freeBytes) : '—'}</span>
          </div>
        </div>
      </section>

      <!-- 4 Tactile Frosted Category Tiles -->
      <section id="category-grid" class="w-full grid grid-cols-2 xl:grid-cols-4 gap-lg items-stretch">
        ${tilesHtml}
      </section>

      <!-- Compact System Pulse & Auto-Sweep Row -->
      <section class="w-full grid grid-cols-1 xl:grid-cols-2 gap-lg items-stretch">
        <div class="sw-glass rounded-lg p-xl flex items-center justify-between gap-lg">
          <div class="flex items-center gap-md min-w-0">
            <div class="w-10 h-10 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary flex items-center justify-center shrink-0">
              ${icons.cpu('w-5 h-5')}
            </div>
            <div class="flex flex-col gap-xs min-w-0">
              <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">Bellek &amp; Başlangıç</span>
              <div class="flex items-center gap-sm flex-wrap">
                <span id="pulse-mem-val" class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant">${m.mem ? `${m.mem.usedGb} / ${m.mem.totalGb} GB RAM (%${m.memUsedPct})` : (telemetryError ? 'Okunamadı' : 'Yükleniyor...')}</span>
                <span id="pulse-startup-val" class="px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${m.mem ? `${m.mem.startupCount} Başlangıç` : '—'}</span>
              </div>
            </div>
          </div>
          <button id="btn-ram-boost" type="button" ${isBoosting ? 'disabled' : ''} class="px-lg py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface hover:bg-light-surface-container-high dark:hover:bg-dark-surface-container-highest transition-colors duration-state-change shrink-0 ${isBoosting ? 'opacity-60' : ''}">
            <span id="btn-ram-boost-label" class="font-label text-label-lg">${isBoosting ? 'Bellek optimize ediliyor…' : 'Belleği Optimize Et'}</span>
          </button>
        </div>

        <div class="sw-glass rounded-lg p-xl flex items-center justify-between gap-lg">
          <div class="flex items-center gap-md min-w-0">
            <div class="w-10 h-10 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary flex items-center justify-center shrink-0">
              ${icons.scheduler('w-5 h-5')}
            </div>
            <div class="flex flex-col gap-xs min-w-0">
              <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">Otomatik Temizlik</span>
              <div class="flex items-center gap-sm flex-wrap">
                <span id="autosweep-sched" class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${escapeHtml(m.schedLabel)}</span>
                <span id="autosweep-last" class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant">Son: ${m.lastCleanLabel}</span>
              </div>
              <span id="autosweep-bg-hint" class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant ${m.autoSweepOn || m.bgEnabled ? 'hidden' : ''}">Arka plan taraması da açılır</span>
            </div>
          </div>
          <button id="toggle-auto-sweep" type="button" role="switch" aria-label="Otomatik temizliği aç veya kapat" aria-checked="${m.autoSweepOn}" class="w-12 h-7 rounded-full ${m.autoSweepOn ? 'bg-light-primary dark:bg-dark-primary justify-end' : 'bg-light-surface-container-highest dark:bg-dark-surface-container-highest justify-start'} p-1 transition-colors duration-state-change flex items-center shrink-0">
            <span id="toggle-auto-sweep-thumb" class="w-5 h-5 rounded-full ${m.autoSweepOn ? 'bg-light-on-primary dark:bg-dark-on-primary' : 'bg-light-on-surface-variant dark:bg-dark-on-surface-variant'}"></span>
          </button>
        </div>
      </section>
    </div>
  `;

  updateDashboardInPlace(container);

  // Remove entrance animation class once finished so it never replays.
  const dashRoot = container.querySelector('#dashboard-root');
  if (dashRoot) {
    dashRoot.addEventListener('animationend', () => dashRoot.classList.remove('sw-enter'), { once: true });
    setTimeout(() => dashRoot.classList.remove('sw-enter'), 260);
  }

  // Bind category tiles
  container.querySelectorAll('[data-tile-key]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (isCleaning) return;
      const key = btn.getAttribute('data-tile-key');
      const def = TILE_DEFS.find((d) => d.key === key);
      if (!def) return;
      const tState = getTileSelectionState(def.ids, state.selectedCategories);
      const prevSelected = Array.from(state.selectedCategories);
      const mySeq = ++prefSaveSeq;
      for (const id of def.ids) {
        if (tState.nextSelected) state.selectedCategories.add(id);
        else state.selectedCategories.delete(id);
      }
      const nextSelectedIds = getSelectedCategoryIds();
      // Close inline review if category selection changed
      closeReviewPanel();
      updateDashboardInPlace(container);
      api.saveSettings({
        preferences: { selectedCategories: nextSelectedIds },
      })
        .then(() => {
          if (mySeq === prefSaveSeq && state.appState?.preferences) {
            state.appState.preferences.selectedCategories = nextSelectedIds;
          }
        })
        .catch((err) => {
          if (mySeq !== prefSaveSeq) return;
          state.selectedCategories = new Set(prevSelected);
          closeReviewPanel();
          if (state.activeView === 'dashboard') updateDashboardInPlace(container);
          showToast(err?.message || 'Kategori tercihi kaydedilemedi.', 'error');
        });
    });
  });

  // Primary hero button
  container.querySelector('#btn-hero-primary')?.addEventListener('click', (e) => {
    const mode = e.currentTarget.getAttribute('data-mode');
    if (isScanning || isCleaning) return;
    if (mode === 'scan' || mode === 'rescan' || state.dashboardScanInvalidated) {
      void executeScan(container);
      return;
    }
    if (mode === 'review') {
      const actionState = resolveDashboardActionState({
        hasScan: state.scanResult !== null && state.scanResult !== undefined,
        scanInvalidated: state.dashboardScanInvalidated,
        selectedIds: getSelectedCategoryIds(),
        selectedBytes: getSelectedBytes(),
        isScanning,
        isCleaning,
      });
      if (!actionState.canWrite) return;
      const selectedIds = getSelectedCategoryIds();
      if (selectedIds.length === 0) return;
      reviewSnapshot = {
        ids: Object.freeze([...selectedIds]),
        bytes: getSelectedBytes(selectedIds),
      };
      updateDashboardInPlace(container);
      container.querySelector('#btn-review-confirm')?.focus({ preventScroll: true });
    }
  });

  // Secondary rescan button (only visible when primary is 'review')
  container.querySelector('#btn-rescan')?.addEventListener('click', () => {
    void executeScan(container);
  });

  // RAM Boost
  container.querySelector('#btn-ram-boost')?.addEventListener('click', async () => {
    if (isBoosting) return;
    const message = [
      'Bellek optimizasyonu',
      'Windows, erişebildiği işlemlerin kullandığı fiziksel belleğin bir kısmını yeniden kullanılabilir hâle getirmeyi dener.',
      'Kritik sistem işlemleri, SweeperWin ve alt işlemleri atlanır. Uygulamalar açık kalır ve başlangıç ayarları korunur.',
      'Uygulamalar ihtiyaç duydukça belleği yeniden kullanabilir.',
      'Belleği optimize etmek istiyor musunuz?',
    ].join('\n\n');
    if (!window.confirm(message)) return;
    isBoosting = true;
    updateDashboardInPlace(container);
    try {
      const res = await api.boostRam();
      if (Number.isFinite(Number(res?.afterUsedGb))) {
        const afterUsedGb = Number(res.afterUsedGb);
        const totalGb = Number(res.totalGb);
        const prevMem = state.telemetry?.memory || {};
        const resolvedTotalGb = Number.isFinite(totalGb) && totalGb > 0
          ? totalGb
          : (Number(prevMem.totalGb) || 0);
        const usedPercent = resolvedTotalGb > 0
          ? Math.max(0, Math.min(100, Math.round((afterUsedGb / resolvedTotalGb) * 100)))
          : (prevMem.usedPercent ?? 0);
        state.telemetry = {
          ...(state.telemetry || {}),
          memory: {
            ...prevMem,
            usedGb: afterUsedGb,
            totalGb: resolvedTotalGb,
            usedPercent,
          },
        };
        telemetryError = false;
      }
      showToast('Bellek optimizasyonu tamamlandı.', 'success');
      void fetchTelemetryGuarded(container, true);
    } catch (err) {
      showToast(err.message || 'Optimizasyon başarısız.', 'error');
    } finally {
      isBoosting = false;
      if (state.activeView === 'dashboard') updateDashboardInPlace(container);
    }
  });

  // Auto-Sweep toggle:
  // - When ON -> send ONLY { autoCleanSafeCategories: false } (keep background scan enabled).
  // - When OFF -> if background scan is also OFF, enable both together.
  container.querySelector('#toggle-auto-sweep')?.addEventListener('click', async () => {
    if (autoSweepBusy) return;
    autoSweepBusy = true;
    updateDashboardInPlace(container);
    const bgEnabled = Boolean(state.appState?.backgroundScan?.enabled);
    const autoCleanOn = Boolean(state.appState?.backgroundScan?.autoCleanSafeCategories);
    const currentlyOn = bgEnabled && autoCleanOn;
    const patch = currentlyOn
      ? { autoCleanSafeCategories: false }
      : (bgEnabled
          ? { autoCleanSafeCategories: true }
          : { enabled: true, autoCleanSafeCategories: true });
    try {
      const updated = await api.updateBackgroundConfig(patch);
      if (state.appState) state.appState.backgroundScan = updated;
    } catch (err) {
      showToast(err?.message || 'Ayar güncellenemedi.', 'error');
    } finally {
      autoSweepBusy = false;
      if (state.activeView === 'dashboard') updateDashboardInPlace(container);
    }
  });

  // Lazy load telemetry on first visit or after mutation
  if (!state.telemetry) {
    void fetchTelemetryGuarded(container, false);
  }
}
