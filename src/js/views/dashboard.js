import { reviewCleanup } from './cleanupPreview.js';
import { api } from '../api.js';
import { icons } from '../icons.js';
import { escapeHtml, formatBytes, notifyDataMutated, showToast, state } from '../state.js';

let telemetryError = false;
let telemetryLoading = false;
let telemetrySeq = 0;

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

function getLiveDashboardContainer(fallback) {
  if (fallback && fallback.isConnected) return fallback;
  return document.getElementById('view-root') || fallback;
}

function getCategoryBytes(ids) {
  const cats = state.scanResult?.categories || [];
  let sum = 0;
  for (const c of cats) {
    if (ids.includes(c.id)) sum += Number(c.totalBytes) || 0;
  }
  return sum;
}

function getSelectedBytes() {
  return getCategoryBytes(Array.from(state.selectedCategories));
}

function computeDashboardModel() {
  const hasScan = state.scanResult !== null && state.scanResult !== undefined;
  const totalJunkBytes = Number(state.scanResult?.totalBytes) || 0;
  const selectedBytes = getSelectedBytes();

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
    const rawJunk = hasScan && totalJunkBytes > 0 ? Math.min(usedPct, (totalJunkBytes / safeTotal) * 100) : 0;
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

  const autoSweepOn = Boolean(
    state.appState?.backgroundScan?.enabled &&
      state.appState?.backgroundScan?.autoCleanSafeCategories,
  );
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
  const schedLabel = nextSched ? `${nextSched.timeOfDay}` : 'Planlanmış görev yok';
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
    totalJunkBytes,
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
    autoSweepOn,
    schedLabel,
    lastCleanLabel,
  };
}

function updateDashboardInPlace(container) {
  const root = getLiveDashboardContainer(container);
  if (!root) return;
  const m = computeDashboardModel();

  const heroTotal = root.querySelector('#hero-total-size');
  if (heroTotal) {
    heroTotal.textContent = isScanning
      ? 'Taranıyor...'
      : (m.hasScan ? formatBytes(m.totalJunkBytes) : '—');
  }

  const scanHint = root.querySelector('#hero-scan-hint');
  if (scanHint) {
    const showHint = !m.hasScan && !isScanning;
    scanHint.classList.toggle('hidden', !showHint);
  }

  const cleanBtn = root.querySelector('#btn-clean-now');
  const cleanLbl = root.querySelector('#btn-clean-now-label');
  const cleanDisabled = !m.hasScan || m.selectedBytes === 0 || isCleaning || isScanning;
  if (cleanBtn) {
    cleanBtn.disabled = cleanDisabled;
    cleanBtn.classList.toggle('opacity-50', cleanDisabled);
  }
  if (cleanLbl) {
    cleanLbl.textContent = isCleaning ? 'Temizleniyor...' : `Dosyaları incele • ${formatBytes(m.selectedBytes)}`;
  }

  const rescanBtn = root.querySelector('#btn-rescan');
  const rescanIcon = root.querySelector('#btn-rescan svg');
  const rescanLbl = root.querySelector('#btn-rescan-label');
  if (rescanBtn) rescanBtn.disabled = isScanning || isCleaning;
  if (rescanIcon) rescanIcon.classList.toggle('animate-spin', isScanning);
  if (rescanLbl) {
    rescanLbl.textContent = isScanning
      ? 'Taranıyor...'
      : (m.hasScan ? 'Yeniden Tara' : 'Taramayı Başlat');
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
    setText('#disk-junk-val', m.hasScan ? formatBytes(m.totalJunkBytes) : '—');
    setText('#disk-free-val', '—');
  } else if (!m.diskAvailable) {
    setText('#disk-used-pct', 'Erişilemedi');
    setText('#disk-free-headline', 'Disk bilgisi okunamadı');
    setText('#disk-total-headline', '');
    setText('#disk-apps-val', '—');
    setText('#disk-sys-val', '—');
    setText('#disk-junk-val', m.hasScan ? formatBytes(m.totalJunkBytes) : '—');
    setText('#disk-free-val', '—');
  } else {
    setText('#disk-used-pct', `%${Math.round(m.usedPct)} Dolu`);
    setText('#disk-free-headline', `${formatBytes(m.disk.freeBytes)} Boş`);
    setText('#disk-total-headline', `/ ${formatBytes(m.disk.totalBytes)}`);
    setText('#disk-apps-val', formatBytes(m.disk.appsBytes));
    setText('#disk-sys-val', formatBytes(m.disk.systemBytes));
    setText('#disk-junk-val', m.hasScan ? formatBytes(m.totalJunkBytes) : '—');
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
    const bytes = getCategoryBytes(tile.ids);
    const selected = tile.ids.some((id) => state.selectedCategories.has(id));
    btn.classList.toggle('sw-tile-active', selected);
    btn.classList.toggle('sw-tile', !selected);

    const iconWrap = btn.querySelector('[data-tile-icon]');
    if (iconWrap) {
      iconWrap.className = `w-9 h-9 rounded-full ${
        selected
          ? 'bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary'
          : 'bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant'
      } flex items-center justify-center`;
    }
    const checkWrap = btn.querySelector('[data-tile-check]');
    if (checkWrap) {
      checkWrap.className = `w-5 h-5 rounded-full ${
        selected
          ? 'bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary'
          : 'bg-light-surface-container-high dark:bg-dark-surface-container-highest'
      } flex items-center justify-center`;
      checkWrap.innerHTML = selected ? icons.check('w-3 h-3') : '';
    }
    const bytesEl = btn.querySelector('[data-tile-bytes]');
    if (bytesEl) bytesEl.textContent = m.hasScan ? formatBytes(bytes) : '—';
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

  const toggleBtn = root.querySelector('#toggle-auto-sweep');
  const toggleThumb = root.querySelector('#toggle-auto-sweep-thumb');
  if (toggleBtn) {
    toggleBtn.setAttribute('aria-checked', String(m.autoSweepOn));
    toggleBtn.className = `w-12 h-7 rounded-full ${
      m.autoSweepOn
        ? 'bg-light-primary dark:bg-dark-primary justify-end'
        : 'bg-light-surface-container-highest dark:bg-dark-surface-container-highest justify-start'
    } p-1 transition-colors duration-state-change flex items-center shrink-0`;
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

export function renderDashboard(container) {
  if (container.querySelector('#dashboard-root')) {
    updateDashboardInPlace(container);
    if (!state.telemetry && !telemetryLoading) {
      void fetchTelemetryGuarded(container, false);
    }
    return;
  }

  const m = computeDashboardModel();

  const tilesHtml = TILE_DEFS.map((tile) => {
    const bytes = getCategoryBytes(tile.ids);
    const selected = tile.ids.some((id) => state.selectedCategories.has(id));
    const cardCls = selected ? 'sw-tile-active' : 'sw-tile';
    const iconBg = selected
      ? 'bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary'
      : 'bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant';
    const checkCls = selected
      ? 'bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary'
      : 'bg-light-surface-container-high dark:bg-dark-surface-container-highest';

    return `
      <button type="button" data-tile-key="${tile.key}" class="${cardCls} p-xl rounded-md flex flex-col justify-between gap-xl text-left transition-all duration-state-change">
        <div class="flex items-center justify-between w-full">
          <div data-tile-icon class="w-9 h-9 rounded-full ${iconBg} flex items-center justify-center">
            ${icons[tile.icon]('w-4 h-4')}
          </div>
          <span data-tile-check class="w-5 h-5 rounded-full ${checkCls} flex items-center justify-center">
            ${selected ? icons.check('w-3 h-3') : ''}
          </span>
        </div>
        <div class="flex flex-col gap-xs">
          <span data-tile-bytes class="font-headline text-headline-lg tabular-nums text-light-on-surface dark:text-dark-on-surface">${m.hasScan ? formatBytes(bytes) : '—'}</span>
          <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${escapeHtml(tile.label)}</span>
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
          <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Bulunan Gereksiz Dosya</span>
          <div id="hero-total-size" class="font-display text-display-lg tabular-nums text-light-on-surface dark:text-dark-on-surface">${isScanning ? 'Taranıyor...' : (m.hasScan ? formatBytes(m.totalJunkBytes) : '—')}</div>
          <span id="hero-scan-hint" class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant ${!m.hasScan && !isScanning ? '' : 'hidden'}">Henüz tarama yapılmadı. Başlamak için "Taramayı Başlat" butonunu kullanın.</span>
        </div>

        <div class="relative z-10 flex items-center gap-md flex-wrap justify-center">
          <button id="btn-clean-now" type="button" ${!m.hasScan || m.selectedBytes === 0 || isCleaning || isScanning ? 'disabled' : ''} class="inline-flex items-center gap-sm px-xl py-md rounded-full bg-light-primary-container text-light-on-primary-container dark:bg-dark-primary dark:text-dark-on-primary hover:opacity-90 transition-opacity duration-state-change ${!m.hasScan || m.selectedBytes === 0 || isCleaning || isScanning ? 'opacity-50' : ''}">
            ${icons.sparkle('w-4 h-4')}
            <span id="btn-clean-now-label" class="font-label text-label-lg">${isCleaning ? 'Temizleniyor...' : `Dosyaları incele • ${formatBytes(m.selectedBytes)}`}</span>
          </button>

          <button id="btn-rescan" type="button" ${isScanning || isCleaning ? 'disabled' : ''} class="inline-flex items-center gap-sm px-xl py-md rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface hover:bg-light-surface-container-high dark:hover:bg-dark-surface-container-highest transition-colors duration-state-change">
            ${icons.refresh(`w-4 h-4 ${isScanning ? 'animate-spin' : ''}`)}
            <span id="btn-rescan-label" class="font-label text-label-lg">${isScanning ? 'Taranıyor...' : (m.hasScan ? 'Yeniden Tara' : 'Taramayı Başlat')}</span>
          </button>
        </div>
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
            <span id="disk-junk-val" class="font-mono text-mono-sm tabular-nums text-light-on-surface dark:text-dark-on-surface shrink-0">${m.hasScan ? formatBytes(m.totalJunkBytes) : '—'}</span>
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
            </div>
          </div>
          <button id="toggle-auto-sweep" type="button" role="switch" aria-label="Otomatik temizliği aç veya kapat" aria-checked="${m.autoSweepOn}" class="w-12 h-7 rounded-full ${m.autoSweepOn ? 'bg-light-primary dark:bg-dark-primary justify-end' : 'bg-light-surface-container-highest dark:bg-dark-surface-container-highest justify-start'} p-1 transition-colors duration-state-change flex items-center shrink-0">
            <span id="toggle-auto-sweep-thumb" class="w-5 h-5 rounded-full ${m.autoSweepOn ? 'bg-light-on-primary dark:bg-dark-on-primary' : 'bg-light-on-surface-variant dark:bg-dark-on-surface-variant'}"></span>
          </button>
        </div>
      </section>
    </div>
  `;

  // Remove entrance animation class once finished so it never replays.
  const dashRoot = container.querySelector('#dashboard-root');
  if (dashRoot) {
    dashRoot.addEventListener('animationend', () => dashRoot.classList.remove('sw-enter'), { once: true });
    setTimeout(() => dashRoot.classList.remove('sw-enter'), 260);
  }

  // Bind category tiles
  container.querySelectorAll('[data-tile-key]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const key = btn.getAttribute('data-tile-key');
      const def = TILE_DEFS.find((d) => d.key === key);
      if (!def) return;
      const anyOn = def.ids.some((id) => state.selectedCategories.has(id));
      for (const id of def.ids) {
        if (anyOn) state.selectedCategories.delete(id);
        else state.selectedCategories.add(id);
      }
      updateDashboardInPlace(container);
      api.saveSettings({
        preferences: { selectedCategories: Array.from(state.selectedCategories) },
      }).catch(() => {});
    });
  });

  // Rescan
  container.querySelector('#btn-rescan')?.addEventListener('click', async () => {
    if (isScanning || isCleaning) return;
    isScanning = true;
    updateDashboardInPlace(container);
    try {
      const res = await api.startScan();
      state.scanResult = res;
      showToast(`Tarama tamamlandı: ${formatBytes(res.totalBytes)}`, 'success');
      void fetchTelemetryGuarded(container, true);
    } catch (err) {
      showToast(err.message || 'Tarama başarısız.', 'error');
    } finally {
      isScanning = false;
      if (state.activeView === 'dashboard') updateDashboardInPlace(container);
    }
  });

  // Clean selected
  container.querySelector('#btn-clean-now')?.addEventListener('click', async () => {
    const categoryIds = Array.from(state.selectedCategories);
    if (categoryIds.length === 0 || isCleaning || isScanning) return;
    isScanning = true;
    updateDashboardInPlace(container);
    try {
      const preview = await api.previewClean(categoryIds);
      if (state.activeView !== 'dashboard') return;
      if (!preview.files.length) {
        showToast('Seçili kategorilerde silinebilecek dosya bulunamadı.', 'info');
        return;
      }
      const indexes = await reviewCleanup(preview.files);
      if (!indexes.length || state.activeView !== 'dashboard') return;
      isScanning = false;
      isCleaning = true;
      updateDashboardInPlace(container);
      const res = await api.clean({ previewId: preview.scanId, indexes });
      state.scanResult = res.scanResult;
      if (state.appState) {
        state.appState.reports = res.reports;
        state.appState.backgroundScan = res.backgroundScan;
      }
      notifyDataMutated();
      void fetchTelemetryGuarded(container, true);
      const freed = Number(res.report?.totalBytesFreed) || 0;
      const removed = Number(res.report?.totalFilesRemoved) || 0;
      const errors = Number(res.report?.errorsCount) || 0;
      const detail = errors > 0 ? ` (${errors} dosya atlandı)` : '';
      showToast(
        removed > 0 || freed > 0
          ? `${removed} dosya kalıcı olarak silindi (${formatBytes(freed)})${detail}.`
          : `Temizlik tamamlandı${detail}.`,
        errors ? 'warning' : 'success',
      );
    } catch (err) {
      showToast(err.message || 'Temizlik başarısız.', 'error');
    } finally {
      isScanning = false;
      isCleaning = false;
      if (state.activeView === 'dashboard') updateDashboardInPlace(container);
    }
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
      await api.boostRam();
      showToast('Bellek optimizasyonu tamamlandı.', 'success');
      void fetchTelemetryGuarded(container, true);
    } catch (err) {
      showToast(err.message || 'Optimizasyon başarısız.', 'error');
    } finally {
      isBoosting = false;
      if (state.activeView === 'dashboard') updateDashboardInPlace(container);
    }
  });

  // Auto-Sweep toggle: arms BOTH backgroundScan.enabled and autoCleanSafeCategories.
  let autoSweepBusy = false;
  container.querySelector('#toggle-auto-sweep')?.addEventListener('click', async () => {
    if (autoSweepBusy) return;
    autoSweepBusy = true;
    const currentlyOn = Boolean(
      state.appState?.backgroundScan?.enabled &&
        state.appState?.backgroundScan?.autoCleanSafeCategories,
    );
    const next = !currentlyOn;
    try {
      const updated = await api.updateBackgroundConfig({
        enabled: next,
        autoCleanSafeCategories: next,
      });
      if (state.appState) state.appState.backgroundScan = updated;
      showToast(next ? 'Otomatik temizlik açıldı.' : 'Otomatik temizlik duraklatıldı.');
      if (state.activeView === 'dashboard') updateDashboardInPlace(container);
    } catch (err) {
      showToast(err.message || 'Ayar güncellenemedi.', 'error');
    } finally {
      autoSweepBusy = false;
    }
  });

  // Lazy load telemetry on first visit or after mutation
  if (!state.telemetry) {
    void fetchTelemetryGuarded(container, false);
  }
}
