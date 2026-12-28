import { api } from '../api.js';
import { icons } from '../icons.js';
import {
  debounce,
  emit,
  escapeHtml,
  formatBytes,
  isAutoLeftoverScanEnabled,
  notifyDataMutated,
  rememberTab,
  restoreTab,
  showToast,
  state,
} from '../state.js';
import { openHunterOverlay } from './hunter.js';
import { openLeftoversModal } from './leftoversModal.js';

let activeTab = restoreTab('programs', ['desktop', 'uwp', 'watched', 'extensions'], 'desktop');
let searchQuery = '';
let sortColumn = null;
let sortDirection = 1;
const programCollator = new Intl.Collator('tr-TR', { sensitivity: 'base', numeric: true });
let snapshot = null;
let loading = false;
let lastRemovedProgram = null;
let lastFailedUninstall = null;
let activeLauncherWait = null; // { program, launcherName, manualScanRequested, cancelledByUser }
let renderBatchToken = 0;

// Module-level locks surviving tab switches and re-renders
const removingProgramIds = new Set();
let isBulkRemoving = false;
let isRetryingForce = false;
let isForceRemovingBroken = false;
let rowIntersectionObserver = null;

function getLiveProgramsContainer(fallback) {
  if (fallback && fallback.isConnected) return fallback;
  return document.getElementById('view-root') || fallback;
}

function disconnectRowObserver() {
  if (rowIntersectionObserver) {
    rowIntersectionObserver.disconnect();
    rowIntersectionObserver = null;
  }
}

function detectLauncherLabel(item) {
  if (!item) return null;
  const nameLow = String(item.name || '').trim().toLowerCase();
  const idLow = String(item.id || '').trim().toLowerCase();
  const uninstLow = String(item.uninstallString || item.quietUninstallString || '').trim().toLowerCase();
  const isSelf = ['steam', 'steam client', 'epic games launcher', 'ubisoft connect', 'uplay', 'ea app', 'ea desktop', 'origin', 'battle.net', 'riot client', 'gog galaxy'].includes(nameLow);
  if (isSelf && !idLow.startsWith('steam app ')) return null;
  if (idLow.startsWith('steam app ') || uninstLow.includes('steam://uninstall/') || uninstLow.includes('steam.exe')) return 'Steam';
  if (uninstLow.includes('com.epicgames.launcher://') || uninstLow.includes('epicgameslauncher.exe')) return 'Epic Games';
  if (uninstLow.includes('uplay://') || uninstLow.includes('ubisoftconnect.exe') || uninstLow.includes('upc.exe')) return 'Ubisoft Connect';
  if (uninstLow.includes('origin://') || uninstLow.includes('origin2://') || uninstLow.includes('ea://') || uninstLow.includes('eadesktop.exe')) return 'EA App';
  if (uninstLow.includes('battlenet://') || uninstLow.includes('battle.net.exe')) return 'Battle.net';
  if (uninstLow.includes('riotclientservices.exe')) return 'Riot Client';
  if (uninstLow.includes('goggalaxy://') || uninstLow.includes('galaxyclient.exe')) return 'GOG Galaxy';
  return null;
}

const selectedIds = new Set();
const programIconCache = new Map(); // id -> dataUrl | null
const pendingIconIds = new Set();
const programSizeCache = new Map(); // id -> number
const pendingSizeIds = new Set();

function initials(name) {
  const parts = String(name || '').trim().split(/\s+/);
  let out = '';
  for (const p of parts) {
    const ch = Array.from(p)[0];
    if (ch && /[\p{L}\p{N}]/u.test(ch)) out += ch.toLocaleUpperCase('tr-TR');
    if (out.length >= 2) break;
  }
  return out || 'AP';
}

function getCurrentList() {
  if (!snapshot) return [];
  const raw = snapshot[activeTab] || [];
  const q = searchQuery.trim().toLocaleLowerCase('tr-TR');
  if (!q) return raw;
  return raw.filter((item) => {
    const hay = `${item.name || ''} ${item.publisher || ''} ${item.browser || ''}`.toLocaleLowerCase('tr-TR');
    return hay.includes(q);
  });
}

function getEffectiveSize(item) {
  const raw = Number(item?.sizeBytes) || 0;
  if (raw > 0) return raw;
  return Number(programSizeCache.get(item?.id)) || 0;
}

function comparePrograms(a, b) {
  const nameOrder = programCollator.compare(a.name || '', b.name || '');
  if (sortColumn === 'name') return sortDirection * nameOrder;

  const key = sortColumn === 'publisher' && activeTab === 'extensions' ? 'profile' : sortColumn;
  const aValue = key === 'size' ? getEffectiveSize(a) : (a[key] || '').trim();
  const bValue = key === 'size' ? getEffectiveSize(b) : (b[key] || '').trim();
  if (Boolean(aValue) !== Boolean(bValue)) return aValue ? -1 : 1;

  const order = key === 'size' ? aValue - bValue : programCollator.compare(aValue, bValue);
  return sortDirection * order || nameOrder;
}

function getSelectedBytes() {
  const list = getCurrentList();
  let sum = 0;
  for (const item of list) {
    if (selectedIds.has(item.id)) sum += getEffectiveSize(item);
  }
  return sum;
}

function hydrateSizeBatch(items, onSizesUpdated) {
  if (activeTab !== 'desktop' && activeTab !== 'watched') return;
  const targets = items.filter(
    (it) => it && it.id && !(Number(it.sizeBytes) > 0) && it.installLocation && !programSizeCache.has(it.id) && !pendingSizeIds.has(it.id),
  );
  if (targets.length === 0) return;

  const BATCH = 20;
  for (let i = 0; i < targets.length; i += BATCH) {
    const chunk = targets.slice(i, i + BATCH);
    for (const item of chunk) pendingSizeIds.add(item.id);
    const payload = chunk.map((item) => ({
      id: item.id,
      installLocation: item.installLocation || '',
    }));

    api.getProgramSizes(payload)
      .then((res) => {
        const map = res?.sizes || {};
        let delta = 0;
        for (const item of chunk) {
          const sz = Number(map[item.id]) || 0;
          programSizeCache.set(item.id, sz);
          pendingSizeIds.delete(item.id);
          if (sz > 0) {
            item.sizeBytes = sz;
            delta += sz;
            if (state.activeView === 'programs') {
              const slot = document.querySelector(`[data-prog-size-slot="${CSS.escape(item.id)}"]`);
              if (slot) slot.textContent = formatBytes(sz);
            }
          }
        }
        if (delta > 0 && snapshot && activeTab === 'desktop' && state.activeView === 'programs') {
          snapshot.totalDesktopBytes = (snapshot.desktop || []).reduce((s, p) => s + getEffectiveSize(p), 0);
          const totalEl = document.getElementById('prog-total-bytes');
          if (totalEl) totalEl.textContent = formatBytes(snapshot.totalDesktopBytes);
        }
        if (delta > 0) onSizesUpdated();
      })
      .catch(() => {
        for (const item of chunk) pendingSizeIds.delete(item.id);
      });
  }
}

const SAFE_RASTER_DATA_URI_RE = /^data:image\/(png|jpe?g|webp|gif|bmp|x-icon);base64,/i;

function renderProgramIconInner(item) {
  const cached = programIconCache.get(item.id);
  if (typeof cached === 'string' && SAFE_RASTER_DATA_URI_RE.test(cached)) {
    return `<img src="${escapeHtml(cached)}" alt="" class="w-8 h-8 object-contain rounded-sm" loading="lazy" />`;
  }
  return escapeHtml(initials(item.name));
}

function hydrateIconBatch(items) {
  if (activeTab !== 'desktop' && activeTab !== 'watched') return;
  const targets = items.filter(
    (item) => item && item.id && !programIconCache.has(item.id) && !pendingIconIds.has(item.id),
  );
  if (targets.length === 0) return;

  const BATCH = 24;
  for (let i = 0; i < targets.length; i += BATCH) {
    const chunk = targets.slice(i, i + BATCH);
    for (const item of chunk) pendingIconIds.add(item.id);
    const payload = chunk.map((item) => ({
      id: item.id,
      name: item.name || '',
      displayIcon: item.displayIcon || '',
      installLocation: item.installLocation || '',
      uninstallString: item.uninstallString || '',
    }));

    api.getProgramIcons(payload)
      .then((res) => {
        const map = res?.icons || {};
        for (const item of chunk) {
          const rawUrl = typeof map[item.id] === 'string' ? map[item.id] : null;
          const url = rawUrl && SAFE_RASTER_DATA_URI_RE.test(rawUrl) ? rawUrl : null;
          programIconCache.set(item.id, url);
          pendingIconIds.delete(item.id);
          if (url && state.activeView === 'programs') {
            const slot = document.querySelector(`[data-prog-icon-slot="${CSS.escape(item.id)}"]`);
            if (slot) {
              slot.innerHTML = `<img src="${escapeHtml(url)}" alt="" class="w-8 h-8 object-contain rounded-sm" loading="lazy" />`;
              slot.classList.remove(
                'bg-light-primary/12',
                'dark:bg-dark-primary/15',
                'text-light-primary',
                'dark:text-dark-primary',
                'bg-warning-container',
                'text-on-warning-container',
              );
              slot.classList.add('bg-transparent');
            }
          }
        }
      })
      .catch(() => {
        for (const item of chunk) pendingIconIds.delete(item.id);
      });
  }
}

function setupRowHydrationObserver(scrollWrap, items, onSizesUpdated) {
  disconnectRowObserver();
  if (activeTab !== 'desktop' && activeTab !== 'watched') return;
  if (!scrollWrap || typeof IntersectionObserver === 'undefined') {
    hydrateIconBatch(items.slice(0, 120));
    hydrateSizeBatch(items.slice(0, 120), onSizesUpdated);
    return;
  }

  const itemById = new Map();
  for (const it of items) {
    if (it?.id) itemById.set(it.id, it);
  }

  let queuedIds = new Set();
  let flushScheduled = false;

  const flushVisible = () => {
    flushScheduled = false;
    if (queuedIds.size === 0 || state.activeView !== 'programs') return;
    const batch = [];
    for (const id of queuedIds) {
      const it = itemById.get(id);
      if (it) batch.push(it);
    }
    queuedIds.clear();
    if (batch.length > 0) {
      hydrateIconBatch(batch);
      hydrateSizeBatch(batch, onSizesUpdated);
    }
  };

  rowIntersectionObserver = new IntersectionObserver(
    (entries) => {
      let added = false;
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        const id = entry.target.getAttribute('data-prog-row-id');
        if (id) {
          queuedIds.add(id);
          added = true;
        }
        rowIntersectionObserver?.unobserve(entry.target);
      }
      if (added && !flushScheduled) {
        flushScheduled = true;
        requestAnimationFrame(flushVisible);
      }
    },
    {
      root: scrollWrap,
      rootMargin: '240px 0px',
      threshold: 0,
    },
  );

  // Immediately hydrate initial viewport items so there is zero flash even before observer tick
  hydrateIconBatch(items.slice(0, 32));
  hydrateSizeBatch(items.slice(0, 32), onSizesUpdated);
}

export function renderPrograms(container, options = {}) {
  const prevTableScroll = options.resetScroll
    ? 0
    : (document.getElementById('prog-scroll-wrap')?.scrollTop ?? 0);
  const prevWinScroll = options.resetScroll ? 0 : window.scrollY;
  const list = getCurrentList();
  const totalDesktopCount = snapshot?.desktop?.length || 0;
  const totalDesktopBytes = snapshot?.totalDesktopBytes || 0;
  const brokenCount = snapshot?.brokenCount || 0;
  const selectedSize = getSelectedBytes();

  const tabBtn = (id, label) => {
    const active = activeTab === id;
    const cls = active
      ? 'px-lg py-xs rounded-full bg-light-primary-container text-light-on-primary-container dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg whitespace-nowrap'
      : 'px-lg py-xs rounded-full text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface font-label text-label-lg transition-colors duration-state-change whitespace-nowrap';
    return `<button type="button" data-prog-tab="${id}" class="${cls}">${label}</button>`;
  };

  const allVisibleSelected = list.length > 0 && list.every((i) => selectedIds.has(i.id));
  const sortHeader = (column, label, widthClass = '') => {
    const direction = sortDirection === 1 ? 'ascending' : 'descending';
    return `<th scope="col" ${sortColumn === column ? `aria-sort="${direction}"` : ''} class="${widthClass} font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
      <button type="button" data-prog-sort="${column}" class="flex w-full items-center gap-xs whitespace-nowrap px-lg py-md text-left cursor-pointer hover:text-light-on-surface dark:hover:text-dark-on-surface">
        ${label}<span aria-hidden="true">${sortColumn === column ? (sortDirection === 1 ? '↑' : '↓') : '↕'}</span>
      </button>
    </th>`;
  };
  const createRowElement = (item) => {
    const checked = selectedIds.has(item.id);
    const isExt = activeTab === 'extensions';
    const isBroken = Boolean(item.isBroken);
    const isBusy = removingProgramIds.has(item.id) || isBulkRemoving;
    const cachedIcon = programIconCache.get(item.id);
    const hasRealIcon = typeof cachedIcon === 'string' && SAFE_RASTER_DATA_URI_RE.test(cachedIcon);
    const effSize = getEffectiveSize(item);
    const badgeCls = hasRealIcon
      ? 'bg-transparent'
      : isBroken
        ? 'bg-warning-container text-on-warning-container'
        : 'bg-light-primary/12 dark:bg-dark-primary/15 text-light-primary dark:text-dark-primary';
    const actionBtnCls = isBroken
      ? 'px-lg py-xs rounded-full bg-destructive text-on-destructive font-label text-label-lg hover:opacity-90'
      : 'px-lg py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg hover:bg-light-surface-container-high dark:hover:bg-dark-surface-container-highest transition-colors duration-state-change';

    const tr = document.createElement('tr');
    tr.setAttribute('data-prog-row-id', item.id);
    tr.className = 'sw-row-opt hover:bg-light-surface-container/60 dark:hover:bg-dark-surface-container-high/40 transition-colors duration-state-change';
    tr.innerHTML = `
      <td class="px-lg py-md">
        <input type="checkbox" data-prog-cb="${escapeHtml(item.id)}" aria-label="${escapeHtml(item.name)} seç" ${checked ? 'checked' : ''} class="w-4 h-4 rounded-sm accent-[var(--sw-accent)]" />
      </td>
      <td class="px-lg py-md">
        <div class="flex items-center gap-md">
          <span data-prog-icon-slot="${escapeHtml(item.id)}" class="w-10 h-10 rounded-md ${badgeCls} flex items-center justify-center font-mono text-mono-sm font-semibold shrink-0 overflow-hidden">${renderProgramIconInner(item)}</span>
          <div class="flex flex-col min-w-0">
            <div class="flex items-center gap-sm">
              <span title="${escapeHtml(item.name)}" class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface truncate max-w-[380px]">${escapeHtml(item.name)}</span>
              ${isBroken ? '<span class="px-sm py-xs rounded-full bg-warning-container text-on-warning-container font-label text-label-sm">Bozuk</span>' : ''}
            </div>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">v${escapeHtml(item.version || '—')} • ${escapeHtml(isExt ? item.browser : item.arch || '64-bit')}</span>
          </div>
        </div>
      </td>
      <td class="px-lg py-md"><span title="${escapeHtml(isExt ? item.profile : item.publisher || '—')}" class="font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant truncate block max-w-[240px]">${escapeHtml(isExt ? item.profile : item.publisher || '—')}</span></td>
      <td class="px-lg py-md"><span data-prog-size-slot="${escapeHtml(item.id)}" class="font-mono text-mono-sm tabular-nums text-light-on-surface dark:text-dark-on-surface">${effSize > 0 ? formatBytes(effSize) : '—'}</span></td>
      <td class="px-lg py-md"><span class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant">${escapeHtml(isExt ? (item.enabled ? 'Etkin' : 'Pasif') : item.installDate || '—')}</span></td>
      <td class="px-lg py-md text-right">
        <button type="button" data-prog-remove="${escapeHtml(item.id)}" ${isBusy ? 'disabled' : ''} class="${actionBtnCls} ${isBusy ? 'opacity-60' : ''}">${removingProgramIds.has(item.id) ? 'Kaldırılıyor...' : (isBroken ? 'Zorla Kaldır' : 'Kaldır')}</button>
      </td>
    `;
    return tr;
  };

  const renderRowsProgressive = (tbody, filteredItems, scrollWrapEl, restoreScrollTop = 0) => {
    if (!tbody) return;
    const items = sortColumn ? [...filteredItems].sort(comparePrograms) : filteredItems;
    const myToken = ++renderBatchToken;
    tbody.innerHTML = '';
    const tab = activeTab;
    setupRowHydrationObserver(scrollWrapEl, items, () => {
      if (sortColumn === 'size' && tab === activeTab && tbody.isConnected && state.activeView === 'programs') {
        renderRowsProgressive(tbody, getCurrentList(), scrollWrapEl, scrollWrapEl?.scrollTop ?? 0);
      }
    });

    if (loading && !snapshot) {
      tbody.innerHTML = `<tr><td colspan="6" class="px-lg py-xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">Programlar taranıyor...</td></tr>`;
      return;
    }
    if (items.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="px-lg py-xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">Kayıt bulunamadı.</td></tr>`;
      return;
    }

    const BATCH = 50;
    let offset = 0;
    let scrollRestored = restoreScrollTop <= 0;

    const pump = () => {
      if (myToken !== renderBatchToken || !tbody.isConnected) return;
      const frag = document.createDocumentFragment();
      const end = Math.min(offset + BATCH, items.length);
      const addedRows = [];
      for (let i = offset; i < end; i++) {
        const row = createRowElement(items[i]);
        frag.appendChild(row);
        addedRows.push(row);
      }
      tbody.appendChild(frag);

      if (rowIntersectionObserver) {
        for (const row of addedRows) {
          rowIntersectionObserver.observe(row);
        }
      }

      if (!scrollRestored && scrollWrapEl) {
        scrollWrapEl.scrollTop = restoreScrollTop;
        if (scrollWrapEl.scrollTop >= restoreScrollTop - 2 || end >= items.length) {
          scrollRestored = true;
        }
      }

      offset = end;
      if (offset < items.length) {
        requestAnimationFrame(pump);
      }
    };
    pump();
  };

  container.innerHTML = `
    <div class="sw-enter flex flex-col gap-lg w-full">
      <!-- Compact Luminous Summary Row -->
      <section class="w-full grid grid-cols-1 md:grid-cols-3 gap-lg items-stretch">
        <div class="sw-glass relative overflow-hidden rounded-lg p-xl flex items-center justify-between gap-md">
          <div class="sw-halo absolute inset-0 pointer-events-none"></div>
          <div class="relative z-10 flex flex-col gap-xs min-w-0">
            <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Kurulu Programlar</span>
            <span class="font-headline text-headline-lg tabular-nums text-light-on-surface dark:text-dark-on-surface">${totalDesktopCount} Uygulama</span>
          </div>
          <span id="prog-total-bytes" class="relative z-10 px-sm py-xs rounded-full bg-light-primary/12 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary font-mono text-mono-sm tabular-nums shrink-0">${formatBytes(totalDesktopBytes)}</span>
        </div>

        <div class="sw-glass rounded-lg p-xl flex items-center justify-between gap-md">
          <div class="flex flex-col gap-xs min-w-0">
            <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Bozuk Kaldırıcı</span>
            <span class="font-headline text-headline-lg tabular-nums text-light-on-surface dark:text-dark-on-surface">${brokenCount} Tespit</span>
          </div>
          <span class="px-sm py-xs rounded-full ${brokenCount > 0 ? 'bg-warning-container text-on-warning-container' : 'bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant'} font-label text-label-sm shrink-0">${brokenCount > 0 ? 'Sorunlu' : 'Temiz'}</span>
        </div>

        <div class="sw-glass rounded-lg p-xl flex items-center justify-between gap-md">
          <div class="flex flex-col gap-xs min-w-0">
            <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Seçili Alan</span>
            <span id="prog-selected-size" class="font-headline text-headline-lg tabular-nums text-light-on-surface dark:text-dark-on-surface">${formatBytes(selectedSize)}</span>
          </div>
          <span id="prog-selected-count" class="px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">${selectedIds.size} Seçili</span>
        </div>
      </section>

      <!-- Active Steam / Launcher Protocol Uninstall Wait Banner (non-blocking) -->
      ${activeLauncherWait && !activeLauncherWait.dismissed ? `
        <div class="sw-glass sw-enter px-lg py-sm rounded-lg flex items-center justify-between gap-md flex-wrap">
          <div class="flex flex-col min-w-0">
            <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(activeLauncherWait.launcherName)} kaldırma penceresi açıldı, onayınız bekleniyor...</span>
            <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${escapeHtml(activeLauncherWait.program.name)} • İşlem ${escapeHtml(activeLauncherWait.launcherName)} üzerinden tamamlandığında otomatik olarak kalıntı taramasına geçilecektir.</span>
          </div>
          <div class="flex items-center gap-sm shrink-0">
            <button id="btn-manual-leftover-scan" type="button" class="inline-flex items-center gap-xs px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm hover:opacity-90 transition-opacity duration-state-change">
              ${icons.search('w-3.5 h-3.5')}
              <span>Kaldırdım, Kalıntıları Tara</span>
            </button>
            <button id="btn-cancel-launcher-wait" type="button" class="px-lg py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:text-destructive transition-colors duration-state-change">İptal Et</button>
          </div>
        </div>
      ` : ''}

      <!-- Optional Failed Uninstall Recovery Pill -->
      ${lastFailedUninstall ? `
        <div class="sw-glass sw-enter px-lg py-sm rounded-lg flex items-center justify-between gap-md flex-wrap">
          <div class="flex flex-col min-w-0">
            <span class="font-title text-title-md text-destructive truncate">${escapeHtml(lastFailedUninstall.program.name)} kaldırılamadı</span>
            <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${escapeHtml(lastFailedUninstall.message)}</span>
          </div>
          <div class="flex items-center gap-sm shrink-0">
            ${lastFailedUninstall.errorKind !== 'uwp_protected' && lastFailedUninstall.errorKind !== 'cancelled' ? `<button id="btn-retry-force" type="button" ${isRetryingForce ? 'disabled' : ''} class="px-lg py-xs rounded-full bg-destructive text-on-destructive font-label text-label-sm hover:opacity-90 ${isRetryingForce ? 'opacity-60' : ''}">${isRetryingForce ? 'İşleniyor...' : (lastFailedUninstall.errorKind === 'ghost_entry' ? 'Kayıt Girdisini Temizle' : 'Zorla Kaldır')}</button>` : ''}
            <button id="btn-failed-reboot-scan" type="button" class="px-lg py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:opacity-90">Yeniden Başlatma Sonrası Tara</button>
            <button id="btn-dismiss-failed" type="button" aria-label="Kapat" class="p-xs text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">${icons.close('w-4 h-4')}</button>
          </div>
        </div>
      ` : ''}

      <!-- Optional Post-Uninstall Leftovers Action Pill -->
      ${lastRemovedProgram ? `
        <div class="sw-glass sw-enter px-lg py-sm rounded-full flex items-center justify-between gap-md flex-wrap">
          <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(lastRemovedProgram.name)} kaldırıldı</span>
          <div class="flex items-center gap-sm shrink-0">
            <button id="btn-scan-leftovers" type="button" class="inline-flex items-center gap-xs px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm hover:opacity-90 transition-opacity duration-state-change">
              ${icons.search('w-3.5 h-3.5')}
              <span>Kalıntıları Tara</span>
            </button>
            <button id="btn-schedule-reboot-scan" type="button" class="inline-flex items-center gap-xs px-lg py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:opacity-90 transition-opacity duration-state-change">
              <span>Yeniden Başlatma Sonrası Tara</span>
            </button>
            <button id="btn-dismiss-leftovers" type="button" aria-label="Kapat" class="p-xs text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">${icons.close('w-4 h-4')}</button>
          </div>
        </div>
      ` : ''}

      <!-- Floating Pill Toolbar (4 tabs + Hunter Mode + Force + Multi Remove) -->
      <div class="flex flex-wrap items-center justify-between gap-md">
        <div class="sw-pill-bar inline-flex items-center p-xs rounded-full gap-xs overflow-x-auto max-w-full">
          ${tabBtn('desktop', 'Masaüstü')}
          ${tabBtn('uwp', 'Windows Uygulamaları')}
          ${tabBtn('watched', 'İzlenenler')}
          ${tabBtn('extensions', 'Tarayıcı Eklentileri')}
        </div>

        <div class="flex items-center gap-sm flex-wrap">
          <div class="sw-pill-bar relative flex items-center rounded-full px-md py-sm w-[200px]">
            <span class="text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0 mr-sm">${icons.search('w-4 h-4')}</span>
            <input id="prog-search" type="text" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" role="searchbox" aria-autocomplete="none" value="${escapeHtml(searchQuery)}" placeholder="Program ara..." class="w-full min-w-0 bg-transparent text-body-md text-light-on-surface dark:text-dark-on-surface placeholder-light-on-surface-variant dark:placeholder-dark-on-surface-variant focus:outline-none" />
          </div>

          <button id="btn-prog-refresh" type="button" title="Yeniden Tara" ${loading ? 'disabled' : ''} class="inline-flex items-center gap-xs px-md py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface hover:opacity-90 transition-opacity duration-state-change ${loading ? 'opacity-60' : ''}">
            <span class="font-label text-label-lg">${loading ? 'Yenileniyor...' : 'Yenile'}</span>
          </button>

          <button id="btn-hunter-mode" type="button" class="inline-flex items-center gap-xs px-md py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-primary dark:text-dark-primary hover:opacity-90 transition-opacity duration-state-change">
            ${icons.crosshair('w-4 h-4')}
            <span class="font-label text-label-lg">Avcı Modu</span>
          </button>

          <button id="btn-force-remove" type="button" ${isForceRemovingBroken ? 'disabled' : ''} class="inline-flex items-center gap-xs px-md py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface hover:text-destructive transition-colors duration-state-change ${isForceRemovingBroken ? 'opacity-60' : ''}">
            <span class="text-destructive">${icons.bolt('w-4 h-4')}</span>
            <span class="font-label text-label-lg">${isForceRemovingBroken ? 'Temizleniyor...' : 'Zorla Kaldır'}</span>
          </button>

          <button id="btn-multi-remove" type="button" ${selectedIds.size === 0 || isBulkRemoving ? 'disabled' : ''} class="inline-flex items-center gap-xs px-lg py-sm rounded-full bg-light-primary-container text-light-on-primary-container dark:bg-dark-primary dark:text-dark-on-primary hover:opacity-90 transition-opacity duration-state-change ${selectedIds.size === 0 || isBulkRemoving ? 'opacity-50' : ''}">
            ${icons.trash('w-4 h-4')}
            <span id="prog-multi-label" class="font-label text-label-lg">${isBulkRemoving ? 'Kaldırılıyor...' : `Çoklu Kaldır (${selectedIds.size})`}</span>
          </button>
        </div>
      </div>

      <!-- Borderless Glass Application Table -->
      <div class="sw-glass w-full rounded-lg overflow-hidden">
        <div id="prog-scroll-wrap" class="overflow-x-auto max-h-[calc(100vh-330px)] min-h-[140px] overflow-y-auto">
          <table class="w-full text-left border-collapse">
            <thead class="sticky top-0 bg-light-surface/95 dark:bg-dark-surface-container-low/95 backdrop-blur-md z-10">
              <tr class="border-b border-light-outline-variant/60 dark:border-dark-outline-variant/80">
                <th scope="col" class="w-12 px-lg py-md"><input id="prog-select-all" type="checkbox" aria-label="Tüm görünen programları seç" ${allVisibleSelected ? 'checked' : ''} class="w-4 h-4 rounded-sm accent-[var(--sw-accent)]" /></th>
                ${sortHeader('name', 'Program')}
                ${sortHeader('publisher', activeTab === 'extensions' ? 'Profil' : 'Yayıncı')}
                ${sortHeader('size', 'Boyut', 'min-w-[92px]')}
                <th scope="col" class="min-w-[112px] px-lg py-md font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${activeTab === 'extensions' ? 'Durum' : 'Kurulum'}</th>
                <th scope="col" class="min-w-[132px] px-lg py-md text-right font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">İşlem</th>
              </tr>
            </thead>
            <tbody id="prog-tbody" class="divide-y divide-light-outline-variant/40 dark:divide-dark-outline-variant/60"></tbody>
          </table>
        </div>
      </div>
    </div>
  `;

  const scrollWrap = document.getElementById('prog-scroll-wrap');
  if (!options.resetScroll && prevWinScroll > 0) {
    window.scrollTo({ top: prevWinScroll, behavior: 'instant' });
  }

  const syncSelectionUI = () => {
    const cur = getCurrentList();
    const sizeEl = document.getElementById('prog-selected-size');
    const countEl = document.getElementById('prog-selected-count');
    const multiLabel = document.getElementById('prog-multi-label');
    const multiBtn = document.getElementById('btn-multi-remove');
    const selectAll = document.getElementById('prog-select-all');
    if (sizeEl) sizeEl.textContent = formatBytes(getSelectedBytes());
    if (countEl) countEl.textContent = `${selectedIds.size} Seçili`;
    if (multiLabel) {
      multiLabel.textContent = isBulkRemoving ? 'Kaldırılıyor...' : `Çoklu Kaldır (${selectedIds.size})`;
    }
    if (multiBtn) {
      const dis = selectedIds.size === 0 || isBulkRemoving;
      multiBtn.disabled = dis;
      multiBtn.classList.toggle('opacity-50', dis);
    }
    if (selectAll) {
      selectAll.checked = cur.length > 0 && cur.every((i) => selectedIds.has(i.id));
    }
  };

  // Bind tabs
  container.querySelectorAll('[data-prog-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeTab = btn.getAttribute('data-prog-tab');
      rememberTab('programs', activeTab);
      selectedIds.clear();
      renderPrograms(getLiveProgramsContainer(container), { resetScroll: true });
    });
  });

  const handleRemoveProgram = async (id, btn) => {
    if (removingProgramIds.has(id) || isBulkRemoving) return;
    const tabAtStart = activeTab;
    const item = getCurrentList().find((p) => p.id === id);
    if (!item) return;

    removingProgramIds.add(id);
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Kaldırılıyor...';
      btn.classList.add('opacity-60');
    }

    const launcherName = tabAtStart !== 'extensions' && !item.isBroken ? detectLauncherLabel(item) : null;
    let waitCtx = null;
    try {
      if (launcherName) {
        waitCtx = {
          program: item,
          launcherName,
          manualScanRequested: false,
          cancelledByUser: false,
          dismissed: false,
        };
        activeLauncherWait = waitCtx;
        if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
      }
      let outcome;
      if (tabAtStart === 'extensions') {
        outcome = await api.removeExtension({
          path: item.path,
          name: item.name,
          browser: item.browser,
          managedByPolicy: Boolean(item.managedByPolicy),
          closeBrowser: false,
        });
        if (outcome?.browserRunning) {
          const confirmClose = window.confirm(`${outcome.message}\n\n${item.browser} kapatılıp kaldırmaya devam edilsin mi?`);
          if (confirmClose) {
            outcome = await api.removeExtension({
              path: item.path,
              name: item.name,
              browser: item.browser,
              managedByPolicy: Boolean(item.managedByPolicy),
              closeBrowser: true,
            });
          }
        }
      } else if (item.isBroken) {
        const confirmGhost = window.confirm(`"${item.name}" için kaldırıcı dosyası bulunamadı (Kırık / Hayalet Kayıt).\n\nKayıt girdisini yedekleyip temizlemek ve kalan dosyaları taramak ister misiniz?`);
        if (!confirmGhost) {
          return;
        }
        outcome = await api.forceUninstallProgram(item, { closeRunning: true });
      } else {
        const askRunning = state.settings?.checkRunningProcesses !== false;
        outcome = await api.uninstallProgram(item, { closeRunning: !askRunning });
        if (askRunning && outcome?.errorKind === 'active_processes') {
          const procNames = (outcome.activeProcesses || []).map((p) => p.name).join(', ');
          const confirmClose = window.confirm(`${outcome.message}${procNames ? `\n\nSüreçler: ${procNames}` : ''}\n\nSüreçleri kapatıp kaldırmaya devam edilsin mi?`);
          if (confirmClose) {
            outcome = await api.uninstallProgram(item, { closeRunning: true });
          }
        } else if (outcome?.errorKind === 'ghost_entry') {
          const confirmGhost = window.confirm(`${outcome.message}\n\nKalan dosyaları tarayıp bu hayalet kaydı listeden temizlemek ister misiniz?`);
          if (confirmGhost) {
            outcome = await api.forceUninstallProgram(item, { closeRunning: true });
          }
        }
      }
      if (waitCtx && activeLauncherWait === waitCtx) activeLauncherWait = null;
      if (waitCtx?.manualScanRequested) {
        snapshot = await api.getPrograms({ refresh: true });
        if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
        return;
      }
      if (waitCtx?.cancelledByUser) {
        if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
        return;
      }
      if (outcome?.restorePointCreated === false) {
        showToast(outcome.restorePointMessage || 'Sistem geri yükleme noktası oluşturulamadı.', 'info');
      }
      snapshot = await api.getPrograms({ refresh: true });
      selectedIds.delete(id);
      let shouldAutoOpenLeftovers = false;
      let removedTarget = null;
      if (outcome && outcome.success === false) {
        if (outcome.errorKind === 'cancelled') {
          lastFailedUninstall = null;
          showToast(outcome.message || `${item.name} kaldırma işlemi iptal edildi.`, 'info');
        } else {
          if (outcome.errorKind) {
            lastFailedUninstall = {
              program: item,
              message: outcome.message || `${item.name} kaldırılamadı.`,
              errorKind: outcome.errorKind,
            };
          }
          showToast(outcome.message || `${item.name} kaldırılamadı.`, 'error');
        }
      } else {
        lastFailedUninstall = null;
        removedTarget = tabAtStart === 'extensions'
          ? {
              id: item.id,
              name: item.name,
              publisher: item.browser || '',
              installLocation: item.path || '',
              uninstallString: '',
              kind: 'extension',
              browser: item.browser || '',
              profile: item.profile || '',
            }
          : item;
        lastRemovedProgram = removedTarget;
        notifyDataMutated();
        showToast(outcome?.message || `${item.name} kaldırıldı.`, 'success');
        if (outcome?.requiresReboot) {
          try {
            const pendingRes = await api.listPendingScans();
            state.pendingScans = Array.isArray(pendingRes?.items) ? pendingRes.items : state.pendingScans;
            state.pendingBannerDismissed = false;
            emit('pending');
          } catch (_) {}
        } else if (isAutoLeftoverScanEnabled()) {
          shouldAutoOpenLeftovers = true;
        }
      }
      if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
      if (shouldAutoOpenLeftovers && removedTarget) {
        openLeftoversModal(removedTarget);
      }
    } catch (err) {
      if (waitCtx && activeLauncherWait === waitCtx) activeLauncherWait = null;
      if (!waitCtx?.cancelledByUser) {
        showToast(err.message || 'Kaldırma başarısız.', 'error');
      }
    } finally {
      removingProgramIds.delete(id);
      if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    }
  };

  // Event delegation on #prog-tbody (single change + single click listener)
  const tbodyEl = document.getElementById('prog-tbody');
  container.querySelectorAll('[data-prog-sort]').forEach((button) => {
    button.addEventListener('click', () => {
      const column = button.dataset.progSort;
      sortDirection = sortColumn === column ? -sortDirection : 1;
      sortColumn = column;
      renderPrograms(getLiveProgramsContainer(container), { resetScroll: true });
      container.querySelector(`[data-prog-sort="${column}"]`)?.focus({ preventScroll: true });
    });
  });
  tbodyEl?.addEventListener('change', (e) => {
    const cb = e.target?.closest?.('[data-prog-cb]');
    if (!cb) return;
    const id = cb.getAttribute('data-prog-cb');
    if (cb.checked) selectedIds.add(id);
    else selectedIds.delete(id);
    syncSelectionUI();
  });
  tbodyEl?.addEventListener('click', (e) => {
    const btn = e.target?.closest?.('[data-prog-remove]');
    if (!btn) return;
    const id = btn.getAttribute('data-prog-remove');
    if (id) void handleRemoveProgram(id, btn);
  });

  // Search — debounced 120ms, progressive DocumentFragment render
  const applySearchFilter = debounce((nextVal) => {
    searchQuery = nextVal;
    const tbody = document.getElementById('prog-tbody');
    const wrap = document.getElementById('prog-scroll-wrap');
    if (!tbody) return;
    const nextList = getCurrentList();
    renderRowsProgressive(tbody, nextList, wrap, 0);
    const selectAll = document.getElementById('prog-select-all');
    if (selectAll) {
      selectAll.checked = nextList.length > 0 && nextList.every((i) => selectedIds.has(i.id));
    }
  }, 120);

  const searchEl = document.getElementById('prog-search');
  searchEl?.addEventListener('input', (e) => {
    applySearchFilter(e.target.value);
  });

  // Select all
  document.getElementById('prog-select-all')?.addEventListener('change', (e) => {
    const cur = getCurrentList();
    const checked = Boolean(e.target.checked);
    if (checked) cur.forEach((i) => selectedIds.add(i.id));
    else selectedIds.clear();
    container.querySelectorAll('[data-prog-cb]').forEach((cb) => {
      cb.checked = checked;
    });
    syncSelectionUI();
  });

  renderRowsProgressive(tbodyEl, list, scrollWrap, prevTableScroll);

  document.getElementById('btn-prog-refresh')?.addEventListener('click', async () => {
    if (loading) return;
    loading = true;
    renderPrograms(getLiveProgramsContainer(container));
    showToast('Program listesi yenileniyor...');
    try {
      snapshot = await api.getPrograms({ refresh: true });
    } catch (err) {
      showToast(err.message || 'Programlar alınamadı.', 'error');
    } finally {
      loading = false;
      if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    }
  });

  document.getElementById('btn-scan-leftovers')?.addEventListener('click', () => {
    if (lastRemovedProgram) openLeftoversModal(lastRemovedProgram);
  });

  document.getElementById('btn-schedule-reboot-scan')?.addEventListener('click', async () => {
    if (!lastRemovedProgram) return;
    try {
      const res = await api.addPendingScan({
        id: '',
        programId: lastRemovedProgram.id || '',
        programName: lastRemovedProgram.name || '',
        publisher: lastRemovedProgram.publisher || '',
        installLocation: lastRemovedProgram.installLocation || '',
        uninstallString: lastRemovedProgram.uninstallString || '',
        registryPath: lastRemovedProgram.registryPath || '',
        kind: lastRemovedProgram.kind || 'desktop',
        browser: lastRemovedProgram.browser || '',
        profile: lastRemovedProgram.profile || '',
        reason: 'user_scheduled',
        createdAt: '',
      });
      state.pendingScans = Array.isArray(res?.items) ? res.items : state.pendingScans;
      state.pendingBannerDismissed = false;
      emit('pending');
      showToast(`${lastRemovedProgram.name} için yeniden başlatma sonrası kalıntı taraması kaydedildi.`, 'success');
      lastRemovedProgram = null;
      renderPrograms(getLiveProgramsContainer(container));
    } catch (err) {
      showToast(err.message || 'Bekleyen tarama kaydedilemedi.', 'error');
    }
  });

  document.getElementById('btn-cancel-launcher-wait')?.addEventListener('click', async () => {
    if (!activeLauncherWait) return;
    const ctx = activeLauncherWait;
    ctx.cancelledByUser = true;
    ctx.dismissed = true;
    if (ctx.program?.id) removingProgramIds.delete(ctx.program.id);
    const name = ctx.program?.name || 'Oyun';
    try {
      await api.cancelUninstall();
    } catch (_) {}
    showToast(`${name} kaldırma beklemesi iptal edildi.`);
    if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
  });

  document.getElementById('btn-manual-leftover-scan')?.addEventListener('click', async () => {
    if (!activeLauncherWait) return;
    const ctx = activeLauncherWait;
    const target = ctx.program;
    ctx.manualScanRequested = true;
    ctx.dismissed = true;
    if (target?.id) removingProgramIds.delete(target.id);
    try {
      await api.cancelUninstall();
    } catch (_) {}
    try {
      snapshot = await api.getPrograms({ refresh: true });
    } catch (_) {}
    lastRemovedProgram = target;
    notifyDataMutated();
    if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    openLeftoversModal(target);
  });

  document.getElementById('btn-dismiss-leftovers')?.addEventListener('click', () => {
    lastRemovedProgram = null;
    renderPrograms(getLiveProgramsContainer(container));
  });

  document.getElementById('btn-dismiss-failed')?.addEventListener('click', () => {
    lastFailedUninstall = null;
    renderPrograms(getLiveProgramsContainer(container));
  });

  document.getElementById('btn-retry-force')?.addEventListener('click', async () => {
    if (isRetryingForce) return;
    const target = lastFailedUninstall?.program;
    if (!target) return;
    isRetryingForce = true;
    if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    try {
      const outcome = await api.forceUninstallProgram(target, { closeRunning: true });
      if (outcome?.restorePointCreated === false) {
        showToast(outcome.restorePointMessage || 'Sistem geri yükleme noktası oluşturulamadı.', 'info');
      }
      snapshot = await api.getPrograms({ refresh: true });
      if (outcome && outcome.success === false) {
        showToast(outcome.message || `${target.name} zorla kaldırılamadı.`, 'error');
      } else {
        lastFailedUninstall = null;
        lastRemovedProgram = target;
        notifyDataMutated();
        showToast(outcome?.message || `${target.name} zorla kaldırıldı.`, 'success');
        if (!outcome?.requiresReboot && isAutoLeftoverScanEnabled()) {
          openLeftoversModal(target);
        }
      }
    } catch (err) {
      showToast(err.message || 'Zorla kaldırma başarısız.', 'error');
    } finally {
      isRetryingForce = false;
      if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    }
  });

  document.getElementById('btn-failed-reboot-scan')?.addEventListener('click', async () => {
    const target = lastFailedUninstall?.program;
    if (!target) return;
    try {
      const res = await api.addPendingScan({
        id: '',
        programId: target.id || '',
        programName: target.name || '',
        publisher: target.publisher || '',
        installLocation: target.installLocation || '',
        uninstallString: target.uninstallString || '',
        registryPath: target.registryPath || '',
        kind: target.kind || 'desktop',
        browser: target.browser || '',
        profile: target.profile || '',
        reason: 'user_scheduled_after_failure',
        createdAt: '',
      });
      state.pendingScans = Array.isArray(res?.items) ? res.items : state.pendingScans;
      state.pendingBannerDismissed = false;
      emit('pending');
      lastFailedUninstall = null;
      showToast(`${target.name} için yeniden başlatma sonrası kalıntı taraması kaydedildi.`, 'success');
      renderPrograms(getLiveProgramsContainer(container));
    } catch (err) {
      showToast(err.message || 'Bekleyen tarama kaydedilemedi.', 'error');
    }
  });

  // Hunter Mode
  document.getElementById('btn-hunter-mode')?.addEventListener('click', () => {
    openHunterOverlay();
  });

  // Force remove broken
  document.getElementById('btn-force-remove')?.addEventListener('click', async () => {
    if (isForceRemovingBroken || isBulkRemoving) return;
    const broken = (snapshot?.desktop || []).filter((p) => p.isBroken);
    if (broken.length === 0) {
      showToast('Bozuk kaldırıcılı program bulunamadı.');
      return;
    }
    const ok = window.confirm(
      `${broken.length} bozuk (hayalet) kayıt girdisi .reg yedeği alınarak temizlenecek ve kurulum klasörleri Çöp Kutusu'na taşınacak.\n\nDevam etmek istiyor musunuz?`,
    );
    if (!ok) return;
    isForceRemovingBroken = true;
    if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    try {
      showToast(`${broken.length} bozuk kayıt temizleniyor...`);
      const res = await api.multiUninstallPrograms(broken);
      if (res?.restorePointCreated === false) {
        showToast(res.restorePointMessage || 'Sistem geri yükleme noktası oluşturulamadı.', 'info');
      }
      snapshot = await api.getPrograms({ refresh: true });
      selectedIds.clear();
      notifyDataMutated();
      const outcomes = res?.outcomes || [];
      const failed = outcomes.filter((o) => o && o.success === false).length;
      if (failed > 0) {
        showToast(`${outcomes.length - failed} temizlendi, ${failed} başarısız.`, 'error');
      } else {
        lastRemovedProgram = broken[0] || null;
        showToast(`${outcomes.length} bozuk kayıt temizlendi.`, 'success');
        if (lastRemovedProgram && isAutoLeftoverScanEnabled()) {
          openLeftoversModal(lastRemovedProgram);
        }
      }
    } catch (err) {
      showToast(err.message || 'İşlem başarısız.', 'error');
    } finally {
      isForceRemovingBroken = false;
      if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    }
  });

  // Multi uninstall
  document.getElementById('btn-multi-remove')?.addEventListener('click', async () => {
    if (isBulkRemoving || isForceRemovingBroken) return;
    const tabAtStart = activeTab;
    const listNow = getCurrentList().filter((p) => selectedIds.has(p.id));
    if (listNow.length === 0) return;
    const estBytes = listNow.reduce((acc, p) => acc + getEffectiveSize(p), 0);
    const ok = window.confirm(
      `${listNow.length} seçili öğe (${formatBytes(estBytes)}) sırayla kaldırılacak.\n\nDevam etmek istiyor musunuz?`,
    );
    if (!ok) return;
    isBulkRemoving = true;
    if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    try {
      showToast(`${listNow.length} öğe kaldırılıyor...`);
      let failed = 0;
      let cancelledCount = 0;
      let succeededTarget = null;
      let anyReboot = false;
      if (tabAtStart === 'extensions') {
        for (const ext of listNow) {
          let out = await api.removeExtension({
            path: ext.path,
            name: ext.name,
            browser: ext.browser,
            managedByPolicy: Boolean(ext.managedByPolicy),
            closeBrowser: false,
          });
          if (out?.browserRunning) {
            const confirmClose = window.confirm(`${out.message}\n\n${ext.browser} kapatılıp kaldırmaya devam edilsin mi?`);
            if (confirmClose) {
              out = await api.removeExtension({
                path: ext.path,
                name: ext.name,
                browser: ext.browser,
                managedByPolicy: Boolean(ext.managedByPolicy),
                closeBrowser: true,
              });
            }
          }
          if (out && out.success === false) {
            failed += 1;
          } else if (!succeededTarget) {
            succeededTarget = {
              id: ext.id,
              name: ext.name,
              publisher: ext.browser || '',
              installLocation: ext.path || '',
              uninstallString: '',
              kind: 'extension',
              browser: ext.browser || '',
              profile: ext.profile || '',
            };
          }
        }
      } else {
        const askRunning = state.settings?.checkRunningProcesses !== false;
        const res = await api.multiUninstallPrograms(listNow, { closeRunning: !askRunning });
        if (res?.restorePointCreated === false) {
          showToast(res.restorePointMessage || 'Sistem geri yükleme noktası oluşturulamadı.', 'info');
        }
        const outcomes = res?.outcomes || [];
        const activeBlocked = [];
        for (let i = 0; i < outcomes.length; i++) {
          const o = outcomes[i];
          if (o?.requiresReboot) anyReboot = true;
          if (o?.errorKind === 'active_processes' && listNow[i]) {
            activeBlocked.push(listNow[i]);
          } else if (o?.errorKind === 'cancelled') {
            cancelledCount += 1;
          } else if (o && o.success === false) {
            failed += 1;
          } else if (o && o.success !== false && !o.requiresReboot && !succeededTarget && listNow[i]) {
            succeededTarget = listNow[i];
          }
        }
        if (activeBlocked.length > 0) {
          const names = activeBlocked.slice(0, 4).map((p) => p.name).join(', ');
          const confirmClose = window.confirm(`${names} için çalışan süreçler tespit edildi.\n\nSüreçler kapatılıp kaldırmaya devam edilsin mi?`);
          if (confirmClose) {
            const retryRes = await api.multiUninstallPrograms(activeBlocked, { closeRunning: true });
            const retryOutcomes = retryRes?.outcomes || [];
            for (let i = 0; i < retryOutcomes.length; i++) {
              const o = retryOutcomes[i];
              if (o?.requiresReboot) anyReboot = true;
              if (o?.errorKind === 'cancelled') cancelledCount += 1;
              else if (o && o.success === false) failed += 1;
              else if (o && o.success !== false && !o.requiresReboot && !succeededTarget && activeBlocked[i]) {
                succeededTarget = activeBlocked[i];
              }
            }
          } else {
            cancelledCount += activeBlocked.length;
          }
        }
      }
      selectedIds.clear();
      snapshot = await api.getPrograms({ refresh: true });
      notifyDataMutated();
      if (anyReboot) {
        try {
          const pendingRes = await api.listPendingScans();
          state.pendingScans = Array.isArray(pendingRes?.items) ? pendingRes.items : state.pendingScans;
          state.pendingBannerDismissed = false;
          emit('pending');
        } catch (_) {}
      }
      if (succeededTarget) lastRemovedProgram = succeededTarget;
      const okCount = listNow.length - failed - cancelledCount;
      if (failed > 0 && okCount > 0) {
        showToast(`${okCount} öğe kaldırıldı, ${failed} öğe başarısız.`, 'info');
      } else if (failed > 0) {
        showToast(`${failed} öğe kaldırılamadı.`, 'error');
      } else if (cancelledCount > 0 && okCount === 0) {
        showToast(`${cancelledCount} kaldırma işlemi iptal edildi.`, 'info');
      } else if (cancelledCount > 0) {
        showToast(`${okCount} öğe kaldırıldı, ${cancelledCount} iptal edildi.`, 'info');
      } else {
        showToast(`${listNow.length} öğe kaldırıldı.`, 'success');
      }
      if (succeededTarget && isAutoLeftoverScanEnabled()) {
        openLeftoversModal(succeededTarget);
      }
    } catch (err) {
      showToast(err.message || 'Kaldırma başarısız.', 'error');
    } finally {
      isBulkRemoving = false;
      if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    }
  });

  if (!snapshot && !loading) {
    loading = true;
    renderPrograms(getLiveProgramsContainer(container));
    api.getPrograms()
      .then((res) => {
        snapshot = res;
      })
      .catch((err) => showToast(err.message || 'Programlar alınamadı.', 'error'))
      .finally(() => {
        loading = false;
        if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
      });
  }
}
