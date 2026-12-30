import { filterPrograms } from './programSearch.js';
import { api } from '../api.js';
import { icons } from '../icons.js';
import {
  classifyBulkUninstallOutcomes,
  createDecisionQueue,
  formatElapsed,
  generateOperationId,
  isTargetInSnapshot,
  mergeBulkUninstallResults,
  shouldAutoOpenLeftovers,
  summarizeBulkResultsMap,
} from '../operationModel.js';
import { isModalOpen } from '../shell.js';
import {
  emit,
  escapeHtml,
  formatBytes,
  isAutoLeftoverScanEnabled,
  notifyDataMutated,
  rememberTab,
  restoreTab,
  showToast,
  state,
  subscribe,
} from '../state.js';
import { openHunterOverlay } from './hunter.js';
import { openLeftoversModal } from './leftoversModal.js';

let activeTab = restoreTab('programs', ['desktop', 'uwp', 'watched', 'extensions'], 'desktop');
let searchQuery = '';
let searchDebounceTimer = null;

function cancelPendingSearch() {
  if (searchDebounceTimer) {
    clearTimeout(searchDebounceTimer);
    searchDebounceTimer = null;
  }
}
let sortColumn = null;
let sortDirection = 1;
const programCollator = new Intl.Collator('tr-TR', { sensitivity: 'base', numeric: true });
let snapshot = null;
let loading = false;
let initialLoadFailed = false;
let listRefreshError = null;
let lastRemovedProgram = null; // { ...program, program, tab, restorePointNote, requiresReboot, inventoryUnconfirmed, stillInstalled }
let lastFailedUninstall = null; // { program, message, errorKind, restorePointNote, offerRefreshOnly }
let lastBulkSummary = null; // { title, detail, kind, succeededTarget, tab, inventoryUnconfirmed, stillInstalled, offerRefreshOnly }
const decisionQueue = createDecisionQueue();
const activeLauncherWaits = new Map(); // operationId -> { program, launcherName, operationId, startedAt, stopRequested, stopRequesting, stopError, manualScanRequested, timer }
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
let iconCacheEpoch = 0;
const programSizeCache = new Map(); // id -> number
const pendingSizeIds = new Set();

subscribe((event) => {
  if (event === 'icon-cache-cleared') {
    iconCacheEpoch += 1;
    programIconCache.clear();
    pendingIconIds.clear();
  }
});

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

function getTabList() {
  if (!snapshot) return [];
  return snapshot[activeTab] || [];
}

function pruneSelectedIds() {
  if (selectedIds.size === 0 || !snapshot) return;
  const validIds = new Set(getTabList().map((p) => p.id));
  for (const id of Array.from(selectedIds)) {
    if (!validIds.has(id)) selectedIds.delete(id);
  }
}

function getCurrentList() {
  if (!snapshot) return [];
  return filterPrograms(snapshot[activeTab] || [], searchQuery);
}

function getEffectiveSize(item) {
  const raw = Number(item?.sizeBytes) || 0;
  if (raw > 0) return raw;
  return Number(programSizeCache.get(item?.id)) || 0;
}

function getTotalDesktopBytes(snap) {
  if (!snap) return 0;
  const desktop = Array.isArray(snap.desktop) ? snap.desktop : [];
  if (desktop.length === 0) return Number(snap.totalDesktopBytes) || 0;
  const effectiveSum = desktop.reduce((sum, p) => sum + getEffectiveSize(p), 0);
  return Math.max(Number(snap.totalDesktopBytes) || 0, effectiveSum);
}

function comparePrograms(a, b) {
  const nameOrder = () => programCollator.compare(a.name || '', b.name || '');
  if (sortColumn === 'name') return sortDirection * nameOrder();

  const key = sortColumn === 'publisher' && activeTab === 'extensions' ? 'profile' : sortColumn;
  const aValue = key === 'size' ? getEffectiveSize(a) : (a[key] || '').trim();
  const bValue = key === 'size' ? getEffectiveSize(b) : (b[key] || '').trim();
  if (Boolean(aValue) !== Boolean(bValue)) return aValue ? -1 : 1;

  const order = key === 'size' ? aValue - bValue : programCollator.compare(aValue, bValue);
  return sortDirection * order || nameOrder();
}

function getSelectedBytes(list) {
  if (!selectedIds.size) return 0;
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
              const slot = document.getElementById(`prog-size-${item.id}`);
              if (slot) slot.textContent = formatBytes(sz);
            }
          }
        }
        if (delta > 0 && snapshot && state.activeView === 'programs') {
          snapshot.totalDesktopBytes = getTotalDesktopBytes(snapshot);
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

    const myEpoch = iconCacheEpoch;
    api.getProgramIcons(payload)
      .then((res) => {
        if (myEpoch !== iconCacheEpoch) return;
        const map = res?.icons || {};
        for (const item of chunk) {
          const rawUrl = typeof map[item.id] === 'string' ? map[item.id] : null;
          const url = rawUrl && SAFE_RASTER_DATA_URI_RE.test(rawUrl) ? rawUrl : null;
          programIconCache.set(item.id, url);
          pendingIconIds.delete(item.id);
          if (url && state.activeView === 'programs') {
            const slot = document.getElementById(`prog-icon-${item.id}`);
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
        if (myEpoch !== iconCacheEpoch) return;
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
  cancelPendingSearch();
  const prevTableScroll = options.resetScroll
    ? 0
    : (document.getElementById('prog-scroll-wrap')?.scrollTop ?? 0);
  const prevWinScroll = options.resetScroll ? 0 : window.scrollY;
  pruneSelectedIds();
  const tabList = getTabList();
  const list = getCurrentList();
  const totalDesktopCount = snapshot?.desktop?.length || 0;
  const totalDesktopBytes = getTotalDesktopBytes(snapshot);
  const brokenCount = snapshot?.brokenCount || 0;
  const selectedSize = getSelectedBytes(tabList);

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
          <span id="prog-icon-${escapeHtml(item.id)}" data-prog-icon-slot="${escapeHtml(item.id)}" class="w-10 h-10 rounded-md ${badgeCls} flex items-center justify-center font-mono text-mono-sm font-semibold shrink-0 overflow-hidden">${renderProgramIconInner(item)}</span>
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
      <td class="px-lg py-md"><span id="prog-size-${escapeHtml(item.id)}" data-prog-size-slot="${escapeHtml(item.id)}" class="font-mono text-mono-sm tabular-nums text-light-on-surface dark:text-dark-on-surface">${effSize > 0 ? formatBytes(effSize) : '—'}</span></td>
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
      if (tab === activeTab && tbody.isConnected && state.activeView === 'programs') {
        if (typeof syncSelectionUI === 'function') syncSelectionUI();
        if (sortColumn === 'size') {
          renderRowsProgressive(tbody, getCurrentList(), scrollWrapEl, scrollWrapEl?.scrollTop ?? 0);
        }
      }
    });

    if (loading && !snapshot) {
      tbody.innerHTML = `<tr><td colspan="6" class="px-lg py-xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">Programlar taranıyor...</td></tr>`;
      return;
    }
    if (!snapshot && initialLoadFailed) {
      tbody.innerHTML = `<tr><td colspan="6" class="px-lg py-xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">Program listesi yüklenemedi.</td></tr>`;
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
    <div class="sw-enter flex flex-col gap-lg w-full flex-1 min-h-0">
      <!-- Compact Luminous Summary Row -->
      <section class="w-full shrink-0 grid grid-cols-1 md:grid-cols-3 gap-lg items-stretch">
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

      <!-- Active Inline Decision Panel (FIFO queue, replaces blocking window.confirm) -->
      ${(() => {
        const activeDecision = decisionQueue.current();
        if (!activeDecision) return '';
        const queueTotal = decisionQueue.size();
        const queueBadge = queueTotal > 1 ? ` (1/${queueTotal})` : '';
        return `
        <div id="prog-decision-panel" role="region" aria-label="İşlem onayı" class="sw-glass sw-enter shrink-0 px-lg py-md rounded-lg flex items-center justify-between gap-md flex-wrap">
          <div class="flex flex-col gap-xs min-w-0">
            <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">${escapeHtml(activeDecision.title)}${escapeHtml(queueBadge)}</span>
            ${activeDecision.detail ? `<span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${escapeHtml(activeDecision.detail)}</span>` : ''}
            ${activeDecision.riskNote ? `<span class="font-label text-label-sm text-warning">${escapeHtml(activeDecision.riskNote)}</span>` : ''}
          </div>
          <div class="flex items-center gap-sm shrink-0">
            <button id="btn-decision-cancel" data-decision-id="${escapeHtml(activeDecision.id)}" type="button" class="px-lg py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:opacity-90">Vazgeç</button>
            <button id="btn-decision-confirm" data-decision-id="${escapeHtml(activeDecision.id)}" type="button" class="px-lg py-xs rounded-full bg-destructive text-on-destructive font-label text-label-sm hover:opacity-90">${escapeHtml(activeDecision.confirmLabel)}</button>
          </div>
        </div>
        `;
      })()}

      <!-- Active Steam / Launcher Protocol Uninstall Wait Banners (per operationId) -->
      ${Array.from(activeLauncherWaits.values()).map((waitCtx) => `
        <div data-launcher-wait="${escapeHtml(waitCtx.operationId)}" class="sw-glass sw-enter shrink-0 px-lg py-sm rounded-lg flex items-center justify-between gap-md flex-wrap">
          <div class="flex flex-col min-w-0">
            <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(waitCtx.launcherName)} bekleme aşamasında • ${escapeHtml(waitCtx.program.name)}</span>
            <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${waitCtx.stopRequested ? 'Durdurma istendi. İşlem yanıtı bekleniyor.' : (waitCtx.stopError ? escapeHtml(waitCtx.stopError) : (waitCtx.manualScanRequested ? 'Asıl yanıt bekleniyor. Yanıt sonrası kalıntılar taranacak.' : `${escapeHtml(waitCtx.launcherName)} kaldırma penceresi yanıtı bekleniyor.`))}</span>
            <span data-wait-elapsed="${escapeHtml(waitCtx.operationId)}" aria-live="off" class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant ${Date.now() - waitCtx.startedAt >= 5000 ? '' : 'hidden'}">${formatElapsed(Date.now() - waitCtx.startedAt)}</span>
          </div>
          <div class="flex items-center gap-sm shrink-0">
            <button data-manual-scan-wait="${escapeHtml(waitCtx.operationId)}" type="button" ${waitCtx.manualScanRequested ? 'disabled' : ''} class="inline-flex items-center gap-xs px-lg py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:opacity-90 transition-opacity duration-state-change ${waitCtx.manualScanRequested ? 'opacity-60' : ''}">
              ${icons.search('w-3.5 h-3.5')}
              <span>${waitCtx.manualScanRequested ? 'Yanıt bekleniyor' : 'Kalıntıları tara'}</span>
            </button>
            <button data-cancel-wait="${escapeHtml(waitCtx.operationId)}" type="button" ${waitCtx.stopRequesting || waitCtx.stopRequested ? 'disabled' : ''} class="px-lg py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:text-destructive transition-colors duration-state-change ${waitCtx.stopRequesting || waitCtx.stopRequested ? 'opacity-60' : ''}">${waitCtx.stopRequested ? 'Durdurma istendi' : (waitCtx.stopRequesting ? 'İsteniyor...' : 'Beklemeyi durdur')}</button>
          </div>
        </div>
      `).join('')}

      <!-- List Refresh Error Banner (does not mask uninstall outcome) -->
      ${listRefreshError ? `
        <div role="status" class="sw-glass sw-enter shrink-0 px-lg py-sm rounded-lg flex items-center justify-between gap-md flex-wrap">
          <span class="font-body text-body-sm text-light-on-surface dark:text-dark-on-surface">Liste yenilenemedi: ${escapeHtml(listRefreshError)}</span>
          <div class="flex items-center gap-sm shrink-0">
            <button id="btn-retry-list-only" type="button" class="px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm hover:opacity-90">Listeyi yenile</button>
            <button id="btn-dismiss-list-err" type="button" aria-label="Kapat" class="p-xs text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">${icons.close('w-4 h-4')}</button>
          </div>
        </div>
      ` : ''}

      <!-- Optional Bulk Result Summary -->
      ${lastBulkSummary ? `
        <div role="status" class="sw-glass sw-enter shrink-0 px-lg py-sm rounded-lg flex items-center justify-between gap-md flex-wrap">
          <div class="flex flex-col min-w-0">
            <span class="font-title text-title-md ${lastBulkSummary.kind === 'error' ? 'text-destructive' : 'text-light-on-surface dark:text-dark-on-surface'}">${escapeHtml(lastBulkSummary.title)}</span>
            ${lastBulkSummary.detail ? `<span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${escapeHtml(lastBulkSummary.detail)}</span>` : ''}
            ${lastBulkSummary.stillInstalled ? `<span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Hedef listede hâlâ görünüyor.</span>` : (lastBulkSummary.inventoryUnconfirmed ? `<span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Liste doğrulanamadı.</span>` : '')}
          </div>
          <div class="flex items-center gap-sm shrink-0">
            ${lastBulkSummary.offerRefreshOnly || lastBulkSummary.stillInstalled || lastBulkSummary.inventoryUnconfirmed
              ? `<button id="btn-bulk-refresh-only" type="button" class="px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm hover:opacity-90">Listeyi yenile</button>`
              : (lastBulkSummary.succeededTarget ? `<button id="btn-bulk-leftovers" type="button" class="px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm hover:opacity-90">Kalıntıları tara</button>` : '')}
            <button id="btn-dismiss-bulk" type="button" aria-label="Kapat" class="p-xs text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">${icons.close('w-4 h-4')}</button>
          </div>
        </div>
      ` : ''}

      <!-- Optional Failed Uninstall Recovery Pill -->
      ${lastFailedUninstall ? `
        <div role="status" class="sw-glass sw-enter shrink-0 px-lg py-sm rounded-lg flex items-center justify-between gap-md flex-wrap">
          <div class="flex flex-col min-w-0">
            <span class="font-title text-title-md text-destructive truncate">${escapeHtml(lastFailedUninstall.program.name)} kaldırılamadı</span>
            <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${escapeHtml(lastFailedUninstall.message)}</span>
            ${lastFailedUninstall.restorePointNote ? `<span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${escapeHtml(lastFailedUninstall.restorePointNote)}</span>` : ''}
          </div>
          <div class="flex items-center gap-sm shrink-0">
            ${lastFailedUninstall.offerRefreshOnly ? `<button id="btn-failed-refresh-only" type="button" class="px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm hover:opacity-90">Listeyi yenile</button>` : ''}
            ${lastFailedUninstall.errorKind !== 'uwp_protected' && lastFailedUninstall.errorKind !== 'cancelled' ? `<button id="btn-retry-force" type="button" ${isRetryingForce ? 'disabled' : ''} class="px-lg py-xs rounded-full bg-destructive text-on-destructive font-label text-label-sm hover:opacity-90 ${isRetryingForce ? 'opacity-60' : ''}">${isRetryingForce ? 'İşleniyor...' : (lastFailedUninstall.errorKind === 'ghost_entry' ? 'Kayıt girdisini temizle' : 'Zorla kaldır')}</button>` : ''}
            <button id="btn-failed-reboot-scan" type="button" class="px-lg py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:opacity-90">Yeniden Başlatma Sonrası Tara</button>
            <button id="btn-dismiss-failed" type="button" aria-label="Kapat" class="p-xs text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">${icons.close('w-4 h-4')}</button>
          </div>
        </div>
      ` : ''}

      <!-- Optional Post-Uninstall Leftovers Action Pill -->
      ${lastRemovedProgram ? `
        <div role="status" class="sw-glass sw-enter shrink-0 px-lg py-sm rounded-lg flex items-center justify-between gap-md flex-wrap">
          <div class="flex flex-col min-w-0">
            <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(lastRemovedProgram.name)} kaldırıldı</span>
            ${lastRemovedProgram.restorePointNote ? `<span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${escapeHtml(lastRemovedProgram.restorePointNote)}</span>` : ''}
            ${lastRemovedProgram.stillInstalled ? `<span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">Program listede hâlâ görünüyor.</span>` : (lastRemovedProgram.inventoryUnconfirmed ? `<span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">Liste doğrulanamadı.</span>` : '')}
          </div>
          <div class="flex items-center gap-sm shrink-0">
            ${lastRemovedProgram.stillInstalled || lastRemovedProgram.inventoryUnconfirmed ? `
              <button id="btn-removed-refresh-only" type="button" class="px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm hover:opacity-90">Listeyi yenile</button>
            ` : `
              <button id="btn-scan-leftovers" type="button" class="inline-flex items-center gap-xs px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm hover:opacity-90 transition-opacity duration-state-change">
                ${icons.search('w-3.5 h-3.5')}
                <span>Kalıntıları tara</span>
              </button>
              <button id="btn-schedule-reboot-scan" type="button" class="inline-flex items-center gap-xs px-lg py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:opacity-90 transition-opacity duration-state-change">
                <span>Yeniden Başlatma Sonrası Tara</span>
              </button>
            `}
            <button id="btn-dismiss-leftovers" type="button" aria-label="Kapat" class="p-xs text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">${icons.close('w-4 h-4')}</button>
          </div>
        </div>
      ` : ''}

      <!-- Floating Pill Toolbar (4 tabs + Hunter Mode + Force + Multi Remove) -->
      <div class="flex flex-wrap items-center justify-between gap-md shrink-0">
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
      <div class="sw-glass w-full rounded-lg overflow-hidden flex-1 min-h-[180px] flex flex-col">
        <div id="prog-scroll-wrap" class="flex-1 min-h-0 overflow-x-auto overflow-y-auto">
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
    const tabList = getTabList();
    const cur = getCurrentList();
    const sizeEl = document.getElementById('prog-selected-size');
    const countEl = document.getElementById('prog-selected-count');
    const multiLabel = document.getElementById('prog-multi-label');
    const multiBtn = document.getElementById('btn-multi-remove');
    const selectAll = document.getElementById('prog-select-all');
    if (sizeEl) sizeEl.textContent = formatBytes(getSelectedBytes(tabList));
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
      cancelPendingSearch();
      searchQuery = '';
      activeTab = btn.getAttribute('data-prog-tab');
      rememberTab('programs', activeTab);
      selectedIds.clear();
      renderPrograms(getLiveProgramsContainer(container), { resetScroll: true });
    });
  });

  const askInlineDecision = (config) => {
    const promise = decisionQueue.enqueue(config);
    if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    return promise;
  };

  const reconcileRemovedStatusWithSnapshot = () => {
    if (lastRemovedProgram) {
      lastRemovedProgram.stillInstalled = isTargetInSnapshot(
        snapshot,
        lastRemovedProgram.program || lastRemovedProgram,
        lastRemovedProgram.tab,
      );
      lastRemovedProgram.inventoryUnconfirmed = false;
    }
    if (lastBulkSummary?.succeededTarget) {
      lastBulkSummary.stillInstalled = isTargetInSnapshot(
        snapshot,
        lastBulkSummary.succeededTarget,
        lastBulkSummary.tab,
      );
      lastBulkSummary.inventoryUnconfirmed = false;
      if (!lastBulkSummary.stillInstalled) {
        lastBulkSummary.offerRefreshOnly = false;
      }
    }
  };

  const refreshInventorySafe = async () => {
    try {
      snapshot = await api.getPrograms({ refresh: true });
      listRefreshError = null;
      initialLoadFailed = false;
      pruneSelectedIds();
      reconcileRemovedStatusWithSnapshot();
      return true;
    } catch (err) {
      listRefreshError = err?.message || 'Program listesi alınamadı.';
      if (!snapshot) initialLoadFailed = true;
      return false;
    }
  };

  const startLauncherWait = (item, launcherName, operationId) => {
    const existing = activeLauncherWaits.get(operationId);
    if (existing?.timer) clearInterval(existing.timer);
    const ctx = {
      program: item,
      launcherName,
      operationId,
      startedAt: Date.now(),
      stopRequested: false,
      stopRequesting: false,
      stopError: null,
      manualScanRequested: false,
      timer: null,
    };
    ctx.timer = setInterval(() => {
      if (activeLauncherWaits.get(operationId) !== ctx) {
        clearInterval(ctx.timer);
        return;
      }
      const el = document.querySelector(`[data-wait-elapsed="${CSS.escape(operationId)}"]`);
      if (!el) return;
      const elapsed = Date.now() - ctx.startedAt;
      if (elapsed >= 5000) {
        el.textContent = formatElapsed(elapsed);
        el.classList.remove('hidden');
      }
    }, 1000);
    activeLauncherWaits.set(operationId, ctx);
    return ctx;
  };

  const stopLauncherWait = (ctx) => {
    if (!ctx) return;
    if (ctx.timer) {
      clearInterval(ctx.timer);
      ctx.timer = null;
    }
    if (activeLauncherWaits.get(ctx.operationId) === ctx) {
      activeLauncherWaits.delete(ctx.operationId);
    }
  };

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

    const opId = generateOperationId('uninst');
    const launcherName = tabAtStart !== 'extensions' && !item.isBroken ? detectLauncherLabel(item) : null;
    let waitCtx = null;
    try {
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
          const confirmClose = await askInlineDecision({
            title: `${item.name} • ${item.browser} çalışıyor`,
            detail: outcome.message || `${item.browser} açık olduğu için uzantı kaldırılamadı.`,
            riskNote: 'Tarayıcı kapatıldığında kaydedilmemiş değişiklikler kaybolabilir.',
            confirmLabel: `${item.browser} kapat ve kaldır`,
          });
          if (!confirmClose) return;
          outcome = await api.removeExtension({
            path: item.path,
            name: item.name,
            browser: item.browser,
            managedByPolicy: Boolean(item.managedByPolicy),
            closeBrowser: true,
          });
        }
      } else if (item.isBroken) {
        const confirmGhost = await askInlineDecision({
          title: `${item.name} hayalet kayıt`,
          detail: 'Kaldırıcı dosyası bulunamadı. Kayıt girdisi yedeklenip temizlenecek.',
          riskNote: '',
          confirmLabel: 'Kayıt girdisini temizle',
        });
        if (!confirmGhost) return;
        outcome = await api.forceUninstallProgram(item, { closeRunning: true, operationId: opId });
      } else {
        if (launcherName) {
          waitCtx = startLauncherWait(item, launcherName, opId);
          if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
        }
        const askRunning = state.settings?.checkRunningProcesses !== false;
        outcome = await api.uninstallProgram(item, { closeRunning: !askRunning, operationId: opId });
        if (askRunning && outcome?.errorKind === 'active_processes') {
          if (waitCtx) stopLauncherWait(waitCtx);
          const procCount = Array.isArray(outcome.activeProcesses) ? outcome.activeProcesses.length : 0;
          const procNames = (outcome.activeProcesses || []).map((p) => p.name).join(', ');
          const confirmLabel = procCount > 0 ? `${procCount} işlemi kapat ve kaldır` : 'İşlemleri kapat ve kaldır';
          const confirmClose = await askInlineDecision({
            title: `${item.name} çalışıyor`,
            detail: procNames ? `Çalışan süreçler: ${procNames}` : (outcome.message || 'Çalışan süreçler tespit edildi.'),
            riskNote: 'İşlemler kapatıldığında kaydedilmemiş değişiklikler kaybolabilir.',
            confirmLabel,
          });
          if (!confirmClose) return;
          const retryOpId = generateOperationId('uninst');
          if (launcherName) {
            waitCtx = startLauncherWait(item, launcherName, retryOpId);
            if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
          }
          outcome = await api.uninstallProgram(item, { closeRunning: true, operationId: retryOpId });
        } else if (outcome?.errorKind === 'ghost_entry') {
          if (waitCtx) stopLauncherWait(waitCtx);
          const confirmGhost = await askInlineDecision({
            title: `${item.name} hayalet kayıt`,
            detail: outcome.message || 'Kaldırıcı dosyası bulunamadı. Kayıt girdisi temizlenebilir.',
            riskNote: '',
            confirmLabel: 'Kayıt girdisini temizle',
          });
          if (!confirmGhost) return;
          outcome = await api.forceUninstallProgram(item, {
            closeRunning: true,
            operationId: generateOperationId('force'),
          });
        }
      }

      const manualScanRequested = Boolean(waitCtx?.manualScanRequested);
      if (waitCtx) stopLauncherWait(waitCtx);

      // Record outcome BEFORE refreshing inventory so a refresh error never masks the result.
      const rpNote = outcome?.restorePointCreated === false
        ? (outcome.restorePointMessage || 'Sistem geri yükleme noktası oluşturulamadı.')
        : '';
      const isExplicitSuccess = outcome?.success === true;
      let shouldOpen = false;
      let removedTarget = null;

      if (!isExplicitSuccess) {
        lastRemovedProgram = null;
        const refreshOk = await refreshInventorySafe();
        const stillInstalled = refreshOk ? isTargetInSnapshot(snapshot, item, tabAtStart) : null;
        if (outcome?.errorKind === 'cancelled') {
          lastFailedUninstall = null;
          lastBulkSummary = {
            kind: 'info',
            title: `${item.name} kaldırma beklemesi durduruldu`,
            detail: rpNote || outcome.message || '',
            succeededTarget: null,
            tab: tabAtStart,
            inventoryUnconfirmed: !refreshOk,
            stillInstalled: stillInstalled === true,
            offerRefreshOnly: !refreshOk || stillInstalled === true,
          };
        } else {
          lastBulkSummary = null;
          lastFailedUninstall = {
            program: item,
            message: outcome?.message || `${item.name} kaldırılamadı veya sonuç doğrulanamadı.`,
            errorKind: outcome?.errorKind || null,
            restorePointNote: rpNote,
            offerRefreshOnly: !refreshOk || stillInstalled === true,
          };
        }
      } else {
        lastFailedUninstall = null;
        lastBulkSummary = null;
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
        lastRemovedProgram = {
          ...removedTarget,
          program: removedTarget,
          tab: tabAtStart,
          restorePointNote: rpNote,
          requiresReboot: Boolean(outcome.requiresReboot),
          inventoryUnconfirmed: true,
          stillInstalled: false,
        };
        selectedIds.delete(id);
        notifyDataMutated();
        if (outcome.requiresReboot) {
          try {
            const pendingRes = await api.listPendingScans();
            state.pendingScans = Array.isArray(pendingRes?.items) ? pendingRes.items : state.pendingScans;
            state.pendingBannerDismissed = false;
            emit('pending');
          } catch (_) {}
        }

        const refreshOk = await refreshInventorySafe();
        const stillInstalled = refreshOk ? isTargetInSnapshot(snapshot, item, tabAtStart) : null;
        lastRemovedProgram = {
          ...removedTarget,
          program: removedTarget,
          tab: tabAtStart,
          restorePointNote: rpNote,
          requiresReboot: Boolean(outcome.requiresReboot),
          inventoryUnconfirmed: !refreshOk,
          stillInstalled: stillInstalled === true,
        };

        shouldOpen = shouldAutoOpenLeftovers({
          outcome,
          refreshOk,
          stillInstalled,
          autoScanEnabled: isAutoLeftoverScanEnabled(),
          manualRequested: manualScanRequested,
          isViewActive: state.activeView === 'programs',
          modalOpen: isModalOpen(),
        });
      }

      if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
      if (shouldOpen && removedTarget && state.activeView === 'programs' && !isModalOpen()) {
        openLeftoversModal(removedTarget);
      }
    } catch (err) {
      if (waitCtx) stopLauncherWait(waitCtx);
      lastFailedUninstall = {
        program: item,
        message: err?.message || 'Kaldırma başarısız.',
        errorKind: null,
        restorePointNote: '',
        offerRefreshOnly: true,
      };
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
  const searchEl = document.getElementById('prog-search');
  searchEl?.addEventListener('input', (e) => {
    const nextVal = e.target.value;
    const myTab = activeTab;
    searchQuery = nextVal;
    cancelPendingSearch();
    searchDebounceTimer = setTimeout(() => {
      searchDebounceTimer = null;
      if (state.activeView !== 'programs' || myTab !== activeTab) return;
      const tbody = document.getElementById('prog-tbody');
      const wrap = document.getElementById('prog-scroll-wrap');
      if (!tbody) return;
      const nextList = getCurrentList();
      renderRowsProgressive(tbody, nextList, wrap, 0);
      syncSelectionUI();
    }, 120);
  });

  // Select all
  document.getElementById('prog-select-all')?.addEventListener('change', (e) => {
    const cur = getCurrentList();
    const checked = Boolean(e.target.checked);
    if (checked) cur.forEach((i) => selectedIds.add(i.id));
    else cur.forEach((i) => selectedIds.delete(i.id));
    container.querySelectorAll('[data-prog-cb]').forEach((cb) => {
      cb.checked = checked;
    });
    syncSelectionUI();
  });

  renderRowsProgressive(tbodyEl, list, scrollWrap, prevTableScroll);

  document.getElementById('btn-decision-cancel')?.addEventListener('click', (e) => {
    const id = e.currentTarget.getAttribute('data-decision-id');
    if (decisionQueue.resolveCurrent(id, false) && state.activeView === 'programs') {
      renderPrograms(getLiveProgramsContainer(container));
    }
  });
  document.getElementById('btn-decision-confirm')?.addEventListener('click', (e) => {
    const id = e.currentTarget.getAttribute('data-decision-id');
    if (decisionQueue.resolveCurrent(id, true) && state.activeView === 'programs') {
      renderPrograms(getLiveProgramsContainer(container));
    }
  });

  const handleListRefreshOnly = async () => {
    if (loading) return;
    loading = true;
    renderPrograms(getLiveProgramsContainer(container));
    await refreshInventorySafe();
    loading = false;
    if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
  };

  document.getElementById('btn-prog-refresh')?.addEventListener('click', () => void handleListRefreshOnly());
  document.getElementById('btn-retry-list-only')?.addEventListener('click', () => void handleListRefreshOnly());
  document.getElementById('btn-removed-refresh-only')?.addEventListener('click', () => void handleListRefreshOnly());
  document.getElementById('btn-failed-refresh-only')?.addEventListener('click', () => void handleListRefreshOnly());
  document.getElementById('btn-bulk-refresh-only')?.addEventListener('click', () => void handleListRefreshOnly());
  document.getElementById('btn-dismiss-list-err')?.addEventListener('click', () => {
    listRefreshError = null;
    renderPrograms(getLiveProgramsContainer(container));
  });

  document.getElementById('btn-bulk-leftovers')?.addEventListener('click', () => {
    if (lastBulkSummary?.succeededTarget && !lastBulkSummary.stillInstalled && !lastBulkSummary.inventoryUnconfirmed) {
      openLeftoversModal(lastBulkSummary.succeededTarget);
    }
  });
  document.getElementById('btn-dismiss-bulk')?.addEventListener('click', () => {
    lastBulkSummary = null;
    renderPrograms(getLiveProgramsContainer(container));
  });

  document.getElementById('btn-scan-leftovers')?.addEventListener('click', () => {
    if (lastRemovedProgram && !lastRemovedProgram.stillInstalled && !lastRemovedProgram.inventoryUnconfirmed) {
      openLeftoversModal(lastRemovedProgram.program || lastRemovedProgram);
    }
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
      lastRemovedProgram = null;
      renderPrograms(getLiveProgramsContainer(container));
    } catch (err) {
      showToast(err.message || 'Bekleyen tarama kaydedilemedi.', 'error');
    }
  });

  container.querySelectorAll('[data-cancel-wait]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const opId = btn.getAttribute('data-cancel-wait');
      const ctx = opId ? activeLauncherWaits.get(opId) : null;
      if (!ctx || ctx.stopRequesting || ctx.stopRequested) return;
      ctx.stopRequesting = true;
      ctx.stopError = null;
      if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
      try {
        const res = await api.cancelUninstall(ctx.operationId);
        if (activeLauncherWaits.get(opId) !== ctx) return;
        if (res?.cancelled === true) {
          ctx.stopRequested = true;
        } else {
          ctx.stopError = 'Durdurma isteği eşleşmedi. Tekrar deneyebilirsiniz.';
        }
      } catch (_) {
        if (activeLauncherWaits.get(opId) !== ctx) return;
        ctx.stopError = 'Durdurma isteği gönderilemedi. Tekrar deneyebilirsiniz.';
      } finally {
        if (activeLauncherWaits.get(opId) === ctx) {
          ctx.stopRequesting = false;
          if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
        }
      }
    });
  });

  container.querySelectorAll('[data-manual-scan-wait]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const opId = btn.getAttribute('data-manual-scan-wait');
      const ctx = opId ? activeLauncherWaits.get(opId) : null;
      if (!ctx || ctx.manualScanRequested) return;
      // Do NOT cancel and do NOT open leftovers while uninstall is still waiting.
      // Defer scan until the real uninstall response resolves and inventory confirms removal.
      ctx.manualScanRequested = true;
      if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    });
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
    const target = lastFailedUninstall?.program;
    if (!target || isRetryingForce || removingProgramIds.has(target.id)) return;
    const tabAtStart = activeTab;
    const isGhost = lastFailedUninstall?.errorKind === 'ghost_entry';
    removingProgramIds.add(target.id);
    isRetryingForce = true;
    try {
      const ok = await askInlineDecision({
        title: isGhost ? `${target.name} kayıt girdisini temizle` : `${target.name} zorla kaldır`,
        detail: isGhost
          ? 'Kayıt girdisi yedeklenip temizlenecek.'
          : 'Zorla kaldırma işlemi mevcut süreçleri kapatıp kayıt girdisini temizleyebilir.',
        riskNote: isGhost ? '' : 'Çalışan süreçlerde kaydedilmemiş değişiklikler kaybolabilir.',
        confirmLabel: isGhost ? 'Kayıt girdisini temizle' : 'Zorla kaldır',
      });
      if (!ok) return;
      if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
      const outcome = await api.forceUninstallProgram(target, {
        closeRunning: true,
        operationId: generateOperationId('force'),
      });
      const rpNote = outcome?.restorePointCreated === false
        ? (outcome.restorePointMessage || 'Sistem geri yükleme noktası oluşturulamadı.')
        : '';
      const isExplicitSuccess = outcome?.success === true;
      let shouldOpen = false;
      if (!isExplicitSuccess) {
        const refreshOk = await refreshInventorySafe();
        const stillInstalled = refreshOk ? isTargetInSnapshot(snapshot, target, tabAtStart) : null;
        lastFailedUninstall = {
          program: target,
          message: outcome?.message || `${target.name} zorla kaldırılamadı veya sonuç doğrulanamadı.`,
          errorKind: outcome?.errorKind || null,
          restorePointNote: rpNote,
          offerRefreshOnly: !refreshOk || stillInstalled === true,
        };
      } else {
        lastFailedUninstall = null;
        lastRemovedProgram = {
          ...target,
          program: target,
          tab: tabAtStart,
          restorePointNote: rpNote,
          requiresReboot: Boolean(outcome.requiresReboot),
          inventoryUnconfirmed: true,
          stillInstalled: false,
        };
        notifyDataMutated();
        const refreshOk = await refreshInventorySafe();
        const stillInstalled = refreshOk ? isTargetInSnapshot(snapshot, target, tabAtStart) : null;
        lastRemovedProgram = {
          ...target,
          program: target,
          tab: tabAtStart,
          restorePointNote: rpNote,
          requiresReboot: Boolean(outcome.requiresReboot),
          inventoryUnconfirmed: !refreshOk,
          stillInstalled: stillInstalled === true,
        };
        shouldOpen = shouldAutoOpenLeftovers({
          outcome,
          refreshOk,
          stillInstalled,
          autoScanEnabled: isAutoLeftoverScanEnabled(),
          manualRequested: false,
          isViewActive: state.activeView === 'programs',
          modalOpen: isModalOpen(),
        });
      }
      if (shouldOpen && state.activeView === 'programs' && !isModalOpen()) {
        openLeftoversModal(target);
      }
    } catch (err) {
      lastFailedUninstall = {
        program: target,
        message: err?.message || 'Zorla kaldırma başarısız.',
        errorKind: null,
        restorePointNote: '',
        offerRefreshOnly: true,
      };
    } finally {
      removingProgramIds.delete(target.id);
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
      lastBulkSummary = {
        kind: 'info',
        title: 'Bozuk kaldırıcılı program bulunamadı',
        detail: '',
        succeededTarget: null,
      };
      renderPrograms(getLiveProgramsContainer(container));
      return;
    }
    const ok = await askInlineDecision({
      title: `${broken.length} bozuk kayıt girdisini temizle`,
      detail: 'Kayıt girdileri yedeklenip temizlenecek ve kurulum klasörleri Geri Dönüşüm Kutusu’na taşınacak.',
      riskNote: '',
      confirmLabel: `${broken.length} bozuk kaydı temizle`,
    });
    if (!ok) return;
    isForceRemovingBroken = true;
    if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    try {
      const res = await api.multiUninstallPrograms(broken, {
        operationId: generateOperationId('multi'),
      });
      const rpNote = res?.restorePointCreated === false
        ? (res.restorePointMessage || 'Sistem geri yükleme noktası oluşturulamadı.')
        : '';
      const summary = summarizeBulkResultsMap(
        classifyBulkUninstallOutcomes(broken, res?.outcomes || []),
      );
      selectedIds.clear();
      notifyDataMutated();
      const parts = [`${summary.succeeded} temizlendi`];
      if (summary.failed > 0) parts.push(`${summary.failed} başarısız`);
      if (summary.cancelled > 0) parts.push(`${summary.cancelled} iptal`);
      if (summary.unknown > 0) parts.push(`${summary.unknown} sonuç alınamadı`);
      if (rpNote) parts.push(rpNote);
      lastBulkSummary = {
        kind: summary.failed > 0 ? 'error' : 'success',
        title: `${broken.length} bozuk kayıt işlemi tamamlandı`,
        detail: parts.join(' • '),
        succeededTarget: summary.firstSuccessTarget,
      };
      const refreshOk = await refreshInventorySafe();
      const firstStillInstalled = refreshOk && summary.firstSuccessTarget
        ? isTargetInSnapshot(snapshot, summary.firstSuccessTarget, 'desktop')
        : null;
      if (lastBulkSummary) {
        lastBulkSummary.tab = 'desktop';
        lastBulkSummary.inventoryUnconfirmed = !refreshOk;
        lastBulkSummary.stillInstalled = firstStillInstalled === true;
        lastBulkSummary.offerRefreshOnly = !refreshOk || firstStillInstalled === true;
      }
      if (
        summary.firstSuccessTarget
        && summary.failed === 0
        && summary.unknown === 0
        && shouldAutoOpenLeftovers({
          outcome: { success: true, requiresReboot: summary.anyReboot },
          refreshOk,
          stillInstalled: firstStillInstalled,
          autoScanEnabled: isAutoLeftoverScanEnabled(),
          manualRequested: false,
          isViewActive: state.activeView === 'programs',
          modalOpen: isModalOpen(),
        })
      ) {
        openLeftoversModal(summary.firstSuccessTarget);
      }
    } catch (err) {
      lastBulkSummary = {
        kind: 'error',
        title: 'Bozuk kayıt temizliği tamamlanamadı',
        detail: err?.message || '',
        succeededTarget: null,
      };
    } finally {
      isForceRemovingBroken = false;
      if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    }
  });

  // Multi uninstall
  document.getElementById('btn-multi-remove')?.addEventListener('click', async () => {
    if (isBulkRemoving || isForceRemovingBroken) return;
    const tabAtStart = activeTab;
    const listNow = getTabList().filter((p) => selectedIds.has(p.id));
    if (listNow.length === 0) return;
    const estBytes = listNow.reduce((acc, p) => acc + getEffectiveSize(p), 0);
    const ok = await askInlineDecision({
      title: `${listNow.length} öğeyi kaldır (${formatBytes(estBytes)})`,
      detail: 'Seçili öğeler sırayla kaldırılacak.',
      riskNote: '',
      confirmLabel: `${listNow.length} öğeyi kaldır`,
    });
    if (!ok) return;
    isBulkRemoving = true;
    if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    try {
      let resultsMap;
      let rpNote = '';
      if (tabAtStart === 'extensions') {
        const extOutcomes = [];
        for (const ext of listNow) {
          let out = await api.removeExtension({
            path: ext.path,
            name: ext.name,
            browser: ext.browser,
            managedByPolicy: Boolean(ext.managedByPolicy),
            closeBrowser: false,
          });
          if (out?.browserRunning) {
            const confirmClose = await askInlineDecision({
              title: `${ext.name} • ${ext.browser} çalışıyor`,
              detail: out.message || `${ext.browser} kapatılmadan uzantı kaldırılamaz.`,
              riskNote: 'Tarayıcı kapatıldığında kaydedilmemiş değişiklikler kaybolabilir.',
              confirmLabel: `${ext.browser} kapat ve kaldır`,
            });
            if (confirmClose) {
              out = await api.removeExtension({
                path: ext.path,
                name: ext.name,
                browser: ext.browser,
                managedByPolicy: Boolean(ext.managedByPolicy),
                closeBrowser: true,
              });
            } else {
              out = { success: false, errorKind: 'cancelled', message: 'Kullanıcı tarafından vazgeçildi.' };
            }
          }
          extOutcomes.push(out);
        }
        resultsMap = classifyBulkUninstallOutcomes(listNow, extOutcomes);
      } else {
        const askRunning = state.settings?.checkRunningProcesses !== false;
        const res = await api.multiUninstallPrograms(listNow, {
          closeRunning: !askRunning,
          operationId: generateOperationId('multi'),
        });
        rpNote = res?.restorePointCreated === false
          ? (res.restorePointMessage || 'Sistem geri yükleme noktası oluşturulamadı.')
          : '';
        resultsMap = classifyBulkUninstallOutcomes(listNow, res?.outcomes || []);
        const initialSummary = summarizeBulkResultsMap(resultsMap);

        if (initialSummary.activeBlocked.length > 0) {
          const blocked = initialSummary.activeBlocked;
          const names = blocked.slice(0, 4).map((p) => p.name).join(', ');
          const confirmClose = await askInlineDecision({
            title: `${blocked.length} öğede çalışan süreç tespit edildi`,
            detail: names,
            riskNote: 'Süreçler kapatıldığında kaydedilmemiş değişiklikler kaybolabilir.',
            confirmLabel: `${blocked.length} öğenin süreçlerini kapat ve kaldır`,
          });
          if (confirmClose) {
            const retryRes = await api.multiUninstallPrograms(blocked, {
              closeRunning: true,
              operationId: generateOperationId('multi'),
            });
            resultsMap = mergeBulkUninstallResults(resultsMap, blocked, retryRes?.outcomes || []);
          } else {
            const cancelledRetry = blocked.map(() => ({ success: false, errorKind: 'cancelled' }));
            resultsMap = mergeBulkUninstallResults(resultsMap, blocked, cancelledRetry);
          }
        }
      }

      const finalSummary = summarizeBulkResultsMap(resultsMap);
      selectedIds.clear();
      notifyDataMutated();
      if (finalSummary.anyReboot) {
        try {
          const pendingRes = await api.listPendingScans();
          state.pendingScans = Array.isArray(pendingRes?.items) ? pendingRes.items : state.pendingScans;
          state.pendingBannerDismissed = false;
          emit('pending');
        } catch (_) {}
      }

      const detailParts = [`${finalSummary.succeeded} kaldırıldı`];
      if (finalSummary.failed > 0) detailParts.push(`${finalSummary.failed} başarısız`);
      if (finalSummary.cancelled > 0) detailParts.push(`${finalSummary.cancelled} iptal`);
      if (finalSummary.unknown > 0) detailParts.push(`${finalSummary.unknown} sonuç alınamadı`);
      if (rpNote) detailParts.push(rpNote);

      lastBulkSummary = {
        kind: finalSummary.failed > 0 ? 'error' : (finalSummary.unknown > 0 ? 'warning' : 'success'),
        title: `${listNow.length} öğelik toplu işlem tamamlandı`,
        detail: detailParts.join(' • '),
        succeededTarget: finalSummary.firstSuccessTarget,
      };

      const refreshOk = await refreshInventorySafe();
      const firstStillInstalled = refreshOk && finalSummary.firstSuccessTarget
        ? isTargetInSnapshot(snapshot, finalSummary.firstSuccessTarget, tabAtStart)
        : null;
      if (lastBulkSummary) {
        lastBulkSummary.tab = tabAtStart;
        lastBulkSummary.inventoryUnconfirmed = !refreshOk;
        lastBulkSummary.stillInstalled = firstStillInstalled === true;
        lastBulkSummary.offerRefreshOnly = !refreshOk || firstStillInstalled === true;
      }
      if (
        finalSummary.firstSuccessTarget
        && finalSummary.failed === 0
        && finalSummary.unknown === 0
        && shouldAutoOpenLeftovers({
          outcome: { success: true, requiresReboot: finalSummary.anyReboot },
          refreshOk,
          stillInstalled: firstStillInstalled,
          autoScanEnabled: isAutoLeftoverScanEnabled(),
          manualRequested: false,
          isViewActive: state.activeView === 'programs',
          modalOpen: isModalOpen(),
        })
      ) {
        openLeftoversModal(finalSummary.firstSuccessTarget);
      }
    } catch (err) {
      lastBulkSummary = {
        kind: 'error',
        title: 'Toplu kaldırma tamamlanamadı',
        detail: err?.message || '',
        succeededTarget: null,
      };
    } finally {
      isBulkRemoving = false;
      if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
    }
  });

  if (!snapshot && !loading && !initialLoadFailed) {
    loading = true;
    renderPrograms(getLiveProgramsContainer(container));
    api.getPrograms()
      .then((res) => {
        snapshot = res;
        listRefreshError = null;
        initialLoadFailed = false;
        pruneSelectedIds();
      })
      .catch((err) => {
        initialLoadFailed = true;
        listRefreshError = err?.message || 'Programlar alınamadı.';
        showToast(listRefreshError, 'error');
      })
      .finally(() => {
        loading = false;
        if (state.activeView === 'programs') renderPrograms(getLiveProgramsContainer(container));
      });
  }
}
