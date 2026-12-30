import { api } from '../api.js';
import { canBulkSelect, formatRegistryValueLabel, groupDumpRows, groupDumpResults, isNewerProgress } from './leftoverGroups.js';
import { icons } from '../icons.js';
import * as shell from '../shell.js';
import { emit, escapeHtml, formatBytes, notifyDataMutated, showToast, state } from '../state.js';

let activeCleanup = null;

const CONFIDENCE_META = {
  certain: {
    label: 'Yüksek',
    cls: 'bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary',
  },
  probable: {
    label: 'Orta',
    cls: 'bg-warning-container text-on-warning-container',
  },
  review: {
    label: 'Düşük',
    cls: 'bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant',
  },
};

function matchesFilter(item, catFilter, confFilter = 'all') {
  let catOk = true;
  if (catFilter === 'files') catOk = item.category === 'filesystem';
  else if (catFilter === 'registry') catOk = item.category === 'registry';
  else if (catFilter === 'system') catOk = !['filesystem', 'registry'].includes(item.category);

  if (!catOk) return false;
  if (confFilter === 'all') return true;
  const conf = item.confidence || 'review';
  return conf === confFilter;
}

function getFocusableElements(container) {
  if (!container) return [];
  return Array.from(
    container.querySelectorAll(
      'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])',
    ),
  ).filter((el) => el.offsetParent !== null || el === document.activeElement);
}

/**
 * Minimalist frosted modal for 3-tier post-uninstall leftover scanning & cleaning.
 */
export function openLeftoversModal(program, options = {}) {
  const root = document.getElementById('modal-root');
  if (!root || !program) return;

  if (activeCleanup) {
    activeCleanup(false);
    activeCleanup = null;
  }

  const previousActiveEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;

  const pendingScanId = options?.pendingScanId || null;
  const onResolved = typeof options?.onResolved === 'function' ? options.onResolved : null;
  let pendingCleared = false;

  const clearPendingIfNeeded = async () => {
    if (!pendingScanId || pendingCleared) return;
    pendingCleared = true;
    try {
      const res = await api.removePendingScan(pendingScanId);
      state.pendingScans = Array.isArray(res?.items)
        ? res.items
        : (state.pendingScans || []).filter((p) => p.id !== pendingScanId);
      emit('pending');
      if (onResolved) onResolved();
    } catch (_) {
      pendingCleared = false;
    }
  };

  let level = state.settings?.defaultScanLevel || 'moderate';
  let catFilter = 'all';
  let confFilter = 'all';
  const deleteMode = state.settings?.defaultDeleteMode === 'permanent' ? 'permanent' : 'recycle_bin';
  const autoSelectSafe = state.settings?.autoSelectSafeLeftovers !== false;
  let loading = true;
  let cleaning = false;
  let isClosed = false;
  let scanSeq = 0;
  let scanCompletedAt = 0;
  let scanTtlMs = 900_000;
  let scanExpired = false;
  let activeJob = null;
  let lastProgressSeq = -1;
  let registryCursor = null;
  let loadingMoreRegistry = false;
  let timer;
  const stopProgress = (cancel = false) => {
    clearInterval(timer);
    if (cancel && activeJob) void api.leftoverJob(activeJob, true).catch(() => {});
    activeJob = null;
    lastProgressSeq = -1;
  };
  const watchProgress = (id) => {
    stopProgress(true);
    activeJob = id;
    lastProgressSeq = -1;
    let polling = false;
    timer = setInterval(async () => {
      if (polling) return;
      polling = true;
      try {
        const status = await api.leftoverJob(id);
        if (isClosed || id !== activeJob) return;
        const el = root.querySelector('#lo-progress');
        if (!el) return;
        const rp = status?.registryProgress;
        if (rp && isNewerProgress(lastProgressSeq, rp)) {
          lastProgressSeq = rp.seq;
          if (rp.state === 'cancelling' || status.cancelled) {
            el.textContent = 'İptal ediliyor…';
          } else {
            const parts = [];
            if (rp.activeBranch) parts.push(rp.activeBranch);
            else if (status.phase) parts.push(status.phase);
            parts.push(`${Number(rp.keysVisited || 0).toLocaleString('tr-TR')} anahtar`);
            parts.push(`${Number(rp.valuesVisited || 0).toLocaleString('tr-TR')} değer`);
            parts.push(`${Number(rp.found || 0).toLocaleString('tr-TR')} bulgu`);
            el.textContent = parts.join(' • ');
          }
          return;
        }
        if (!status.phase) return;
        el.textContent = status.cancelled ? 'İptal ediliyor…' :
          status.phase + (status.visited ? ' • ' + status.visited.toLocaleString('tr-TR') : '');
      } catch (_) { /* Initial race or main request error. */ }
      finally { polling = false; }
    }, 250);
  };
  let renderListToken = 0;
  let report = null;
  let verificationReport = null;
  const selectedIds = new Set();
  const itemSizeById = new Map();
  const groupMembers = new Map();
  let registeredInStack = false;

  const close = (restoreFocus = true) => {
    if (isClosed) return;
    const noItemsFound = !loading && report && !report.issues?.length && Array.isArray(report.items) && report.items.length === 0;
    if (noItemsFound || verificationReport?.fullSuccess) {
      void clearPendingIfNeeded();
    }
    stopProgress(true);
    isClosed = true;
    renderListToken += 1;
    if (registeredInStack && typeof shell.unregisterModal === 'function') {
      try {
        shell.unregisterModal('leftovers-modal', { restoreFocus });
      } catch (_) {}
      registeredInStack = false;
    }
    document.removeEventListener('keydown', onKey);
    activeCleanup = null;
    root.innerHTML = '';
    if (restoreFocus && previousActiveEl && previousActiveEl.isConnected) {
      try {
        previousActiveEl.focus();
      } catch (_) {}
    }
  };

  const onKey = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      if (!cleaning) close(true);
      return;
    }
    if (e.key === 'Tab') {
      const dialog = document.getElementById('lo-dialog');
      if (!dialog) return;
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

  activeCleanup = (restoreFocus = true) => {
    if (isClosed) return;
    stopProgress(true);
    isClosed = true;
    renderListToken += 1;
    if (registeredInStack && typeof shell.unregisterModal === 'function') {
      try {
        shell.unregisterModal('leftovers-modal', { restoreFocus });
      } catch (_) {}
      registeredInStack = false;
    }
    document.removeEventListener('keydown', onKey);
    if (restoreFocus && previousActiveEl && previousActiveEl.isConnected) {
      try {
        previousActiveEl.focus();
      } catch (_) {}
    }
  };

  const syncFooterSelection = () => {
    let curBytes = 0;
    for (const id of selectedIds) {
      curBytes += itemSizeById.get(id) || 0;
    }
    const selCount = selectedIds.size;
    const btn = document.getElementById('lo-clean-btn');
    const lbl = document.getElementById('lo-clean-label');
    if (lbl) {
      lbl.textContent = cleaning
        ? 'Temizleniyor...'
        : `Temizle (${selCount}${curBytes > 0 ? ` • ${formatBytes(curBytes)}` : ''})`;
    }
    if (btn) {
      const dis = selCount === 0 || loading || cleaning;
      btn.disabled = dis;
      btn.classList.toggle('opacity-50', dis);
    }
  };

  const syncCheckbox = (cb) => {
    const id = cb.getAttribute('data-lo-cb');
    const ids = groupMembers.get(id) || [id];
    cb.checked = ids.every(member => selectedIds.has(member));
    cb.indeterminate = !cb.checked && ids.some(member => selectedIds.has(member));
  };

  const createLeftoverRowElement = (item) => {
    if (item.memberIds) groupMembers.set(item.id, item.memberIds);
    const checked = selectedIds.has(item.id);
    const conf = CONFIDENCE_META[item.confidence] || CONFIDENCE_META.review;
    const reasonText = String(item.reason || '');
    const detailText = String(item.matchDetail || '');
    const showDetail = detailText && !reasonText.includes(detailText);
    const evidence = (item.evidence || []).join(' • ');
    const riskText = Array.isArray(item.riskFlags) && item.riskFlags.length > 0
      ? item.riskFlags.join(', ')
      : '';
    const isFs = item.category === 'filesystem' && !item.memberIds;
    const isReg = item.category === 'registry';
    const regMeta = isReg && item.registry ? item.registry : null;
    const regValLabel = regMeta && regMeta.valueName !== undefined && regMeta.valueName !== null
      ? ` • ${formatRegistryValueLabel(regMeta.valueName)}`
      : '';
    const regOpLabel = regMeta?.operation === 'delete_tree'
      ? 'Ağaç silme'
      : regMeta?.operation === 'delete_value'
        ? 'Değer silme'
        : regMeta
          ? 'Yalnızca rapor'
          : '';

    const row = document.createElement('div');
    row.className = 'sw-row-opt flex items-center justify-between gap-md px-md py-sm rounded-md hover:bg-light-surface-container/60 dark:hover:bg-dark-surface-container-high/40 transition-colors duration-state-change';
    row.innerHTML = `
      <label class="flex items-center gap-md min-w-0 flex-1 cursor-pointer">
        <input type="checkbox" data-lo-cb="${escapeHtml(item.id)}" ${item.selectable ? '' : 'disabled'} aria-label="${escapeHtml(item.path)}" ${checked ? 'checked' : ''} class="w-4 h-4 rounded-sm accent-[var(--sw-accent)] shrink-0" />
        <div class="flex flex-col min-w-0">
          <span title="${escapeHtml(item.path)}" class="font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(regMeta ? `${regMeta.keyLabel}${regValLabel}` : item.path)}</span>
          <span title="${escapeHtml(evidence)}" class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${escapeHtml(reasonText)}${regOpLabel ? ` • ${escapeHtml(regOpLabel)}` : ''}${showDetail ? ` • ${escapeHtml(detailText)}` : ''}</span>
          ${riskText ? `<span class="font-label text-label-sm text-warning truncate">Risk: ${escapeHtml(riskText)}</span>` : ''}
        </div>
      </label>
      <div class="flex items-center gap-xs shrink-0 flex-wrap justify-end">
        ${item.sizeBytes > 0 ? `<span class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant mr-xs">${formatBytes(item.sizeBytes)}</span>` : ''}
        ${isFs ? `<button type="button" data-lo-open-loc="${escapeHtml(item.path)}" title="Klasörde Göster" class="px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface dark:text-dark-on-surface hover:opacity-85">Klasörde Göster</button>` : ''}
        ${isReg ? `<button type="button" data-lo-open-reg="${escapeHtml(item.path)}" title="Kayıt Defterinde Aç" class="px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface dark:text-dark-on-surface hover:opacity-85">Kayıt Defterinde Aç</button>` : ''}
        <span class="px-sm py-xs rounded-full font-label text-label-sm ${conf.cls}">${conf.label}</span>
      </div>
    `;
    if (item.memberIds) syncCheckbox(row.querySelector('[data-lo-cb]'));
    return row;
  };

  const renderListOnly = () => {
    const listWrap = document.getElementById('lo-list-wrap');
    if (!listWrap) return;
    const allItems = report?.items || [];
    groupMembers.clear();
    const filtered = groupDumpRows(allItems.filter((it) => matchesFilter(it, catFilter, confFilter)));

    // Sync filter pill active states in-place
    root.querySelectorAll('[data-lo-filter]').forEach((btn) => {
      const id = btn.getAttribute('data-lo-filter');
      const active = id === catFilter;
      btn.className = active
        ? 'px-md py-xs rounded-full font-label text-label-sm bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary transition-colors duration-state-change'
        : 'px-md py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors duration-state-change';
    });

    root.querySelectorAll('[data-lo-conf]').forEach((btn) => {
      const id = btn.getAttribute('data-lo-conf');
      const active = id === confFilter;
      btn.className = active
        ? 'px-sm py-xs rounded-full font-label text-label-sm bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary transition-colors duration-state-change'
        : 'px-sm py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors duration-state-change';
    });

    if (verificationReport) return;

    const myToken = ++renderListToken;

    if (loading) {
      listWrap.innerHTML = `<div class="py-2xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant" id="lo-progress">Kalıntılar taranıyor…</div>`;
      return;
    }
    if (filtered.length === 0) {
      listWrap.innerHTML = `<div class="py-2xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">${report?.issues?.length ? 'Tarama tamamlanamadı' : 'Kalıntı bulunamadı'}</div>`;
      syncFooterSelection();
      return;
    }

    listWrap.innerHTML = '';
    const BATCH = 50;
    let offset = 0;

    const pump = () => {
      if (isClosed || myToken !== renderListToken || !listWrap.isConnected) return;
      const frag = document.createDocumentFragment();
      const end = Math.min(offset + BATCH, filtered.length);
      for (let i = offset; i < end; i++) {
        frag.appendChild(createLeftoverRowElement(filtered[i]));
      }
      listWrap.appendChild(frag);
      offset = end;
      if (offset < filtered.length) {
        requestAnimationFrame(pump);
      } else if (registryCursor && report?.scanId && (catFilter === 'all' || catFilter === 'registry')) {
        const moreBtn = document.createElement('button');
        moreBtn.type = 'button';
        moreBtn.id = 'lo-load-more-reg';
        moreBtn.className = 'mt-sm self-center px-lg py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface dark:text-dark-on-surface hover:opacity-85';
        moreBtn.textContent = loadingMoreRegistry ? 'Yükleniyor…' : 'Daha fazla kayıt defteri bulgusu yükle';
        moreBtn.disabled = loadingMoreRegistry;
        moreBtn.addEventListener('click', async () => {
          if (loadingMoreRegistry || !registryCursor || !report?.scanId) return;
          loadingMoreRegistry = true;
          moreBtn.disabled = true;
          moreBtn.textContent = 'Yükleniyor…';
          try {
            const page = await api.leftoversPage(report.scanId, registryCursor);
            if (isClosed) return;
            const nextItems = Array.isArray(page?.items) ? page.items : [];
            report.items = [...(report.items || []), ...nextItems];
            for (const it of nextItems) {
              itemSizeById.set(it.id, Number(it.sizeBytes) || 0);
            }
            registryCursor = page?.registryNextCursor || null;
          } catch (err) {
            showToast(err?.message || 'Sayfa yüklenemedi.', 'error');
          } finally {
            loadingMoreRegistry = false;
            if (!isClosed) renderListOnly();
          }
        });
        listWrap.appendChild(moreBtn);
      }
    };
    pump();
    syncFooterSelection();
  };

  const renderVerificationRowsProgressive = (listWrap, items) => {
    const myToken = ++renderListToken;
    const STATUS_LABEL = {
      removed: 'Kaldırıldı',
      after_restart: 'Yeniden başlatmada',
      still_present: 'Hâlâ mevcut',
      kept: 'Korundu',
    };
    const BATCH = 50;
    let offset = 0;

    const pump = () => {
      if (isClosed || myToken !== renderListToken || !listWrap.isConnected) return;
      const frag = document.createDocumentFragment();
      const end = Math.min(offset + BATCH, items.length);
      for (let i = offset; i < end; i++) {
        const v = items[i];
        const row = document.createElement('div');
        row.className = 'sw-row-opt flex items-center justify-between gap-md px-md py-sm rounded-md bg-light-surface-container/40 dark:bg-dark-surface-container-high/30';
        row.innerHTML = `
          <div class="flex flex-col min-w-0">
            <span class="font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(v.path)}</span>
            <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${escapeHtml(v.detail || '')}</span>
          </div>
          <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">${STATUS_LABEL[v.status] || escapeHtml(v.status)}</span>
        `;
        frag.appendChild(row);
      }
      listWrap.appendChild(frag);
      offset = end;
      if (offset < items.length) {
        requestAnimationFrame(pump);
      }
    };
    pump();
  };

  const render = () => {
    if (isClosed) return;
    const prevListScroll = document.getElementById('lo-list-wrap')?.scrollTop ?? 0;
    const allItems = report?.items || [];
    const selectedItems = allItems.filter((it) => it.selectable && selectedIds.has(it.id));
    const selectedBytes = selectedItems.reduce((sum, it) => sum + (Number(it.sizeBytes) || 0), 0);
    const controlsDisabled = Boolean(loading || cleaning || verificationReport);
    const selectionDisabled = Boolean(controlsDisabled || scanExpired);

    const levelBtn = (id, label) => {
      const active = level === id;
      const cls = active
        ? 'px-md py-xs rounded-full font-label text-label-sm bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary transition-colors duration-state-change'
        : 'px-md py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors duration-state-change';
      return `<button type="button" data-lo-level="${id}" ${controlsDisabled ? 'disabled' : ''} class="${cls} ${controlsDisabled ? 'opacity-50' : ''}">${label}</button>`;
    };

    const filterBtn = (id, label, count) => {
      const active = catFilter === id;
      const cls = active
        ? 'px-md py-xs rounded-full font-label text-label-sm bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary transition-colors duration-state-change'
        : 'px-md py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors duration-state-change';
      return `<button type="button" data-lo-filter="${id}" ${controlsDisabled ? 'disabled' : ''} class="${cls} ${controlsDisabled ? 'opacity-50' : ''}">${label}${count !== null ? ` (${count})` : ''}</button>`;
    };

    const confBtn = (id, label) => {
      const active = confFilter === id;
      const cls = active
        ? 'px-sm py-xs rounded-full font-label text-label-sm bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary transition-colors duration-state-change'
        : 'px-sm py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors duration-state-change';
      return `<button type="button" data-lo-conf="${id}" ${controlsDisabled ? 'disabled' : ''} class="${cls} ${controlsDisabled ? 'opacity-50' : ''}">${label}</button>`;
    };

    const filesCount = allItems.filter((i) => matchesFilter(i, 'files', 'all')).length;
    const regCount = allItems.filter((i) => matchesFilter(i, 'registry', 'all')).length;
    const sysCount = allItems.filter((i) => matchesFilter(i, 'system', 'all')).length;

    let verificationSummaryHtml = '';
    if (verificationReport) {
      const counts = { removed: 0, after_restart: 0, still_present: 0, kept: 0 };
      for (const v of verificationReport.items) {
        if (counts[v.status] !== undefined) counts[v.status] += v.count ?? 1;
      }
      const backupNote = verificationReport.registryBackupAborted
        ? 'Kayıt defteri yedeği alınamadığı için kayıt defteri silmeleri güvenlik nedeniyle iptal edildi.'
        : (verificationReport.registryBackupFile
          ? `Kayıt defteri yedeği: ${escapeHtml(verificationReport.registryBackupFile)}`
          : '');
      verificationSummaryHtml = `
        <div class="flex items-center gap-md flex-wrap px-md py-sm rounded-md bg-light-surface-container/60 dark:bg-dark-surface-container-high/40 font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
          <span>Kaldırıldı: ${counts.removed}</span>
          <span>Yeniden başlatmada: ${counts.after_restart}</span>
          <span>Hâlâ mevcut: ${counts.still_present}</span>
          <span>Korundu: ${counts.kept}</span>
        </div>
        ${backupNote ? `<div class="px-md py-xs font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${backupNote}</div>` : ''}
      `;
    }

    root.innerHTML = `
      <div id="lo-backdrop" class="fixed inset-0 z-50 flex items-center justify-center bg-black/55 backdrop-blur-md p-xl">
        <div id="lo-dialog" role="dialog" aria-modal="true" aria-label="${escapeHtml(program.name)} Kalıntı Taraması" class="sw-glass sw-enter w-full max-w-[820px] max-h-[calc(100vh-48px)] overflow-y-auto rounded-lg p-xl flex flex-col gap-lg">
          <!-- Header -->
          <div class="flex items-center justify-between gap-md flex-wrap">
            <div class="flex items-center gap-md min-w-0">
              <span class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(program.name)}</span>
              ${report ? `<span class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">${allItems.length} • ${formatBytes(report.totalBytes)}</span>` : ''}
            </div>
            <div class="flex items-center gap-sm">
              <div class="sw-pill-bar inline-flex items-center p-xs rounded-full gap-xs">
                ${levelBtn('safe', 'Güvenli')}
                ${levelBtn('moderate', 'Dengeli')}
                ${levelBtn('advanced', 'Derin')}
              </div>
              <button id="lo-close" type="button" aria-label="Kapat" ${cleaning ? 'disabled' : ''} class="p-xs text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">${icons.close('w-5 h-5')}</button>
            </div>
          </div>

          <p class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
            ${level === 'advanced' ? 'Derin tarama uygulama ayarlarını, güncelleme önbelleklerini ve Windows kayıtlarını da inceler. Ad benzerlikleri otomatik seçilmez.' : 'Yalnızca ad benzerliğine dayanan sonuçlar gizlidir. Bunları incelemek için Derin taramayı seçin.'}
          </p>
          <!-- Category & Confidence Filter Toolbar + Bulk Selection -->
          <div class="flex flex-col gap-sm">
            <div class="flex items-center justify-between gap-sm flex-wrap">
              <div class="flex items-center gap-xs flex-wrap">
                ${filterBtn('all', 'Tümü', allItems.length)}
                ${filterBtn('files', 'Dosyalar', filesCount)}
                ${filterBtn('registry', 'Kayıt Defteri', regCount)}
                ${filterBtn('system', 'Sistem', sysCount)}
              </div>
              <div class="flex items-center gap-xs flex-wrap">
                ${confBtn('all', 'Tüm Güven')}
                ${confBtn('certain', 'Yüksek')}
                ${confBtn('probable', 'Orta')}
                ${confBtn('review', 'Düşük')}
              </div>
            </div>

            ${!verificationReport ? `
              <div class="flex items-center gap-xs flex-wrap">
                <button type="button" id="lo-clear-all" ${selectionDisabled || allItems.length === 0 ? 'disabled' : ''} class="px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface dark:text-dark-on-surface hover:opacity-85 ${selectionDisabled || allItems.length === 0 ? 'opacity-50' : ''}">Seçimi Kaldır</button>
                <button type="button" id="lo-select-safe" ${selectionDisabled || allItems.length === 0 ? 'disabled' : ''} class="px-sm py-xs rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary font-label text-label-sm hover:opacity-85 ${selectionDisabled || allItems.length === 0 ? 'opacity-50' : ''}">Önerilenleri Seç</button>
                <button type="button" id="lo-rescan" ${loading || cleaning ? 'disabled' : ''} class="px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface hover:opacity-85 ${loading || cleaning ? 'opacity-50' : ''}">Yeniden Tara</button>
              </div>
            ` : ''}
          </div>

          ${scanExpired && !verificationReport ? `<div role="status" class="px-md py-sm rounded-md bg-warning-container/60 text-on-warning-container font-body text-body-sm">Tarama süresi doldu. Temizlemeye devam etmek için yeniden tarayın.</div>` : ''}

          ${(() => {
            const covWarnings = Array.isArray(report?.coverage)
              ? report.coverage.filter((c) => c && c.coverage && c.coverage !== 'complete').map((c) => c.provider + ': ' + c.coverage)
              : [];
            const parts = [...(report?.issues || []), ...covWarnings];
            return parts.length ? `<div role="status" class="text-warning text-label-sm">Kısmi tarama • ${escapeHtml(parts.join(' • '))}</div>` : '';
          })()}
          ${cleaning ? '<div role="status" id="lo-progress">Temizleniyor…</div><button type="button" id="lo-stop">Durdur</button>' : ''}
          <!-- Scrollable List -->
          <div id="lo-list-wrap" class="max-h-[340px] min-h-[140px] overflow-y-auto flex flex-col gap-xs pr-xs">
            ${verificationSummaryHtml}
          </div>

          <!-- Footer Action Bar -->
          <div class="flex items-center justify-between gap-md pt-sm border-t border-light-outline-variant/50 dark:border-dark-outline-variant/60 flex-wrap">
            <span class="px-md py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${verificationReport ? 'Doğrulama özeti' : (deleteMode === 'permanent' ? 'Kalıcı Silme' : 'Geri Dönüşüm Kutusu')}</span>

            ${verificationReport ? `
              <button id="lo-done-btn" type="button" class="inline-flex items-center gap-sm px-xl py-sm rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg hover:opacity-90 transition-opacity duration-state-change">
                <span>Kapat</span>
              </button>
            ` : (scanExpired ? `
              <button id="lo-rescan-footer" type="button" ${loading || cleaning ? 'disabled' : ''} class="inline-flex items-center gap-sm px-xl py-sm rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg hover:opacity-90 transition-opacity duration-state-change ${loading || cleaning ? 'opacity-50' : ''}">
                <span>Yeniden Tara</span>
              </button>
            ` : `
              <button id="lo-clean-btn" type="button" ${selectedItems.length === 0 || loading || cleaning ? 'disabled' : ''} class="inline-flex items-center gap-sm px-xl py-sm rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg hover:opacity-90 transition-opacity duration-state-change ${selectedItems.length === 0 || loading || cleaning ? 'opacity-50' : ''}">
                ${icons.sparkle('w-4 h-4')}
                <span id="lo-clean-label">${cleaning ? 'Temizleniyor...' : `Temizle (${selectedItems.length}${selectedBytes > 0 ? ` • ${formatBytes(selectedBytes)}` : ''})`}</span>
              </button>
            `)}
          </div>
        </div>
      </div>
    `;

    // Register with ModalStack once on initial mount
    const dialog = document.getElementById('lo-dialog');
    if (!registeredInStack) {
      if (typeof shell.registerModal === 'function') {
        try {
          shell.registerModal({
            id: 'leftovers-modal',
            containerEl: dialog,
            getContainerEl: () => document.getElementById('lo-dialog'),
            canClose: () => !cleaning,
            onClose: () => {
              if (!cleaning) close(true);
            },
          });
          registeredInStack = true;
        } catch (_) {
          registeredInStack = false;
        }
      }
      if (!registeredInStack) {
        document.removeEventListener('keydown', onKey);
        document.addEventListener('keydown', onKey);
        if (dialog) {
          const focusables = getFocusableElements(dialog);
          if (focusables.length > 0) focusables[0].focus();
        }
      }
    }

    document.getElementById('lo-close')?.addEventListener('click', () => {
      if (!cleaning) close(true);
    });
    document.getElementById('lo-backdrop')?.addEventListener('click', (e) => {
      if (e.target.id === 'lo-backdrop' && !cleaning) close(true);
    });

    root.querySelectorAll('[data-lo-level]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (controlsDisabled) return;
        const next = btn.getAttribute('data-lo-level');
        if (!next || next === level) return;
        level = next;
        void runScan();
      });
    });

    root.querySelectorAll('[data-lo-filter]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (controlsDisabled) return;
        catFilter = btn.getAttribute('data-lo-filter') || 'all';
        renderListOnly();
      });
    });

    root.querySelectorAll('[data-lo-conf]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (controlsDisabled) return;
        confFilter = btn.getAttribute('data-lo-conf') || 'all';
        renderListOnly();
      });
    });

    document.getElementById('lo-clear-all')?.addEventListener('click', () => {
      if (selectionDisabled) return;
      const filtered = (report?.items || []).filter((it) => matchesFilter(it, catFilter, confFilter));
      for (const it of filtered) selectedIds.delete(it.id);
      root.querySelectorAll('#lo-list-wrap [data-lo-cb]').forEach(syncCheckbox);
      syncFooterSelection();
    });

    document.getElementById('lo-select-safe')?.addEventListener('click', () => {
      if (selectionDisabled) return;
      const filtered = (report?.items || []).filter((it) => matchesFilter(it, catFilter, confFilter));
      for (const it of filtered) {
        if (canBulkSelect(it)) selectedIds.add(it.id);
      }
      root.querySelectorAll('#lo-list-wrap [data-lo-cb]').forEach(syncCheckbox);
      syncFooterSelection();
    });

    const handleRescan = () => {
      if (!loading && !cleaning) void runScan();
    };
    document.getElementById('lo-rescan')?.addEventListener('click', handleRescan);
    document.getElementById('lo-rescan-footer')?.addEventListener('click', handleRescan);

    const listWrap = document.getElementById('lo-list-wrap');
    if (listWrap) {
      if (verificationReport) {
        renderVerificationRowsProgressive(listWrap, verificationReport.items);
      } else {
        renderListOnly();
      }
      if (prevListScroll > 0) listWrap.scrollTop = prevListScroll;
      listWrap.addEventListener('change', (e) => {
        const cb = e.target?.closest?.('[data-lo-cb]');
        if (!cb || cb.disabled) return;
        const id = cb.getAttribute('data-lo-cb');
        if (!id) return;
        for (const member of groupMembers.get(id) || [id]) {
          if (cb.checked) selectedIds.add(member);
          else selectedIds.delete(member);
        }
        syncFooterSelection();
      });
      listWrap.addEventListener('click', (e) => {
        const locBtn = e.target?.closest?.('[data-lo-open-loc]');
        if (locBtn) {
          e.preventDefault();
          e.stopPropagation();
          const p = locBtn.getAttribute('data-lo-open-loc');
          if (p) {
            api.openLocation(p).catch((err) => {
              showToast(err?.message || 'Konum açılamadı.', 'error');
            });
          }
          return;
        }
        const regBtn = e.target?.closest?.('[data-lo-open-reg]');
        if (regBtn) {
          e.preventDefault();
          e.stopPropagation();
          const raw = regBtn.getAttribute('data-lo-open-reg') || '';
          const keyPath = raw.split('::')[0].trim();
          if (keyPath) {
            api.openRegistry(keyPath).catch((err) => {
              showToast(err?.message || 'Kayıt defteri açılamadı.', 'error');
            });
          }
        }
      });
    }

    document.getElementById('lo-done-btn')?.addEventListener('click', () => close(true));

    document.getElementById('lo-stop')?.addEventListener('click', () => {
      if (activeJob) void api.leftoverJob(activeJob, true).catch(() => {});
    });
    document.getElementById('lo-clean-btn')?.addEventListener('click', async () => {
      const toClean = (report?.items || []).filter((it) => it.selectable && selectedIds.has(it.id));
      if (toClean.length === 0 || cleaning) return;
      if (scanCompletedAt > 0 && Date.now() - scanCompletedAt >= scanTtlMs - 5000) {
        scanExpired = true;
        showToast('Tarama süresi doldu. Yeniden tarayın.', 'info');
        render();
        return;
      }
      const cleanBytes = toClean.reduce((sum, it) => sum + (Number(it.sizeBytes) || 0), 0);
      const hasReg = toClean.some((it) => it.category === 'registry');
      const reviewCount = toClean.filter(it => it.confidence === 'review' || it.riskFlags?.length).length;
      const reviewNote = reviewCount ? `\nSeçiminizde inceleme gerektiren ${reviewCount} öğe var.` : '';
      const hasNonFiles = toClean.some(it => !['filesystem', 'shortcut'].includes(it.category));
      const modeLabel = deleteMode === 'permanent'
        ? 'KALICI olarak silinecek (geri alınamaz)'
        : hasNonFiles ? 'kaldırılacak (sistem kayıtları geri dönüşüm kutusuna taşınmaz)' : "Çöp Kutusu'na taşınacak";
      const regNote = hasReg ? '\nKayıt defteri öğeleri Geri Dönüşüm Kutusu’na gitmez; silinmeden önce doğrulanmış yedek paketi oluşturulur.' : '';
      if (!window.confirm(`${toClean.length} kalıntı (${formatBytes(cleanBytes)}) ${modeLabel}.${regNote}${reviewNote}\n\nBu işlem veri kaybına neden olabilir. Önemli dosyalarınızı yedekleyin ve emin olmadığınız öğeleri seçmeyin.\n\nDevam etmek istiyor musunuz?`)) {
        return;
      }
      cleaning = true;
      watchProgress(report.scanId);
      render();
      try {
        const res = await api.cleanProgramLeftovers({
          scanId: report.scanId,
          itemIds: toClean.map(item => item.id),
          deleteMode,
        });
        if (isClosed) return;
        stopProgress();
        notifyDataMutated();
        const failedItems = res.failedItems || [];
        const fullSuccess = !report.issues?.length && failedItems.length === 0 && !res.registryBackupAborted;
        const rebootCount = (res.scheduledForReboot || []).length;
        const msg = res.registryBackupAborted
          ? `${res.deletedCount} silindi • Yedek alınamadığı için kayıt defteri silmeleri iptal edildi`
          : (rebootCount > 0
            ? `${res.deletedCount} silindi • ${rebootCount} yeniden başlatmada`
            : `${res.deletedCount} kalıntı temizlendi • ${formatBytes(res.bytesFreed)}`);
        showToast(msg, fullSuccess ? 'success' : 'info');
        if (fullSuccess) {
          await clearPendingIfNeeded();
        }
        if (Array.isArray(res.verification) && res.verification.length > 0) {
          verificationReport = {
            items: groupDumpResults(res.verification, toClean),
            registryBackupFile: res.registryBackupFile || null,
            registryBackupAborted: Boolean(res.registryBackupAborted),
            fullSuccess,
          };
          cleaning = false;
          render();
        } else {
          close(true);
        }
      } catch (err) {
        if (!isClosed) {
          stopProgress();
          if (err?.status === 409 && (err?.code === 'scan_expired' || err?.code === 'scan_not_found')) {
            scanExpired = true;
          }
          showToast(err.message || 'Temizlik başarısız.', 'error');
          cleaning = false;
          render();
        }
      }
    });
  };

  const runScan = async () => {
    const mySeq = ++scanSeq;
    const jobId = Array.from(crypto.getRandomValues(new Uint32Array(4))).join('-');
    watchProgress(jobId);
    verificationReport = null;
    report = null;
    scanExpired = false;
    scanCompletedAt = 0;
    loading = true;
    selectedIds.clear();
    itemSizeById.clear();
    render();
    try {
      const res = await api.scanProgramLeftovers({
        jobId,
        programName: program.name || '',
        publisher: program.publisher || '',
        installLocation: program.installLocation || '',
        uninstallString: program.uninstallString || '',
        programId: program.id || '',
        kind: program.kind || 'desktop',
        browser: program.browser || '',
        profile: program.profile || '',
        level,
        traceFiles: [],
        traceRegistryKeys: [],
      });
      if (isClosed || mySeq !== scanSeq) return;
      report = res;
      registryCursor = res.registryNextCursor || null;
      scanCompletedAt = Date.now();
      scanTtlMs = (Number(res.expiresInSec) > 0 ? Number(res.expiresInSec) : 900) * 1000;
      for (const it of res.items || []) {
        itemSizeById.set(it.id, Number(it.sizeBytes) || 0);
        if (autoSelectSafe && canBulkSelect(it)) {
          selectedIds.add(it.id);
        }
      }
    } catch (err) {
      if (isClosed || mySeq !== scanSeq) return;
      showToast(err.message || 'Tarama başarısız.', 'error');
    } finally {
      if (!isClosed && mySeq === scanSeq) {
        stopProgress();
        loading = false;
        render();
      }
    }
  };

  void runScan();
}
