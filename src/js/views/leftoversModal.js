import { api } from '../api.js';
import {
  applyLeftoverCheckboxToggle,
  buildLeftoverTargetIdentity,
  classifyLeftoverCleanError,
  classifyLeftoverVerification,
  createLeftoverReviewSnapshot,
  createReadOnlyIdSet,
  dedupeLeftoverItems,
  doesLeftoverSessionMatchTarget,
  formatElapsed,
  generateOperationId,
  hasSelectableLeftoverFiles,
  indexLeftoverItemsById,
  isFileLeftoverCategory,
  isLeftoverItemEligible,
  loadLeftoverRegistryPage,
  matchesLeftoverReviewSnapshot,
  normalizeLeftoverFileCapabilities,
  resolveActiveSelectedIdSet,
  resolveInitialLeftoverFileAction,
  shouldClearPendingScanOnClose,
  stripFileLeftoverIds,
  summarizeLeftoverSelection,
} from '../operationModel.js';
import {
  canBulkSelect,
  formatRegistryValueLabel,
  groupDumpResults,
  groupDumpRows,
  isNewerProgress,
} from './leftoverGroups.js';
import { icons } from '../icons.js';
import * as shell from '../shell.js';
import {
  clearOperationRecord,
  emit,
  escapeHtml,
  formatBytes,
  getOperationRecord,
  notifyDataMutated,
  setOperationRecord,
  showToast,
  state,
} from '../state.js';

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
  if (catFilter === 'files') catOk = item.category === 'filesystem' || item.category === 'shortcut';
  else if (catFilter === 'registry') catOk = item.category === 'registry';
  else if (catFilter === 'system') catOk = !['filesystem', 'shortcut', 'registry'].includes(item.category);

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

function createLeftoverSession(key, targetIdentity, program, options = {}) {
  return {
    key,
    targetIdentity,
    program: Object.freeze({ ...program }),
    pendingScanId: targetIdentity.pendingScanId || null,
    onResolved: typeof options?.onResolved === 'function' ? options.onResolved : null,
    pendingCleared: false,
    level: state.settings?.defaultScanLevel || 'moderate',
    catFilter: 'all',
    confFilter: 'all',
    fileCapabilities: normalizeLeftoverFileCapabilities(null),
    fileAction: 'keep',
    reviewSnapshot: null,
    activeCleanSnapshot: null,
    activeCleanSelectedIds: null,
    autoSelectSafe: state.settings?.autoSelectSafeLeftovers !== false,
    phase: 'idle', // 'idle' | 'scanning' | 'ready' | 'cleaning' | 'done' | 'expired' | 'uncertain' | 'error'
    loading: false,
    cleaning: false,
    reviewMode: false,
    savedListState: null,
    scanSeq: 0,
    pageReqToken: 0,
    activePageToken: null,
    scanCompletedAt: 0,
    scanTtlMs: 900_000,
    scanExpired: false,
    previewConsumed: false,
    activeJob: null,
    lastProgressSeq: -1,
    lastPhaseText: '',
    lastPollSuccessAt: 0,
    jobStartedAt: 0,
    stopRequesting: false,
    registryCursor: null,
    loadingMoreRegistry: false,
    itemById: new Map(),
    report: null,
    verificationReport: null,
    cleanError: null,
    scanError: null,
    selectedIds: new Set(),
    pollTimer: null,
    elapsedTimer: null,
    ttlTimer: null,
    ui: null, // { render, updateProgress, updateElapsed }
  };
}

function stopProgressTimers(session) {
  if (!session) return;
  if (session.pollTimer) {
    clearInterval(session.pollTimer);
    session.pollTimer = null;
  }
  if (session.elapsedTimer) {
    clearInterval(session.elapsedTimer);
    session.elapsedTimer = null;
  }
}

function clearAllSessionTimers(session) {
  stopProgressTimers(session);
  if (session?.ttlTimer) {
    clearTimeout(session.ttlTimer);
    session.ttlTimer = null;
  }
}

function scheduleTtlExpiry(session) {
  if (session.ttlTimer) {
    clearTimeout(session.ttlTimer);
    session.ttlTimer = null;
  }
  if (session.scanTtlMs <= 5000) return;
  const remaining = session.scanCompletedAt > 0
    ? Math.max(0, session.scanCompletedAt + session.scanTtlMs - 5000 - Date.now())
    : Math.max(0, session.scanTtlMs - 5000);
  session.ttlTimer = setTimeout(() => {
    session.ttlTimer = null;
    if (session.cleaning || session.verificationReport || session.previewConsumed) return;
    session.scanExpired = true;
    session.reviewMode = false;
    session.phase = 'expired';
    session.ui?.render();
  }, remaining);
}

function watchProgress(session, jobId, preserveStart = false) {
  stopProgressTimers(session);
  if (!jobId) return;
  session.activeJob = jobId;
  if (!preserveStart) {
    session.lastProgressSeq = -1;
    session.lastPhaseText = session.cleaning ? 'Temizleniyor…' : 'Kalıntılar taranıyor…';
    session.lastPollSuccessAt = Date.now();
    session.jobStartedAt = Date.now();
  }
  let polling = false;

  session.elapsedTimer = setInterval(() => {
    if (session.activeJob !== jobId || !session.ui) return;
    const elapsed = Date.now() - session.jobStartedAt;
    const stale = Date.now() - session.lastPollSuccessAt >= 5000;
    session.ui.updateElapsed(elapsed, stale);
  }, 1000);

  session.pollTimer = setInterval(async () => {
    if (polling || session.activeJob !== jobId || !session.ui) return;
    polling = true;
    try {
      const status = await api.leftoverJob(jobId);
      if (session.activeJob !== jobId) return;
      session.lastPollSuccessAt = Date.now();
      const rp = status?.registryProgress;
      if (rp && isNewerProgress(session.lastProgressSeq, rp)) {
        session.lastProgressSeq = rp.seq;
        if (rp.state === 'cancelling' || status.cancelled) {
          session.lastPhaseText = 'İptal ediliyor…';
        } else {
          const parts = [];
          if (rp.activeBranch) parts.push(rp.activeBranch);
          else if (status.phase) parts.push(status.phase);
          parts.push(`${Number(rp.keysVisited || 0).toLocaleString('tr-TR')} anahtar`);
          parts.push(`${Number(rp.valuesVisited || 0).toLocaleString('tr-TR')} değer`);
          parts.push(`${Number(rp.found || 0).toLocaleString('tr-TR')} bulgu`);
          session.lastPhaseText = parts.join(' • ');
        }
        session.ui?.updateProgress(session.lastPhaseText);
        return;
      }
      if (!status?.phase) return;
      session.lastPhaseText = status.cancelled
        ? 'İptal ediliyor…'
        : status.phase + (status.visited ? ' • ' + status.visited.toLocaleString('tr-TR') : '');
      session.ui?.updateProgress(session.lastPhaseText);
    } catch (err) {
      if (err?.status === 404) return;
    } finally {
      polling = false;
    }
  }, 250);
}

async function clearPendingIfNeeded(session, expectedPendingScanId = session?.pendingScanId) {
  const targetPendingId = String(expectedPendingScanId || '').trim();
  if (!targetPendingId || targetPendingId !== session.pendingScanId || session.pendingCleared) return;
  session.pendingCleared = true;
  try {
    const res = await api.removePendingScan(targetPendingId);
    state.pendingScans = Array.isArray(res?.items)
      ? res.items
      : (state.pendingScans || []).filter((p) => p.id !== targetPendingId);
    emit('pending');
    if (typeof session.onResolved === 'function') session.onResolved();
  } catch (_) {
    session.pendingCleared = false;
  }
}

async function runLeftoverScan(session) {
  if (session.cleaning) return;
  const mySeq = ++session.scanSeq;
  session.pageReqToken += 1;
  session.activePageToken = null;
  session.loadingMoreRegistry = false;
  const jobId = Array.from(crypto.getRandomValues(new Uint32Array(4))).join('-');
  if (session.ttlTimer) {
    clearTimeout(session.ttlTimer);
    session.ttlTimer = null;
  }
  session.verificationReport = null;
  session.cleanError = null;
  session.scanError = null;
  session.report = null;
  session.itemById = new Map();
  session.registryCursor = null;
  session.reviewMode = false;
  session.reviewSnapshot = null;
  session.activeCleanSnapshot = null;
  session.activeCleanSelectedIds = null;
  session.fileCapabilities = normalizeLeftoverFileCapabilities(null);
  session.fileAction = 'keep';
  session.savedListState = null;
  session.scanExpired = false;
  session.previewConsumed = false;
  session.scanCompletedAt = 0;
  session.loading = true;
  session.phase = 'scanning';
  session.selectedIds.clear();
  watchProgress(session, jobId, false);
  session.ui?.render();

  try {
    const program = session.program;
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
      level: session.level,
      traceFiles: [],
      traceRegistryKeys: [],
    });
    if (mySeq !== session.scanSeq) return;
    const dedupedItems = dedupeLeftoverItems([], res.items || []);
    session.report = {
      ...res,
      items: dedupedItems,
    };
    session.itemById = indexLeftoverItemsById(dedupedItems);
    session.fileCapabilities = normalizeLeftoverFileCapabilities(res.fileCapabilities);
    session.fileAction = resolveInitialLeftoverFileAction(
      state.settings?.defaultDeleteMode,
      res.fileCapabilities,
    );
    session.registryCursor = res.registryNextCursor || null;
    session.scanCompletedAt = Date.now();
    session.scanTtlMs = (Number(res.expiresInSec) > 0 ? Number(res.expiresInSec) : 900) * 1000;
    // Never auto-select files on scan open, even when saved preference is permanent.
    for (const it of session.report.items) {
      if (
        session.autoSelectSafe
        && !isFileLeftoverCategory(it.category)
        && isLeftoverItemEligible(it, session.fileAction, session.fileCapabilities)
        && canBulkSelect(it)
      ) {
        session.selectedIds.add(it.id);
      }
    }
    session.phase = 'ready';
    scheduleTtlExpiry(session);
  } catch (err) {
    if (mySeq !== session.scanSeq) return;
    session.scanError = err?.message || 'Tarama başarısız.';
    session.phase = 'error';
  } finally {
    if (mySeq === session.scanSeq) {
      stopProgressTimers(session);
      session.activeJob = null;
      session.stopRequesting = false;
      session.loading = false;
      session.ui?.render();
    }
  }
}

async function executeLeftoverClean(session, snapshot) {
  if (
    session.cleaning
    || session.loading
    || session.previewConsumed
    || session.scanExpired
    || !session.report?.scanId
    || !snapshot
    || snapshot.itemIds.length === 0
  ) {
    return;
  }

  if (session.scanCompletedAt > 0 && Date.now() - session.scanCompletedAt >= session.scanTtlMs - 5000) {
    session.scanExpired = true;
    session.reviewMode = false;
    session.reviewSnapshot = null;
    session.phase = 'expired';
    session.ui?.render();
    return;
  }

  const scanIdAtStart = snapshot.scanId;
  const sentItems = [...snapshot.items];
  const sentIds = [...snapshot.itemIds];
  const sentMode = snapshot.deleteMode;
  const frozenPendingScanId = session.pendingScanId;
  const frozenIssues = Array.isArray(session.report?.issues) ? [...session.report.issues] : [];
  const frozenCoverage = Array.isArray(session.report?.coverage) ? [...session.report.coverage] : undefined;
  const frozenRegistryCoverage = Array.isArray(session.report?.registryCoverage)
    ? [...session.report.registryCoverage]
    : undefined;
  const frozenAllScanItems = Array.isArray(session.report?.items) ? [...session.report.items] : [];
  const frozenRegistryNextCursor = session.registryCursor || null;

  // Invalidate any in-flight pagination request before calling clean.
  session.pageReqToken += 1;
  session.activePageToken = null;
  session.loadingMoreRegistry = false;

  session.cleaning = true;
  session.activeCleanSnapshot = snapshot;
  session.activeCleanSelectedIds = createReadOnlyIdSet(sentIds);
  session.phase = 'cleaning';
  session.reviewMode = false;
  session.reviewSnapshot = null;
  session.cleanError = null;
  watchProgress(session, scanIdAtStart, false);
  session.ui?.render();

  try {
    const res = await api.cleanProgramLeftovers({
      scanId: scanIdAtStart,
      itemIds: sentIds,
      deleteMode: sentMode,
    });

    stopProgressTimers(session);
    session.activeJob = null;
    session.stopRequesting = false;
    session.cleaning = false;
    session.activeCleanSnapshot = null;
    session.activeCleanSelectedIds = null;
    session.previewConsumed = true;
    if (session.ttlTimer) {
      clearTimeout(session.ttlTimer);
      session.ttlTimer = null;
    }

    // Verify strictly on raw itemIds BEFORE grouping for presentation.
    const classified = classifyLeftoverVerification(res, {
      sentItems,
      scanIssues: frozenIssues,
      scanCoverage: frozenCoverage,
      registryCoverage: frozenRegistryCoverage,
      allScanItems: frozenAllScanItems,
      registryNextCursor: frozenRegistryNextCursor,
    });
    const groupedValid = classified.validResults.length > 0
      ? groupDumpResults(classified.validResults, sentItems)
      : [];
    classified.items = classified.hasVerification
      ? [...groupedValid, ...classified.unverifiedItems, ...classified.legacyItems]
      : [];

    session.verificationReport = classified;
    session.phase = 'done';

    notifyDataMutated();
    session.ui?.render();

    if (classified.shouldClearPendingScan) {
      await clearPendingIfNeeded(session, frozenPendingScanId);
    }
  } catch (err) {
    stopProgressTimers(session);
    session.activeJob = null;
    session.stopRequesting = false;
    session.cleaning = false;
    session.activeCleanSnapshot = null;
    session.activeCleanSelectedIds = null;

    const errInfo = classifyLeftoverCleanError(err);
    if (errInfo.consumePreview) {
      session.previewConsumed = true;
      if (session.ttlTimer) {
        clearTimeout(session.ttlTimer);
        session.ttlTimer = null;
      }
    }

    if (errInfo.kind === 'unsupported_file_mode') {
      session.fileCapabilities = normalizeLeftoverFileCapabilities(
        err?.fileCapabilities || session.fileCapabilities,
      );
      session.fileAction = 'keep';
      session.selectedIds = stripFileLeftoverIds(session.report?.items || [], session.selectedIds);
      session.reviewMode = false;
      session.reviewSnapshot = null;
      session.phase = 'ready';
      session.cleanError = {
        kind: 'error',
        title: 'Geri Dönüşüm Kutusu’na taşıma desteklenmiyor',
        detail: session.selectedIds.size > 0
          ? 'Dosyalar seçimden çıkarıldı ve korunacak. Kalan kapsamı yeniden inceleyin.'
          : 'Dosyalar seçimden çıkarıldı ve korunacak.',
      };
    } else if (errInfo.kind === 'expired') {
      session.scanExpired = true;
      session.reviewMode = false;
      session.reviewSnapshot = null;
      session.phase = 'expired';
    } else if (errInfo.clearSelection) {
      session.selectedIds.clear();
      session.reviewMode = false;
      session.reviewSnapshot = null;
      session.phase = 'ready';
      session.cleanError = {
        kind: 'error',
        title: 'Seçim geçersiz',
        detail: err?.message || 'Seçim yenilenmeli.',
      };
    } else if (errInfo.kind === 'uncertain') {
      session.reviewMode = false;
      session.reviewSnapshot = null;
      session.phase = 'uncertain';
      session.cleanError = {
        kind: 'uncertain',
        title: 'Sonuç doğrulanamadı',
        detail: err?.status === 409 && err?.message
          ? err.message
          : 'Temizlik yanıtı alınamadı. Bu önizleme yeniden kullanılamaz; devam etmek için yeniden tarayın.',
      };
    } else {
      session.cleanError = {
        kind: 'error',
        title: 'Temizlik başlatılamadı',
        detail: err?.message || 'Lütfen tekrar deneyin.',
      };
    }

    session.ui?.render();
  }
}

/**
 * Minimalist frosted modal for 3-tier post-uninstall leftover scanning & cleaning.
 * Operation state lives in `state.operations`; unmounting the modal never drops results.
 */
export function openLeftoversModal(program, options = {}) {
  const root = document.getElementById('modal-root');
  if (!root || !program) return;

  if (activeCleanup) {
    activeCleanup(false);
    activeCleanup = null;
  }

  const previousActiveEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const targetIdentity = buildLeftoverTargetIdentity(program, options);
  const existing = targetIdentity.unambiguous ? getOperationRecord(targetIdentity.key) : null;
  let session = existing && doesLeftoverSessionMatchTarget(existing, program, options)
    ? existing
    : null;
  if (!session) {
    const sessionKey = targetIdentity.unambiguous
      ? targetIdentity.key
      : generateOperationId('leftover_anon');
    session = createLeftoverSession(sessionKey, targetIdentity, program, options);
    if (targetIdentity.unambiguous) {
      setOperationRecord(sessionKey, session);
    }
  } else if (typeof options?.onResolved === 'function') {
    session.onResolved = options.onResolved;
  }

  let isUnmounted = false;
  let renderListToken = 0;
  const groupMembers = new Map();
  let registeredInStack = false;

  const getItemEligible = (it) => isLeftoverItemEligible(it, session.fileAction, session.fileCapabilities);

  const getVisibleMatchedItems = () => {
    const allItems = session.report?.items || [];
    if (session.reviewMode) {
      const selectedOnly = allItems.filter((it) => getItemEligible(it) && session.selectedIds.has(it.id));
      return selectedOnly.sort((a, b) => {
        const aRisk = (Array.isArray(a.riskFlags) && a.riskFlags.length > 0 ? 2 : 0) + (a.confidence === 'review' ? 1 : 0);
        const bRisk = (Array.isArray(b.riskFlags) && b.riskFlags.length > 0 ? 2 : 0) + (b.confidence === 'review' ? 1 : 0);
        return bRisk - aRisk;
      });
    }
    return allItems.filter((it) => matchesFilter(it, session.catFilter, session.confFilter));
  };

  const getVisibleIdSet = () => {
    if (session.reviewMode) return null;
    const set = new Set();
    for (const it of (session.report?.items || [])) {
      if (matchesFilter(it, session.catFilter, session.confFilter)) set.add(it.id);
    }
    return set;
  };

  const detachUi = (restoreFocus = true) => {
    if (isUnmounted) return;
    isUnmounted = true;
    renderListToken += 1;
    session.ui = null;
    stopProgressTimers(session);
    if (registeredInStack && typeof shell.unregisterModal === 'function') {
      try {
        shell.unregisterModal('leftovers-modal', { restoreFocus });
      } catch (_) {}
      registeredInStack = false;
    }
    document.removeEventListener('keydown', onKey);
    activeCleanup = null;
    if (restoreFocus && previousActiveEl && previousActiveEl.isConnected) {
      try {
        previousActiveEl.focus();
      } catch (_) {}
    }
  };

  const close = (restoreFocus = true) => {
    if (isUnmounted) return;
    const noItemsFound =
      !session.loading
      && !session.cleaning
      && session.report
      && shouldClearPendingScanOnClose(session.report);
    if (noItemsFound) {
      void clearPendingIfNeeded(session, session.pendingScanId);
    }
    const fullyDone = Boolean(session.verificationReport && !session.verificationReport.hasUnresolved);
    detachUi(restoreFocus);
    root.innerHTML = '';
    if (fullyDone || (noItemsFound && !session.previewConsumed)) {
      clearAllSessionTimers(session);
      clearOperationRecord(session.key);
    }
  };

  const exitReviewMode = () => {
    if (!session.reviewMode) return;
    session.reviewMode = false;
    session.reviewSnapshot = null;
    if (session.savedListState) {
      session.catFilter = session.savedListState.catFilter;
      session.confFilter = session.savedListState.confFilter;
    }
    render();
    const listWrap = document.getElementById('lo-list-wrap');
    if (listWrap && session.savedListState?.scrollTop > 0) {
      requestAnimationFrame(() => {
        if (listWrap.isConnected) listWrap.scrollTop = session.savedListState.scrollTop;
      });
    }
    if (session.savedListState?.focusId) {
      requestAnimationFrame(() => {
        const el = document.getElementById(session.savedListState.focusId);
        if (el instanceof HTMLElement && el.isConnected) el.focus({ preventScroll: true });
      });
    }
  };

  const enterReviewMode = (focusId = 'lo-clean-btn') => {
    if (session.reviewMode || session.previewConsumed || session.scanExpired || session.cleaning) return;
    const snapshot = createLeftoverReviewSnapshot({
      scanId: session.report?.scanId,
      allItems: session.report?.items || [],
      selectedIds: session.selectedIds,
      fileAction: session.fileAction,
      fileCapabilities: session.fileCapabilities,
    });
    if (!snapshot) return;
    const listWrap = document.getElementById('lo-list-wrap');
    session.savedListState = {
      catFilter: session.catFilter,
      confFilter: session.confFilter,
      scrollTop: listWrap?.scrollTop ?? 0,
      focusId,
    };
    session.reviewSnapshot = snapshot;
    session.reviewMode = true;
    render();
    // Never place default keyboard focus on the destructive confirmation button.
    requestAnimationFrame(() => {
      document.getElementById('lo-review-cancel-footer')?.focus({ preventScroll: true });
    });
  };

  const onKey = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      if (session.cleaning) return;
      if (session.reviewMode) {
        exitReviewMode();
        return;
      }
      close(true);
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
    // View navigation unmount: detach DOM & polling timers without losing session state or results.
    detachUi(restoreFocus);
  };

  const buildSummaryText = (summary) => {
    if (summary.totalCount === 0) return 'Seçili öğe yok';
    const parts = [];
    if (summary.fileCount > 0) {
      parts.push(`${summary.fileCount} dosya${summary.fileBytes > 0 ? ` · ${formatBytes(summary.fileBytes)}` : ''} → kalıcı silme`);
    }
    if (summary.registryCount > 0) {
      parts.push(`${summary.registryCount} kayıt defteri öğesi → yedek sonrası silme`);
    }
    if (summary.systemCount > 0) {
      parts.push(`${summary.systemCount} sistem öğesi`);
    }
    return parts.join(' • ');
  };

  const getCurrentSummary = (visibleIds = null) => {
    if (session.cleaning && session.activeCleanSnapshot) {
      const snap = session.activeCleanSnapshot;
      return summarizeLeftoverSelection(
        snap.items,
        resolveActiveSelectedIdSet(session),
        snap.fileAction,
        visibleIds,
        session.fileCapabilities,
      );
    }
    return summarizeLeftoverSelection(
      session.report?.items || [],
      session.selectedIds,
      session.fileAction,
      visibleIds,
      session.fileCapabilities,
    );
  };

  const syncFooterSelection = () => {
    if (isUnmounted || session.verificationReport || session.previewConsumed) return;
    const summary = getCurrentSummary(getVisibleIdSet());

    const summaryEl = document.getElementById('lo-selection-summary');
    if (summaryEl) summaryEl.textContent = buildSummaryText(summary);

    const hiddenBtn = document.getElementById('lo-hidden-selection-btn');
    if (hiddenBtn) {
      const showHidden = !session.reviewMode && summary.hiddenCount > 0;
      hiddenBtn.classList.toggle('hidden', !showHidden);
      if (showHidden) hiddenBtn.textContent = `${summary.hiddenCount} seçim filtre dışında`;
    }

    if (session.reviewMode) {
      const confirmBtn = document.getElementById('lo-confirm-clean-btn');
      const confirmLbl = document.getElementById('lo-confirm-clean-label');
      if (confirmLbl) confirmLbl.textContent = summary.confirmLabel;
      if (confirmBtn) {
        const dis = summary.totalCount === 0 || session.loading || session.cleaning || session.scanExpired || session.previewConsumed;
        confirmBtn.disabled = dis;
        confirmBtn.classList.toggle('opacity-50', dis);
      }
      if (summary.totalCount === 0) {
        exitReviewMode();
      }
    } else {
      const btn = document.getElementById('lo-clean-btn');
      const lbl = document.getElementById('lo-clean-label');
      if (lbl) {
        lbl.textContent = session.cleaning ? 'Temizleniyor...' : summary.primaryLabel;
      }
      if (btn) {
        btn.setAttribute('data-action', summary.requiresReview ? 'review' : 'direct');
        const dis = summary.totalCount === 0 || session.loading || session.cleaning || session.scanExpired || session.previewConsumed;
        btn.disabled = dis;
        btn.classList.toggle('opacity-50', dis);
      }
    }
  };

  const getDisplaySelectedSet = () => resolveActiveSelectedIdSet(session);

  const syncCheckbox = (cb) => {
    const id = cb.getAttribute('data-lo-cb');
    const ids = groupMembers.get(id) || [id];
    const activeSet = getDisplaySelectedSet();
    cb.checked = ids.every((member) => activeSet.has(member));
    cb.indeterminate = !cb.checked && ids.some((member) => activeSet.has(member));
  };

  const createLeftoverRowElement = (item) => {
    if (item.memberIds) groupMembers.set(item.id, item.memberIds);
    const activeSet = getDisplaySelectedSet();
    const checked = activeSet.has(item.id);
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
    const rowEligible = item.memberIds ? Boolean(item.selectable) : getItemEligible(item);
    const disabledAttr = rowEligible && !session.loading && !session.cleaning && !session.scanExpired && !session.previewConsumed ? '' : 'disabled';

    const row = document.createElement('div');
    row.className = 'sw-row-opt flex items-center justify-between gap-md px-md py-sm rounded-md hover:bg-light-surface-container/60 dark:hover:bg-dark-surface-container-high/40 transition-colors duration-state-change';
    row.innerHTML = `
      <label class="flex items-center gap-md min-w-0 flex-1 cursor-pointer">
        <input type="checkbox" data-lo-cb="${escapeHtml(item.id)}" ${disabledAttr} aria-label="${escapeHtml(regMeta ? `${regMeta.keyLabel}${regValLabel}` : item.path)}" ${checked ? 'checked' : ''} class="w-4 h-4 rounded-sm accent-[var(--sw-accent)] shrink-0" />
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
    if (!listWrap || isUnmounted) return;
    groupMembers.clear();
    const matched = getVisibleMatchedItems();
    const filtered = groupDumpRows(matched, getItemEligible);

    root.querySelectorAll('[data-lo-filter]').forEach((btn) => {
      const id = btn.getAttribute('data-lo-filter');
      const active = id === session.catFilter;
      btn.className = active
        ? 'px-md py-xs rounded-full font-label text-label-sm bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary transition-colors duration-state-change'
        : 'px-md py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors duration-state-change';
    });

    root.querySelectorAll('[data-lo-conf]').forEach((btn) => {
      const id = btn.getAttribute('data-lo-conf');
      const active = id === session.confFilter;
      btn.className = active
        ? 'px-sm py-xs rounded-full font-label text-label-sm bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary transition-colors duration-state-change'
        : 'px-sm py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors duration-state-change';
    });

    if (session.verificationReport || session.previewConsumed) return;

    const myToken = ++renderListToken;

    if (session.loading) {
      listWrap.innerHTML = `<div class="py-2xl text-center flex flex-col items-center gap-xs"><div class="font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant" id="lo-progress">${escapeHtml(session.lastPhaseText || 'Kalıntılar taranıyor…')}</div><span id="lo-elapsed" aria-live="off" class="hidden font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant"></span></div>`;
      return;
    }
    if (session.scanError) {
      listWrap.innerHTML = `<div class="py-2xl text-center font-body text-body-md text-destructive">${escapeHtml(session.scanError)}</div>`;
      syncFooterSelection();
      return;
    }
    if (filtered.length === 0) {
      listWrap.innerHTML = `<div class="py-2xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">${session.report?.issues?.length ? 'Tarama tamamlanamadı' : 'Kalıntı bulunamadı'}</div>`;
      syncFooterSelection();
      return;
    }

    listWrap.innerHTML = '';
    const BATCH = 50;
    let offset = 0;

    const pump = () => {
      if (isUnmounted || myToken !== renderListToken || !listWrap.isConnected) return;
      const frag = document.createDocumentFragment();
      const end = Math.min(offset + BATCH, filtered.length);
      for (let i = offset; i < end; i++) {
        frag.appendChild(createLeftoverRowElement(filtered[i]));
      }
      listWrap.appendChild(frag);
      offset = end;
      if (offset < filtered.length) {
        requestAnimationFrame(pump);
      } else if (!session.reviewMode && session.registryCursor && session.report?.scanId && (session.catFilter === 'all' || session.catFilter === 'registry')) {
        const loadedReg = (session.report?.items || []).filter((i) => i.category === 'registry').length;
        const totalReg = Number(session.report?.registryTotal) || loadedReg;
        const moreBtn = document.createElement('button');
        moreBtn.type = 'button';
        moreBtn.id = 'lo-load-more-reg';
        moreBtn.className = 'mt-sm self-center px-lg py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface dark:text-dark-on-surface hover:opacity-85';
        moreBtn.textContent = session.loadingMoreRegistry
          ? 'Yükleniyor…'
          : `Daha fazla kayıt defteri bulgusu yükle (${loadedReg}/${totalReg})`;
        moreBtn.disabled = session.loadingMoreRegistry || session.cleaning || session.loading;
        moreBtn.addEventListener('click', () => {
          void loadLeftoverRegistryPage(session, {
            fetchPage: api.leftoversPage,
            onToast: showToast,
          });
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
      already_missing: 'Zaten yok',
      after_restart: 'Yeniden başlatmada',
      still_present: 'Hâlâ mevcut',
      kept: 'Korundu',
      unverified: 'Doğrulanamadı',
    };
    const BATCH = 50;
    let offset = 0;

    const pump = () => {
      if (isUnmounted || myToken !== renderListToken || !listWrap.isConnected) return;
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
    if (isUnmounted) return;
    const prevListScroll = document.getElementById('lo-list-wrap')?.scrollTop ?? 0;
    const allItems = session.report?.items || [];
    const consumedNoReport = Boolean(session.previewConsumed && !session.verificationReport);
    const controlsDisabled = Boolean(session.loading || session.cleaning || session.verificationReport || consumedNoReport);
    const selectionDisabled = Boolean(controlsDisabled || session.scanExpired);

    const levelBtn = (id, label) => {
      const active = session.level === id;
      const cls = active
        ? 'px-md py-xs rounded-full font-label text-label-sm bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary transition-colors duration-state-change'
        : 'px-md py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors duration-state-change';
      return `<button type="button" data-lo-level="${id}" ${session.cleaning ? 'disabled' : ''} class="${cls} ${session.cleaning ? 'opacity-50' : ''}">${label}</button>`;
    };

    const filterBtn = (id, label, count) => {
      const active = session.catFilter === id;
      const cls = active
        ? 'px-md py-xs rounded-full font-label text-label-sm bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary transition-colors duration-state-change'
        : 'px-md py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors duration-state-change';
      return `<button type="button" data-lo-filter="${id}" ${controlsDisabled ? 'disabled' : ''} class="${cls} ${controlsDisabled ? 'opacity-50' : ''}">${label}${count !== null ? ` (${count})` : ''}</button>`;
    };

    const confBtn = (id, label) => {
      const active = session.confFilter === id;
      const cls = active
        ? 'px-sm py-xs rounded-full font-label text-label-sm bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary transition-colors duration-state-change'
        : 'px-sm py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors duration-state-change';
      return `<button type="button" data-lo-conf="${id}" ${controlsDisabled ? 'disabled' : ''} class="${cls} ${controlsDisabled ? 'opacity-50' : ''}">${label}</button>`;
    };

    let filesCount = 0;
    let loadedRegCount = 0;
    for (const item of allItems) {
      if (matchesFilter(item, 'files')) filesCount++;
      else if (matchesFilter(item, 'registry')) loadedRegCount++;
    }
    const totalRegCount = Number(session.report?.registryTotal) || loadedRegCount;
    const regCountLabel = totalRegCount > loadedRegCount ? `${loadedRegCount}/${totalRegCount}` : String(loadedRegCount);
    const sysCount = allItems.length - filesCount - loadedRegCount;

    let verificationSummaryHtml = '';
    if (session.verificationReport) {
      const vr = session.verificationReport;
      const unresolvedPills = [];
      const donePills = [];

      if (vr.verificationMismatch) unresolvedPills.push('Sonuç doğrulanamadı');
      if (vr.counts.still_present > 0) unresolvedPills.push(`Yerinde kalan: ${vr.counts.still_present}`);
      if (vr.counts.kept > 0) unresolvedPills.push(`Korunan: ${vr.counts.kept}`);
      if (vr.counts.after_restart > 0) unresolvedPills.push(`Yeniden başlatmada: ${vr.counts.after_restart}`);
      const accountedFailed = vr.counts.still_present + vr.counts.kept + vr.counts.after_restart;
      const extraFailed = Math.max(0, vr.failedCount - accountedFailed);
      if (extraFailed > 0) unresolvedPills.push(`Başarısız: ${extraFailed}`);
      const extraReboot = Math.max(0, vr.scheduledForRebootCount - vr.counts.after_restart);
      if (extraReboot > 0) unresolvedPills.push(`Yeniden başlatmaya ertelendi: ${extraReboot}`);
      if (vr.missingIdCount > 0) unresolvedPills.push(`Kimliği eksik: ${vr.missingIdCount}`);
      if (vr.missingVerificationCount > 0) unresolvedPills.push(`Doğrulanmayan seçim: ${vr.missingVerificationCount}`);
      if (vr.duplicateVerificationCount > 0) unresolvedPills.push(`Yinelenen kayıt: ${vr.duplicateVerificationCount}`);
      if (vr.unmatchedVerificationCount > 0) unresolvedPills.push(`Eşleşmeyen kayıt: ${vr.unmatchedVerificationCount}`);
      if (vr.unknownStatusCount > 0) unresolvedPills.push(`Bilinmeyen durum: ${vr.unknownStatusCount}`);
      if (vr.cancelled) unresolvedPills.push('İşlem durduruldu');

      if (vr.hasVerification) {
        if (vr.counts.removed > 0) donePills.push(`Kaldırıldı: ${vr.counts.removed}`);
        if (vr.counts.already_missing > 0) donePills.push(`Zaten yok: ${vr.counts.already_missing}`);
      } else {
        donePills.push(`Bildirilen silinen: ${vr.deletedCount}`);
        unresolvedPills.push('Doğrulama sonucu yok');
      }

      const backupAbortedHtml = vr.registryBackupAborted
        ? '<div class="px-md py-xs font-body text-body-sm text-warning">Kayıt defteri yedeği alınamadığı için kayıt defteri silmeleri yapılmadı.</div>'
        : '';

      const backupDetailsHtml = vr.registryBackupFile
        ? `<details class="px-md py-xs font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
            <summary class="cursor-pointer select-none">Yedek ayrıntıları</summary>
            <div class="mt-xs flex items-center gap-sm flex-wrap">
              <span class="font-mono text-mono-sm break-all">${escapeHtml(vr.registryBackupFile)}</span>
              <button type="button" id="lo-copy-backup" class="px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm">Kopyala</button>
            </div>
          </details>`
        : '';

      verificationSummaryHtml = `
        <div role="status" class="flex flex-col gap-xs">
          ${unresolvedPills.length > 0 ? `<div class="flex items-center gap-md flex-wrap px-md py-sm rounded-md bg-warning-container/40 text-on-warning-container font-mono text-mono-sm">${unresolvedPills.map((t) => `<span>${escapeHtml(t)}</span>`).join('')}</div>` : ''}
          ${donePills.length > 0 ? `<div class="flex items-center gap-md flex-wrap px-md py-sm rounded-md bg-light-surface-container/60 dark:bg-dark-surface-container-high/40 font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${donePills.map((t) => `<span>${escapeHtml(t)}</span>`).join('')}</div>` : ''}
          ${backupAbortedHtml}
          ${backupDetailsHtml}
        </div>
      `;
    } else if (consumedNoReport) {
      const title = session.cleanError?.title || (session.scanExpired ? 'Tarama süresi doldu' : 'Sonuç doğrulanamadı');
      const detail = session.cleanError?.detail || 'Bu önizleme tüketildi. Devam etmek için yeniden tarayın.';
      verificationSummaryHtml = `
        <div role="status" class="flex flex-col gap-xs px-md py-md rounded-md bg-warning-container/40 text-on-warning-container">
          <span class="font-title text-title-md">${escapeHtml(title)}</span>
          <span class="font-body text-body-sm">${escapeHtml(detail)}</span>
        </div>
      `;
    }

    const summary = getCurrentSummary(getVisibleIdSet());
    const showFileActionControl = !session.verificationReport
      && !consumedNoReport
      && !session.reviewMode
      && hasSelectableLeftoverFiles(allItems);
    const needsRescanOnly = Boolean(session.scanExpired || consumedNoReport);

    root.innerHTML = `
      <div id="lo-backdrop" class="fixed inset-0 z-50 flex items-center justify-center bg-black/55 backdrop-blur-md p-xl">
        <div id="lo-dialog" role="dialog" aria-modal="true" aria-label="${escapeHtml(session.program.name)} Kalıntı Taraması" class="sw-glass sw-enter w-full max-w-[820px] max-h-[calc(100vh-48px)] rounded-lg flex flex-col overflow-hidden">
          <!-- Header -->
          <div class="p-xl pb-md flex items-center justify-between gap-md flex-wrap shrink-0">
            <div class="flex items-center gap-md min-w-0">
              <span class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(session.program.name)}</span>
              ${session.report && !consumedNoReport ? `<span class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">${allItems.length} • ${formatBytes(session.report.totalBytes)}</span>` : ''}
            </div>
            <div class="flex items-center gap-sm">
              <div class="sw-pill-bar inline-flex items-center p-xs rounded-full gap-xs">
                ${levelBtn('safe', 'Güvenli')}
                ${levelBtn('moderate', 'Dengeli')}
                ${levelBtn('advanced', 'Derin')}
              </div>
              <button id="lo-close" type="button" aria-label="Kapat" ${session.cleaning ? 'disabled' : ''} class="p-xs text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">${icons.close('w-5 h-5')}</button>
            </div>
          </div>

          <!-- Filter & Bulk Controls -->
          <div class="px-xl pb-md flex flex-col gap-sm shrink-0">
            ${session.reviewMode && !session.verificationReport && !consumedNoReport ? `
              <div class="flex items-center justify-between gap-sm flex-wrap">
                <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">Seçimi incele (${summary.totalCount})</span>
                <button type="button" id="lo-review-back" class="px-md py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface dark:text-dark-on-surface hover:opacity-85">Listeye dön</button>
              </div>
            ` : `
              ${!consumedNoReport ? `
                <div class="flex items-center justify-between gap-sm flex-wrap">
                  <div class="flex items-center gap-xs flex-wrap">
                    ${filterBtn('all', 'Tümü', allItems.length)}
                    ${filterBtn('files', 'Dosyalar', filesCount)}
                    ${filterBtn('registry', 'Kayıt Defteri', regCountLabel)}
                    ${filterBtn('system', 'Sistem', sysCount)}
                  </div>
                  <div class="flex items-center gap-xs flex-wrap">
                    ${confBtn('all', 'Tüm Güven')}
                    ${confBtn('certain', 'Yüksek')}
                    ${confBtn('probable', 'Orta')}
                    ${confBtn('review', 'Düşük')}
                  </div>
                </div>
              ` : ''}

              ${!session.verificationReport && !consumedNoReport ? `
                <div class="flex items-center gap-xs flex-wrap">
                  <button type="button" id="lo-clear-all" ${selectionDisabled || allItems.length === 0 ? 'disabled' : ''} class="px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface dark:text-dark-on-surface hover:opacity-85 ${selectionDisabled || allItems.length === 0 ? 'opacity-50' : ''}">Görünen seçimi kaldır</button>
                  <button type="button" id="lo-select-safe" ${selectionDisabled || allItems.length === 0 ? 'disabled' : ''} class="px-sm py-xs rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary font-label text-label-sm hover:opacity-85 ${selectionDisabled || allItems.length === 0 ? 'opacity-50' : ''}">Görünen önerileri seç</button>
                  <button type="button" id="lo-rescan" ${session.loading || session.cleaning ? 'disabled' : ''} class="px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface hover:opacity-85 ${session.loading || session.cleaning ? 'opacity-50' : ''}">Yeniden tara</button>
                </div>
              ` : ''}
            `}

            ${session.cleanError && !consumedNoReport ? `<div role="status" class="px-md py-sm rounded-md bg-warning-container/40 text-on-warning-container font-body text-body-sm">${escapeHtml(session.cleanError.title)}${session.cleanError.detail ? ` • ${escapeHtml(session.cleanError.detail)}` : ''}</div>` : ''}

            ${session.scanExpired && !session.verificationReport && !consumedNoReport ? `<div role="status" class="px-md py-sm rounded-md bg-warning-container/60 text-on-warning-container font-body text-body-sm">Tarama süresi doldu. Devam etmek için yeniden tarayın.</div>` : ''}

            ${(() => {
              if (consumedNoReport) return '';
              const covWarnings = Array.isArray(session.report?.coverage)
                ? session.report.coverage.filter((c) => c && c.coverage && c.coverage !== 'complete').map((c) => c.provider + ': ' + c.coverage)
                : [];
              const parts = [...(session.report?.issues || []), ...covWarnings];
              return parts.length ? `<div role="status" class="text-warning text-label-sm">Kısmi tarama • ${escapeHtml(parts.join(' • '))}</div>` : '';
            })()}
            ${session.cleaning ? `<div class="flex items-center justify-between gap-md flex-wrap"><div class="flex items-center gap-sm"><span role="status" id="lo-progress" class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${escapeHtml(session.lastPhaseText || 'Temizleniyor…')}</span><span id="lo-elapsed" aria-live="off" class="hidden font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant"></span></div><button type="button" id="lo-stop" ${session.stopRequesting ? 'disabled' : ''} class="px-md py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm ${session.stopRequesting ? 'opacity-60' : ''}">${session.stopRequesting ? 'Durdurma istendi' : 'Durdur'}</button></div>` : ''}
          </div>

          <!-- Scrollable List -->
          <div id="lo-list-wrap" class="px-xl flex-1 min-h-[140px] max-h-[380px] overflow-y-auto flex flex-col gap-xs pb-md">
            ${verificationSummaryHtml}
          </div>

          <!-- Fixed Footer Selection Summary & Action Bar -->
          <div id="lo-footer" class="lo-sticky-footer px-xl py-md flex items-center justify-between gap-md border-t border-light-outline-variant/50 dark:border-dark-outline-variant/60 flex-wrap shrink-0">
            <div class="flex flex-col gap-xs min-w-0">
              ${session.verificationReport ? `
                <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${session.verificationReport.hasUnresolved ? 'Çözümlenmemiş veya doğrulanmamış öğeler var' : 'Tamamlandı'}</span>
              ` : (consumedNoReport ? `
                <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Devam etmek için yeniden tarayın</span>
              ` : `
                <span id="lo-selection-summary" class="font-label text-label-sm text-light-on-surface dark:text-dark-on-surface">${escapeHtml(buildSummaryText(summary))}</span>
                <div class="flex items-center gap-sm flex-wrap">
                  ${showFileActionControl ? `
                    <div class="inline-flex items-center gap-xs flex-wrap" role="group" aria-label="Kalıntı dosyaları">
                      <button type="button" data-lo-file-action="keep" ${selectionDisabled ? 'disabled' : ''} class="px-sm py-xs rounded-full font-label text-label-sm ${session.fileAction === 'keep' ? 'bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary' : 'bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant'} ${selectionDisabled ? 'opacity-50' : ''}">Dosyaları koru</button>
                      ${session.fileCapabilities.supportsPermanent ? `<button type="button" data-lo-file-action="permanent" ${selectionDisabled ? 'disabled' : ''} class="px-sm py-xs rounded-full font-label text-label-sm ${session.fileAction === 'permanent' ? 'bg-destructive/15 text-destructive' : 'bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant'} ${selectionDisabled ? 'opacity-50' : ''}">Kalıcı silmeyi incele</button>` : ''}
                      <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Geri Dönüşüm Kutusu’na taşıma desteklenmiyor</span>
                    </div>
                  ` : ''}
                  <button type="button" id="lo-hidden-selection-btn" class="${!session.reviewMode && summary.hiddenCount > 0 ? '' : 'hidden'} font-label text-label-sm text-light-primary dark:text-dark-primary underline">${summary.hiddenCount} seçim filtre dışında</button>
                </div>
              `)}
            </div>

            <div class="flex items-center gap-sm shrink-0">
              ${session.verificationReport ? `
                ${session.verificationReport.hasUnresolved ? `<button id="lo-rescan-after" type="button" class="px-lg py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-lg text-light-on-surface dark:text-dark-on-surface hover:opacity-90">Yeniden tara</button>` : ''}
                <button id="lo-done-btn" type="button" class="inline-flex items-center gap-sm px-xl py-sm rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg hover:opacity-90 transition-opacity duration-state-change">
                  <span>Kapat</span>
                </button>
              ` : (needsRescanOnly ? `
                <button id="lo-rescan-footer" type="button" ${session.loading || session.cleaning ? 'disabled' : ''} class="inline-flex items-center gap-sm px-xl py-sm rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg hover:opacity-90 transition-opacity duration-state-change ${session.loading || session.cleaning ? 'opacity-50' : ''}">
                  <span>Yeniden tara</span>
                </button>
                <button id="lo-done-btn" type="button" class="px-lg py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-lg text-light-on-surface dark:text-dark-on-surface hover:opacity-90">Kapat</button>
              ` : (session.reviewMode ? `
                <button id="lo-review-cancel-footer" type="button" class="px-lg py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-lg text-light-on-surface dark:text-dark-on-surface hover:opacity-90">Vazgeç</button>
                <button id="lo-confirm-clean-btn" type="button" ${summary.totalCount === 0 || session.loading || session.cleaning ? 'disabled' : ''} class="inline-flex items-center gap-sm px-xl py-sm rounded-full bg-destructive text-on-destructive font-label text-label-lg hover:opacity-90 transition-opacity duration-state-change ${summary.totalCount === 0 || session.loading || session.cleaning ? 'opacity-50' : ''}">
                  <span id="lo-confirm-clean-label">${escapeHtml(summary.confirmLabel)}</span>
                </button>
              ` : `
                <button id="lo-clean-btn" type="button" data-action="${summary.requiresReview ? 'review' : 'direct'}" ${summary.totalCount === 0 || session.loading || session.cleaning ? 'disabled' : ''} class="inline-flex items-center gap-sm px-xl py-sm rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg hover:opacity-90 transition-opacity duration-state-change ${summary.totalCount === 0 || session.loading || session.cleaning ? 'opacity-50' : ''}">
                  ${icons.sparkle('w-4 h-4')}
                  <span id="lo-clean-label">${session.cleaning ? 'Temizleniyor...' : escapeHtml(summary.primaryLabel)}</span>
                </button>
              `))}
            </div>
          </div>
        </div>
      </div>
    `;

    const dialog = document.getElementById('lo-dialog');
    if (!registeredInStack) {
      if (typeof shell.registerModal === 'function') {
        try {
          shell.registerModal({
            id: 'leftovers-modal',
            containerEl: dialog,
            getContainerEl: () => document.getElementById('lo-dialog'),
            canClose: () => !session.cleaning && !session.reviewMode,
            onClose: () => {
              if (session.cleaning) return;
              if (session.reviewMode) {
                exitReviewMode();
                return;
              }
              close(true);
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
      if (!session.cleaning) close(true);
    });
    document.getElementById('lo-backdrop')?.addEventListener('click', (e) => {
      if (e.target.id === 'lo-backdrop' && !session.cleaning && !session.reviewMode) close(true);
    });

    root.querySelectorAll('[data-lo-level]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (session.cleaning) return;
        const next = btn.getAttribute('data-lo-level');
        if (!next || next === session.level) return;
        session.level = next;
        session.reviewMode = false;
        void runLeftoverScan(session);
      });
    });

    root.querySelectorAll('[data-lo-filter]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (controlsDisabled) return;
        session.catFilter = btn.getAttribute('data-lo-filter') || 'all';
        renderListOnly();
      });
    });

    root.querySelectorAll('[data-lo-conf]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (controlsDisabled) return;
        session.confFilter = btn.getAttribute('data-lo-conf') || 'all';
        renderListOnly();
      });
    });

    document.getElementById('lo-clear-all')?.addEventListener('click', () => {
      if (selectionDisabled) return;
      const filtered = (session.report?.items || []).filter((it) => matchesFilter(it, session.catFilter, session.confFilter));
      for (const it of filtered) session.selectedIds.delete(it.id);
      root.querySelectorAll('#lo-list-wrap [data-lo-cb]').forEach(syncCheckbox);
      syncFooterSelection();
    });

    root.querySelectorAll('[data-lo-file-action]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (selectionDisabled) return;
        const next = btn.getAttribute('data-lo-file-action');
        if (next !== 'keep' && next !== 'permanent') return;
        if (next === 'permanent' && !session.fileCapabilities.supportsPermanent) return;
        if (next === session.fileAction) return;
        session.fileAction = next;
        session.reviewMode = false;
        session.reviewSnapshot = null;
        if (next === 'keep') {
          session.selectedIds = stripFileLeftoverIds(session.report?.items || [], session.selectedIds);
        }
        render();
      });
    });

    document.getElementById('lo-select-safe')?.addEventListener('click', () => {
      if (selectionDisabled) return;
      const filtered = (session.report?.items || []).filter((it) => matchesFilter(it, session.catFilter, session.confFilter));
      for (const it of filtered) {
        if (getItemEligible(it) && canBulkSelect(it)) session.selectedIds.add(it.id);
      }
      root.querySelectorAll('#lo-list-wrap [data-lo-cb]').forEach(syncCheckbox);
      syncFooterSelection();
    });

    const handleRescan = () => {
      if (!session.loading && !session.cleaning) {
        session.reviewMode = false;
        void runLeftoverScan(session);
      }
    };
    document.getElementById('lo-rescan')?.addEventListener('click', handleRescan);
    document.getElementById('lo-rescan-footer')?.addEventListener('click', handleRescan);
    document.getElementById('lo-rescan-after')?.addEventListener('click', handleRescan);

    document.getElementById('lo-hidden-selection-btn')?.addEventListener('click', () => {
      enterReviewMode('lo-hidden-selection-btn');
    });
    document.getElementById('lo-review-back')?.addEventListener('click', () => exitReviewMode());
    document.getElementById('lo-review-cancel-footer')?.addEventListener('click', () => exitReviewMode());

    document.getElementById('lo-copy-backup')?.addEventListener('click', () => {
      if (session.verificationReport?.registryBackupFile && navigator.clipboard?.writeText) {
        void navigator.clipboard.writeText(session.verificationReport.registryBackupFile).then(() => {
          showToast('Yedek yolu kopyalandı.', 'success');
        }).catch(() => {});
      }
    });

    const listWrap = document.getElementById('lo-list-wrap');
    if (listWrap) {
      if (session.verificationReport) {
        renderVerificationRowsProgressive(listWrap, session.verificationReport.items);
      } else if (!consumedNoReport) {
        renderListOnly();
      }
      if (prevListScroll > 0) listWrap.scrollTop = prevListScroll;
      listWrap.addEventListener('change', (e) => {
        const cb = e.target?.closest?.('[data-lo-cb]');
        if (!cb) return;
        if (cb.disabled || session.loading || session.cleaning || session.previewConsumed || session.scanExpired) {
          syncCheckbox(cb);
          return;
        }
        const id = cb.getAttribute('data-lo-cb');
        if (!id) return;
        const members = groupMembers.get(id) || [id];
        session.selectedIds = applyLeftoverCheckboxToggle({
          selectedIds: session.selectedIds,
          memberIds: members,
          checked: cb.checked,
          itemById: session.itemById,
          fileAction: session.fileAction,
          fileCapabilities: session.fileCapabilities,
          locked: session.cleaning || session.loading,
        });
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

    document.getElementById('lo-stop')?.addEventListener('click', async () => {
      if (!session.activeJob || session.stopRequesting) return;
      session.stopRequesting = true;
      const stopBtn = document.getElementById('lo-stop');
      if (stopBtn) {
        stopBtn.disabled = true;
        stopBtn.textContent = 'Durdurma istendi';
      }
      try {
        await api.leftoverJob(session.activeJob, true);
      } catch (_) {
        session.stopRequesting = false;
        if (stopBtn && stopBtn.isConnected) {
          stopBtn.disabled = false;
          stopBtn.textContent = 'Durdur';
        }
      }
    });

    document.getElementById('lo-clean-btn')?.addEventListener('click', () => {
      enterReviewMode('lo-clean-btn');
    });

    document.getElementById('lo-confirm-clean-btn')?.addEventListener('click', () => {
      if (session.cleaning) return;
      const currentParams = {
        scanId: session.report?.scanId,
        allItems: session.report?.items || [],
        selectedIds: session.selectedIds,
        fileAction: session.fileAction,
        fileCapabilities: session.fileCapabilities,
      };
      if (!matchesLeftoverReviewSnapshot(session.reviewSnapshot, currentParams)) {
        session.reviewSnapshot = createLeftoverReviewSnapshot(currentParams);
        render();
        return;
      }
      void executeLeftoverClean(session, session.reviewSnapshot);
    });
  };

  session.ui = {
    render,
    renderListOnly,
    updateProgress: (text) => {
      const el = root.querySelector('#lo-progress');
      if (el) el.textContent = text;
    },
    updateElapsed: (elapsedMs, isStale) => {
      const el = root.querySelector('#lo-elapsed');
      if (el && elapsedMs >= 5000) {
        el.textContent = formatElapsed(elapsedMs);
        el.classList.remove('hidden');
      }
      const progEl = root.querySelector('#lo-progress');
      if (progEl && isStale) {
        progEl.textContent = `${session.lastPhaseText} • Durum güncellenemedi`;
      }
    },
  };

  if (session.cleaning || session.loading) {
    watchProgress(session, session.activeJob, true);
    render();
  } else if (session.phase === 'idle') {
    void runLeftoverScan(session);
  } else {
    render();
  }
}
