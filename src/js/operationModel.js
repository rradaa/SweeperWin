// Pure operation, selection, race-guard, and result classification helpers.
// Zero DOM dependencies so every contract can be tested directly in Node.

export const DEFAULT_DASHBOARD_CATEGORIES = Object.freeze([
  'windows_temp',
  'user_temp',
  'browser_cache',
  'windows_update',
]);

export const SUPPORTED_DASHBOARD_CATEGORIES = Object.freeze([
  'windows_temp',
  'user_temp',
  'browser_cache',
  'windows_update',
  'crash_dumps',
  'prefetch_logs',
]);

const SUPPORTED_SET = new Set(SUPPORTED_DASHBOARD_CATEGORIES);

export const CATEGORY_LABELS = Object.freeze({
  windows_temp: 'Windows Temp',
  user_temp: 'Kullanıcı Temp',
  browser_cache: 'Tarayıcı Önbelleği',
  windows_update: 'Update Önbelleği',
  crash_dumps: 'Çökme Dökümleri',
  prefetch_logs: 'Prefetch ve Günlükler',
});

export function generateOperationId(prefix = 'op') {
  const safePrefix = String(prefix || 'op').replace(/[^a-zA-Z0-9_-]/g, '');
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return `${safePrefix}_${globalThis.crypto.randomUUID()}`;
  }
  if (typeof globalThis.crypto?.getRandomValues === 'function') {
    const arr = new Uint32Array(3);
    globalThis.crypto.getRandomValues(arr);
    return `${safePrefix}_${Array.from(arr, (n) => n.toString(16).padStart(8, '0')).join('')}`;
  }
  return `${safePrefix}_${Date.now().toString(16)}_${Math.random().toString(16).slice(2, 10)}`;
}

/**
 * Resolves initial dashboard categories from persisted preferences.
 * - Missing preference (undefined / null / non-array) -> defaults.
 * - Persisted empty array [] -> stays empty (user explicitly deselected all).
 * - Unknown / unsupported IDs are stripped.
 */
export function resolveInitialSelectedCategories(
  rawSelected,
  defaults = DEFAULT_DASHBOARD_CATEGORIES,
  supported = SUPPORTED_DASHBOARD_CATEGORIES,
) {
  const allowed = supported instanceof Set ? supported : new Set(supported);
  if (!Array.isArray(rawSelected)) {
    return new Set(defaults.filter((id) => allowed.has(id)));
  }
  const next = new Set();
  for (const id of rawSelected) {
    if (typeof id === 'string' && allowed.has(id)) {
      next.add(id);
    }
  }
  return next;
}

export function sanitizeDashboardCategories(ids, supported = SUPPORTED_SET) {
  const allowed = supported instanceof Set ? supported : new Set(supported);
  const out = [];
  const seen = new Set();
  for (const id of ids || []) {
    if (typeof id === 'string' && allowed.has(id) && !seen.has(id)) {
      seen.add(id);
      out.push(id);
    }
  }
  return out;
}

/**
 * Computes checked state for a single or combined category tile.
 * Spec: partial tile first press clears selection, second press selects all.
 */
export function getTileSelectionState(tileIds, selectedSet) {
  const ids = Array.isArray(tileIds) ? tileIds : [];
  const selectedSubIds = ids.filter((id) => selectedSet.has(id));
  if (selectedSubIds.length === 0) {
    return { status: 'none', ariaChecked: 'false', selectedSubIds: [], nextSelected: true };
  }
  if (selectedSubIds.length === ids.length) {
    return { status: 'all', ariaChecked: 'true', selectedSubIds, nextSelected: false };
  }
  return { status: 'mixed', ariaChecked: 'mixed', selectedSubIds, nextSelected: false };
}

function normalizeIdentityPath(raw) {
  return String(raw ?? '')
    .trim()
    .replace(/\//g, '\\')
    .replace(/\\+$/, '')
    .toLowerCase();
}

/**
 * Builds an unambiguous leftover session target identity from program fields
 * and optional pending scan ID. Name-only targets without any distinguishing
 * identifier are marked `unambiguous: false` and must never reuse prior sessions.
 */
export function buildLeftoverTargetIdentity(program, options = {}) {
  const id = String(program?.id || '').trim().toLowerCase();
  const name = String(program?.name || '').trim().toLowerCase();
  const kind = String(program?.kind || 'desktop').trim().toLowerCase();
  const installLocation = normalizeIdentityPath(program?.installLocation);
  const browser = String(program?.browser || '').trim().toLowerCase();
  const profile = String(program?.profile || '').trim().toLowerCase();
  const pendingScanId = String(options?.pendingScanId ?? '').trim();

  const hasDistinguishingInstallPath = Boolean(installLocation && !/^[a-z]:$/.test(installLocation));
  const unambiguous = Boolean(id || hasDistinguishingInstallPath || pendingScanId);
  const key = unambiguous
    ? JSON.stringify(['leftover', id, name, kind, installLocation, browser, profile, pendingScanId])
    : null;

  return Object.freeze({
    id,
    name,
    kind,
    installLocation,
    browser,
    profile,
    pendingScanId,
    unambiguous,
    key,
  });
}

export function doesLeftoverSessionMatchTarget(session, program, options = {}) {
  if (!session?.targetIdentity?.unambiguous) return false;
  const incoming = buildLeftoverTargetIdentity(program, options);
  return incoming.unambiguous && session.targetIdentity.key === incoming.key;
}

/**
 * Guards async leftover pagination responses against stale scans or cursor mismatches.
 */
export function shouldApplyLeftoverPage(
  currentGen,
  requestGen,
  currentScanId,
  requestScanId,
  expectedCursor,
  requestedCursor,
) {
  if (currentGen !== requestGen) return false;
  if (!currentScanId || currentScanId !== requestScanId) return false;
  return expectedCursor === requestedCursor;
}

/**
 * Stricter pagination response guard combining scan/cursor identity with a
 * single-use page request token and active operation state.
 */
export function shouldApplyLeftoverPageResponse({
  currentGen,
  requestGen,
  currentScanId,
  requestScanId,
  expectedCursor,
  requestedCursor,
  activePageToken,
  requestPageToken,
  isCleaning = false,
  isLoading = false,
  previewConsumed = false,
}) {
  if (isCleaning || isLoading || previewConsumed) return false;
  if (activePageToken == null || activePageToken !== requestPageToken) return false;
  return shouldApplyLeftoverPage(
    currentGen,
    requestGen,
    currentScanId,
    requestScanId,
    expectedCursor,
    requestedCursor,
  );
}

/**
 * Builds an O(1) lookup map from item.id to item for the current scan.
 */
export function indexLeftoverItemsById(items) {
  const map = new Map();
  for (const it of items || []) {
    if (it && typeof it.id === 'string' && it.id) {
      map.set(it.id, it);
    }
  }
  return map;
}

/**
 * Toggles checkbox selection for one or more member IDs using an O(1) item map.
 * Rejects any mutation while a write or scan is active (`locked === true`).
 */
export function applyLeftoverCheckboxToggle({
  selectedIds,
  memberIds,
  checked,
  itemById,
  fileAction = 'keep',
  fileCapabilities = null,
  locked = false,
}) {
  if (locked) return selectedIds;
  const target = selectedIds instanceof Set ? selectedIds : new Set(selectedIds || []);
  const map = itemById instanceof Map ? itemById : indexLeftoverItemsById(itemById);
  for (const member of memberIds || []) {
    const item = map.get(member);
    if (!item || !isLeftoverItemEligible(item, fileAction, fileCapabilities)) {
      target.delete(member);
      continue;
    }
    if (checked) target.add(member);
    else target.delete(member);
  }
  return target;
}

/**
 * Appends incoming leftover items while deduplicating by item.id.
 */
export function dedupeLeftoverItems(existingItems, incomingItems) {
  const seen = new Set();
  const out = [];
  for (const it of existingItems || []) {
    if (it && it.id && !seen.has(it.id)) {
      seen.add(it.id);
      out.push(it);
    }
  }
  for (const it of incomingItems || []) {
    if (it && it.id && !seen.has(it.id)) {
      seen.add(it.id);
      out.push(it);
    }
  }
  return out;
}

export function isFileLeftoverCategory(category) {
  return category === 'filesystem' || category === 'shortcut';
}

const KNOWN_DELETE_MODES = new Set(['recycle_bin', 'permanent']);

/**
 * Normalizes server-reported file deletion capabilities.
 * Missing or malformed capability payloads fail closed (empty supportedModes).
 */
export function normalizeLeftoverFileCapabilities(raw) {
  if (!raw || typeof raw !== 'object' || !Array.isArray(raw.supportedModes)) {
    return {
      supportedModes: [],
      supportsPermanent: false,
      supportsRecycleBin: false,
      recycleBinUnavailableReason: null,
      valid: false,
    };
  }
  const seen = new Set();
  const supportedModes = [];
  for (const mode of raw.supportedModes) {
    if (typeof mode === 'string' && KNOWN_DELETE_MODES.has(mode) && !seen.has(mode)) {
      seen.add(mode);
      supportedModes.push(mode);
    }
  }
  return {
    supportedModes,
    supportsPermanent: seen.has('permanent'),
    supportsRecycleBin: seen.has('recycle_bin'),
    recycleBinUnavailableReason: typeof raw.recycleBinUnavailableReason === 'string'
      ? raw.recycleBinUnavailableReason
      : null,
    valid: true,
  };
}

/**
 * Resolves the initial per-scan fileAction ('keep' | 'permanent').
 * Uses 'permanent' only when the saved preference explicitly requests it AND
 * the server declares support for permanent deletion.
 */
export function resolveInitialLeftoverFileAction(savedDeleteMode, rawCapabilities) {
  const caps = normalizeLeftoverFileCapabilities(rawCapabilities);
  if (savedDeleteMode === 'permanent' && caps.supportsPermanent) {
    return 'permanent';
  }
  return 'keep';
}

/**
 * Shared eligibility predicate for row display, dump groups, filtering,
 * selection summary, review, and clean submission.
 */
export function isLeftoverItemEligible(item, fileAction = 'keep', rawCapabilities = null) {
  if (!item || !item.id || item.selectable !== true) return false;
  if (isFileLeftoverCategory(item.category)) {
    const caps = normalizeLeftoverFileCapabilities(rawCapabilities);
    return fileAction === 'permanent' && caps.supportsPermanent;
  }
  return true;
}

export function hasSelectableLeftoverFiles(items) {
  return Array.isArray(items) && items.some((it) => it && it.selectable === true && isFileLeftoverCategory(it.category));
}

export function stripFileLeftoverIds(allItems, selectedIds) {
  const fileIds = new Set();
  for (const it of allItems || []) {
    if (it && it.id && isFileLeftoverCategory(it.category)) {
      fileIds.add(it.id);
    }
  }
  const next = new Set();
  for (const id of selectedIds || []) {
    if (!fileIds.has(id)) next.add(id);
  }
  return next;
}

/**
 * Allocates a single read-only Set wrapper once per operation snapshot so row
 * rendering and summary checks share the exact same O(1) lookup set without
 * copying or exposing `.add`/`.delete`.
 */
export function createReadOnlyIdSet(ids) {
  const inner = new Set(ids || []);
  return Object.freeze({
    has: (id) => inner.has(id),
    get size() {
      return inner.size;
    },
    [Symbol.iterator]: () => inner[Symbol.iterator](),
  });
}

/**
 * Returns the prebuilt read-only snapshot ID set while cleaning, or the live
 * mutable selection set otherwise. Zero per-row allocation.
 */
export function resolveActiveSelectedIdSet(session) {
  if (session?.cleaning && session.activeCleanSelectedIds) {
    return session.activeCleanSelectedIds;
  }
  return session?.selectedIds || new Set();
}

/**
 * Loads the next leftover registry page directly against the session object so
 * closing and reopening the modal while a request is in flight always refreshes
 * the currently mounted `session.ui` instead of a stale DOM closure.
 */
export async function loadLeftoverRegistryPage(session, { fetchPage, onToast } = {}) {
  if (
    !session
    || session.loadingMoreRegistry
    || session.cleaning
    || session.loading
    || session.previewConsumed
    || !session.registryCursor
    || !session.report?.scanId
    || typeof fetchPage !== 'function'
  ) {
    return false;
  }

  const reqGen = session.scanSeq;
  const reqScanId = session.report.scanId;
  const reqCursor = session.registryCursor;
  const reqPageToken = ++session.pageReqToken;
  session.activePageToken = reqPageToken;
  session.loadingMoreRegistry = true;
  session.ui?.renderListOnly?.();

  let outcome = 'ignored';
  try {
    const page = await fetchPage(reqScanId, reqCursor);
    if (!shouldApplyLeftoverPageResponse({
      currentGen: session.scanSeq,
      requestGen: reqGen,
      currentScanId: session.report?.scanId,
      requestScanId: reqScanId,
      expectedCursor: session.registryCursor,
      requestedCursor: reqCursor,
      activePageToken: session.activePageToken,
      requestPageToken: reqPageToken,
      isCleaning: session.cleaning,
      isLoading: session.loading,
      previewConsumed: session.previewConsumed,
    })) {
      return false;
    }
    const nextItems = Array.isArray(page?.items) ? page.items : [];
    session.report.items = dedupeLeftoverItems(session.report.items || [], nextItems);
    session.itemById = indexLeftoverItemsById(session.report.items);
    if (Number(page?.registryTotal) > 0) session.report.registryTotal = Number(page.registryTotal);
    session.registryCursor = page?.registryNextCursor || null;
    outcome = 'ok';
  } catch (err) {
    if (!shouldApplyLeftoverPageResponse({
      currentGen: session.scanSeq,
      requestGen: reqGen,
      currentScanId: session.report?.scanId,
      requestScanId: reqScanId,
      expectedCursor: session.registryCursor,
      requestedCursor: reqCursor,
      activePageToken: session.activePageToken,
      requestPageToken: reqPageToken,
      isCleaning: session.cleaning,
      isLoading: session.loading,
      previewConsumed: session.previewConsumed,
    })) {
      return false;
    }
    const status = Number(err?.status) || 0;
    const code = typeof err?.code === 'string' ? err.code : '';
    if (status === 409 && (code === 'scan_expired' || code === 'scan_not_found')) {
      session.registryCursor = null;
      session.reviewMode = false;
      session.reviewSnapshot = null;
      session.scanExpired = code === 'scan_expired';
      session.previewConsumed = true;
      session.phase = code === 'scan_expired' ? 'expired' : 'uncertain';
      session.cleanError = {
        kind: 'error',
        title: code === 'scan_expired' ? 'Tarama süresi doldu' : 'Tarama kaydı bulunamadı',
        detail: err?.message || 'Devam etmek için yeniden tarayın.',
      };
      outcome = 'expired';
    } else {
      outcome = 'error';
      onToast?.(err?.message || 'Sayfa yüklenemedi.', 'error');
    }
  } finally {
    if (session.activePageToken === reqPageToken) {
      session.activePageToken = null;
      session.loadingMoreRegistry = false;
      if (outcome === 'expired') {
        session.ui?.render?.();
      } else if (
        (outcome === 'ok' || outcome === 'error')
        && !session.cleaning
        && !session.previewConsumed
        && !session.verificationReport
      ) {
        session.ui?.renderListOnly?.();
      }
    }
  }

  return outcome === 'ok';
}

/**
 * Summarizes the exact eligible subset that would be sent to cleanup.
 */
export function summarizeLeftoverSelection(
  allItems,
  selectedIds,
  fileAction = 'keep',
  visibleIds = null,
  rawCapabilities = null,
) {
  const items = Array.isArray(allItems) ? allItems : [];
  const selectedSet = (selectedIds && typeof selectedIds.has === 'function')
    ? selectedIds
    : new Set(selectedIds || []);
  const visSet = visibleIds == null ? null : (visibleIds instanceof Set ? visibleIds : new Set(visibleIds));
  const action = fileAction === 'permanent' ? 'permanent' : 'keep';

  const selectedItems = [];
  const seenIds = new Set();
  let fileCount = 0;
  let fileBytes = 0;
  let registryCount = 0;
  let systemCount = 0;
  let reviewCount = 0;
  let riskCount = 0;
  let hiddenCount = 0;

  for (const it of items) {
    if (!it || !it.id || !selectedSet.has(it.id) || seenIds.has(it.id)) {
      continue;
    }
    if (!isLeftoverItemEligible(it, action, rawCapabilities)) {
      continue;
    }
    seenIds.add(it.id);
    selectedItems.push(it);

    if (isFileLeftoverCategory(it.category)) {
      fileCount += 1;
      fileBytes += Number(it.sizeBytes) || 0;
    } else if (it.category === 'registry') {
      registryCount += 1;
    } else {
      systemCount += 1;
    }

    if (it.confidence === 'review') reviewCount += 1;
    if (Array.isArray(it.riskFlags) && it.riskFlags.length > 0) riskCount += 1;
    if (visSet && !visSet.has(it.id)) hiddenCount += 1;
  }

  const totalCount = selectedItems.length;
  const hasNonFile = registryCount > 0 || systemCount > 0;
  // Compatibility: when no files are selected, send 'recycle_bin'; file selections are always 'permanent'.
  const effectiveDeleteMode = fileCount > 0 ? 'permanent' : 'recycle_bin';
  // Every file selection and non-file selection passes through final review.
  const requiresReview = totalCount > 0;

  const primaryLabel = totalCount > 0 ? 'Seçimi incele' : 'Seçim yapın';

  let confirmLabel = 'Temizle';
  if (totalCount > 0) {
    const parts = [];
    if (fileCount > 0) {
      parts.push(`${fileCount} dosyayı kalıcı sil`);
    }
    if (registryCount > 0) {
      parts.push(`${registryCount} kaydı sil`);
    }
    if (systemCount > 0) {
      parts.push(`${systemCount} sistem öğesini kaldır`);
    }
    confirmLabel = parts.join(' ve ');
  }

  return {
    selectedItems,
    selectedIds: selectedItems.map((it) => it.id),
    totalCount,
    fileCount,
    fileBytes,
    registryCount,
    systemCount,
    reviewCount,
    riskCount,
    hiddenCount,
    hasFiles: fileCount > 0,
    hasNonFile,
    hasPermanent: fileCount > 0,
    effectiveDeleteMode,
    requiresReview,
    primaryLabel,
    confirmLabel,
  };
}

export function createLeftoverReviewSnapshot({ scanId, allItems, selectedIds, fileAction, fileCapabilities }) {
  const summary = summarizeLeftoverSelection(allItems, selectedIds, fileAction, null, fileCapabilities);
  if (!scanId || summary.totalCount === 0) return null;
  return Object.freeze({
    scanId: String(scanId),
    itemIds: Object.freeze([...summary.selectedIds]),
    items: Object.freeze([...summary.selectedItems]),
    deleteMode: summary.effectiveDeleteMode,
    fileAction: fileAction === 'permanent' ? 'permanent' : 'keep',
  });
}

export function matchesLeftoverReviewSnapshot(snapshot, { scanId, allItems, selectedIds, fileAction, fileCapabilities }) {
  if (!snapshot) return false;
  const summary = summarizeLeftoverSelection(allItems, selectedIds, fileAction, null, fileCapabilities);
  if (String(scanId || '') !== snapshot.scanId) return false;
  if (summary.effectiveDeleteMode !== snapshot.deleteMode) return false;
  if (summary.selectedIds.length !== snapshot.itemIds.length) return false;
  for (let i = 0; i < snapshot.itemIds.length; i++) {
    if (summary.selectedIds[i] !== snapshot.itemIds[i]) return false;
  }
  return true;
}

const VALID_VERIFICATION_STATUSES = new Set([
  'removed',
  'already_missing',
  'after_restart',
  'still_present',
  'kept',
]);

const VALID_REGISTRY_COMPLETE_STATES = new Set([
  'complete',
  'excluded',
]);

export function isLeftoverScanCoverageComplete(report) {
  if (!report || typeof report !== 'object') return false;
  const issues = Array.isArray(report.issues) ? report.issues.filter(Boolean) : [];
  if (issues.length > 0) return false;
  if (Array.isArray(report.coverage)) {
    for (const c of report.coverage) {
      if (!c || c.coverage !== 'complete') return false;
    }
  }
  if (Array.isArray(report.registryCoverage)) {
    for (const rc of report.registryCoverage) {
      if (!rc || !VALID_REGISTRY_COMPLETE_STATES.has(rc.state)) return false;
    }
  }
  return true;
}

export function shouldClearPendingScanOnClose(report) {
  if (!isLeftoverScanCoverageComplete(report)) return false;
  return Array.isArray(report.items)
    && report.items.length === 0
    && !report.registryNextCursor;
}

/**
 * Classifies leftover clean response & decides whether a pending reboot scan can be cleared.
 * Matches every sent item 1-to-1 against raw verification entries strictly by exact,
 * case-sensitive `itemId` before display grouping. Duplicate/conflicting IDs are counted
 * first and never contribute to status counts regardless of response ordering.
 */
export function classifyLeftoverVerification(res, optsOrIssues = [], legacyGrouped = null) {
  const isOpts = optsOrIssues !== null && typeof optsOrIssues === 'object' && !Array.isArray(optsOrIssues);
  const sentItems = isOpts ? (Array.isArray(optsOrIssues.sentItems) ? optsOrIssues.sentItems : null) : null;
  const issues = isOpts
    ? (Array.isArray(optsOrIssues.scanIssues) ? optsOrIssues.scanIssues.filter(Boolean) : [])
    : (Array.isArray(optsOrIssues) ? optsOrIssues.filter(Boolean) : []);
  const scanCoverage = isOpts ? optsOrIssues.scanCoverage : undefined;
  const registryCoverage = isOpts ? optsOrIssues.registryCoverage : undefined;
  const allScanItems = isOpts && Array.isArray(optsOrIssues.allScanItems) ? optsOrIssues.allScanItems : null;
  const registryNextCursor = isOpts ? (optsOrIssues.registryNextCursor || null) : null;
  const groupedItems = isOpts ? optsOrIssues.groupedItems : legacyGrouped;

  const rawVerification = Array.isArray(res?.verification) ? res.verification : [];
  const hasVerification = rawVerification.length > 0;

  let missingSelectionContext = false;
  let missingIdCount = 0;
  let missingVerificationCount = 0;
  let duplicateVerificationCount = 0;
  let unknownStatusCount = 0;
  let unmatchedVerificationCount = 0;

  const counts = {
    removed: 0,
    already_missing: 0,
    after_restart: 0,
    still_present: 0,
    kept: 0,
  };

  // Pass 1: group all raw entries by exact case-sensitive itemId before counting anything.
  const entriesById = new Map();
  const legacyItems = [];
  for (const v of rawVerification) {
    if (!VALID_VERIFICATION_STATUSES.has(v?.status)) {
      unknownStatusCount += 1;
    }
    const id = typeof v?.itemId === 'string' ? v.itemId : '';
    if (!id) {
      missingIdCount += 1;
      legacyItems.push(v);
      continue;
    }
    let list = entriesById.get(id);
    if (!list) {
      list = [];
      entriesById.set(id, list);
    }
    list.push(v);
  }

  const validResults = [];
  const unverifiedItems = [];

  if (sentItems === null || sentItems.length === 0) {
    missingSelectionContext = true;
    for (const [id, entries] of entriesById.entries()) {
      if (entries.length > 1) {
        duplicateVerificationCount += entries.length - 1;
        unverifiedItems.push({
          itemId: id,
          path: entries[0]?.path || id,
          status: 'unverified',
          detail: 'Sonuç doğrulanamadı',
        });
        continue;
      }
      const single = entries[0];
      if (VALID_VERIFICATION_STATUSES.has(single?.status)) {
        counts[single.status] += 1;
        validResults.push(single);
      } else {
        unverifiedItems.push({
          itemId: id,
          path: single?.path || id,
          status: 'unverified',
          detail: 'Sonuç doğrulanamadı',
        });
      }
    }
  } else {
    const expectedById = new Map();
    for (const it of sentItems) {
      const id = typeof it?.id === 'string' ? it.id : '';
      if (!id || expectedById.has(id)) {
        missingSelectionContext = true;
        continue;
      }
      expectedById.set(id, it);
    }

    for (const [id, entries] of entriesById.entries()) {
      if (!expectedById.has(id)) {
        unmatchedVerificationCount += entries.length;
      }
    }

    for (const [id, expectedItem] of expectedById.entries()) {
      const entries = entriesById.get(id) || [];
      if (entries.length === 0) {
        missingVerificationCount += 1;
        continue;
      }
      if (entries.length > 1) {
        duplicateVerificationCount += entries.length - 1;
        unverifiedItems.push({
          itemId: id,
          path: expectedItem?.path || entries[0]?.path || id,
          status: 'unverified',
          detail: 'Sonuç doğrulanamadı',
        });
        continue;
      }
      const single = entries[0];
      if (VALID_VERIFICATION_STATUSES.has(single?.status)) {
        counts[single.status] += 1;
        validResults.push(single);
      } else {
        unverifiedItems.push({
          itemId: id,
          path: expectedItem?.path || single?.path || id,
          status: 'unverified',
          detail: 'Sonuç doğrulanamadı',
        });
      }
    }
  }

  const items = hasVerification
    ? (Array.isArray(groupedItems) ? groupedItems : [...validResults, ...unverifiedItems, ...legacyItems])
    : [];

  const failedItems = Array.isArray(res?.failedItems) ? res.failedItems : [];
  const scheduledForReboot = Array.isArray(res?.scheduledForReboot) ? res.scheduledForReboot : [];
  const registryBackupAborted = Boolean(res?.registryBackupAborted);
  const cancelled = Boolean(res?.cancelled);
  const deletedCount = Number(res?.deletedCount) || 0;
  const bytesFreed = Number(res?.bytesFreed) || 0;

  const coverageComplete = isLeftoverScanCoverageComplete({
    issues,
    coverage: scanCoverage,
    registryCoverage,
  });

  let hasRemainingSelectable = false;
  if (allScanItems && sentItems && sentItems.length > 0) {
    const sentIdSet = new Set(sentItems.map((it) => it?.id).filter(Boolean));
    hasRemainingSelectable = allScanItems.some(
      (it) => it && it.selectable === true && it.id && !sentIdSet.has(it.id),
    );
  }

  const verificationMismatch =
    !hasVerification
    || missingSelectionContext
    || missingIdCount > 0
    || missingVerificationCount > 0
    || duplicateVerificationCount > 0
    || unknownStatusCount > 0
    || unmatchedVerificationCount > 0;

  const hasUnresolved =
    !hasVerification
    || verificationMismatch
    || !coverageComplete
    || failedItems.length > 0
    || scheduledForReboot.length > 0
    || registryBackupAborted
    || cancelled
    || counts.after_restart > 0
    || counts.still_present > 0
    || counts.kept > 0;

  const positiveCount = counts.removed + counts.already_missing;
  const allVerified =
    hasVerification
    && !hasUnresolved
    && !hasRemainingSelectable
    && !registryNextCursor
    && sentItems !== null
    && sentItems.length > 0
    && positiveCount === sentItems.length;

  return {
    hasVerification,
    validResults,
    unverifiedItems,
    legacyItems,
    items,
    counts,
    failedCount: failedItems.length,
    scheduledForRebootCount: scheduledForReboot.length,
    registryBackupAborted,
    registryBackupFile: res?.registryBackupFile || null,
    cancelled,
    deletedCount,
    bytesFreed,
    missingSelectionContext,
    missingIdCount,
    missingVerificationCount,
    duplicateVerificationCount,
    unknownStatusCount,
    unmatchedVerificationCount,
    coverageComplete,
    hasRemainingSelectable,
    verificationMismatch,
    hasUnresolved,
    shouldClearPendingScan: allVerified,
  };
}

/**
 * Normalizes bulk uninstall outcomes by program ID.
 * Any target missing from outcomes (e.g. cancelled mid-flight) is marked 'unknown' ("Sonuç alınamadı").
 */
export function classifyBulkUninstallOutcomes(targets, outcomes = []) {
  const results = new Map();
  const list = Array.isArray(targets) ? targets : [];
  const outs = Array.isArray(outcomes) ? outcomes : [];

  for (let i = 0; i < list.length; i++) {
    const target = list[i];
    if (!target?.id) continue;
    const o = outs[i];
    if (!o) {
      results.set(target.id, { target, status: 'unknown', outcome: null });
    } else if (o.errorKind === 'active_processes') {
      results.set(target.id, { target, status: 'active_processes', outcome: o });
    } else if (o.errorKind === 'cancelled') {
      results.set(target.id, { target, status: 'cancelled', outcome: o });
    } else if (o.success === true) {
      results.set(target.id, { target, status: 'success', outcome: o });
    } else if (o.success === false) {
      results.set(target.id, { target, status: 'failed', outcome: o });
    } else {
      results.set(target.id, { target, status: 'unknown', outcome: o });
    }
  }
  return results;
}

export function mergeBulkUninstallResults(baseMap, retryTargets, retryOutcomes) {
  const merged = new Map(baseMap);
  const retryMap = classifyBulkUninstallOutcomes(retryTargets, retryOutcomes);
  for (const [id, entry] of retryMap.entries()) {
    merged.set(id, entry);
  }
  return merged;
}

export function summarizeBulkResultsMap(resultsMap) {
  let succeeded = 0;
  let failed = 0;
  let cancelled = 0;
  let unknown = 0;
  let anyReboot = false;
  let firstSuccessTarget = null;
  const activeBlocked = [];

  for (const entry of resultsMap.values()) {
    if (entry.outcome?.requiresReboot) anyReboot = true;
    if (entry.status === 'success') {
      succeeded += 1;
      if (!entry.outcome?.requiresReboot && !firstSuccessTarget) {
        firstSuccessTarget = entry.target;
      }
    } else if (entry.status === 'failed') {
      failed += 1;
    } else if (entry.status === 'cancelled') {
      cancelled += 1;
    } else if (entry.status === 'active_processes') {
      activeBlocked.push(entry.target);
    } else {
      unknown += 1;
    }
  }

  return {
    succeeded,
    failed,
    cancelled,
    unknown,
    anyReboot,
    firstSuccessTarget,
    activeBlocked,
  };
}

export function formatElapsed(ms) {
  const secs = Math.max(0, Math.floor((Number(ms) || 0) / 1000));
  if (secs < 60) return `${secs} sn`;
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  return `${mins} dk ${rem} sn`;
}

/**
 * Pure FIFO queue for inline confirmation decisions so concurrent requests
 * never overwrite each other or leave row locks orphaned.
 */
export function createDecisionQueue() {
  const queue = [];
  return {
    enqueue(config) {
      return new Promise((resolve) => {
        queue.push({
          id: generateOperationId('dec'),
          ...config,
          resolve,
        });
      });
    },
    current() {
      return queue[0] || null;
    },
    size() {
      return queue.length;
    },
    resolveCurrent(id, accepted) {
      const head = queue[0];
      if (!head || head.id !== id) return false;
      queue.shift();
      head.resolve(Boolean(accepted));
      return true;
    },
  };
}

/**
 * Checks whether a program or extension target is still present in the latest inventory snapshot.
 */
export function isTargetInSnapshot(snapshot, target, tab) {
  if (!snapshot || !target) return false;
  const lists = Array.isArray(snapshot[tab])
    ? [snapshot[tab]]
    : [snapshot.desktop, snapshot.uwp, snapshot.watched, snapshot.extensions].filter(Array.isArray);

  const targetId = String(target.id || '').trim();
  const targetPath = String(target.path || '').trim().toLowerCase();
  const targetReg = String(target.registryPath || '').trim().toLowerCase();

  for (const list of lists) {
    for (const item of list) {
      if (!item) continue;
      if (targetId && String(item.id || '').trim() === targetId) return true;
      if (targetPath && item.path && String(item.path).trim().toLowerCase() === targetPath) return true;
      if (targetReg && item.registryPath && String(item.registryPath).trim().toLowerCase() === targetReg) return true;
    }
  }
  return false;
}

/**
 * Auto-opens leftover scan only on explicit success, no reboot required,
 * confirmed inventory removal, and safe UI focus conditions.
 */
export function shouldAutoOpenLeftovers({
  outcome,
  refreshOk,
  stillInstalled,
  autoScanEnabled,
  manualRequested,
  isViewActive,
  modalOpen,
}) {
  return (
    outcome?.success === true
    && !outcome?.requiresReboot
    && refreshOk === true
    && stillInstalled === false
    && (Boolean(autoScanEnabled) || Boolean(manualRequested))
    && isViewActive === true
    && modalOpen === false
  );
}

/**
 * Resolves the Dashboard primary action and whether writes are currently permitted.
 * Once scanInvalidated is true, writes are strictly blocked until a new scan succeeds.
 */
export function resolveDashboardActionState({
  hasScan,
  scanInvalidated,
  selectedIds,
  selectedBytes,
  isScanning,
  isCleaning,
}) {
  if (!hasScan || scanInvalidated) {
    return { primaryMode: 'scan', canWrite: false };
  }
  if (!selectedIds || selectedIds.length === 0) {
    return { primaryMode: 'empty', canWrite: false };
  }
  if ((Number(selectedBytes) || 0) === 0) {
    return { primaryMode: 'rescan', canWrite: false };
  }
  return { primaryMode: 'review', canWrite: !isScanning && !isCleaning };
}

export function isUncertainWriteError(err) {
  const status = Number(err?.status) || 0;
  return status === 0 || status === 408 || status >= 500;
}

export function classifyLeftoverCleanError(err) {
  const status = Number(err?.status) || 0;
  const code = typeof err?.code === 'string' ? err.code : '';
  if (status === 409 && code === 'unsupported_file_mode') {
    return { kind: 'unsupported_file_mode', consumePreview: false, clearSelection: false };
  }
  if (status === 409 && (code === 'scan_expired' || code === 'scan_not_found')) {
    return { kind: 'expired', consumePreview: true, clearSelection: false };
  }
  if ((status === 400 || status === 409) && (code === 'invalid_selection' || code === 'non_selectable')) {
    return { kind: 'invalid_selection', consumePreview: false, clearSelection: true };
  }
  if (status === 400) {
    return { kind: 'bad_request', consumePreview: false, clearSelection: false };
  }
  return { kind: 'uncertain', consumePreview: true, clearSelection: false };
}
