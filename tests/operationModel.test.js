import assert from 'node:assert/strict';
import test from 'node:test';
import {
  DEFAULT_DASHBOARD_CATEGORIES,
  applyLeftoverCheckboxToggle,
  buildLeftoverTargetIdentity,
  classifyBulkUninstallOutcomes,
  classifyLeftoverCleanError,
  classifyLeftoverVerification,
  createDecisionQueue,
  createLeftoverReviewSnapshot,
  createReadOnlyIdSet,
  dedupeLeftoverItems,
  doesLeftoverSessionMatchTarget,
  formatElapsed,
  generateOperationId,
  getTileSelectionState,
  indexLeftoverItemsById,
  isLeftoverItemEligible,
  isLeftoverScanCoverageComplete,
  isTargetInSnapshot,
  isUncertainWriteError,
  loadLeftoverRegistryPage,
  matchesLeftoverReviewSnapshot,
  mergeBulkUninstallResults,
  normalizeLeftoverFileCapabilities,
  resolveActiveSelectedIdSet,
  resolveDashboardActionState,
  resolveInitialLeftoverFileAction,
  resolveInitialSelectedCategories,
  sanitizeDashboardCategories,
  shouldApplyLeftoverPage,
  shouldApplyLeftoverPageResponse,
  shouldAutoOpenLeftovers,
  shouldClearPendingScanOnClose,
  stripFileLeftoverIds,
  summarizeBulkResultsMap,
  summarizeLeftoverSelection,
} from '../src/js/operationModel.js';

test('generateOperationId creates unique prefixed identifiers', () => {
  const a = generateOperationId('uninst');
  const b = generateOperationId('uninst');
  assert.ok(a.startsWith('uninst_'));
  assert.ok(b.startsWith('uninst_'));
  assert.notEqual(a, b);
});

test('resolveInitialSelectedCategories respects missing, empty, partial, and unknown IDs', () => {
  assert.deepEqual(
    Array.from(resolveInitialSelectedCategories(undefined)),
    Array.from(DEFAULT_DASHBOARD_CATEGORIES),
  );
  assert.deepEqual(Array.from(resolveInitialSelectedCategories([])), []);
  assert.deepEqual(Array.from(resolveInitialSelectedCategories(['user_temp'])), ['user_temp']);
  assert.deepEqual(
    Array.from(resolveInitialSelectedCategories(['user_temp', 'legacy_unknown'])),
    ['user_temp'],
  );
  assert.deepEqual(sanitizeDashboardCategories(['user_temp', 'user_temp', 'bad']), ['user_temp']);
});

test('getTileSelectionState returns mixed state and clears before selecting all', () => {
  const pair = ['windows_temp', 'user_temp'];

  const partial = getTileSelectionState(pair, new Set(['user_temp']));
  assert.equal(partial.status, 'mixed');
  assert.equal(partial.ariaChecked, 'mixed');
  assert.deepEqual(partial.selectedSubIds, ['user_temp']);
  assert.equal(partial.nextSelected, false);

  const none = getTileSelectionState(pair, new Set());
  assert.equal(none.status, 'none');
  assert.equal(none.ariaChecked, 'false');
  assert.equal(none.nextSelected, true);

  const all = getTileSelectionState(pair, new Set(pair));
  assert.equal(all.status, 'all');
  assert.equal(all.ariaChecked, 'true');
  assert.equal(all.nextSelected, false);
});

test('shouldApplyLeftoverPage guards against stale scan generation and cursor mismatch', () => {
  assert.equal(shouldApplyLeftoverPage(2, 2, 'scan-a', 'scan-a', '200', '200'), true);
  assert.equal(shouldApplyLeftoverPage(3, 2, 'scan-a', 'scan-a', '200', '200'), false);
  assert.equal(shouldApplyLeftoverPage(2, 2, 'scan-b', 'scan-a', '200', '200'), false);
  assert.equal(shouldApplyLeftoverPage(2, 2, 'scan-a', 'scan-a', '400', '200'), false);
});

test('dedupeLeftoverItems preserves order and drops duplicate IDs', () => {
  const merged = dedupeLeftoverItems(
    [{ id: '1', path: 'a' }, { id: '2', path: 'b' }],
    [{ id: '2', path: 'b-dup' }, { id: '3', path: 'c' }],
  );
  assert.deepEqual(merged.map((x) => x.id), ['1', '2', '3']);
});

test('file capabilities and initial fileAction fail closed across legacy and unknown values', () => {
  const winCaps = { supportedModes: ['permanent'], recycleBinUnavailableReason: 'object_lock_unavailable' };
  const unknownCaps = { supportedModes: ['unknown_mode', 'recycle_bin_v2'] };
  const emptyCaps = { supportedModes: [] };

  assert.equal(normalizeLeftoverFileCapabilities(null).supportsPermanent, false);
  assert.equal(normalizeLeftoverFileCapabilities(undefined).valid, false);
  assert.deepEqual(normalizeLeftoverFileCapabilities(unknownCaps).supportedModes, []);
  assert.equal(normalizeLeftoverFileCapabilities(emptyCaps).supportsPermanent, false);
  assert.equal(normalizeLeftoverFileCapabilities(winCaps).supportsPermanent, true);

  // Legacy recycle_bin, unknown caps, and empty caps all open in 'keep'
  assert.equal(resolveInitialLeftoverFileAction('recycle_bin', winCaps), 'keep');
  assert.equal(resolveInitialLeftoverFileAction('permanent', unknownCaps), 'keep');
  assert.equal(resolveInitialLeftoverFileAction('permanent', emptyCaps), 'keep');
  assert.equal(resolveInitialLeftoverFileAction('permanent', null), 'keep');
  // Explicit permanent + server support opens in 'permanent'
  assert.equal(resolveInitialLeftoverFileAction('permanent', winCaps), 'permanent');

  const fileItem = { id: 'f1', category: 'filesystem', selectable: true };
  const shortcutItem = { id: 's1', category: 'shortcut', selectable: true };
  const regItem = { id: 'r1', category: 'registry', selectable: true };
  const roItem = { id: 'ro1', category: 'filesystem', selectable: false };

  assert.equal(isLeftoverItemEligible(fileItem, 'keep', winCaps), false);
  assert.equal(isLeftoverItemEligible(shortcutItem, 'keep', winCaps), false);
  assert.equal(isLeftoverItemEligible(regItem, 'keep', winCaps), true);
  assert.equal(isLeftoverItemEligible(fileItem, 'permanent', winCaps), true);
  assert.equal(isLeftoverItemEligible(fileItem, 'permanent', emptyCaps), false);
  assert.equal(isLeftoverItemEligible(roItem, 'permanent', winCaps), false);
});

test('summarizeLeftoverSelection, stripFileLeftoverIds, and review snapshots enforce eligibility', () => {
  const winCaps = { supportedModes: ['permanent'], recycleBinUnavailableReason: 'object_lock_unavailable' };
  const items = [
    { id: 'f1', category: 'filesystem', selectable: true, sizeBytes: 1024, confidence: 'certain', riskFlags: [] },
    { id: 's1', category: 'shortcut', selectable: true, sizeBytes: 512, confidence: 'certain', riskFlags: [] },
    { id: 'r1', category: 'registry', selectable: true, sizeBytes: 0, confidence: 'certain', riskFlags: [] },
    { id: 'fw1', category: 'firewall', selectable: false, sizeBytes: 0, confidence: 'probable', riskFlags: ['Yalnızca rapor'] },
  ];

  // In 'keep' mode, files are excluded and non-file selection uses recycle_bin compatibility mode
  const keepSummary = summarizeLeftoverSelection(items, new Set(['f1', 's1', 'r1', 'fw1']), 'keep', new Set(['r1']), winCaps);
  assert.deepEqual(keepSummary.selectedIds, ['r1']);
  assert.equal(keepSummary.fileCount, 0);
  assert.equal(keepSummary.registryCount, 1);
  assert.equal(keepSummary.effectiveDeleteMode, 'recycle_bin');
  assert.equal(keepSummary.requiresReview, true);
  assert.equal(keepSummary.primaryLabel, 'Seçimi incele');
  assert.equal(keepSummary.confirmLabel, '1 kaydı sil');

  // In 'permanent' mode, files are permanent and always reviewed
  const permSummary = summarizeLeftoverSelection(items, new Set(['f1', 's1', 'r1', 'fw1']), 'permanent', new Set(['f1']), winCaps);
  assert.deepEqual(permSummary.selectedIds, ['f1', 's1', 'r1']);
  assert.equal(permSummary.fileCount, 2);
  assert.equal(permSummary.fileBytes, 1536);
  assert.equal(permSummary.registryCount, 1);
  assert.equal(permSummary.effectiveDeleteMode, 'permanent');
  assert.equal(permSummary.requiresReview, true);
  assert.equal(permSummary.confirmLabel, '2 dosyayı kalıcı sil ve 1 kaydı sil');

  // Snapshot matches exact selection and rejects mutations
  const snap = createLeftoverReviewSnapshot({
    scanId: 'scan-1',
    allItems: items,
    selectedIds: new Set(['f1', 's1', 'r1']),
    fileAction: 'permanent',
    fileCapabilities: winCaps,
  });
  assert.equal(matchesLeftoverReviewSnapshot(snap, {
    scanId: 'scan-1',
    allItems: items,
    selectedIds: new Set(['f1', 's1', 'r1']),
    fileAction: 'permanent',
    fileCapabilities: winCaps,
  }), true);
  assert.equal(matchesLeftoverReviewSnapshot(snap, {
    scanId: 'scan-1',
    allItems: items,
    selectedIds: stripFileLeftoverIds(items, new Set(['f1', 's1', 'r1'])),
    fileAction: 'keep',
    fileCapabilities: winCaps,
  }), false);

  // Returning to keep strips filtered-out files & shortcuts while keeping registry
  const stripped = stripFileLeftoverIds(items, new Set(['f1', 's1', 'r1']));
  assert.deepEqual(Array.from(stripped), ['r1']);
});

test('classifyLeftoverVerification enforces exact case-sensitive itemId and coverage', () => {
  const sent = [
    { id: 'A', path: 'C:\\Temp\\same' },
    { id: 'B', path: 'C:\\Temp\\same' },
  ];

  // Empty verification -> unresolved
  const emptyVer = classifyLeftoverVerification(
    { deletedCount: 2, verification: [] },
    { sentItems: sent },
  );
  assert.equal(emptyVer.hasVerification, false);
  assert.equal(emptyVer.hasUnresolved, true);
  assert.equal(emptyVer.shouldClearPendingScan, false);

  // Same path, reversed B/A with 1 removed + 1 already_missing -> valid, removed=1, already_missing=1
  const reversed = classifyLeftoverVerification(
    {
      deletedCount: 1,
      verification: [
        { itemId: 'B', path: 'C:\\Temp\\same', status: 'already_missing' },
        { itemId: 'A', path: 'C:\\Temp\\same', status: 'removed' },
      ],
    },
    { sentItems: sent },
  );
  assert.equal(reversed.counts.removed, 1);
  assert.equal(reversed.counts.already_missing, 1);
  assert.equal(reversed.verificationMismatch, false);
  assert.equal(reversed.hasUnresolved, false);
  assert.equal(reversed.shouldClearPendingScan, true);

  // Duplicate A/A hiding missing B -> invalid
  const dupVer = classifyLeftoverVerification(
    {
      deletedCount: 2,
      verification: [
        { itemId: 'A', path: 'C:\\Temp\\same', status: 'removed' },
        { itemId: 'A', path: 'C:\\Temp\\same', status: 'removed' },
      ],
    },
    { sentItems: sent },
  );
  assert.equal(dupVer.duplicateVerificationCount, 1);
  assert.equal(dupVer.missingVerificationCount, 1);
  assert.equal(dupVer.verificationMismatch, true);
  assert.equal(dupVer.shouldClearPendingScan, false);

  // Case mismatch ('a' vs 'A') -> invalid
  const caseMismatch = classifyLeftoverVerification(
    {
      deletedCount: 2,
      verification: [
        { itemId: 'a', path: 'C:\\Temp\\same', status: 'removed' },
        { itemId: 'B', path: 'C:\\Temp\\same', status: 'removed' },
      ],
    },
    { sentItems: sent },
  );
  assert.equal(caseMismatch.unmatchedVerificationCount, 1);
  assert.equal(caseMismatch.missingVerificationCount, 1);
  assert.equal(caseMismatch.shouldClearPendingScan, false);

  // Legacy ID-less response can render but cannot clear pending scan
  const legacyNoId = classifyLeftoverVerification(
    {
      deletedCount: 2,
      verification: [
        { path: 'C:\\Temp\\same', status: 'removed' },
        { path: 'C:\\Temp\\same', status: 'removed' },
      ],
    },
    { sentItems: sent },
  );
  assert.equal(legacyNoId.hasVerification, true);
  assert.equal(legacyNoId.missingIdCount, 2);
  assert.equal(legacyNoId.verificationMismatch, true);
  assert.equal(legacyNoId.shouldClearPendingScan, false);

  // Unknown status -> mismatch
  const unknownVer = classifyLeftoverVerification(
    {
      deletedCount: 2,
      verification: [
        { itemId: 'A', path: 'C:\\Temp\\same', status: 'removed' },
        { itemId: 'B', path: 'C:\\Temp\\same', status: 'weird_status' },
      ],
    },
    { sentItems: sent },
  );
  assert.equal(unknownVer.unknownStatusCount, 1);
  assert.equal(unknownVer.verificationMismatch, true);
  assert.equal(unknownVer.shouldClearPendingScan, false);

  // Foreign ID -> mismatch
  const unmatchedVer = classifyLeftoverVerification(
    {
      deletedCount: 2,
      verification: [
        { itemId: 'A', path: 'C:\\Temp\\same', status: 'removed' },
        { itemId: 'X', path: 'C:\\Temp\\same', status: 'removed' },
      ],
    },
    { sentItems: sent },
  );
  assert.equal(unmatchedVer.unmatchedVerificationCount, 1);
  assert.equal(unmatchedVer.missingVerificationCount, 1);
  assert.equal(unmatchedVer.shouldClearPendingScan, false);

  // Coverage partial/unavailable/cancelled keeps pending scan; excluded is allowed
  assert.equal(isLeftoverScanCoverageComplete({
    issues: [],
    coverage: [{ coverage: 'complete' }],
    registryCoverage: [{ state: 'excluded' }],
  }), true);
  for (const badState of ['partial', 'unavailable', 'cancelled', 'weird']) {
    const covRes = classifyLeftoverVerification(
      {
        deletedCount: 2,
        verification: [
          { itemId: 'A', path: 'p', status: 'removed' },
          { itemId: 'B', path: 'p', status: 'removed' },
        ],
      },
      { sentItems: sent, registryCoverage: [{ state: badState }] },
    );
    assert.equal(covRes.coverageComplete, false);
    assert.equal(covRes.shouldClearPendingScan, false);
  }

  // Unselected selectable file remaining in keep mode prevents auto-clearing pending scan
  const remaining = classifyLeftoverVerification(
    {
      deletedCount: 2,
      verification: [
        { itemId: 'A', path: 'p', status: 'removed' },
        { itemId: 'B', path: 'p', status: 'removed' },
      ],
    },
    {
      sentItems: sent,
      allScanItems: [...sent, { id: 'kept-file', category: 'filesystem', selectable: true }],
    },
  );
  assert.equal(remaining.hasRemainingSelectable, true);
  assert.equal(remaining.shouldClearPendingScan, false);

  // Empty scan close check respects coverage and issues
  assert.equal(shouldClearPendingScanOnClose({
    issues: [],
    items: [],
    coverage: [{ coverage: 'complete' }],
    registryCoverage: [{ state: 'excluded' }],
  }), true);
  assert.equal(shouldClearPendingScanOnClose({
    issues: [],
    items: [],
    coverage: [{ coverage: 'partial' }],
  }), false);
});

test('createDecisionQueue settles concurrent A and B decisions independently in FIFO order', async () => {
  const queue = createDecisionQueue();
  const executed = [];
  const locks = new Set(['A', 'B']);

  const promiseA = queue.enqueue({ title: 'A' }).then((accepted) => {
    locks.delete('A');
    if (accepted) executed.push('A');
    return accepted;
  });
  const promiseB = queue.enqueue({ title: 'B' }).then((accepted) => {
    locks.delete('B');
    if (accepted) executed.push('B');
    return accepted;
  });

  assert.equal(queue.size(), 2);
  const first = queue.current();
  assert.equal(first.title, 'A');
  // Mismatched id must not resolve head
  assert.equal(queue.resolveCurrent('wrong-id', false), false);
  assert.equal(queue.resolveCurrent(first.id, true), true);

  const second = queue.current();
  assert.equal(second.title, 'B');
  assert.equal(queue.resolveCurrent(second.id, false), true);

  assert.equal(await promiseA, true);
  assert.equal(await promiseB, false);
  assert.equal(locks.size, 0);
  assert.deepEqual(executed, ['A']);
  assert.equal(queue.size(), 0);
});

test('isTargetInSnapshot and shouldAutoOpenLeftovers require explicit success and confirmed removal', () => {
  const snap = {
    desktop: [{ id: 'app-1', name: 'App 1' }],
    extensions: [{ id: 'ext-1', path: 'C:\\Ext\\One' }],
  };
  assert.equal(isTargetInSnapshot(snap, { id: 'app-1' }, 'desktop'), true);
  assert.equal(isTargetInSnapshot(snap, { id: 'app-2' }, 'desktop'), false);
  assert.equal(isTargetInSnapshot(snap, { path: 'c:\\ext\\one' }, 'extensions'), true);

  const base = {
    outcome: { success: true, requiresReboot: false },
    refreshOk: true,
    stillInstalled: false,
    autoScanEnabled: true,
    manualRequested: false,
    isViewActive: true,
    modalOpen: false,
  };
  assert.equal(shouldAutoOpenLeftovers(base), true);
  // Missing success flag must NOT open leftovers
  assert.equal(shouldAutoOpenLeftovers({ ...base, outcome: {} }), false);
  assert.equal(shouldAutoOpenLeftovers({ ...base, refreshOk: false }), false);
  assert.equal(shouldAutoOpenLeftovers({ ...base, stillInstalled: true }), false);
  assert.equal(shouldAutoOpenLeftovers({ ...base, outcome: { success: true, requiresReboot: true } }), false);
  assert.equal(shouldAutoOpenLeftovers({ ...base, isViewActive: false }), false);
  assert.equal(shouldAutoOpenLeftovers({ ...base, modalOpen: true }), false);
});

test('resolveDashboardActionState and uncertain error helpers block duplicate writes after lost response', () => {
  const invalidated = resolveDashboardActionState({
    hasScan: true,
    scanInvalidated: true,
    selectedIds: ['user_temp'],
    selectedBytes: 4096,
    isScanning: false,
    isCleaning: false,
  });
  assert.equal(invalidated.primaryMode, 'scan');
  assert.equal(invalidated.canWrite, false);

  const ready = resolveDashboardActionState({
    hasScan: true,
    scanInvalidated: false,
    selectedIds: ['user_temp'],
    selectedBytes: 4096,
    isScanning: false,
    isCleaning: false,
  });
  assert.equal(ready.primaryMode, 'review');
  assert.equal(ready.canWrite, true);

  assert.equal(isUncertainWriteError(new Error('network lost')), true);
  assert.equal(isUncertainWriteError({ status: 500 }), true);
  assert.equal(isUncertainWriteError({ status: 408 }), true);
  assert.equal(isUncertainWriteError({ status: 400 }), false);

  assert.deepEqual(
    classifyLeftoverCleanError(new Error('dropped')),
    { kind: 'uncertain', consumePreview: true, clearSelection: false },
  );
  assert.deepEqual(
    classifyLeftoverCleanError({ status: 500 }),
    { kind: 'uncertain', consumePreview: true, clearSelection: false },
  );
  assert.deepEqual(
    classifyLeftoverCleanError({ status: 409, code: 'unsupported_file_mode' }),
    { kind: 'unsupported_file_mode', consumePreview: false, clearSelection: false },
  );
  assert.deepEqual(
    classifyLeftoverCleanError({ status: 409, code: 'scan_expired' }),
    { kind: 'expired', consumePreview: true, clearSelection: false },
  );
  assert.deepEqual(
    classifyLeftoverCleanError({ status: 409, code: 'invalid_selection' }),
    { kind: 'invalid_selection', consumePreview: false, clearSelection: true },
  );
  assert.deepEqual(
    classifyLeftoverCleanError({ status: 409, code: 'non_selectable' }),
    { kind: 'invalid_selection', consumePreview: false, clearSelection: true },
  );
});

test('bulk uninstall classification marks missing outcomes as unknown and merges retry by id', () => {
  const targets = [
    { id: 'a', name: 'A' },
    { id: 'b', name: 'B' },
    { id: 'c', name: 'C' },
    { id: 'd', name: 'D' },
    { id: 'e', name: 'E' },
  ];
  const initial = classifyBulkUninstallOutcomes(targets, [
    { success: true },
    { success: false, errorKind: 'active_processes' },
  ]);
  const s1 = summarizeBulkResultsMap(initial);
  assert.equal(s1.succeeded, 1);
  assert.equal(s1.activeBlocked.length, 1);
  assert.equal(s1.unknown, 3);

  const merged = mergeBulkUninstallResults(initial, [{ id: 'b', name: 'B' }], [{ success: true }]);
  const s2 = summarizeBulkResultsMap(merged);
  assert.equal(s2.succeeded, 2);
  assert.equal(s2.activeBlocked.length, 0);
  assert.equal(s2.unknown, 3);
});

test('formatElapsed formats seconds and minutes cleanly', () => {
  assert.equal(formatElapsed(5200), '5 sn');
  assert.equal(formatElapsed(65000), '1 dk 5 sn');
});

test('review #1: session identity isolates same-name installs, browser profiles, ambiguous targets, and pendingScanId', () => {
  const installA = { name: 'Demo', kind: 'desktop', installLocation: 'C:\\Apps\\DemoA\\' };
  const installB = { name: 'Demo', kind: 'desktop', installLocation: 'C:/Apps/DemoB' };
  const idA = buildLeftoverTargetIdentity(installA, { pendingScanId: 'pend-A' });
  const idB = buildLeftoverTargetIdentity(installB, { pendingScanId: 'pend-B' });
  assert.equal(idA.unambiguous, true);
  assert.equal(idB.unambiguous, true);
  assert.notEqual(idA.key, idB.key);

  const sessionA = { targetIdentity: idA, pendingScanId: idA.pendingScanId };
  assert.equal(doesLeftoverSessionMatchTarget(sessionA, installA, { pendingScanId: 'pend-A' }), true);
  assert.equal(doesLeftoverSessionMatchTarget(sessionA, installB, { pendingScanId: 'pend-B' }), false);
  // Same install with different pendingScanId must NOT inherit sessionA
  assert.equal(doesLeftoverSessionMatchTarget(sessionA, installA, { pendingScanId: 'pend-B' }), false);

  // Same extension/app name with two browser profiles must NOT collide
  const prof1 = { id: 'ext-1', name: 'Helper', kind: 'extension', browser: 'Chrome', profile: 'Default' };
  const prof2 = { id: 'ext-1', name: 'Helper', kind: 'extension', browser: 'Chrome', profile: 'Profile 1' };
  const sessionP1 = { targetIdentity: buildLeftoverTargetIdentity(prof1) };
  assert.equal(doesLeftoverSessionMatchTarget(sessionP1, prof1), true);
  assert.equal(doesLeftoverSessionMatchTarget(sessionP1, prof2), false);

  // Ambiguous name-only target never matches or reuses an existing session
  const anon = { name: 'Demo', kind: 'desktop' };
  const anonId = buildLeftoverTargetIdentity(anon);
  assert.equal(anonId.unambiguous, false);
  assert.equal(anonId.key, null);
  assert.equal(doesLeftoverSessionMatchTarget({ targetIdentity: anonId }, anon), false);

  // Browser + profile alone (without id, distinguishing installLocation, or pendingScanId)
  // MUST NOT allow reusing a prior session for the same-named extension.
  const extNoId = { name: 'Helper', kind: 'extension', browser: 'Chrome', profile: 'Default' };
  const extNoIdIdentity = buildLeftoverTargetIdentity(extNoId);
  assert.equal(extNoIdIdentity.unambiguous, false);
  assert.equal(extNoIdIdentity.key, null);
  assert.equal(doesLeftoverSessionMatchTarget({ targetIdentity: extNoIdIdentity }, extNoId), false);

  // Drive-root-only installLocation is not distinguishing either
  const rootOnly = { name: 'Demo', kind: 'desktop', installLocation: 'C:\\' };
  assert.equal(buildLeftoverTargetIdentity(rootOnly).unambiguous, false);
});

test('review #2: page token guard drops delayed 200 and 409 responses during clean and rescan', () => {
  const base = {
    currentGen: 3,
    requestGen: 3,
    currentScanId: 'scan-1',
    requestScanId: 'scan-1',
    expectedCursor: '200',
    requestedCursor: '200',
    activePageToken: 7,
    requestPageToken: 7,
    isCleaning: false,
    isLoading: false,
    previewConsumed: false,
  };
  assert.equal(shouldApplyLeftoverPageResponse(base), true);
  // Clean invalidated activePageToken and set isCleaning=true
  assert.equal(shouldApplyLeftoverPageResponse({ ...base, activePageToken: null, isCleaning: true }), false);
  // Clean already consumed preview before delayed 409 arrives
  assert.equal(shouldApplyLeftoverPageResponse({ ...base, activePageToken: null, previewConsumed: true }), false);
  // Rescan bumped generation & invalidated page token before delayed 200/409 arrived
  assert.equal(shouldApplyLeftoverPageResponse({ ...base, currentGen: 4, currentScanId: 'scan-2', activePageToken: null, isLoading: true }), false);

  // Frozen non-null registryNextCursor keeps pending scan alive after clean
  const frozenCheck = classifyLeftoverVerification(
    {
      deletedCount: 1,
      verification: [{ itemId: 'r-1', path: 'HKCU:\\A', status: 'removed' }],
    },
    {
      sentItems: [{ id: 'r-1', path: 'HKCU:\\A' }],
      registryNextCursor: '200',
    },
  );
  assert.equal(frozenCheck.shouldClearPendingScan, false);
});

test('review #3: locked toggle preserves selection and 10,000-member group uses O(1) map lookups', () => {
  const winCaps = { supportedModes: ['permanent'], recycleBinUnavailableReason: 'object_lock_unavailable' };
  const items = Array.from({ length: 10_000 }, (_, i) => ({
    id: `dmp-${i}`,
    category: 'filesystem',
    kind: 'file',
    selectable: true,
    sizeBytes: 10,
  }));
  const memberIds = items.map((it) => it.id);
  const rawMap = indexLeftoverItemsById(items);
  let getCalls = 0;
  const countingMap = {
    get(k) {
      getCalls += 1;
      return rawMap.get(k);
    },
  };
  Object.setPrototypeOf(countingMap, Map.prototype);

  // Locked during active clean -> zero mutations and zero lookups
  const initialSelected = new Set(['dmp-0', 'dmp-1']);
  const afterLocked = applyLeftoverCheckboxToggle({
    selectedIds: initialSelected,
    memberIds: ['dmp-0', 'dmp-1'],
    checked: false,
    itemById: countingMap,
    fileAction: 'permanent',
    fileCapabilities: winCaps,
    locked: true,
  });
  assert.equal(afterLocked.size, 2);
  assert.equal(afterLocked.has('dmp-0'), true);
  assert.equal(afterLocked.has('dmp-1'), true);
  assert.equal(getCalls, 0);

  // Single click on 10,000-member group performs exactly 10,000 O(1) lookups
  const nextSelected = applyLeftoverCheckboxToggle({
    selectedIds: new Set(),
    memberIds,
    checked: true,
    itemById: countingMap,
    fileAction: 'permanent',
    fileCapabilities: winCaps,
    locked: false,
  });
  assert.equal(nextSelected.size, 10_000);
  assert.equal(getCalls, 10_000);
});

test('review #4: conflicting duplicate verification IDs are order-independent and never counted as removed', () => {
  const sent = [{ id: 'A', path: 'C:\\Temp\\same' }];
  const order1 = classifyLeftoverVerification(
    {
      deletedCount: 1,
      verification: [
        { itemId: 'A', path: 'C:\\Temp\\same', status: 'removed' },
        { itemId: 'A', path: 'C:\\Temp\\same', status: 'kept' },
      ],
    },
    { sentItems: sent },
  );
  const order2 = classifyLeftoverVerification(
    {
      deletedCount: 1,
      verification: [
        { itemId: 'A', path: 'C:\\Temp\\same', status: 'kept' },
        { itemId: 'A', path: 'C:\\Temp\\same', status: 'removed' },
      ],
    },
    { sentItems: sent },
  );

  for (const r of [order1, order2]) {
    assert.deepEqual(r.counts, {
      removed: 0,
      already_missing: 0,
      after_restart: 0,
      still_present: 0,
      kept: 0,
    });
    assert.equal(r.duplicateVerificationCount, 1);
    assert.equal(r.validResults.length, 0);
    assert.equal(r.unverifiedItems.length, 1);
    assert.equal(r.unverifiedItems[0].itemId, 'A');
    assert.equal(r.unverifiedItems[0].status, 'unverified');
    assert.equal(r.unverifiedItems[0].detail, 'Sonuç doğrulanamadı');
    assert.equal(r.items.length, 1);
    assert.equal(r.verificationMismatch, true);
    assert.equal(r.hasUnresolved, true);
    assert.equal(r.shouldClearPendingScan, false);
  }
  assert.deepEqual(order1.counts, order2.counts);
  assert.deepEqual(order1.items, order2.items);
});

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makePagingSession(ui) {
  const initialItems = [
    { id: 'r-0', category: 'registry', selectable: false },
  ];
  return {
    scanSeq: 1,
    pageReqToken: 0,
    activePageToken: null,
    loadingMoreRegistry: false,
    cleaning: false,
    loading: false,
    previewConsumed: false,
    scanExpired: false,
    phase: 'ready',
    registryCursor: '200',
    reviewMode: false,
    reviewSnapshot: null,
    cleanError: null,
    verificationReport: null,
    report: {
      scanId: 'scan-1',
      registryTotal: 201,
      items: initialItems,
    },
    itemById: indexLeftoverItemsById(initialItems),
    ui,
  };
}

function makeUiSpy() {
  return {
    renderCalls: 0,
    listCalls: 0,
    render() { this.renderCalls += 1; },
    renderListOnly() { this.listCalls += 1; },
  };
}

test('round2 #2: delayed page 200/409/500 refresh the reopened UI instead of stale closed modal', async () => {
  // Case A: delayed 200 after close + reopen
  const d200 = createDeferred();
  const ui1 = makeUiSpy();
  const ui2 = makeUiSpy();
  const s200 = makePagingSession(ui1);
  const p200 = loadLeftoverRegistryPage(s200, { fetchPage: () => d200.promise });
  assert.equal(s200.loadingMoreRegistry, true);
  assert.equal(ui1.listCalls, 1);

  // Close old modal and reopen same session while page request is in flight
  s200.ui = null;
  s200.ui = ui2;
  d200.resolve({
    items: [{ id: 'r-200', category: 'registry', selectable: false }],
    registryTotal: 201,
    registryNextCursor: null,
  });
  assert.equal(await p200, true);
  assert.equal(ui1.listCalls, 1);
  assert.equal(ui1.renderCalls, 0);
  assert.equal(ui2.listCalls, 1);
  assert.equal(s200.loadingMoreRegistry, false);
  assert.equal(s200.registryCursor, null);
  assert.deepEqual(s200.report.items.map((it) => it.id), ['r-0', 'r-200']);

  // Case B: delayed 409 scan_not_found after close + reopen offers rescan on ui2
  const d409 = createDeferred();
  const ui1b = makeUiSpy();
  const ui2b = makeUiSpy();
  const s409 = makePagingSession(ui1b);
  const p409 = loadLeftoverRegistryPage(s409, { fetchPage: () => d409.promise });
  s409.ui = ui2b;
  const err409 = Object.assign(new Error('expired'), { status: 409, code: 'scan_not_found' });
  d409.reject(err409);
  assert.equal(await p409, false);
  assert.equal(ui1b.renderCalls, 0);
  assert.equal(ui2b.renderCalls, 1);
  assert.equal(s409.previewConsumed, true);
  assert.equal(s409.registryCursor, null);
  assert.equal(s409.loadingMoreRegistry, false);
  assert.equal(s409.phase, 'uncertain');

  // Case C: delayed 500 error after close + reopen re-enables retry on ui2
  const d500 = createDeferred();
  const ui1c = makeUiSpy();
  const ui2c = makeUiSpy();
  const toasts = [];
  const s500 = makePagingSession(ui1c);
  const p500 = loadLeftoverRegistryPage(s500, {
    fetchPage: () => d500.promise,
    onToast: (msg, kind) => toasts.push({ msg, kind }),
  });
  s500.ui = ui2c;
  d500.reject(Object.assign(new Error('network'), { status: 500 }));
  assert.equal(await p500, false);
  assert.equal(ui1c.listCalls, 1);
  assert.equal(ui2c.listCalls, 1);
  assert.equal(s500.loadingMoreRegistry, false);
  assert.equal(s500.registryCursor, '200');
  assert.equal(toasts.length, 1);
});

test('round2 #2: real async races invalidate delayed 200 and 409 when clean or rescan starts', async () => {
  for (const raceMode of ['clean', 'rescan']) {
    for (const settleKind of ['200', '409']) {
      const d = createDeferred();
      const ui = makeUiSpy();
      const s = makePagingSession(ui);
      const pending = loadLeftoverRegistryPage(s, { fetchPage: () => d.promise });
      const beforeListCalls = ui.listCalls;

      if (raceMode === 'clean') {
        s.pageReqToken += 1;
        s.activePageToken = null;
        s.loadingMoreRegistry = false;
        s.cleaning = true;
      } else {
        s.scanSeq += 1;
        s.pageReqToken += 1;
        s.activePageToken = null;
        s.loadingMoreRegistry = false;
        s.loading = true;
        s.report.scanId = 'scan-2';
      }

      if (settleKind === '200') {
        d.resolve({ items: [{ id: 'r-stale', category: 'registry' }], registryNextCursor: null });
      } else {
        d.reject(Object.assign(new Error('not found'), { status: 409, code: 'scan_not_found' }));
      }
      assert.equal(await pending, false);
      assert.equal(ui.listCalls, beforeListCalls);
      assert.equal(ui.renderCalls, 0);
      assert.equal(s.previewConsumed, false);
      assert.equal(s.registryCursor, '200');
      assert.equal(s.report.items.some((it) => it.id === 'r-stale'), false);
    }
  }
});

test('round2 #3: 10,000 individual selected rows reuse one read-only set with zero copies during clean', () => {
  const winCaps = { supportedModes: ['permanent'], recycleBinUnavailableReason: 'object_lock_unavailable' };
  const items = Array.from({ length: 10_000 }, (_, i) => ({
    id: `f-${i}`,
    category: 'filesystem',
    kind: 'file',
    selectable: true,
    sizeBytes: 1,
  }));
  const itemIds = items.map((it) => it.id);

  // Build read-only snapshot set ONCE
  const baseReadOnly = createReadOnlyIdSet(itemIds);
  assert.equal('add' in baseReadOnly, false);
  assert.equal('delete' in baseReadOnly, false);
  assert.equal(baseReadOnly.size, 10_000);

  let iteratorCalls = 0;
  const instrumentedSet = Object.freeze({
    has: (id) => baseReadOnly.has(id),
    get size() { return baseReadOnly.size; },
    [Symbol.iterator]() {
      iteratorCalls += 1;
      return baseReadOnly[Symbol.iterator]();
    },
  });

  const session = {
    cleaning: true,
    selectedIds: new Set(),
    activeCleanSelectedIds: instrumentedSet,
  };

  const t0 = performance.now();
  // Simulate rendering 10,000 individual rows during delayed write
  let checkedCount = 0;
  for (let i = 0; i < items.length; i++) {
    const activeSet = resolveActiveSelectedIdSet(session);
    assert.equal(activeSet, instrumentedSet);
    if (activeSet.has(items[i].id)) checkedCount += 1;
  }
  const summary = summarizeLeftoverSelection(
    items,
    resolveActiveSelectedIdSet(session),
    'permanent',
    null,
    winCaps,
  );
  const elapsedMs = performance.now() - t0;

  assert.equal(checkedCount, 10_000);
  assert.equal(summary.totalCount, 10_000);
  assert.equal(iteratorCalls, 0);
  assert.ok(elapsedMs < 500, `expected linear <500ms, got ${elapsedMs.toFixed(1)}ms`);

  // Clearing snapshot restores live selectedIds
  session.cleaning = false;
  session.activeCleanSelectedIds = null;
  assert.equal(resolveActiveSelectedIdSet(session), session.selectedIds);
});
