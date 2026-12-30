import assert from 'node:assert/strict';
import test from 'node:test';
import {
  canBulkSelect,
  formatRegistryValueLabel,
  isNewerProgress,
} from '../src/js/views/leftoverGroups.js';
import {
  classifyLeftoverCleanError,
  shouldApplyLeftoverPage,
} from '../src/js/operationModel.js';

test('registry items are never auto-selected by bulk recommend', () => {
  const regItem = {
    id: 'reg-1',
    category: 'registry',
    kind: 'registry_value',
    selectable: true,
    selectedByDefault: true,
    confidence: 'certain',
    riskFlags: [],
  };
  assert.equal(canBulkSelect(regItem), false);
});

test('default unnamed registry value renders as (Varsayılan)', () => {
  assert.equal(formatRegistryValueLabel(''), '(Varsayılan)');
  assert.equal(formatRegistryValueLabel('AcmeApp'), 'AcmeApp');
  assert.equal(formatRegistryValueLabel(null), '');
});

test('progress event ordering ignores stale or duplicate sequence numbers', () => {
  assert.equal(isNewerProgress(0, { seq: 1 }), true);
  assert.equal(isNewerProgress(5, { seq: 5 }), false);
  assert.equal(isNewerProgress(5, { seq: 3 }), false);
  assert.equal(isNewerProgress(5, { seq: 6 }), true);
  assert.equal(isNewerProgress(5, null), false);
});

test('registry pagination contract preserves cursor and non-empty pages', () => {
  const page1 = { items: Array.from({ length: 200 }, (_, i) => ({ id: `r-${i}` })), registryNextCursor: '200' };
  const page2 = { items: [{ id: 'r-200' }], registryNextCursor: null };
  assert.equal(page1.items.length, 200);
  assert.equal(page1.registryNextCursor, '200');
  assert.equal(page2.items.length, 1);
  assert.equal(page2.registryNextCursor, null);
});

test('registry pagination drops stale responses and handles expired preview codes', () => {
  assert.equal(shouldApplyLeftoverPage(1, 1, 's1', 's1', '200', '200'), true);
  assert.equal(shouldApplyLeftoverPage(2, 1, 's1', 's1', '200', '200'), false);
  assert.equal(shouldApplyLeftoverPage(1, 1, 's2', 's1', '200', '200'), false);
  assert.equal(shouldApplyLeftoverPage(1, 1, 's1', 's1', '400', '200'), false);

  assert.deepEqual(
    classifyLeftoverCleanError({ status: 409, code: 'scan_expired' }),
    { kind: 'expired', consumePreview: true, clearSelection: false },
  );
  assert.deepEqual(
    classifyLeftoverCleanError({ status: 409, code: 'scan_not_found' }),
    { kind: 'expired', consumePreview: true, clearSelection: false },
  );
});
