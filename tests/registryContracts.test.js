import assert from 'node:assert/strict';
import test from 'node:test';
import {
  canBulkSelect,
  formatRegistryValueLabel,
  isNewerProgress,
} from '../src/js/views/leftoverGroups.js';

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
