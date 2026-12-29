import assert from 'node:assert/strict';
import test from 'node:test';
import { canBulkSelect, groupDumpRows, groupDumpResults } from '../src/js/views/leftoverGroups.js';

const dumps = ['a.dmp', 'b.MDMP', 'c.hdmp'].map((path, index) => ({
  id: 'file-' + index, category: 'filesystem', kind: 'file',
  confidence: 'review', path, sizeBytes: index + 1,
}));
const log = { ...dumps[0], id: 'other', path: 'test.log' };

test('dump display hides paths and preserves underlying selection IDs and sizes', () => {
  const rows = groupDumpRows([...dumps, log]);
  assert.equal(rows.length, 2);
  assert.equal(rows[1], log);
  assert.equal(rows[0].sizeBytes, 6);
  assert.deepEqual(rows[0].memberIds, dumps.map(d => d.id));
  assert.ok(dumps.every(d => !JSON.stringify(rows).includes(d.path)));
  assert.equal(groupDumpRows(dumps.slice(1))[0].sizeBytes, 5);
  assert.equal(groupDumpRows([{ ...dumps[0], kind: 'directory' }])[0].path, dumps[0].path);
});

test('verification counts grouped dumps by status without disclosing filenames', () => {
  const selected = [...dumps, log];
  const results = selected.map((file, i) => ({
    path: file.path, status: i === 1 ? 'kept' : 'removed', detail: file.path,
  }));
  const rows = groupDumpResults(results, selected);
  assert.deepEqual(rows.map(row => [row.status, row.count ?? 1]),
    [['removed', 2], ['kept', 1], ['removed', 1]]);
  assert.equal(rows[2], results[3]);
  assert.ok(dumps.every(d => !JSON.stringify(rows).includes(d.path)));
});

test('manual profiles and unverified rows stay out of recommended selection', () => {
  const safe = { selectable: true, selectedByDefault: true, confidence: 'certain', riskFlags: [] };
  assert.equal(canBulkSelect(safe), true);
  for (const change of [
    { selectable: false }, { selectable: undefined }, { selectedByDefault: false },
    { confidence: 'review' }, { riskFlags: ['Kullanıcı verisi'] },
  ]) {
    assert.equal(canBulkSelect({ ...safe, ...change }), false);
  }
  assert.equal(groupDumpRows(dumps)[0].selectable, false);
});

test('mixed dump group never expands authority and firewall is report-only', () => {
  const mixed = [
    { ...dumps[0], selectable: true, confidence: 'certain' },
    { ...dumps[1], selectable: false, confidence: 'review' },
  ];
  const grouped = groupDumpRows(mixed);
  assert.equal(grouped.length, 2);
  assert.ok(grouped.every(g => g.selectable === false));

  const fw = { id: 'fw-1', category: 'firewall', kind: 'firewall_rule', path: 'PersistentStore::rule-1', selectable: false, selectedByDefault: false, confidence: 'probable', riskFlags: ['Yalnızca rapor'] };
  assert.equal(canBulkSelect(fw), false);
});
