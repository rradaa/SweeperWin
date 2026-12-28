import assert from 'node:assert/strict';
import test from 'node:test';
import { groupDumpRows, groupDumpResults } from '../src/js/views/leftoverGroups.js';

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
