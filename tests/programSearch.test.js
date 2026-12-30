import test from 'node:test';
import assert from 'node:assert/strict';
import { filterPrograms } from '../src/js/views/programSearch.js';

test('program search preserves Turkish casing, field boundaries and order', () => {
  const items = [
    { name: 'Işık', publisher: 'İzmir' },
    { name: 'İzmir', browser: 'Edge' },
    { name: 'Işık', publisher: 'İzmir' },
    {},
  ];
  for (const query of ['  ', 'I', 'i', ' ışık ', 'ık iz', 'EDGE', 'missing', 'İzmir', 'I']) {
    const expected = items.filter((item) =>
      `${item.name || ''} ${item.publisher || ''} ${item.browser || ''}`
        .toLocaleLowerCase('tr-TR').includes(query.trim().toLocaleLowerCase('tr-TR')),
    );
    const result = filterPrograms(items, query);
    assert.deepEqual(result, expected);
    assert.equal(filterPrograms(items, query), result);
    result.forEach((row, i) => assert.equal(row, expected[i]));
  }
});

test('program search isolates tabs and refreshed inventories while retaining size updates', () => {
  const desktop = [{ id: 'a', name: 'App' }];
  const extensions = [{ id: 'a', name: 'Other' }];
  const result = filterPrograms(desktop, 'app');
  desktop[0].sizeBytes = 512;
  assert.deepEqual(filterPrograms(extensions, 'app'), []);
  assert.equal(filterPrograms(desktop, 'app')[0].sizeBytes, 512);
  assert.equal(filterPrograms(desktop, 'app'), result);
  const refreshed = [{ id: 'a', name: 'New' }];
  assert.deepEqual(filterPrograms(refreshed, 'app'), []);
  assert.equal(filterPrograms(refreshed, ''), refreshed);
});
