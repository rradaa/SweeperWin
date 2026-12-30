import test from 'node:test';
import assert from 'node:assert/strict';
import { escapeHtml } from '../src/js/state.js';

test('plain UI values retain the original conversion and Turkish characters', () => {
  for (const value of [null, undefined, 0, false, 'İstanbul', 'C:\\Temp\\ışık.txt', 'a'.repeat(8192)]) {
    assert.equal(escapeHtml(value), String(value ?? ''));
  }
});

test('text and attribute metacharacters are escaped even after a long plain prefix', () => {
  const prefix = 'a'.repeat(8192);
  assert.equal(escapeHtml(prefix + `&<>"'&amp;`), prefix + '&amp;&lt;&gt;&quot;&#39;&amp;amp;');
});
