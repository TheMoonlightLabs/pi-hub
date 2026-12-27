import assert from 'node:assert/strict';
import test from 'node:test';
import piHubManagerExtension, {
  assertHttpsUrl,
  filterEntries,
  sanitizeSlug,
  sha256Hex,
} from '../extensions/pihub_manager.mjs';

test('sanitizeSlug blocks path traversal and invalid chars', () => {
  assert.equal(sanitizeSlug('perf-profiler'), 'perf-profiler');
  assert.throws(() => sanitizeSlug('../etc/passwd'));
  assert.throws(() => sanitizeSlug('foo/bar'));
  assert.throws(() => sanitizeSlug(''));
});

test('assertHttpsUrl enforces https only', () => {
  assert.equal(assertHttpsUrl('https://example.com/a.mjs'), 'https://example.com/a.mjs');
  assert.throws(() => assertHttpsUrl('http://example.com/a.mjs'));
  assert.throws(() => assertHttpsUrl('javascript:alert(1)'));
});

test('filterEntries filters by kind, author, and keyword', () => {
  const entries = [
    { id: 'pi-wager-signer', kind: 'extension', author: '@nova', title: 'Wager', summary: 'Ed25519', tags: ['escrow'] },
    { id: 'perf-profiler', kind: 'skill', author: '@jude', title: 'Perf', summary: 'Pareto', tags: ['latency'] },
  ];
  assert.equal(filterEntries(entries, { kind: 'extension' }).length, 1);
  assert.equal(filterEntries(entries, { author: '@jude' }).length, 1);
  assert.equal(filterEntries(entries, { query: 'escrow' }).length, 1);
  assert.equal(sha256Hex(Buffer.from('abc')).length, 64);
});

test('extension registers pihub_search and pihub_install_skill', () => {
  const names = [];
  piHubManagerExtension({ registerTool(t) { names.push(t.name); } });
  assert.deepEqual(names, ['pihub_search', 'pihub_install_skill']);
});
