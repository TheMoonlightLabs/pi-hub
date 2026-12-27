import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

test('index.html has zero inline event handlers and validates http(s) URLs', () => {
  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.equal(/\bonclick\s*=/i.test(html), false, 'index.html must not contain inline onclick handlers');
  assert.match(html, /function safeHttpUrl\(/, 'index.html must sanitize href URLs');
  assert.match(html, /addEventListener\('click'/, 'index.html must use delegated click listener');
});

test('directory.json is valid JSON and all entries use https URLs', () => {
  const dir = JSON.parse(fs.readFileSync(new URL('../directory.json', import.meta.url), 'utf8'));
  assert.ok(Array.isArray(dir.entries) && dir.entries.length >= 12);
  for (const e of dir.entries) {
    assert.match(e.install_url, /^https:\/\//, `${e.id} install_url must be https://`);
    assert.match(e.repo_url, /^https:\/\//, `${e.id} repo_url must be https://`);
    assert.ok(e.install_cmd && typeof e.install_cmd === 'string');
  }
});
