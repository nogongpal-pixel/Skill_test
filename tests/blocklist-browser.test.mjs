import test from 'node:test';
import assert from 'node:assert/strict';
import directory from '../blocklist-browser.js';
import policy from '../threats.js';
import data from '../threat-data.js';

const entries = policy.entries();

test('the entire directory agrees with active rule counts and JFrog skill associations', () => {
  assert.equal(entries.length, Object.values(policy.counts).reduce((sum, n) => sum + n, 0));
  assert.equal(directory.search(entries, '').length, entries.length);
  for (const [type, count] of Object.entries(policy.counts)) {
    assert.equal(directory.search(entries, '', type).length, count);
  }
  const sources = new Map(entries.filter(e => ['hosts', 'repos'].includes(e.type)).map(e => [e.target, e]));
  const keys = [...data.hosts, ...data.repos].sort();
  assert.deepEqual(Object.keys(data.skills).sort(), keys);
  for (const key of keys) {
    const actual = sources.get(key);
    assert.ok(actual.names.length > 0);
    assert.deepEqual(actual.names, [...new Set(data.skills[key])].sort());
  }
});

test('name search finds nested aliases and prioritizes exact names without changing policy', () => {
  const rows = [
    { type: 'hosts', target: 'a.example.test', names: ['reader-tools'] },
    { type: 'repos', target: 'team/notes', names: ['a-reader', 'doc-reader', 'reader'] },
  ];
  const hits = directory.search(rows, '  READer  ');
  assert.equal(hits.length, 2);
  assert.equal(hits[0].entry.target, 'team/notes');
  assert.equal(hits[0].names[0], 'reader');
  assert.equal(directory.search(rows, 'read', 'hosts').length, 1);
  assert.equal(directory.search(rows, '<script>').length, 0);
  assert.equal(policy.source({ repo: 'team/reader' }), undefined);
});

test('repository URLs, partial names, blocked owners, pinned paths and fingerprints are searchable', () => {
  for (const term of ['OPENCLAW/Skills', 'https://github.com/OpenClaw/Skills.git/',
    'https://github.com/openclaw/skills/tree/main/skills?x=1#part', 'openclaw/ski']) {
    assert.ok(directory.search(entries, term, 'versions').some(item => item.entry.names.includes('pdf-1wso5')));
  }
  assert.equal(directory.search(entries, 'https://github.com/buruviqis88/other', 'accounts').length, 1);
  assert.ok(directory.search(entries, '3d-web-experience', 'repos').length);
  assert.ok(directory.search(entries, 'sompote/tiger_bot', 'fingerprints').length);
  assert.ok(directory.search(entries, 'twitter-sum', 'fingerprints').length);
  assert.ok(directory.search(entries, '66273fae2360d0f2', 'fingerprints').length);
  assert.ok(directory.search(entries, '5e0df722c824d2af37e6218935ddd29ef975892f', 'versions').length >= 2);
});
