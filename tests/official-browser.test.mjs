import test from 'node:test';
import assert from 'node:assert/strict';
import catalog from '../catalog.js';
import directory from '../official-browser.js';

// Search expectations must not freeze the upstreams' set of skill names.
const examples = [
  ['openai/skills', 'skills/.curated/pdf'],
  ['openai/skills', 'skills/.curated/openai-docs'],
  ['openai/skills', 'skills/.system/openai-docs'],
  ['anthropics/skills', 'skills/pdf'],
  ['anthropics/skills', 'skills/frontend-design'],
].map(([repo, path]) => ({ repo, path, name: path.split('/').at(-1) }));

test('the directory includes every pinned official folder', () => {
  const all = directory.search(catalog, '');
  assert.deepEqual(new Set(all), new Set(catalog));
  assert.equal(new Set(all.map(directory.folderUrl)).size, catalog.length);
  for (const item of all) {
    assert.equal(directory.folderUrl(item), 'https://github.com/' + item.repo + '/tree/' + item.revision + '/' + item.path);
  }
});

test('search keeps duplicate names across publishers and paths', () => {
  assert.deepEqual(directory.search(examples, '  PDF  ').map(item => item.repo), ['anthropics/skills', 'openai/skills']);
  assert.deepEqual(directory.search(examples, 'openai-docs').map(item => item.path), [
    'skills/.curated/openai-docs', 'skills/.system/openai-docs',
  ]);
});

test('official search accepts names, partial repo names, GitHub URLs and publisher filters', () => {
  for (const repo of ['openai/skills', 'anthropics/skills']) {
    const filtered = directory.search(catalog, '', repo);
    assert.equal(filtered.length, catalog.filter(item => item.repo === repo).length);
    for (const query of [repo, repo.slice(0, -2), 'https://github.com/' + repo.toUpperCase() + '.git', 'github.com/' + repo + '/tree/main']) {
      assert.deepEqual(directory.search(catalog, query), filtered);
    }
  }
  assert.equal(directory.search(examples, 'FRONTEND-DESIGN')[0].name, 'frontend-design');
  assert.equal(directory.search(examples, 'pdf', 'openai/skills').length, 1);
  assert.equal(directory.search(examples, 'Anthropic pdf')[0].repo, 'anthropics/skills');
  assert.deepEqual(directory.search(examples, 'frontend-design', 'openai/skills'), []);
  assert.deepEqual(directory.search(catalog, 'https://github.com/unknown/skills'), []);
});

test('links reject untrusted repositories, unpinned revisions and paths outside skill folders', () => {
  for (const override of [
    { repo: 'openai/skills@other.example' }, { repo: 'other/skills' }, { revision: 'main' },
    { path: 'skills/../other' }, { path: 'skills/abc?q=1' }, { path: 'skills/%2E%2E' },
  ]) {
    assert.throws(() => directory.folderUrl({ ...catalog[0], ...override }), /Invalid official catalog entry/);
  }
});
