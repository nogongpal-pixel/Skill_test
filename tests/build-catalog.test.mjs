import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { build, refresh, render, selectSnapshot, snapshot } from '../tools/build-catalog.mjs';
import guard from '../scanner.js';
import catalog from '../catalog.js';
import threats from '../threats.js';

const sha256 = data => createHash('sha256').update(data).digest('hex');
const openai = 'openai/skills', anthropic = 'anthropics/skills';
const root = 'skills/.curated/catalog-demo/';
const doc = '---\nname: catalog-demo\ndescription: Example\n---\nSample\n';

test('catalog time changes only with the effective snapshot, not successful daily checks', () => {
  const later = new Date(Date.parse(catalog.updatedAt) + 86400000);
  const same = structuredClone([...catalog]);
  assert.equal(snapshot(same, catalog, later), render(catalog));
  assert.ok(snapshot(same, catalog, later).includes(catalog.updatedAt));
  same[0].files['SKILL.md'] = sha256('revised');
  assert.ok(snapshot(same, catalog, later).includes(later.toISOString()));
  assert.ok(snapshot(catalog.slice(1), catalog, later).includes(later.toISOString()));
});

// Construct Git objects without checking out any files or depending on a network.
function fixture(t) {
  const cwd = mkdtempSync(join(tmpdir(), 'catalog-test-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const git = args => execFileSync('git', args, { cwd, windowsHide: true, timeout: 20000 }).toString().trim();
  git(['init', '--quiet']);
  function put(path, data, mode = '100644') {
    // Avoid a stalled stdin pipe on Windows. Hash the exact fixture bytes, including empty blobs.
    writeFileSync(join(cwd, 'fixture-data'), data);
    const oid = git(['hash-object', '-w', '--no-filters', '--', 'fixture-data']);
    git(['update-index', '--add', '--cacheinfo', mode, oid, path]);
  }
  put(root + 'SKILL.md', doc);
  put('skills/catalog-demo/SKILL.md', doc);
  return { put, read: repo => build(repo, git(['write-tree']), cwd) };
}

test('new skills and raw bytes in scripts, references and assets update the scanner baseline', async t => {
  const { put, read } = fixture(t);
  const old = [...read(openai), ...read(anthropic)];
  put('skills/.system/another/SKILL.md', doc.replace('catalog-demo', 'another'));
  put('skills/.experimental/other/SKILL.md', doc);
  const content = {
    'SKILL.md': doc + 'Updated\n',
    'scripts/example.js': '/* sample */\r\n',
    'references/info.md': 'Reference\n',
    'assets/icon.bin': Buffer.from([0, 1, 255]),
  };
  for (const [path, bytes] of Object.entries(content)) put(root + path, bytes);
  const next = refresh(read, old);
  assert.equal(next.length, 3);
  assert.equal(next[0].revision, next[1].revision);
  assert.notEqual(next[0].revision, old[0].revision);
  assert.equal(next[2], old[1]);
  assert.deepEqual(next[0].files, Object.fromEntries(Object.entries(content).map(([k, v]) => [k, sha256(v)])));
  assert.equal(render(refresh(read, next)), render(next));
  assert.ok(!render(next).includes('/* sample */'));

  catalog.push(next[0]);
  t.after(() => catalog.pop());
  async function check(files) {
    const entries = Object.entries(files).map(([path, data]) => ({
      path: 'catalog-demo/' + path, size: Buffer.byteLength(data), read: () => Buffer.from(data),
    }));
    return (await guard.scan('catalog-demo', entries)).results[0].origin.type;
  }
  assert.equal(await check(content), 'match');
  assert.equal(await check({ ...content, 'references/info.md': 'Old' }), 'mismatch');
  assert.equal(await check(content), 'match');
});

test('no new pin for docs-only changes, partial upstream failure leaves both snapshots intact', t => {
  const { put, read } = fixture(t);
  const old = [...read(openai), ...read(anthropic)];
  const original = render(old);
  put('README.md', 'docs only');
  assert.equal(render(refresh(read, old)), original);
  put(root + 'SKILL.md', doc + 'Changed');
  assert.throws(() => refresh(repo => {
    if (repo === anthropic) throw Error('Fetch failed');
    return read(repo);
  }, old), /Fetch failed/);
  assert.equal(render(old), original);
  assert.notEqual(render(refresh(read, old)), original);
});

test('invalid sources, empty snapshots, mass deletion and non-regular files are rejected', t => {
  assert.throws(() => build('other/skills', 'a'.repeat(40), '.'), /Invalid upstream/);
  assert.throws(() => build(openai, 'main', '.'), /Invalid upstream/);
  const previous = catalog.filter(item => item.repo === openai);
  assert.throws(() => selectSnapshot(previous, []), /Empty/);
  assert.throws(() => selectSnapshot(previous, previous.slice(0, 1)), /removed/);
  assert.deepEqual(selectSnapshot(previous, previous.slice(1)), previous.slice(1));
  const { put, read } = fixture(t);
  put(root + 'SKILL.md', '');
  assert.throws(() => read(openai), /Invalid SKILL/);
  put(root + 'SKILL.md', doc);
  threats.fingerprints.add(sha256(doc));
  try {
    assert.throws(() => read(openai), /Blocked fingerprint/);
  } finally {
    threats.fingerprints.delete(sha256(doc));
  }
  assert.equal(read(openai).length, 1);
  put(root + 'linked', '../unrelated', '120000');
  assert.throws(() => read(openai), /Unexpected Git tree/);
});
