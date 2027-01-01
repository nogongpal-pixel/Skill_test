import test from 'node:test';
import assert from 'node:assert/strict';
import { linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { prepare } from '../apps/prepare.mjs';
import feeds from '../apps/updates.js';
import catalog from '../catalog.js';
import threats from '../threat-data.js';

const base = { catalog, stamp: catalog.updatedAt, threats };
const source = name => readFileSync(new URL('../' + name + '.js', import.meta.url), 'utf8');
const official = source('catalog');
const blocked = source('threat-data');
const sha = 'f'.repeat(40);

test('the website links directly to each desktop package for the displayed version', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const downloads = html.match(/<section id="downloads"[\s\S]*?<\/section>/)?.[0];
  assert.ok(downloads);
  const version = downloads.match(/v(\d+\.\d+\.\d+) · x64/)?.[1];
  assert.equal(version, JSON.parse(readFileSync(new URL('../apps/desktop/package.json', import.meta.url), 'utf8')).version);
  const base = 'https://github.com/nogongpal-pixel/Skill-Guard/releases/download/v' + version + '/Skill-Guard-' + version + '-';
  const links = Array.from(downloads.matchAll(/<a href="([^"]+)" download/g), match => match[1]);
  assert.deepEqual(links, ['win-x64.exe', 'linux-x64.deb', 'linux-x64.tar.gz'].map(name => base + name));
});

test('staging rejects links before modifying existing files and recovers in a clean directory', t => {
  const dir = mkdtempSync(join(tmpdir(), 'guard-stage-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const out = join(dir, 'web');
  const external = join(dir, 'outside');
  mkdirSync(out);
  writeFileSync(external, 'unchanged');
  const link = join(out, 'app.js');
  linkSync(external, link);
  assert.throws(() => prepare(out), /Unexpected file/);
  assert.equal(readFileSync(external, 'utf8'), 'unchanged');
  rmSync(link);
  const alias = join(dir, 'alias');
  symlinkSync(out, alias, process.platform === 'win32' ? 'junction' : 'dir');
  assert.throws(() => prepare(alias), /output directory/);
  prepare(out);
  assert.equal(readFileSync(join(out, 'app.js'), 'utf8'), source('app').replaceAll('\r\n', '\n'));
  const html = readFileSync(join(out, 'index.html'), 'utf8');
  assert.ok(html.includes('src="updates.js"'));
  assert.ok(!html.includes('/releases/download/'));
});

test('desktop uses data only and pins both lists to the same Pages commit', async () => {
  const calls = [];
  const received = await feeds.update(base, async (url, options) => {
    assert.equal(options.credentials, 'omit');
    assert.equal(options.redirect, 'error');
    assert.equal(options.redirect, 'error');
    calls.push(url);
    if (url.startsWith('https://api.github.com/')) return Response.json({ sha });
    return new Response(url.endsWith('catalog.js') ? official : blocked);
  });
  assert.deepEqual(received, base);
  assert.equal(calls.length, 3);
  assert.equal(calls[0], 'https://api.github.com/repos/nogongpal-pixel/Skill-Guard/commits/gh-pages');
  assert.ok(calls.slice(1).every(url => url.startsWith('https://raw.githubusercontent.com/nogongpal-pixel/Skill-Guard/' + sha + '/')));
  assert.deepEqual(feeds.decode(official + '\nthrow Error("never execute");', blocked, base), base);
});

test('a denied, missing, or truncated list cannot partially update the installed data', async () => {
  for (const response of [new Response(null, { status: 403 }), Response.json({ sha: 'main' })]) {
    await assert.rejects(feeds.update(base, async () => response));
  }
  await assert.rejects(feeds.update(base, async url => url.includes('api.github.com')
    ? Response.json({ sha }) : new Response(url.endsWith('catalog.js') ? official : blocked.slice(0, 90))));
  assert.deepEqual(feeds.decode(official, blocked, base), base);
});

test('invalid catalog paths, downgrades and lost blocking data reject the entire pair', () => {
  for (const change of [
    data => { data.catalog[0].path = 'skills/../outside'; },
    data => { data.catalog[0].repo = 'other/skills'; },
    data => { data.catalog[0].files['SKILL.md'] = 'invalid'; },
    data => { data.stamp = new Date(0).toISOString(); },
    data => { data.threats.snyk = []; },
    data => { data.threats.hosts = []; },
    data => { data.threats.repos = data.threats.repos.map((_, i) => 'other/project-' + i); },
  ]) {
    const invalid = structuredClone(base);
    change(invalid);
    assert.throws(() => feeds.validate(invalid, base));
  }
  const newer = structuredClone(base);
  newer.stamp = new Date(Date.parse(base.stamp) + 86400000).toISOString();
  newer.catalog[0].files['SKILL.md'] = 'a'.repeat(64);
  assert.equal(feeds.validate(newer, base).stamp, newer.stamp);
});

test('an update rejects conflicting, duplicate or malformed data before it reaches the UI', () => {
  const known = threats.snyk.find(row => row[3])?.[3];
  assert.ok(known);
  for (const [name, change] of [
    ['hash with wrong type', data => { data.catalog[0].files['SKILL.md'] = [known]; }],
    ['invalid official folder', data => {
      data.catalog[0].name = '-notes';
      data.catalog[0].path = 'skills/.curated/-notes';
    }],
    ['blocked file in catalog', data => { data.catalog[0].files['SKILL.md'] = known; }],
    ['duplicate Snyk version', data => { data.threats.snyk.push(data.threats.snyk[0]); }],
    ['missing Snyk path', data => { data.threats.snyk.push(['team/notes', sha, '', null]); }],
    ['invalid identifier', data => { data.threats.skills[data.threats.repos[0]] = ['']; }],
    ['unknown code path', data => { data.catalog[0].files['..\\other'] = known; }],
    ['invalid commit type', data => { data.catalog[0].revision = [sha]; }],
  ]) {
    const invalid = structuredClone(base);
    change(invalid);
    assert.throws(() => feeds.validate(invalid, base), name);
  }
  assert.equal(feeds.validate(base, base), base);
});
