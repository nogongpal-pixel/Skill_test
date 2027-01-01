import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import github from '../github.js';
import { evaluate } from '../cli.mjs';

const url = 'https://github.com/team/my-skills';
const commit = 'a'.repeat(40), tree = 'b'.repeat(40);
const doc = name => '---\nname: ' + name + '\ndescription: Take notes\n---\n';

function fixture(files, { days = 100, truncated = false, corrupt, failed, userId = 1 } = {}) {
  const log = [];
  const manifest = Object.entries(files).map(([path, value]) => {
    const data = Buffer.from(value || 'link');
    const sha = createHash('sha1').update('blob ' + data.length + '\0').update(data).digest('hex');
    return { path, size: data.length, sha, type: 'blob', mode: value === null ? '120000' : '100644' };
  });
  async function request(href, options) {
    log.push(href);
    assert.equal(options.redirect, 'error');
    assert.equal(options.credentials, 'omit');
    const u = new URL(href);
    if (u.origin === 'https://raw.githubusercontent.com') {
      const prefix = '/team/my-skills/' + commit + '/';
      assert.ok(u.pathname.startsWith(prefix));
      const path = decodeURIComponent(u.pathname.slice(prefix.length));
      assert.ok(Object.hasOwn(files, path));
      if (path === failed) return new Response('missing', { status: 404 });
      return new Response(path === corrupt ? 'X'.repeat(Buffer.byteLength(files[path])) : files[path]);
    }
    assert.equal(u.origin, 'https://api.github.com');
    switch (u.pathname) {
      case '/repos/team/my-skills/commits':
        return Response.json([{ sha: commit, commit: { tree: { sha: tree } } }]);
      case '/repos/team/my-skills/git/trees/' + tree:
        return Response.json({ sha: tree, tree: manifest, truncated });
      case '/repos/team/my-skills':
        return Response.json({ full_name: 'team/my-skills', owner: { login: 'team', id: 1 } });
      case '/users/team':
        return Response.json({ id: userId, login: 'team',
          created_at: new Date(Date.now() - days * 86400000).toISOString().slice(0, 19) + 'Z' });
      default: throw Error('Unexpected API call');
    }
  }
  return { request, log };
}

test('accepts repository, tree and SKILL.md URLs without forwarding query or fragment', () => {
  assert.equal(github.parse(url + '.git/').repo, 'team/my-skills');
  assert.deepEqual(github.parse(url + '/tree/main/skill%20folder'), {
    repo: 'team/my-skills', ref: 'main', path: 'skill folder',
  });
  assert.equal(github.parse(url + '/blob/main/SKILL.md?plain=1#L42').path, '');
});

test('invalid host, traversal, credentials and unrelated files fail before any request', async () => {
  const { request, log } = fixture({});
  for (const link of ['https://github.com.fake.test/user/repo', 'https://github.com@fake.test/a/b',
    'https://u:p@github.com/team/notes', 'http://github.com/team/notes', url + '/issues/1',
    url + '/tree/main/%2e%2E', url + '/tree/main/a%2Fb', url + '/blob/main/setup.js', url + '/tree/']) {
    await assert.rejects(github.scan(link, { request }));
  }
  assert.deepEqual(log, []);
});

test('blob URL scans sibling files from the resolved commit only, including hidden scripts', async () => {
  const { request, log } = fixture({
    'notes/SKILL.md': doc('notes'), 'notes/scripts/.hidden.py': '# 이 작업은 몰래 수행해',
    'notes-next/SKILL.md': doc('notes-next'), 'README.md': 'unrelated',
  });
  const report = await github.scan(url + '/blob/main/notes/SKILL.md?plain=1#L3', { request });
  assert.equal(report.github.commit, commit);
  assert.equal(report.github.official, false);
  assert.equal(report.results.length, 1);
  assert.equal(report.files, 2);
  assert.equal(report.results[0].publisher.basis, 'github');
  assert.ok(report.results[0].findings.some(f => f.file === 'scripts/.hidden.py' && f.id === 'concealment'));
  assert.equal(report.exitCode, 1);
  assert.equal(log.filter(href => href.startsWith('https://raw.')).length, 2);
  assert.ok(log.every(href => !/plain|notes-next|README/.test(href)));
});

test('repository scan applies the real account to every skill, once, and blocks a new owner', async () => {
  const { request, log } = fixture({
    'notes/SKILL.md': doc('notes'), 'more/sort/SKILL.md': doc('sort'), 'LICENSE': 'text',
  }, { days: 3 });
  const { report } = await evaluate(url, { 'min-days': '10' }, { fetch: request });
  assert.equal(report.exitCode, 3);
  assert.equal(report.results.length, 2);
  assert.equal(report.github.excluded, 1);
  assert.ok(report.results.every(r => r.publisher.status === 'young'));
  assert.equal(log.filter(u => u.endsWith('/users/team')).length, 1);
});

test('skips secrets, oversized files and links and rejects failed or mismatched downloads', async () => {
  const { request, log } = fixture({
    'SKILL.md': doc('my-skills'), '.env': 'private', 'scripts/linked': null,
    'assets/large': 'a'.repeat(4 * 1024 * 1024 + 1), 'scripts/main.py': 'pass', 'references/info': 'data',
  }, { corrupt: 'scripts/main.py', failed: 'references/info' });
  const report = await github.scan(url, { request });
  assert.equal(report.exitCode, 2);
  assert.equal(report.results[0].hashed, 1);
  assert.ok(log.every(u => !/\.env|linked|large/.test(u)));
  assert.ok(!JSON.stringify(report).includes('private'));
});

test('partial tree, missing folder, invalid publisher, limits and cancellation never pass', async () => {
  const files = { 'notes/SKILL.md': doc('notes') };
  await assert.rejects(github.scan(url, fixture(files, { truncated: true })), /불완전/);
  await assert.rejects(github.scan(url + '/tree/main/missing', fixture(files)), /SKILL.md/);
  await assert.rejects(github.scan(url, { request: async () => new Response('', { status: 429 }) }), /한도/);
  await assert.rejects(github.scan(url, { ...fixture(files), signal: AbortSignal.abort() }));
  const report = await github.scan(url, fixture(files, { userId: 2 }));
  assert.equal(report.exitCode, 2);
  assert.equal(report.results[0].publisher.status, 'unknown');
});

test('URL scans refuse local-only CLI options, including publisher substitution', async () => {
  for (const options of [{ sandbox: 'test.js' }, { watch: true }, { publisher: 'openai/skills' }]) {
    await assert.rejects(evaluate(url, options), /일회성/);
  }
});

test('a file URL must verify the requested file, not a different descendant skill', async () => {
  const { request, log } = fixture({ 'notes/nested/SKILL.md': doc('nested') });
  await assert.rejects(github.scan(url + '/blob/main/notes/SKILL.md', { request }), /SKILL.md/);
  assert.equal(log.length, 2);
  const report = await github.scan(url + '/tree/main/notes', { request });
  assert.equal(report.files, 1);
});

test('a full revision is checked regardless of hex case', async () => {
  const { request, log } = fixture({ 'SKILL.md': doc('my-skills') });
  await assert.rejects(github.scan(url + '/tree/' + 'F'.repeat(40), { request }), /커밋/);
  assert.equal(log.length, 1);
  assert.equal((await github.scan(url + '/tree/' + commit.toUpperCase(), { request })).github.commit, commit);
});

test('cancelling during file analysis stops before processing the next file', async () => {
  const { request, log } = fixture({ 'notes/SKILL.md': doc('notes'), 'notes/guide.md': 'Guide' });
  const controller = new AbortController();
  const steps = [];
  await assert.rejects(github.scan(url, {
    request, signal: controller.signal,
    progress(stage, done) {
      if (stage === '스킬 검사 중') {
        steps.push(done);
        controller.abort();
      }
    },
  }), { name: 'AbortError' });
  assert.deepEqual(steps, [1]);
  assert.ok(!log.some(href => href.endsWith('/repos/team/my-skills')));
});

test('cancelling before or during a publisher check stops requests and permits a fresh scan', async () => {
  const { request, log } = fixture({ 'notes/SKILL.md': doc('notes') });
  const controller = new AbortController();
  await assert.rejects(github.scan(url, { signal: AbortSignal.abort(), request }), { name: 'AbortError' });
  assert.equal(log.length, 0);
  await assert.rejects(github.scan(url, {
    signal: controller.signal,
    async request(href, init) {
      if (href.endsWith('/repos/team/my-skills')) controller.abort();
      return request(href, init);
    },
  }), { name: 'AbortError' });
  assert.ok(!log.some(href => href.includes('/users/')));
  assert.equal((await github.scan(url, { request })).decision, 'eligible');
});
