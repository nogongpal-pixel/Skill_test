import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { refresh, references } from '../tools/update-threats.mjs';
import { due, monthKST } from '../tools/monthly-audit.mjs';

const commit = '1'.repeat(40);
const ref = '- https://github.com/Team/Test/blob/' + commit + '/skills/notes/SKILL.md?plain=1#L3';
const heading = '### Refs\n\nThe following are references for malicious skills still hosted on GitHub:\n';
const listed = heading + ref + '\n- https://github.com/search?q=unused';
const document = '---\nname: notes\ndescription: Write notes\n---\nExample\n';
const hash = createHash('sha256').update(document).digest('hex');

const previous = {
  updatedAt: '2026-12-01T00:00:00.000Z',
  hosts: ['a.example.test', 'b.example.test', 'c.example.test', 'd.example.test', 'e.example.test'],
  repos: ['team/notes-kit'],
  snyk: [['team/test', commit, 'skills/notes', hash]],
};
previous.skills = Object.fromEntries(previous.hosts.map(host => [host, ['notes']]));
previous.skills['team/notes-kit'] = ['doc'];
const hostCsv = (hosts = previous.hosts) => ['host,skill,digest,url',
  ...hosts.map(host => host + ',notes,,')].join('\n');
const repoCsv = 'repo,skill,helper_sha256_prefix,repo_status\nteam/notes-kit,doc,,deleted';

function update({ hosts = hostCsv(), repos = repoCsv, status = 200, readme = listed, body = document,
  fileStatus = 200, metrics, snyk = previous.snyk } = {}) {
  return refresh({ previous: { ...previous, snyk }, metrics, now: new Date('2027-01-01T00:00:00Z'), request: async (url, options) => {
    assert.equal(options.redirect, 'error');
    assert.equal(options.credentials, 'omit');
    if (url === 'https://raw.githubusercontent.com/snyk-labs/toxicskills-goof/main/README.md') return new Response(readme);
    if (url === 'https://raw.githubusercontent.com/team/test/' + commit + '/skills/notes/SKILL.md') {
      return new Response(body, { status: fileStatus });
    }
    const u = new URL(url);
    assert.equal(u.origin, 'https://research.jfrog.com');
    assert.match(u.pathname, /^\/leaderboardcoup-skills-sh-campaign-(?:windows-infostealer-campaign|github-kit)-skills\.csv$/);
    return u.pathname.includes('github-kit') ? new Response(repos, { status }) : new Response(hosts);
  } });
}

test('reordered, duplicate and case-only records and changing metadata do not trigger a deployment', async () => {
  const hosts = hostCsv([...previous.hosts].reverse()) + '\n"A.example.test","notes",,https://example.invalid';
  const repos = repoCsv + '\nTEAM/NOTES-KIT,doc,1234,"new, ""quoted"" status"';
  assert.equal(await update({ hosts, repos }), null);
});

test('name-only changes publish sorted, deduplicated search data without changing the block date', async () => {
  const repos = repoCsv + '\nteam/notes-kit,also-notes,,ok\nteam/notes-kit,also-notes,,ok';
  const result = await update({ repos });
  assert.ok(result.includes('"team/notes-kit": ["also-notes","doc"]'));
  assert.ok(result.includes(previous.updatedAt));
  assert.ok(!result.includes('also-notes,,ok'));
  await assert.rejects(update({ repos: repoCsv + '\nteam/notes-kit,<script>,,bad' }));
});

test('only explicit, pinned Snyk skill references are considered', () => {
  assert.equal(references('## Examples\n' + ref + '\n' + listed + '\n' + ref + '\n## Other\ninvalid').size, 1);
  for (const bad of [ref.replace(commit, 'main'), ref.replace('github.com', 'github.com.evil.test'),
    ref.replace('skills/notes', '../notes'), ref.replace('skills/notes', 'skills/%2e%2e'),
    ref.replace('Team/Test', 'anthropics/skills'), ref.replace('SKILL.md', '.env'), '']) {
    assert.throws(() => references(heading + bad));
  }
  assert.throws(() => references(listed.replace('malicious', 'regular')));
});

test('new pinned documents generate data-only hashes without embedding their content', async () => {
  const metrics = {};
  const result = await update({ snyk: [], metrics });
  assert.ok(result.includes(JSON.stringify(previous.snyk[0])));
  assert.ok(!result.includes('Write notes'));
  assert.equal(metrics.snyk.available, 1);
  assert.equal(metrics.snyk.unavailable, 0);
  assert.match(metrics.snyk.sourceSha256, /^[0-9a-f]{64}$/);
  const absent = await update({ snyk: [], fileStatus: 404 });
  assert.ok(absent.includes(JSON.stringify(['team/test', commit, 'skills/notes', null])));
});

test('removed references and missing files keep previous denials, recovery adds missing hashes', async () => {
  for (const fileStatus of [404, 410, 451]) assert.equal(await update({ fileStatus }), null);
  const missing = [['team/test', commit, 'skills/notes', null]];
  assert.ok((await update({ snyk: missing })).includes(hash));
  const retired = ['team/retired', 'a'.repeat(40), 'skills/other', null];
  const result = await update({ snyk: [retired, ...missing] });
  assert.ok(result.includes(JSON.stringify(retired)));
});

test('Snyk feed or digest failure rejects the whole candidate including JFrog changes', async () => {
  for (const input of [{ readme: '<html>not a feed</html>' }, { fileStatus: 403 }, { fileStatus: 503 },
    { body: document + 'changed' }, { body: '<html>login</html>', snyk: [] },
    { body: new Uint8Array([255]) }, { body: 'x'.repeat(4 * 1024 * 1024 + 1) }]) {
    await assert.rejects(update({ hosts: hostCsv([...previous.hosts, 'added.example.test']), ...input }));
  }
  assert.equal(await update(), null);
});

test('monthly audits cross the KST month boundary and record a recovery only once', () => {
  const december = new Date('2026-12-31T14:59:59Z'), january = new Date('2026-12-31T15:00:00Z');
  assert.equal(monthKST(december), '2026-12');
  assert.equal(monthKST(january), '2027-01');
  assert.equal(due(null, december), true);
  const previous = { month: '2026-12', status: 'success' };
  assert.equal(due(previous, december), false);
  assert.equal(due(previous, january), true);
  previous.status = 'failure';
  assert.equal(due(previous, december, 'failure'), false);
  assert.equal(due(previous, december, 'success'), true);
});

test('additions and small removals produce a deterministic data-only snapshot', async () => {
  const hosts = hostCsv([...previous.hosts.slice(1), 'added.example.test']);
  const repos = repoCsv + '\nTEAM/Added,skill,,ok';
  const snapshot = await update({ hosts, repos });
  assert.ok(snapshot.includes('updatedAt: "2027-01-01T00:00:00.000Z"'));
  assert.equal(snapshot, await update({ hosts, repos }));
  assert.match(snapshot, /"added\.example\.test",/);
  assert.doesNotMatch(snapshot, /"a\.example\.test"/);
  assert.match(snapshot, /"team\/added",\n    "team\/notes-kit"/);
  assert.equal(snapshot.match(/CSV SHA-256 [a-f0-9]{64}/g).length, 2);
  assert.doesNotMatch(snapshot, /,skill,,ok/);
});

test('failed second feed, unexpected schema, empty, truncated or poisoned inputs abort the update', async () => {
  for (const change of [
    { hosts: hostCsv([...previous.hosts, 'new.example.test']), status: 403 },
    { status: 302 }, { status: 503 }, { repos: '<html>not a feed</html>' },
    { hosts: hostCsv([]) }, { hosts: hostCsv(previous.hosts.slice(2)) },
    { hosts: hostCsv([...previous.hosts, 'user@bad.example']) },
    { hosts: hostCsv([...previous.hosts, 'api.github.com']) },
    { repos: repoCsv + '\ninvalid' }, { repos: repoCsv + '\nteam/repo,doc,,"broken' },
    { repos: repoCsv + '\nteam/../x,notes,,bad' }, { repos: repoCsv + '\nOPENAI/skills,doc,,bad' },
    { repos: repoCsv + '\nteam/bad";,doc,,bad' }, { repos: new Uint8Array([255]) },
    { repos: 'a'.repeat(8 * 1024 * 1024 + 1) },
  ]) await assert.rejects(update(change));
  assert.equal(await update(), null);
});
