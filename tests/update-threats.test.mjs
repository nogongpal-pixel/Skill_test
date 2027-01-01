import test from 'node:test';
import assert from 'node:assert/strict';
import { refresh } from '../tools/update-threats.mjs';

const previous = {
  hosts: ['a.example.test', 'b.example.test', 'c.example.test', 'd.example.test', 'e.example.test'],
  repos: ['team/notes-kit'],
};
const hostCsv = (hosts = previous.hosts) => ['host,skill,digest,url',
  ...hosts.map(host => host + ',notes,,')].join('\n');
const repoCsv = 'repo,skill,helper_sha256_prefix,repo_status\nteam/notes-kit,doc,,deleted';

function update({ hosts = hostCsv(), repos = repoCsv, status = 200 } = {}) {
  return refresh({ previous, request: async (url, options) => {
    assert.equal(options.redirect, 'error');
    assert.equal(options.credentials, 'omit');
    const u = new URL(url);
    assert.equal(u.origin, 'https://research.jfrog.com');
    assert.match(u.pathname, /^\/leaderboardcoup-skills-sh-campaign-(?:windows-infostealer-campaign|github-kit)-skills\.csv$/);
    return u.pathname.includes('github-kit') ? new Response(repos, { status }) : new Response(hosts);
  } });
}

test('reordered, duplicate and case-only records and changing metadata do not trigger a deployment', async () => {
  const hosts = hostCsv([...previous.hosts].reverse()) + '\n"A.example.test","skill,with,comma",,https://example.invalid';
  const repos = repoCsv + '\nTEAM/NOTES-KIT,doc,1234,"new, ""quoted"" status"';
  assert.equal(await update({ hosts, repos }), null);
});

test('additions and small removals produce a deterministic data-only snapshot', async () => {
  const hosts = hostCsv([...previous.hosts.slice(1), 'added.example.test']);
  const repos = repoCsv + '\nTEAM/Added,skill,,ok';
  const snapshot = await update({ hosts, repos });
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
