import { createHash } from 'node:crypto';
import { appendFile, writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import current from '../threat-data.js';
import catalog from '../catalog.js';

const feeds = [
  {
    key: 'hosts', header: 'host,skill,digest,url',
    url: 'https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv',
    valid: value => value.length <= 253 && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(value)
      && !/(^|\.)(github\.com|githubusercontent\.com|github\.io)$/.test(value),
  },
  {
    key: 'repos', header: 'repo,skill,helper_sha256_prefix,repo_status',
    url: 'https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-github-kit-skills.csv',
    valid: value => /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9_.-]{1,100}$/.test(value)
      && !/\/\.{1,2}$/.test(value) && !['openai/skills', 'anthropics/skills'].includes(value),
  },
];

const snykUrl = 'https://raw.githubusercontent.com/snyk-labs/toxicskills-goof/main/README.md';
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
async function readBytes(url, request, limit, optional = false) {
  const response = await request(url, {
    redirect: 'error', credentials: 'omit', signal: AbortSignal.timeout(optional ? 10000 : 30000),
  });
  if (!response.redirected && optional && [404, 410, 451].includes(response.status)) {
    await response.body?.cancel();
    return null;
  }
  if (response.status !== 200 || response.redirected || !response.body) {
    throw Error(new URL(url).hostname + ' download failed (HTTP ' + response.status + ')');
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.byteLength;
    if (size > limit) throw Error('Response exceeds size limit');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function download(feed, request) {
  const bytes = await readBytes(feed.url, request, 8 * 1024 * 1024);
  const csv = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  const lines = csv.trimEnd().split(/\r?\n/);
  if (lines.shift() !== feed.header) throw Error(feed.key + ' CSV schema changed');
  const bySource = new Map();
  // Accept quoted fields and escaped quotes. Fail closed on broken or multiline records.
  const field = /(?:"((?:[^"]|"")*)"|([^",\r\n]*))(?:,|$)/gy;
  for (const [i, line] of lines.entries()) {
    const fields = [];
    field.lastIndex = 0;
    for (;;) {
      const match = field.exec(line);
      if (!match || fields.length >= 4) throw Error(feed.key + ' malformed row ' + (i + 2));
      fields.push(match[1] ?? match[2]);
      if (!match[0].endsWith(',')) break;
    }
    const value = fields[0].trim().toLowerCase();
    // Some JFrog observations have no helper digest or download URL.
    const name = fields[1]?.trim() ?? '';
    if (fields.length !== 4 || !/^[\p{L}\p{N}_.-]{1,128}$/u.test(name) || !feed.valid(value)) {
      throw Error(feed.key + ' invalid row ' + (i + 2));
    }
    if (!bySource.has(value)) bySource.set(value, new Set());
    bySource.get(value).add(name);
  }
  return { bySource, digest: sha256(bytes) };
}

// Only the explicitly labelled malicious references are evidence. Never follow arbitrary links.
export function references(markdown) {
  const section = markdown.replaceAll('\r\n', '\n').split(/^### Refs[ \t]*$/m);
  if (section.length !== 2) throw Error('Unexpected Snyk reference section');
  const [heading, ...lines] = section[1].split(/^#{1,6} /m)[0].trim().split('\n');
  if (heading.trim() !== 'The following are references for malicious skills still hosted on GitHub:') {
    throw Error('Snyk reference label changed');
  }
  const entries = new Map();
  for (const line of lines) {
    if (!line.trim() || /^- https:\/\/github\.com\/search\?/.test(line)) continue;
    const match = /^- https:\/\/github\.com\/([a-z0-9-]{1,39}\/[a-z0-9_.-]{1,100})\/blob\/([0-9a-f]{40})\/([a-z0-9_./-]{1,512})\/SKILL\.md(?:[?#]\S*)?$/i.exec(line.trim());
    if (!match) throw Error('Expected a pinned GitHub SKILL.md reference');
    const [, project, commit, dir] = match;
    const repo = project.toLowerCase();
    if ([...repo.split('/'), ...dir.split('/')].some(p => !p || p === '.' || p === '..')
        || catalog.some(item => item.repo === repo)) throw Error('Invalid or protected Snyk target');
    const key = [repo, commit.toLowerCase(), dir];
    entries.set(JSON.stringify(key), key);
  }
  if (!entries.size || entries.size > 50) throw Error('Unexpected Snyk reference count');
  return entries;
}

async function snykSnapshot(previous, request, metrics) {
  const source = await readBytes(snykUrl, request, 512 * 1024);
  const listed = references(new TextDecoder('utf-8', { fatal: true }).decode(source));
  // Preserve identified malicious versions even if a repository or its citation disappears.
  const entries = new Map(previous.map(row => [JSON.stringify(row.slice(0, 3)), row]));
  let available = 0;
  for (const [key, [repo, commit, dir]] of listed) {
    const existing = entries.get(key)?.[3] ?? null;
    const bytes = await readBytes('https://raw.githubusercontent.com/' + repo + '/' + commit + '/' + dir + '/SKILL.md',
      request, 4 * 1024 * 1024, true);
    let digest = existing;
    if (bytes) {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      if (!/^---[ \t]*\r?\n[\s\S]*?\r?\n---[ \t]*\r?\n/.test(text) || text.includes('\0')) {
        throw Error('Invalid SKILL.md response');
      }
      digest = sha256(bytes);
      if (existing && digest !== existing) throw Error('Snyk pinned file digest changed');
      if (catalog.some(item => Object.values(item.files).includes(digest))) throw Error('Official file digest');
      available++;
    }
    entries.set(key, [repo, commit, dir, digest]);
  }
  metrics.snyk = { sourceSha256: sha256(source), listed: listed.size, available, unavailable: listed.size - available };
  console.log('Snyk: ' + listed.size + ' pinned references, ' + available + ' readable files, ' + entries.size + ' retained versions');
  return [...entries.keys()].sort().map(key => entries.get(key));
}

export async function refresh({ request = fetch, previous = current, metrics = {}, now = new Date() } = {}) {
  const sections = [];
  const skills = {};
  let changed = false;
  for (const feed of feeds) {
    const { bySource, digest } = await download(feed, request);
    const old = previous[feed.key];
    const removed = old.filter(value => !bySource.has(value)).length;
    const added = bySource.size - old.length + removed;
    if (bySource.size === 0 || removed > old.length * 0.2) {
      throw Error(feed.key + ' empty or over 20% of existing indicators removed. Review the feed manually.');
    }
    changed ||= removed > 0 || added > 0;
    metrics[feed.key] = { sourceSha256: digest, count: bySource.size };
    const values = [...bySource.keys()].sort();
    for (const key of values) skills[key] = [...bySource.get(key)].sort();
    sections.push([
      '  // ' + feed.url, '  // CSV SHA-256 ' + digest, '  ' + feed.key + ': [',
      ...values.map(value => '    ' + JSON.stringify(value) + ','), '  ],',
    ].join('\n'));
    console.log(feed.key + ' ' + values.length + ' (+' + added + ' -' + removed + ')');
  }
  const versions = await snykSnapshot(previous.snyk, request, metrics);
  changed ||= JSON.stringify(versions) !== JSON.stringify(previous.snyk);
  sections.push([
    '  // ' + snykUrl, '  // Repository, commit, skill directory, SHA-256 of SKILL.md (null if unavailable).',
    '  snyk: [', ...versions.map(row => '    ' + JSON.stringify(row) + ','), '  ],',
  ].join('\n'));
  // Reported names are searchable evidence, never independent denial criteria.
  if (!changed && JSON.stringify(skills) === JSON.stringify(previous.skills)) return null;
  sections.push([
    '  // JFrog skill names by source, for display and search only.', '  skills: {',
    ...Object.entries(skills).map(([key, names]) => '    ' + JSON.stringify(key) + ': ' + JSON.stringify(names) + ','),
    '  },',
  ].join('\n'));
  const updatedAt = changed || !previous.updatedAt ? now.toISOString() : previous.updatedAt;
  return [
    "'use strict';", '',
    '// Generated by tools/update-threats.mjs from JFrog LeaderboardCoup and Snyk ToxicSkills.',
    '// Static data for offline comparison. Never navigate to these indicators.',
    'const SkillThreatData = {', '  updatedAt: ' + JSON.stringify(updatedAt) + ',', ...sections, '};',
    "if (typeof module !== 'undefined') module.exports = SkillThreatData;", '',
  ].join('\n');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const metrics = {};
  const snapshot = await refresh({ metrics });
  if (snapshot) await writeFile(new URL('../threat-data.js', import.meta.url), snapshot);
  else console.log('No indicator changes.');
  if (process.env.GITHUB_OUTPUT) await appendFile(process.env.GITHUB_OUTPUT, 'metrics=' + JSON.stringify(metrics) + '\n');
}
