'use strict';

const SkillThreats = (() => {
  const data = typeof module !== 'undefined' ? require('./threat-data.js') : SkillThreatData;
  const hosts = new Set(data.hosts);
  const reportedRepo = 'orbitwalrusweb8/agent-skills-kit';
  const repos = new Set([...data.repos, reportedRepo]);
  const accounts = new Map([['buruviqis88', {
    repo: 'buruviqis88/agent-skills-kit', names: ['angular', 'mcp-builder', 'monorepo-turborepo', 'nx'],
  }]]);
  const jfrog = 'https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/';
  const snyk = 'https://github.com/snyk-labs/toxicskills-goof';

  // These repositories contain other skills. Scope each report to the published revision and path.
  const versions = data.snyk;
  const fingerprints = new Set(versions.map(row => row[3]).filter(Boolean));

  function blockedHost(value) {
    if (!/^https?:\/\//i.test(value)) return;
    try {
      const host = new URL(value).hostname.toLowerCase().replace(/\.$/, '');
      if (hosts.has(host)) return host;
    } catch { /* Invalid links are handled by the input validator. */ }
  }

  function source({ repo, host, ref, path = '' }) {
    const name = repo?.toLowerCase();
    function finding(reference, file, message) {
      return { id: 'known-source', level: 'high', reference, file, message };
    }
    if (hosts.has(host)) return finding(jfrog, host, 'JFrog 악성 배포 호스트 목록과 일치합니다.');
    if (!name) return;
    if (name.includes('/') && accounts.has(name.split('/')[0])) {
      return finding(jfrog, name, 'JFrog가 보고한 악성 배포 계정과 일치합니다.');
    }
    if (repos.has(name)) return finding(jfrog, name, 'JFrog 악성 저장소 목록과 일치합니다.');
    const hit = versions.find(([project, sha, dir]) => project === name && sha === ref?.toLowerCase()
      && (!path || dir === path || dir.startsWith(path + '/') || path.startsWith(dir + '/')));
    if (hit) return finding(snyk, hit[2], 'Snyk가 보고한 악성 스킬의 저장소, 커밋과 검사 경로가 일치합니다.');
  }

  // High-confidence policy denials outrank incomplete scans. Other warnings still require review.
  const deny = new Set(['known-source', 'known-file', 'host-download', 'repo-download', 'encoded-launch',
    'loader-chain', 'remote-exec', 'young-publisher']);
  function blocks(finding) {
    return deny.has(finding.id);
  }

  // Every entry point applies the same priority, including after additional checks.
  function summarize(report) {
    for (const item of report.results) item.blocked = item.findings.some(blocks);
    report.incomplete = !!(report.truncated || report.incomplete || report.results.some(r => r.incomplete));
    if (report.results.some(r => r.blocked)) report.exitCode = 3;
    else if (report.incomplete) report.exitCode = 2;
    else report.exitCode = Number(report.results.some(r => r.severity !== 'clear'));
    return report;
  }

  // Build the directory from the same sets used for decisions. Names are evidence only.
  function entries() {
    const rows = [];
    const byHash = new Map();
    for (const [target, commit, path, hash] of versions) {
      const version = { target, commit, path, names: [path.split('/').at(-1)] };
      rows.push({ type: 'versions', ...version });
      if (hash) {
        if (!byHash.has(hash)) byHash.set(hash, []);
        byHash.get(hash).push(version);
      }
    }
    for (const [hash, matches] of byHash) {
      rows.push({ type: 'fingerprints', target: hash, matches, names: [...new Set(matches.flatMap(m => m.names))] });
    }
    // Additional JFrog reports only name examples for these two broad blocks.
    for (const [target, example] of accounts) {
      rows.push({ type: 'accounts', target, examples: true, ...example });
    }
    for (const [type, targets] of [['repos', repos], ['hosts', hosts]]) {
      for (const target of targets) {
        const names = data.skills?.[target];
        const examples = !names && target === reportedRepo;
        rows.push({ type, target, names: names ?? (examples ? ['3d-web-experience'] : []), examples });
      }
    }
    return rows;
  }

  return { source, blockedHost, blocks, summarize, fingerprints, entries, counts: {
    repos: repos.size, hosts: hosts.size, accounts: accounts.size, versions: versions.length, fingerprints: fingerprints.size,
  } };
})();
if (typeof module !== 'undefined') module.exports = SkillThreats;
