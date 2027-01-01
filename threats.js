'use strict';

const SkillThreats = (() => {
  const data = typeof module !== 'undefined' ? require('./threat-data.js') : SkillThreatData;
  const hosts = new Set(data.hosts);
  const repos = new Set([...data.repos, 'orbitwalrusweb8/agent-skills-kit']);
  const accounts = new Set(['buruviqis88']);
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
  const deny = new Set(['known-source', 'known-file', 'host-download', 'encoded-launch',
    'loader-chain', 'remote-exec', 'young-publisher']);
  function blocks(finding) {
    return deny.has(finding.id);
  }

  return { source, blockedHost, blocks, fingerprints, counts: {
    repos: repos.size, hosts: hosts.size, accounts: accounts.size, versions: versions.length, fingerprints: fingerprints.size,
  } };
})();
if (typeof module !== 'undefined') module.exports = SkillThreats;
