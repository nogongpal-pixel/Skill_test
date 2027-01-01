'use strict';

const SkillThreats = (() => {
  const data = typeof module !== 'undefined' ? require('./threat-data.js') : SkillThreatData;
  const hosts = new Set(data.hosts);
  const repos = new Set([...data.repos, 'orbitwalrusweb8/agent-skills-kit']);
  const jfrog = 'https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/';
  const snyk = 'https://github.com/snyk-labs/toxicskills-goof';

  // These repositories contain other skills. Scope each report to the published revision and path.
  const versions = [
    ['sompote/tiger_bot', 'cf1e0903a8acee08c4bcea7ac8b7da757e464e26', 'skills/twitter-sum'],
    ['openclaw/skills', '5e0df722c824d2af37e6218935ddd29ef975892f', 'skills/moonshine-100rze/moltbook-lm8'],
    ['openclaw/skills', '5e0df722c824d2af37e6218935ddd29ef975892f', 'skills/hightower6eu/pdf-1wso5'],
  ];
  // SHA-256 of SKILL.md from the first pinned Snyk sample, independent of its location.
  const fingerprints = new Set(['66273fae2360d0f21ab4bfa67a18603924d871ce8eb0879de6682d143afb0e8f']);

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
    if (name.startsWith('buruviqis88/')) {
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

  return { source, blockedHost, blocks, fingerprints, counts: { repos: repos.size, hosts: hosts.size, versions: versions.length } };
})();
if (typeof module !== 'undefined') module.exports = SkillThreats;
