'use strict';

const Publisher = (() => {
  const threats = typeof module !== 'undefined' ? require('./threats.js') : SkillThreats;
  const defaultDays = 30;
  const validRepo = /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?\/[a-z0-9_.-]{1,100}$/i;
  const decisions = {
    blocked: '차단', incomplete: '검사 미완료', review: '승인 보류',
    clear: '정적 검사 미탐지', eligible: '설정한 검사 통과',
  };

  function decide(report) {
    for (const item of report.results) item.blocked = item.findings.some(threats.blocks);
    report.exitCode = report.results.some(r => r.blocked) ? 3
      : report.incomplete ? 2 : Number(report.results.some(r => r.severity !== 'clear'));
    report.decision = report.exitCode === 3 ? 'blocked' : report.exitCode === 2 ? 'incomplete'
      : report.exitCode === 1 ? 'review' : report.results.every(r => r.publisher?.status === 'mature') ? 'eligible' : 'clear';
    return report;
  }

  async function lookup(repo, days, request, now) {
    if (typeof repo !== 'string' || !validRepo.test(repo) || /^\.{1,2}$/.test(repo.split('/')[1])) {
      throw Error('Invalid repository');
    }
    async function get(path) {
      const response = await request('https://api.github.com/' + path, {
        credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer', cache: 'no-store',
        headers: { Accept: 'application/vnd.github+json' }, signal: AbortSignal.timeout(8000),
      });
      if (!response.ok || response.redirected) throw Error('Unverified');
      return response.json();
    }
    const [owner] = repo.split('/');
    const project = await get('repos/' + repo);
    if (project.full_name?.toLowerCase() !== repo.toLowerCase()
        || project.owner?.login?.toLowerCase() !== owner.toLowerCase()
        || !Number.isSafeInteger(project.owner.id) || project.owner.id <= 0) throw Error('Owner mismatch');
    const user = await get('users/' + owner);
    const created = Date.parse(user.created_at);
    if (user.id !== project.owner.id || user.login?.toLowerCase() !== owner.toLowerCase()
        || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(user.created_at)
        || !Number.isFinite(created) || created > now) throw Error('Unverified account');
    const ageDays = Math.floor((now - created) / 86400000);
    return { repo, ageDays, createdAt: user.created_at, minimumDays: days, status: ageDays < days ? 'young' : 'mature' };
  }

  // Only use a repository explicitly supplied by the caller, or a complete catalog match.
  // Never follow an address from the inspected files.
  async function apply(report, { repo, host, ref, path, days = defaultDays, required = false } = {}, request = globalThis.fetch, now = Date.now()) {
    if (!Number.isInteger(days) || days < 1 || days > 36500) throw Error('계정 기준은 1~36500일 사이의 정수여야 합니다.');
    const denied = threats.source({ repo, host, ref, path });
    if (denied) {
      for (const item of report.results) {
        item.severity = 'high';
        item.findings.push(denied);
      }
      return decide(report);
    }
    if (!required && repo === undefined) return decide(report);
    const cache = new Map();
    const remote = report.scope === 'github' ? report.github.repo : undefined;
    for (const item of report.results) {
      if (item.findings.some(threats.blocks)) continue;
      const catalogRepo = ['match', 'eol'].includes(item.origin.type) ? item.origin.repo : undefined;
      const source = remote ?? (repo === undefined ? catalogRepo : report.results.length === 1 ? repo : undefined);
      let reason = '게시자 확인 실패. 단일 스킬에 대해 실제 설치 출처를 주인/저장소 형식으로 지정하세요.';
      if (source) {
        reason = 'GitHub 저장소와 계정의 소유자 또는 생성일을 확인하지 못했습니다.';
        if (!cache.has(source)) cache.set(source, lookup(source, days, request, now).catch(() => null));
        const account = await cache.get(source);
        if (account) {
          item.publisher = { ...account, basis: remote ? 'github' : repo === undefined ? 'catalog' : 'operator' };
          if (account.status === 'young') {
            item.severity = 'high';
            item.findings.push({ id: 'young-publisher', level: 'high', file: 'SKILL.md',
              message: '게시자 계정 생성 후 ' + account.ageDays + '일입니다. ' + days + '일 미만 계정은 차단합니다.' });
          }
          continue;
        }
      }
      item.publisher = { status: 'unknown', minimumDays: days };
      report.incomplete = item.incomplete = true;
      item.findings.push({ id: 'publisher-unverified', level: 'incomplete', file: 'SKILL.md', message: reason });
    }
    return decide(report);
  }

  return { apply, decide, defaultDays, decisions, validRepo };
})();
if (typeof module !== 'undefined') module.exports = Publisher;
