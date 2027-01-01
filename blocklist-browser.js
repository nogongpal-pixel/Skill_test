'use strict';

const BlocklistBrowser = (() => {
  const labels = { repos: '저장소', hosts: '호스트', accounts: '계정', versions: '커밋·경로', fingerprints: '문서 지문' };
  const scope = {
    repos: '이 저장소 전체를 차단합니다.',
    hosts: '이 호스트에서 배포하는 스킬을 차단합니다.',
    accounts: '이 계정 소유의 모든 저장소를 차단합니다.',
    versions: '이 저장소의 해당 커밋과 스킬 경로가 일치할 때 차단합니다.',
    fingerprints: '출처와 관계없이 SKILL.md의 SHA-256 지문이 일치할 때 차단합니다.',
  };

  const fold = value => value.normalize('NFKC').toLowerCase();
  function query(value) {
    const text = fold(value.trim());
    const github = /^(?:https?:\/\/)?(?:www\.)?github\.com\/([^/?#]+)(?:\/([^/?#]+))?/.exec(text);
    if (github) return [github[1], github[2]?.replace(/\.git$/, '')].filter(Boolean).join('/');
    return text.replace(/\/$/, '').replace(/\.git$/, '');
  }

  function search(entries, input, type = 'all') {
    const term = query(input);
    const results = [];
    for (const entry of entries) {
      if (type !== 'all' && type !== entry.type) continue;
      const names = term ? entry.names.filter(name => fold(name).includes(term)) : [];
      const index = names.findIndex(name => fold(name) === term);
      if (index > 0) names.unshift(...names.splice(index, 1));
      const targets = [entry.target, entry.repo, entry.path, entry.commit, ...(entry.matches ?? []).flatMap(m => [m.target, m.path, m.commit])].filter(Boolean);
      const owner = entry.type === 'accounts' && term.startsWith(entry.target + '/');
      if (term && !names.length && !owner && !targets.some(t => fold(t).includes(term))) continue;
      const exact = targets.some(t => fold(t) === term) || index >= 0;
      results.push({ entry, names, exact });
    }
    if (term) results.sort((a, b) => Number(b.exact) - Number(a.exact));
    return results;
  }

  function node(tag, text, className) {
    const el = document.createElement(tag);
    if (text !== undefined) el.textContent = text;
    if (className) el.className = className;
    return el;
  }

  function expand(entry, matched) {
    const body = node('div', undefined, 'entry-body');
    body.append(node('p', scope[entry.type]));
    if (entry.repo) body.append(node('code', '보고된 저장소 · ' + entry.repo));
    for (const item of entry.matches ?? (entry.path ? [entry] : [])) {
      body.append(node('code', item.target + ' · ' + item.path), node('code', '커밋 · ' + item.commit));
    }
    if (entry.names.length) {
      const title = entry.examples ? '보고서에 공개된 스킬 예시' : '관련 스킬 ' + entry.names.length + '개';
      body.append(node('strong', title));
      const tags = node('div', undefined, 'entry-names');
      const hits = new Set(matched);
      for (const name of new Set([...matched, ...entry.names])) {
        tags.append(node(hits.has(name) ? 'mark' : 'span', name));
      }
      body.append(tags);
    }
    return body;
  }

  function row({ entry, names }) {
    const details = node('details');
    const summary = node('summary');
    const targeted = ['versions', 'fingerprints'].includes(entry.type);
    const group = node('span', undefined, 'entry-kind');
    group.append(node('span', labels[entry.type]), node('small', targeted ? 'Snyk' : 'JFrog'));
    const content = node('span', undefined, 'entry-main');
    content.append(node('bdi', entry.target));
    const preview = names.length ? names : entry.names;
    const more = entry.names.length - Math.min(2, preview.length);
    const line = node('span', undefined, 'entry-preview');
    if (entry.examples) line.append('예시 · ');
    line.append(node(names.length ? 'mark' : 'span', preview.slice(0, 2).join(', ')));
    if (more) line.append(' 외 ' + more + '개');
    content.append(line);
    summary.append(group, content);
    details.append(summary);
    details.addEventListener('toggle', () => {
      if (details.open && details.childElementCount === 1) details.append(expand(entry, names));
    });
    return details;
  }

  function mount() {
    const el = id => document.getElementById(id);
    const entries = SkillThreats.entries();
    const input = el('list-search');
    const buttons = el('list-types').querySelectorAll('button');
    const list = el('list-entries');
    let type = 'all';
    el('count-all').textContent = entries.length.toLocaleString('ko-KR');
    function render() {
      const result = search(entries, input.value, type);
      for (const button of buttons) button.setAttribute('aria-pressed', String(type === button.dataset.type));
      el('list-reset').hidden = !input.value && type === 'all';
      el('list-matches').textContent = '차단 기준 ' + result.length.toLocaleString('ko-KR') + '건';
      list.replaceChildren(...result.map(row));
      if (!result.length) {
        list.append(node('p', '일치하는 차단 기준이 없습니다. 검색어와 필터를 확인하세요. 검색 결과가 없어도 안전을 보장하지 않습니다.'));
      }
      list.scrollTop = 0;
    }
    input.addEventListener('input', render);
    for (const button of buttons) {
      button.addEventListener('click', () => {
        type = button.dataset.type;
        render();
      });
    }
    el('list-reset').addEventListener('click', () => {
      type = 'all';
      input.value = '';
      render();
      input.focus();
    });
    render();
  }

  return { search, mount };
})();

if (typeof module !== 'undefined') module.exports = BlocklistBrowser;
else {
  const toggle = document.getElementById('list-toggle');
  toggle.addEventListener('click', BlocklistBrowser.mount, { once: true });
  toggle.addEventListener('click', () => {
    if (!document.getElementById('list-breakdown').hidden) {
      document.getElementById('blocklist').scrollIntoView({ block: 'start' });
    }
  });
}
