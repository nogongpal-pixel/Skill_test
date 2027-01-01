'use strict';

// Network snapshots are untrusted data. Only locally bundled JavaScript can run.
const AppFeeds = (() => {
  const key = 'skill-guard-lists-v1';
  const folders = new Map([
    ['openai/skills', /^skills\/\.(system|curated)\/[a-z0-9][a-z0-9_-]*$/i],
    ['anthropics/skills', /^skills\/[a-z0-9][a-z0-9_-]*$/i],
  ]);
  const isString = (value, pattern) => typeof value === 'string' && pattern.test(value);
  const digest = value => isString(value, /^[0-9a-f]{64}$/);
  const commit = value => isString(value, /^[0-9a-f]{40}$/);
  const repo = value => isString(value, /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9_.-]{1,100}$/)
    && !/\/\.{1,2}$/.test(value) && !folders.has(value);
  const host = value => isString(value, /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/)
    && value.length <= 253 && !/(^|\.)(github\.com|githubusercontent\.com|github\.io)$/.test(value);
  const safePath = path => isString(path, /^[^\\\x00-\x1f]+$/)
    && !path.split('/').some(part => ['', '.', '..', '__proto__'].includes(part));
  function check(ok) { if (!ok) throw Error('Invalid list'); }

  function checkTime(value, previous) {
    check(typeof value === 'string' && Number.isFinite(Date.parse(value))
      && new Date(value).toISOString() === value && value >= previous);
  }

  function checkCoverage(previous, next) {
    check(previous.filter(id => !next.has(id)).length <= previous.length * 0.2);
  }

  function verifyVersions(rows, previous) {
    check(Array.isArray(rows) && rows.length);
    const versions = new Map();
    for (const row of rows) {
      check(Array.isArray(row) && row.length === 4);
      const [name, revision, path, hash] = row;
      const id = JSON.stringify(row.slice(0, 3));
      check(repo(name) && commit(revision) && safePath(path) && !versions.has(id)
        && (hash === null || digest(hash)));
      versions.set(id, hash);
    }
    // Missing upstream documents may gain a digest later, but confirmed evidence cannot disappear.
    for (const row of previous) {
      const id = JSON.stringify(row.slice(0, 3));
      check(versions.has(id) && (row[3] === null || versions.get(id) === row[3]));
    }
    return new Set(versions.values());
  }

  function verifyThreats(threats, previous) {
    checkTime(threats.updatedAt, previous.updatedAt);
    check(Object.keys(threats).sort().join(',') === 'hosts,repos,skills,snyk,updatedAt');
    for (const [field, valid] of [['repos', repo], ['hosts', host]]) {
      const list = threats[field];
      check(Array.isArray(list) && list.length > 0);
      const ids = new Set(list);
      check(ids.size === list.length);
      checkCoverage(previous[field], ids);
      for (const id of ids) {
        check(valid(id));
        const names = threats.skills[id];
        check(Array.isArray(names) && names.length && names.every(name => isString(name, /^[\p{L}\p{N}_.-]{1,128}$/u)));
      }
    }
    return verifyVersions(threats.snyk, previous.snyk);
  }

  function verifyCatalog(catalog, previous, blocked) {
    check(Array.isArray(catalog) && catalog.length && catalog.length < 5000);
    const pins = new Map(), paths = new Set();
    for (const item of catalog) {
      const folder = folders.get(item.repo);
      check(folder && isString(item.path, folder) && item.name === item.path.split('/').pop());
      check(commit(item.revision) && (!pins.has(item.repo) || pins.get(item.repo) === item.revision));
      pins.set(item.repo, item.revision);
      paths.add(item.repo + '/' + item.path);
      check(Object.hasOwn(item.files, 'SKILL.md'));
      for (const [path, hash] of Object.entries(item.files)) {
        check(safePath(path) && digest(hash) && !blocked.has(hash));
      }
    }
    check(pins.size === folders.size && paths.size === catalog.length);
    for (const publisher of folders.keys()) {
      const known = previous.filter(item => item.repo === publisher).map(item => publisher + '/' + item.path);
      checkCoverage(known, paths);
    }
  }

  function validate(next, base = next) {
    checkTime(next.stamp, base.stamp);
    const blocked = verifyThreats(next.threats, base.threats);
    verifyCatalog(next.catalog, base.catalog, blocked);
    return next;
  }

  function decode(official, blocked, base) {
    const catalog = /const SKILL_CATALOG = (\[[\s\S]*?\]);\s*Object\.defineProperty\(SKILL_CATALOG, 'updatedAt', \{ value: "([^"]+)" \}\);/.exec(official);
    const threats = /const SkillThreatData = (\{[\s\S]*?\n\});/.exec(blocked);
    check(catalog && threats);
    const json = threats[1].replace(/^  \/\/.*$/gm, '')
      .replace(/^  (updatedAt|hosts|repos|snyk|skills):/gm, '  "$1":')
      .replace(/,(\s*[\]}])/g, '$1');
    return validate({ catalog: JSON.parse(catalog[1]), stamp: catalog[2], threats: JSON.parse(json) }, base);
  }

  async function download(url, request) {
    const response = await request(url, { signal: AbortSignal.timeout(20000), redirect: 'error',
      credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' });
    check(response.status === 200 && !response.redirected && response.body);
    const reader = response.body.getReader(), decoder = new TextDecoder('utf-8', { fatal: true });
    let text = '', size = 0;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return text + decoder.decode();
      if ((size += value.length) > 4 * 1024 * 1024) { await reader.cancel(); throw Error('Size limit'); }
      text += decoder.decode(value, { stream: true });
    }
  }

  async function update(base, request = fetch) {
    const { sha } = JSON.parse(await download('https://api.github.com/repos/nogongpal-pixel/Skill-Guard/commits/gh-pages', request));
    check(commit(sha));
    const prefix = 'https://raw.githubusercontent.com/nogongpal-pixel/Skill-Guard/' + sha + '/';
    const [catalog, threats] = await Promise.all(['catalog.js', 'threat-data.js'].map(name => download(prefix + name, request)));
    return decode(catalog, threats, base);
  }

  function mount(bundled) {
    let active = bundled;
    try {
      const stored = localStorage.getItem(key);
      if (stored) active = validate(JSON.parse(stored), bundled);
    } catch { /* Use the packaged snapshot if storage is missing or damaged. */ }
    Object.defineProperty(active.catalog, 'updatedAt', { value: active.stamp });
    const button = document.getElementById('feed-check');
    const message = document.getElementById('feed-message');
    let pending = false;
    let nextCheck = 0;
    async function refresh() {
      if (pending) { location.reload(); return; }
      if (button.disabled) return;
      button.disabled = true;
      message.textContent = '검사 목록 확인 중';
      try {
        const next = await update(active);
        if (JSON.stringify(active) !== JSON.stringify(next)) {
          localStorage.setItem(key, JSON.stringify(next));
          pending = true;
          message.textContent = '새 목록을 받았습니다. 적용하면 열린 결과가 닫힙니다.';
          button.textContent = '다시 열어 적용';
        } else {
          message.textContent = '기기에서 최신 목록을 사용 중입니다.';
        }
      } catch {
        message.textContent = '갱신하지 못해 기기에 저장된 목록을 사용합니다.';
      } finally {
        nextCheck = Date.now() + 24 * 3600000;
        button.disabled = false;
      }
    }
    button.addEventListener('click', refresh);
    const checkDue = () => {
      if (!pending && !document.hidden && Date.now() >= nextCheck) refresh();
    };
    document.addEventListener('visibilitychange', checkDue);
    setInterval(checkDue, 3600000);
    refresh();
    return active;
  }
  return { decode, validate, update, mount };
})();
if (typeof module !== 'undefined') module.exports = AppFeeds;
const { catalog: SKILL_CATALOG, threats: SkillThreatData } =
  typeof BUNDLED === 'undefined' ? {} : AppFeeds.mount(BUNDLED);
