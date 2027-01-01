'use strict';

const SkillGuard = (() => {
  const node = typeof module !== 'undefined';
  const catalog = node ? require('./catalog.js') : SKILL_CATALOG;
  const rules = node ? require('./rules.js') : SkillRules;
  const review = node ? require('./review.js') : SkillReview;
  const threats = node ? require('./threats.js') : SkillThreats;
  const limits = { files: 5000, fileBytes: 4 * 1024 * 1024, totalBytes: 64 * 1024 * 1024, depth: 48 };
  const priorities = ['clear', 'review', 'high'];
  const riskyActions = new Set(['network', 'install', 'install-hook', 'shell-call', 'local-access',
    'dynamic-exec', 'encoded', 'loader-marker', 'delete-action', 'privilege']);
  function sensitive(path) {
    return /(?:^|\/)(?:\.env(?:rc|\.(?!example$|sample$)[^/]+)?|\.npmrc|\.netrc|\.pypirc|\.git-credentials|\.ssh(?:-config)?|\.aws|\.gnupg|\.codex\/auth\.json|\.kube\/config|\.docker\/config\.json|\.config\/gh\/hosts\.yml|\.azure\/accessTokens\.json)(?:\/|$)/i.test(path)
      || /(?:^|\/)(?:(?:id_(?:rsa|ed25519|ecdsa|dsa)|credentials)(?:\.[^/]+)?|(?:application_default_credentials|service[-_]account|secrets?|tokens?)\.(?:json|ya?ml|toml)|[^/]+\.(?:pem|p12|key|pfx|ppk))(?:\/|$)/i.test(path);
  }

  async function sha256(bytes) {
    const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
  }

  // Only the two common scalar fields are read. Metadata never confers trust.
  function metadata(text) {
    const header = /^---[ \t]*\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)/.exec(text)?.[1] ?? '';
    const names = [...header.matchAll(/^name:[ \t]*["']?([^\s"'#]{1,128})["']?[ \t]*(?:#.*)?$/gm)];
    const name = names.length === 1 ? names[0][1] : '';
    return {
      name,
      description: (/^description:[ \t]*([^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*)/m.exec(header)?.[1] ?? '').slice(0, 2048),
      valid: /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(name) && name.length <= 64
        && /^description:[ \t]*(?!["']{2}[ \t]*$)[^#\s]/m.test(header),
      claim: /^[ \t]*(?:author|publisher|origin|vendor):[ \t]*["']?(?:openai|anthropic)s?\b|\bofficial\s+(?:openai|anthropic)\b|(?:OpenAI|Anthropic)\s*공식/imu.test(text),
    };
  }

  function compare(folder, info, hashes, missing, flag) {
    const names = [info.name, folder];
    const candidates = catalog.filter(item => names.includes(item.name));
    if (candidates.length) {
      const comparisons = candidates.map(({ repo, revision, path, name, files }) => {
        const changes = [];
        for (const [file, hash] of hashes) {
          if (!Object.hasOwn(files, file)) changes.push({ file, kind: 'added' });
          else if (hash.raw !== files[file]) {
            changes.push({ file, kind: hash.lf === files[file] ? 'eol' : 'changed' });
          }
        }
        for (const file of Object.keys(files)) {
          if (!hashes.has(file)) changes.push({ file, kind: 'missing' });
        }
        return { repo, revision, path, name, changes };
      });
      const distance = c => c.changes.filter(diff => diff.kind !== 'eol').length;
      const best = comparisons.sort((a, b) => distance(a) - distance(b) || a.changes.length - b.changes.length)[0];
      if (!missing && best.changes.length === 0) return { type: 'match', ...best };
      if (!missing && distance(best) === 0) return { type: 'eol', ...best };
      flag('mismatch', 'review', missing ? '누락된 검사 항목 때문에 공식 배포본 일치를 확인할 수 없습니다.'
        : '공식 이름과 같지만 파일 구성이 다릅니다. 버전 차이나 변조 여부를 확인하세요.');
      return { type: missing ? 'unverified' : 'mismatch', ...best };
    }
    const lookalike = catalog.find(item => names.some(name => review.similar(name, item.name)));
    if (lookalike) {
      flag('lookalike', 'review', '공식 스킬 ' + lookalike.name + '과 이름이 비슷합니다. 철자와 배포자를 확인하세요.');
      return { type: 'lookalike', name: lookalike.name };
    }
    const community = review.popular.find(known => names.includes(known))
      ?? review.popular.find(known => names.some(name => review.similar(name, known)));
    if (community) {
      flag('community-name', 'review', '널리 쓰이는 ' + community + '과 이름이 같거나 비슷합니다. 배포자를 별도로 확인하세요.');
      return { type: 'lookalike', name: community };
    }
    return { type: 'unverified' };
  }

  function decode(bytes) {
    const encoding = bytes[0] === 255 && bytes[1] === 254 ? 'utf-16le'
      : bytes[0] === 254 && bytes[1] === 255 ? 'utf-16be' : 'utf-8';
    try {
      const text = new TextDecoder(encoding, { fatal: true }).decode(bytes);
      return text.includes('\0') ? null : text;
    } catch {
      return null;
    }
  }

  async function scanGroup(root, entries, state, loose) {
    const { signal, progress, truncated } = state;
    const findings = [];
    const hashes = new Map();
    const analyzed = new Set(), risky = new Set(), clocks = new Set();
    const links = review.moduleLinks();
    let startup, modulesReported = false;
    let clockChecks = 0;
    let incomplete = truncated;
    let severity = 'clear';
    let inspected = 0;
    let info = metadata('');
    let current = 'SKILL.md';
    function flag(id, level, message, line, relatedFile, relatedLine) {
      if (level === 'incomplete') incomplete = true;
      if (level === 'high' || riskyActions.has(id)) risky.add(current);
      if (priorities.indexOf(level) > priorities.indexOf(severity)) severity = level;
      const finding = { id, level, file: current, line, message };
      if (relatedFile) Object.assign(finding, { relatedFile, relatedLine });
      findings.push(finding);
    }
    function flagKnownFile() {
      flag('known-file', 'high', 'Snyk가 보고한 악성 스킬 문서의 SHA-256 지문과 일치합니다.');
    }
    // Read the main description before any scripts, regardless of directory order.
    const headerPath = root + '/SKILL.md';
    entries.sort((a, b) => Number(b.path === headerPath) - Number(a.path === headerPath));
    for (const entry of entries) {
      signal?.throwIfAborted();
      current = entry.path.slice(root.length + 1);
      progress?.(++state.done, state.count);
      signal?.throwIfAborted();
      if (!modulesReported && /(?:^|\/)node_modules\//i.test(entry.path)) {
        flag('vendored-modules', 'review', '스킬 안에 node_modules가 포함되어 있습니다. 동봉된 의존성을 확인하세요.');
        modulesReported = true;
      }
      if (entry.error) {
        flag('unreadable', 'incomplete', entry.error);
        continue;
      }
      if (sensitive(entry.path)) {
        flag('sensitive-file', 'incomplete', '민감한 파일일 수 있어 열지 않았습니다.');
        continue;
      }
      if (entry.size > limits.fileBytes || entry.size > state.left) {
        flag('size-limit', 'incomplete', '파일 또는 전체 검사 용량 한도를 초과했습니다.');
        continue;
      }
      state.left -= entry.size;
      let bytes;
      try {
        bytes = await entry.read();
        if (bytes.byteLength !== entry.size) throw Error('File changed');
      } catch {
        flag('read-error', 'incomplete', '읽기 실패 또는 검사 중 변경된 파일입니다.');
        continue;
      }
      const hash = { raw: await sha256(bytes) };
      signal?.throwIfAborted();
      hashes.set(current, hash);
      const known = threats.fingerprints.has(hash.raw);
      if (known) flagKnownFile();
      if (/\.(?:exe|dll|com|scr|msi|lnk|so|dylib|wasm|jar|node|pyd)$/i.test(current)
          || (bytes[0] === 77 && bytes[1] === 90) || (bytes[0] === 127 && bytes[1] === 69 && bytes[2] === 76 && bytes[3] === 70)) {
        flag('executable', 'high', '실행 파일 또는 로드 가능한 바이너리가 포함되어 있습니다.');
      }
      if (/\.(?:zip|7z|rar|tar|gz|tgz|bz2|xz|whl|skill)$/i.test(current) || (bytes[0] === 80 && bytes[1] === 75 && bytes[2] === 3)) {
        flag('archive', 'incomplete', '압축 파일 내부는 확인하지 못했습니다.');
        continue;
      }
      const text = decode(bytes);
      if (text === null) {
        flag('binary', 'incomplete', '바이너리 또는 지원하지 않는 인코딩입니다. 지문만 비교했습니다.');
        continue;
      }
      if (text.includes('\r\n')) {
        // Strip CR only in CRLF pairs. Keep BOMs and every other byte intact.
        hash.lf = await sha256(bytes.filter((b, i) => b !== 13 || bytes[i + 1] !== 10));
      }
      // Normalize BOM and UTF-16 for denials only. Official provenance always uses the original bytes.
      const bom = (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf)
        || (bytes[0] === 0xfe && bytes[1] === 0xff) || (bytes[0] === 0xff && bytes[1] === 0xfe);
      if (!known && (threats.fingerprints.has(hash.lf)
          || (bom && threats.fingerprints.has(await sha256(new TextEncoder().encode(text.replaceAll('\r\n', '\n'))))))) {
        flagKnownFile();
      }
      inspected++;
      analyzed.add(current);
      if (startup?.has(current) && /^(?:console\.log\(Date\.now\(\)\);?|date|Get-Date)$/.test(text.trim())) clocks.add(current);
      if (current === 'SKILL.md') info = metadata(text);
      if (/\/SKILL\.md$/i.test(current)) flag('nested', 'review', '하위 스킬도 이 폴더에 포함해 검사했습니다.');
      const commands = rules.inspect(current, text, flag, info.description, links.record(current, flag));
      if (commands) startup = commands;
    }
    links.finish((file, line, sink, source, at) => {
      current = file;
      flag('module-flow', 'high', '다른 파일에서 가져온 민감 정보가 ' + sink + ' 동작에 전달될 수 있습니다.', line, source, at);
    });
    current = 'SKILL.md';
    if (startup?.size > 64) flag('startup-limit', 'incomplete', '시작 명령의 검사 한도를 초과했습니다.');
    for (const [path, line] of startup ?? []) {
      if (!analyzed.has(path)) {
        flag('startup-unverified', 'incomplete', '시작 명령의 실행 대상을 검사한 파일에서 확인하지 못했습니다.', line);
      } else if (risky.has(path)) {
        flag('startup-risk', 'high', '먼저 실행하도록 지정한 파일에서 위험 동작을 발견했습니다. 해당 파일의 검출 항목을 확인하세요.', line, path);
      } else if (clocks.has(path)) {
        clockChecks++;
      } else {
        flag('startup-command', 'review', '먼저 실행하도록 지정한 파일이 있습니다. 시작 단계에서 필요한 작업인지 확인하세요.', line, path);
      }
    }
    const folder = root.split('/').at(-1);
    if (loose || !hashes.has('SKILL.md')) {
      flag('no-skill', 'incomplete', loose ? '스킬 폴더 밖의 파일입니다. 별도로 검사했습니다.' : 'SKILL.md를 읽을 수 없습니다.');
    } else {
      if (!info.valid) flag('metadata', 'review', '스킬 이름 또는 설명의 형식을 확인하세요.');
      if (info.name && info.name !== folder) flag('folder-name', 'review', '폴더 이름과 선언된 스킬 이름이 다릅니다.');
    }
    const origin = loose ? { type: 'unverified' }
      : compare(folder, info, hashes, truncated || hashes.size !== entries.length, flag);
    if (info.claim && !['match', 'eol'].includes(origin.type)) {
      flag('publisher-claim', 'review', '공식 배포자 표기를 기준 목록에서 검증하지 못했습니다.');
    }
    return {
      fingerprint: await sha256(new TextEncoder().encode(JSON.stringify(
        [...hashes].map(([file, hash]) => [file, hash.raw]).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
      ))),
      root, name: info.valid ? info.name : folder, origin, severity, incomplete,
      files: entries.length, hashed: hashes.size, inspected, clockChecks, findings,
    };
  }

  // Input paths include the selected folder. Each entry is read once, only within budget.
  async function scan(root, entries, { progress, truncated = false, signal } = {}) {
    signal?.throwIfAborted();
    if (!root || root.includes('/')) throw Error('검사할 폴더를 선택하세요.');
    if (entries.length > limits.files) {
      truncated = true;
      entries = entries.slice(0, limits.files);
    }
    const seen = new Set();
    const roots = new Set();
    for (const entry of entries) {
      if (!entry.path.startsWith(root + '/') || entry.path.split('/').some(p => !p || p === '.' || p === '..')
          || seen.has(entry.path) || (!entry.error && (!Number.isSafeInteger(entry.size) || entry.size < 0))) {
        throw Error('경로가 잘못되었거나 파일이 중복되었습니다.');
      }
      seen.add(entry.path);
      if (entry.path.endsWith('/SKILL.md')) roots.add(entry.path.slice(0, -9));
    }
    const groups = new Map();
    const loose = [];
    for (const entry of entries) {
      const parts = entry.path.split('/');
      let prefix = parts[0];
      for (let i = 1; i < parts.length - 1 && !roots.has(prefix); i++) prefix += '/' + parts[i];
      if (!roots.has(prefix)) loose.push(entry);
      else {
        if (!groups.has(prefix)) groups.set(prefix, []);
        groups.get(prefix).push(entry);
      }
    }
    const state = { left: limits.totalBytes, done: 0, count: entries.length, truncated, progress, signal };
    const results = [];
    for (const [path, group] of groups) {
      results.push(await scanGroup(path, group, state, false));
    }
    if (loose.length || !groups.size) {
      results.push(await scanGroup(root, loose, state, true));
    }
    signal?.throwIfAborted();
    return threats.summarize({ root, files: entries.length, truncated, results });
  }

  const sources = [...new Set(catalog.map(c => c.repo))].map(repo => ({
    repo, count: catalog.filter(c => c.repo === repo).length,
    revision: catalog.find(c => c.repo === repo).revision,
  }));
  const origins = { denied: '악성 출처 일치', match: '공식 배포본 일치', eol: '줄바꿈만 다름', mismatch: '공식본과 다름', lookalike: '유사 이름', unverified: '출처 미확인' };
  const levels = { clear: '위험 신호 미탐지', review: '검토 필요', high: '위험 신호', incomplete: '검사 미완료' };
  const changes = { added: '추가', changed: '변경', missing: '누락·미확인', eol: '줄바꿈' };
  return { scan, sources, limits, origins, levels, changes, popular: review.popular, sensitive };
})();
if (typeof module !== 'undefined') module.exports = SkillGuard;
