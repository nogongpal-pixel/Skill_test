'use strict';

const GitHubSkills = (() => {
  const node = typeof module !== 'undefined';
  const guard = node ? require('./scanner.js') : SkillGuard;
  const policy = node ? require('./publisher.js') : Publisher;
  const threats = node ? require('./threats.js') : SkillThreats;
  const sha = /^[0-9a-f]{40}$/;
  const badLink = '공개 GitHub 저장소, 스킬 폴더 또는 SKILL.md의 HTTPS 링크를 입력하세요.';
  const safePart = part => part && part !== '.' && part !== '..' && !/[\\/\p{Cc}\p{Cf}]/u.test(part);

  // Parse before URL normalization so encoded dot segments cannot change the scope.
  function parse(input) {
    const link = input.trim().split(/[?#]/, 1)[0];
    const match = /^https:\/\/(?:www\.)?github\.com\/([^\\]+)$/i.exec(link);
    if (!match || link.length > 4096) throw Error(badLink);
    let parts;
    try {
      parts = match[1].replace(/\/$/, '').split('/').map(decodeURIComponent);
    } catch { throw Error(badLink); }
    const [owner, name, kind, ref, ...path] = parts;
    const project = name?.replace(/\.git$/i, '');
    const repo = owner + '/' + project;
    if (!safePart(owner) || !safePart(project) || !policy.validRepo.test(repo)) throw Error(badLink);
    if (kind !== undefined) {
      if (!['tree', 'blob'].includes(kind) || !ref || !ref.split('/').every(safePart)
          || !path.every(safePart)) throw Error(badLink);
      if (kind === 'blob' && path.pop() !== 'SKILL.md') throw Error(badLink);
    }
    const target = { repo, ref, path: path.join('/') };
    if (kind === 'blob') target.file = 'SKILL.md';
    return target;
  }

  // Listed non-GitHub URLs are matched locally, never fetched. Strip all URL credentials and queries.
  function source(input) {
    if (!input) return {};
    const text = input.trim();
    const host = threats.blockedHost(text);
    if (host) return { host };
    return /^https?:\/\//i.test(text) ? parse(text) : { repo: text.replace(/\/$/, '').replace(/\.git$/i, '') };
  }

  function denied({ repo, host, path, ref }, finding) {
    const root = host || repo;
    const report = {
      scope: host ? 'host' : 'github', root, preflight: true, files: 0, truncated: false, incomplete: false,
      results: [{ root: path || root, origin: { type: 'denied' }, severity: 'high', incomplete: false,
        files: 0, hashed: 0, inspected: 0, findings: [finding] }],
    };
    if (repo) report.github = { repo, path, official: false, commit: sha.test(ref?.toLowerCase()) ? ref.toLowerCase() : null, excluded: 0 };
    return policy.decide(report);
  }

  function options(signal) {
    const timeout = AbortSignal.timeout(20000);
    return { credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer',
      signal: signal ? AbortSignal.any([timeout, signal]) : timeout };
  }

  async function api(path, request, signal) {
    signal?.throwIfAborted();
    let response;
    try {
      response = await request('https://api.github.com/repos/' + path, options(signal));
    } catch {
      signal?.throwIfAborted();
      throw Error('GitHub에 연결하지 못했습니다. 네트워크 연결을 확인하세요.');
    }
    if ([403, 429].includes(response.status)) throw Error('GitHub 요청 한도 또는 접근 제한으로 검사를 중단했습니다. 잠시 후 다시 시도하세요.');
    if (!response.ok || response.redirected) throw Error('공개 저장소나 지정한 브랜치·커밋을 찾지 못했습니다.');
    return response.json();
  }

  // Fetch only an immutable raw URL built here. Never follow links supplied by a repository.
  async function blob(repo, commit, file, request, signal) {
    const path = file.path.split('/').map(encodeURIComponent).join('/');
    const response = await request('https://raw.githubusercontent.com/' + repo + '/' + commit + '/' + path, options(signal));
    if (!response.ok || response.redirected || !response.body) throw Error('Unavailable');
    const head = new TextEncoder().encode('blob ' + file.size + '\0');
    const bytes = new Uint8Array(head.length + file.size);
    bytes.set(head);
    const reader = response.body.getReader();
    let offset = head.length;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (offset + value.length > bytes.length) {
        await reader.cancel();
        throw Error('Oversized');
      }
      bytes.set(value, offset);
      offset += value.length;
    }
    if (offset !== bytes.length) throw Error('Truncated');
    // Git blob IDs check the transport. Official snapshots still use SHA-256.
    const digest = await globalThis.crypto.subtle.digest('SHA-1', bytes);
    const id = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
    if (id !== file.sha) throw Error('Unexpected blob');
    const data = bytes.subarray(head.length);
    if (new TextDecoder().decode(data.subarray(0, 42)).startsWith('version https://git-lfs.github.com/spec/')) {
      throw Error('Git LFS pointer');
    }
    return data;
  }

  function select(tree, { path, file }) {
    const prefix = path ? path + '/' : '';
    const files = tree.filter(file => file.type !== 'tree' && file.path.startsWith(prefix));
    if (file && !files.some(entry => entry.type === 'blob' && entry.path === prefix + file)) {
      throw Error('지정한 경로에 SKILL.md가 없습니다.');
    }
    const roots = new Set(files.filter(f => f.path === 'SKILL.md' || f.path.endsWith('/SKILL.md'))
      .map(f => f.path.slice(0, -8)));
    if (!roots.size) throw Error('이 경로에 SKILL.md가 없습니다. 저장소나 스킬 폴더 링크를 확인하세요.');
    const selected = files.filter(file => {
      let dir = file.path;
      while (dir) {
        dir = dir.slice(0, dir.lastIndexOf('/') + 1);
        if (roots.has(dir)) return true;
        dir = dir.slice(0, -1);
      }
      return false;
    });
    if (selected.length > guard.limits.files) throw Error('파일 5,000개를 초과했습니다. 개별 스킬 폴더 링크로 검사하세요.');
    if (selected.some(file => !file.path.split('/').every(safePart))) throw Error('검사할 수 없는 파일 경로가 있습니다.');
    return { selected, excluded: files.length - selected.length };
  }

  async function scan(link, { days = policy.defaultDays, progress, signal, request = globalThis.fetch } = {}) {
    signal?.throwIfAborted();
    if (!Number.isInteger(days) || days < 1 || days > 36500) throw Error('차단 기준 일수를 확인하세요.');
    const host = threats.blockedHost(link.trim());
    const target = host ? { host } : parse(link);
    const known = threats.source(target);
    if (known) return denied(target, known);
    const { repo, ref, path } = target;
    progress?.('GitHub 커밋 확인 중');
    const list = await api(repo + '/commits?per_page=1' + (ref ? '&sha=' + encodeURIComponent(ref) : ''), request, signal);
    const commit = list[0]?.sha;
    const treeId = list[0]?.commit?.tree?.sha;
    const pin = ref?.toLowerCase();
    if (!sha.test(commit) || !sha.test(treeId) || (sha.test(pin) && pin !== commit)) {
      throw Error('커밋을 확인하지 못했습니다.');
    }
    // Branch names and abbreviated revisions must be checked again after resolution.
    const resolved = { repo, path, ref: commit };
    const hit = threats.source(resolved);
    if (hit) return denied(resolved, hit);
    progress?.('스킬 폴더 찾는 중');
    const manifest = await api(repo + '/git/trees/' + treeId + '?recursive=1', request, signal);
    if (manifest.sha !== treeId || manifest.truncated !== false || !Array.isArray(manifest.tree)) {
      throw Error('GitHub 파일 목록이 불완전해 검사를 중단했습니다.');
    }
    const { selected, excluded } = select(manifest.tree, target);
    const root = repo.split('/')[1];
    const entries = await downloadEntries(selected, { repo, root, commit, request, signal, progress });
    const report = await guard.scan(root, entries, {
      signal,
      progress(done, total) { progress?.('스킬 검사 중', done, total); },
    });
    const official = guard.sources.some(source => source.repo === repo.toLowerCase());
    report.scope = 'github';
    report.github = { repo, commit, path, official, excluded };
    progress?.('저장소 소유자와 계정 생성일 확인 중');
    return policy.apply(report, { days, required: true, signal }, request);
  }

  async function downloadEntries(selected, { repo, root, commit, request, signal, progress }) {
    const entries = [];
    let remaining = guard.limits.totalBytes;
    let completed = 0;
    // Bounded concurrency and byte budget, including when a fetch fails.
    for (let i = 0; i < selected.length; i += 6) {
      signal?.throwIfAborted();
      await Promise.all(selected.slice(i, i + 6).map(async file => {
        const entry = { path: root + '/' + file.path, size: file.size };
        entries.push(entry);
        if (file.type !== 'blob' || !['100644', '100755'].includes(file.mode) || !sha.test(file.sha)
            || !Number.isSafeInteger(file.size) || file.size < 0) {
          entry.error = '링크, 서브모듈 또는 확인할 수 없는 파일을 건너뛰었습니다.';
        } else if (guard.sensitive(file.path)) {
          entry.error = '민감한 파일일 수 있어 가져오지 않았습니다.';
        } else if (file.size > guard.limits.fileBytes || file.size > remaining) {
          entry.error = '검사 용량 한도를 초과했습니다.';
        } else {
          remaining -= file.size;
          try {
            const data = await blob(repo, commit, file, request, signal);
            entry.read = () => data;
          } catch {
            signal?.throwIfAborted();
            entry.error = 'GitHub 파일을 받지 못했거나 커밋의 파일 내용과 일치하지 않습니다.';
          }
        }
        progress?.('GitHub 파일 확인 중', ++completed, selected.length);
      }));
    }
    signal?.throwIfAborted();
    return entries;
  }
  return { scan, parse, source };
})();
if (typeof module !== 'undefined') module.exports = GitHubSkills;
