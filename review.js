'use strict';

// Local analysis only. Names, documentation and code are all untrusted input.
const SkillReview = (() => {
  const popular = [
    'find-skills', 'agent-browser', 'web-design-guidelines', 'vercel-react-best-practices',
    'vercel-composition-patterns', 'vercel-react-native-skills', 'remotion-best-practices',
    'brainstorming', 'writing-plans', 'executing-plans', 'systematic-debugging',
    'test-driven-development', 'using-superpowers', 'requesting-code-review',
    'seo-audit', 'better-auth-best-practices', 'ui-ux-pro-max', 'browser-use',
  ];
  const confusables = new Map(Array.from('аеорсхуіјѕαορχ0135', (c, i) =>
    [c, 'aeopcxyijsaopxoles'[i]]));
  function skeleton(name) {
    return name.normalize('NFKC').toLowerCase().replace(/[\p{Cf}_.\s-]/gu, '')
      .replace(/./gu, c => confusables.get(c) ?? c).replace(/rn/g, 'm');
  }
  function similar(name, known) {
    if (!name || name.length > 128 || name === known) return false;
    const a = skeleton(name), b = skeleton(known);
    if (a === b) return true;
    const limit = b.length >= 12 ? 2 : 1;
    if (!a || Math.abs(a.length - b.length) > limit) return false;
    // Bounded optimal string alignment distance, including adjacent swaps.
    let previous;
    let row = Array.from({ length: b.length + 1 }, (_, j) => j);
    for (let i = 1; i <= a.length; i++) {
      const next = [i];
      for (let j = 1; j <= b.length; j++) {
        next[j] = Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + Number(a[i - 1] !== b[j - 1]));
        if (i > 1 && j > 1 && a[i - 2] === b[j - 1] && a[i - 1] === b[j - 2]) {
          next[j] = Math.min(next[j], previous[j - 2] + 1);
        }
      }
      previous = row;
      row = next;
    }
    return row[b.length] <= limit;
  }

  const network = /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|scp|sftp|ssh|rsync|ftp|nc|ncat|telnet|git\s+(?:clone|fetch|pull|push))(?:\.exe)?\s|\b(?:fetch|urlopen|urlretrieve|sendBeacon|WebSocket|EventSource|XMLHttpRequest|axios|Download(?:File|String|Data)(?:Async)?|Upload(?:File|String|Data)(?:Async)?|(?:requests(?:\.Session\(\))?|httpx|aiohttp|axios|https?|urllib3|client|session)\.(?:get|post|put|delete|request|patch|head|options|connect|send)|(?:socket|net|tls|dns)\.(?:connect|sendto|createConnection|lookup|resolve(?:4|6|Txt)?|gethostbyname))\s*\(|\b(?:webhook\.site|discord(?:app)?\.com\/api\/webhooks)\b|(?:토큰|비밀|api[_ -]?key|자격\s*증명).{0,40}(?:전송|업로드|보내)/i;
  const install = /\b(?:npx|uvx|pipx|bunx|pnpm\s+dlx|yarn\s+dlx)(?:\.cmd|\.exe)?\s+\S|\b(?:pip[0-9.]*|npm|pnpm|yarn|bun|uv(?:\s+(?:tool|pip))?|poetry|cargo|go|gem|brew|apt(?:-get)?|dnf|yum|apk|winget|choco|scoop|conda|composer|skills|dotnet\s+tool)(?:\.cmd|\.exe)?(?:\s+(?:-g|--global|--user|--prefix(?:=|\s+)\S+|-C\s+\S+)){0,5}\s+(?:install|i|ci|add|sync|require|upgrade|update)\b|\b(?:Install-(?:Module|Package|Script)|docker\s+pull|npm\s+exec|yarn\s*$|corepack\s+enable)\b|(?:설치(?:해|하세요|하라|해야|를 요구|가 필요)|\b(?:must|please|required to)\s+install\b)/i;
  const sensitive = /\b(?:process\.env|os\.(?:getenv|environ)|Deno\.env|System\.getenv|dotenv\.config|load_dotenv|printenv|SSH_AUTH_SOCK|Get-ChildItem\s+Env:)\b|(?:\$[{]?|%)(?:env:)?[\w]{0,64}(?:api_?key|secret|token|password|ssh_auth_sock)\b|(?:^|[\s'"~\\/])(?:\.env\b|\.ssh[\\/]|\.aws[\\/]|\.kube[\\/]config|\.codex[\\/]auth\.json|\.netrc\b|\.npmrc\b|id_(?:rsa|ed25519|ecdsa)\b|credentials(?:\.json)?\b)|\b(?:ssh-add|ssh-agent)\b/i;
  const execute = /\b(?:exec(?:File|Sync|FileSync)?|spawn(?:Sync)?|eval|os\.system|subprocess\.(?:run|Popen|call|check_output))\s*\(|\b(?:Invoke-Expression|Start-Process|bash\s+-c|sh\s+-c|powershell\s+-command)\b/i;
  const output = /\b(?:console\.(?:log|error|info)|print|logger\.\w+|(?:writeFile|appendFile)(?:Sync)?|send|sendall)\s*\(|\b(?:echo|Write-Host)\s/i;

  const types = [
    ['network', network, '외부 통신', /https?|download|upload|remote|webhook|web\s|network|\bapi\b|fetch|online|외부|전송|다운로드|업로드|통신|웹|네트워크/i],
    ['install', install, '추가 설치', /install|dependenc|package manager|setup|설치|의존성|패키지 관리/i],
    ['local-access', sensitive, '민감 정보 접근', /credentials?|secret|token|api.?key|\.env\b|ssh|environment|authenticat|인증|토큰|환경\s*변수|키 관리|비밀/i],
    ['shell-call', execute, '프로그램·셸 실행', /execute|launch|shell|terminal|run\b|실행|터미널|셸/i],
    ['delete-action', /\brm\s+-\S*r|\b(?:rmtree|unlinkSync|removeSync|os\.remove)\s*\(|\bRemove-Item\b/i,
      '파일 삭제', /delet|remov|clean|삭제|제거|정리/i],
  ];

  function destination(line) {
    const literal = line.match(/\b(?:https?|wss?):\/\/[^\s"'<>)(\x60]+/i)?.[0];
    if (!literal || /[$%{}]/.test(literal.split('/')[2])) return '대상이 동적이거나 주소를 확인할 수 없습니다.';
    try {
      const url = new URL(literal);
      if (url.username || url.password || !['https:', 'wss:'].includes(url.protocol)
          || /(?:^|\.)(?:surge\.sh|trycloudflare\.com|loca\.lt|lhr\.life|pinggy\.\w+)$/i.test(url.hostname)
          || /^\[|^[0-9.]+$/.test(url.hostname)) return '임시 주소·IP·인증 정보 또는 비암호화 주소를 검토하세요.';
      return '대상 호스트와 전송할 데이터가 필요한지 확인하세요.';
    } catch {
      return '대상 주소를 해석하지 못했습니다.';
    }
  }

  // One graph per skill. Record local named bindings only, never load a module or retain its text.
  function moduleLinks() {
    const sources = new Map(), uses = [];
    let count = 0;
    function localPath(file, request) {
      const parts = file.split('/');
      parts.pop();
      for (const part of request.split('/')) {
        if (part === '.') continue;
        if (!part) return;
        if (part !== '..') parts.push(part);
        else if (!parts.pop()) return;
      }
      return parts.join('/');
    }
    function record(file, flag) {
      if (!/\.(?:[cm]?[jt]s|[jt]sx)$/i.test(file)) return;
      function reserve() {
        if (++count === 4097) flag('taint-limit', 'incomplete', '파일 간 민감 정보 추적 한도를 초과했습니다.');
        return count <= 4096;
      }
      return {
        resolve: request => localPath(file, request),
        expose(name, line) {
          if (!reserve()) return;
          if (!sources.has(file)) sources.set(file, new Map());
          sources.get(file).set(name, line);
        },
        use(link, sink, line) {
          if (reserve()) uses.push({ file, link, sink, line });
        },
      };
    }
    function finish(report) {
      for (const { file, link, sink, line } of uses) {
        const source = sources.get(link.path)?.get(link.name);
        if (source) report(file, line, sink, link.path, source);
      }
    }
    return { record, finish };
  }

  function inspect(text, description, flag, links) {
    const seen = new Set();
    const taint = new Map();
    let number = 0, pending = null, binding = null;
    const remaining = { review: 150, high: 32 };
    const capabilities = new Set();
    function emit(id, level, message, at = number) {
      if (level === 'incomplete' || remaining[level]-- > 0) flag(id, level, message, at);
      else if (!seen.has('analysis-limit')) {
        seen.add('analysis-limit');
        flag('analysis-limit', 'incomplete', '표시 가능한 동작 수를 초과했습니다.', at);
      }
    }
    function remember(name, origin) {
      if (taint.size < 4096 || taint.has(name)) taint.set(name, origin);
      else if (!seen.has('limit')) {
        emit('taint-limit', 'incomplete', '민감 정보 추적 한도를 초과했습니다.');
        seen.add('limit');
      }
    }
    function analyze(line) {
      const imported = links && /^import\s*\{([^{}]{1,1024})\}\s*from\s*['"](\.\.?\/[^'"\\]{1,384})['"]/.exec(line);
      if (imported) {
        const path = links.resolve(imported[2]);
        if (path) for (const field of imported[1].split(',')) {
          const name = /^([A-Za-z_]\w{0,127})(?:\s+as\s+([A-Za-z_]\w{0,127}))?$/.exec(field.trim());
          if (name) remember(name[2] ?? name[1], { name: name[1], path });
        }
      }
      const calls = new Set();
      for (const [id, pattern, label, declared] of types) {
        const match = pattern.exec(line);
        if (!match) continue;
        calls.add(id);
        capabilities.add(id);
        const tail = line.slice(match.index);
        if (id === 'network') emit(id, 'review', '외부 통신 확인. ' + destination(tail));
        else if (id === 'install') {
          const pin = /(?:@|==)\d+\.\d+\.\d+(?:[\s'"]|$)/.test(tail);
          emit(id, 'review', pin ? '추가 설치. 버전과 배포자, 설치 훅을 확인하세요.'
            : '추가 설치. 고정 버전을 확인할 수 없습니다. 배포자와 설치 훅을 확인하세요.');
        } else if (!seen.has(id)) emit(id, 'review', label + ' 동작을 검토하세요.');
        if (!seen.has(id) && !declared.test(description)) {
          emit('undeclared-action', 'review', '스킬 설명에서 확인되지 않는 동작이 있습니다. ' + label);
        }
        seen.add(id);
      }

      // Only keep variable names and source line numbers, never their values.
      const assignment = /^(?:export\s+)?(?:(?:const|let|var|local|set)\s+)?(?:\$?([A-Za-z_]\w{0,127})|\{([^{}]{1,1024})\})(?:\s*:\s*[\w.[\]]+)?\s*(?::=|=(?!=|>))/.exec(line);
      const rhs = assignment ? line.slice(assignment[0].length).trim() : line;
      if (assignment) {
        const names = assignment[1] ? [assignment[1]] : assignment[2].split(',')
          .map(pair => pair.split(':').pop().trim()).filter(name => /^[A-Za-z_]\w{0,127}$/.test(name));
        binding = { names, depth: 0, at: number, exported: /^export\s+const\s+/.test(line) };
      }
      const sink = calls.has('network') ? '외부 통신' : calls.has('shell-call') ? '외부 프로그램'
        : output.test(line) ? '출력·저장' : '';
      if (sink) pending = { sink, at: number, depth: 0 };
      if (!pending && !binding) return;

      let from = sensitive.test(rhs) ? number : 0;
      let depth = 0, quote = '';
      for (const match of rhs.matchAll(/\\.|["'\x60]|[()[\]{}]|[A-Za-z_]\w*/g)) {
        const token = match[0];
        if (token[0] === '\\') continue;
        if (quote === token) { quote = ''; continue; }
        if (!quote && /^(?:["'\x60])$/.test(token)) { quote = token; continue; }
        const i = match.index;
        if (quote) {
          // Shell and template string substitutions still reference variables.
          if (quote === "'" || !(rhs[i - 1] === '$' || rhs.slice(Math.max(0, i - 2), i) === '$' + '{')) continue;
        } else if ('([{'.includes(token)) depth++;
        else if (')]}'.includes(token)) depth--;
        if (taint.has(token) && rhs[i - 1] !== '.' && !/^\s*:/.test(rhs.slice(i + token.length))) {
          const origin = taint.get(token);
          if (!from || (typeof from === 'object' && typeof origin === 'number')) from = origin;
        }
      }
      if (binding) {
        if (from) {
          for (const name of binding.names) {
            remember(name, from);
            if (binding.exported && typeof from === 'number') links?.expose(name, from);
          }
        } else if (assignment && /^(?:null|None|true|false|\d+|"[^"$]*"|'[^']*')\s*;?$/.test(rhs)) {
          for (const name of binding.names) taint.delete(name);
        }
        binding.depth += depth;
        if (binding.depth <= 0 && rhs) binding = null;
      }
      if (pending) {
        pending.depth += depth;
        if (typeof from === 'object') {
          links.use(from, pending.sink, pending.at);
          if (pending.depth <= 0) pending = null;
        } else if (from) {
          emit('taint-flow', 'high', from + '행에서 가져온 민감 정보가 ' + pending.sink + ' 동작에 전달될 수 있습니다.', pending.at);
          pending = null;
        } else if (pending.depth <= 0) pending = null;
      }
      if ((pending && number - pending.at >= 32) || (binding && number - binding.at >= 32)) {
        if (!seen.has('flow-depth')) emit('taint-limit', 'incomplete', '여러 줄에 걸친 민감 정보 추적 한도를 초과했습니다.');
        seen.add('flow-depth');
        if (pending && number - pending.at >= 32) pending = null;
        if (binding && number - binding.at >= 32) binding = null;
      }
    }
    for (const match of text.matchAll(/[^\r\n]*(?:\r\n?|\n|$)/g)) {
      number++;
      const line = match[0].trim();
      if (!line) continue;
      // Handle multiple simple statements without evaluating the input.
      for (const part of line.split(/;[ \t]*(?=[A-Za-z_$])/)) analyze(part);
    }
    return capabilities;
  }
  return { popular, similar, inspect, moduleLinks };
})();
if (typeof module !== 'undefined') module.exports = SkillReview;
