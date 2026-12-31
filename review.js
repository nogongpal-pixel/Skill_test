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

  const network = /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|scp|sftp|ssh|rsync|ftp|nc|ncat|telnet|git\s+(?:clone|fetch|pull|push))\s|\b(?:fetch|urlopen|urlretrieve|sendBeacon|WebSocket|EventSource|XMLHttpRequest|axios|(?:requests|httpx|aiohttp|axios|https?|urllib3)\.(?:get|post|put|delete|request|patch|head|options|connect)|(?:socket|net|tls|dns)\.(?:connect|sendto|createConnection|lookup|resolve)|client\.(?:get|post|send|request))\s*\(|\b(?:webhook\.site|discord(?:app)?\.com\/api\/webhooks)\b|(?:토큰|비밀|api[_ -]?key|자격\s*증명).{0,40}(?:전송|업로드|보내)/i;
  const install = /\b(?:npx|uvx|pipx|bunx|pnpm\s+dlx|yarn\s+dlx)\s+\S|\b(?:pip[0-9.]*|npm|pnpm|yarn|bun|uv(?:\s+(?:tool|pip))?|poetry|cargo|go|gem|brew|apt(?:-get)?|dnf|yum|apk|winget|choco|scoop|conda|composer|skills|dotnet\s+tool)\s+(?:install|i|ci|add|sync|require|upgrade|update)\b|\b(?:Install-(?:Module|Package|Script)|docker\s+pull|npm\s+exec|yarn\s*$|corepack\s+enable)\b|(?:설치(?:해|하세요|하라|해야|를 요구|가 필요)|\b(?:must|please|required to)\s+install\b)/i;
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

  function inspect(text, description, flag) {
    const seen = new Set();
    const taint = new Map();
    let number = 0, reports = 0, pending = null;
    const capabilities = new Set();
    function emit(id, level, message, at = number) {
      if (reports++ < 150) flag(id, level, message, at);
      else if (reports === 151) flag('analysis-limit', 'incomplete', '표시 가능한 동작 수를 초과했습니다.', at);
    }
    function analyze(line) {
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

      // Propagate line numbers, never values. A source in a later statement
      // cannot taint an earlier call merely because they occur in the same file.
      const assignment = /^\s*(?:(?:const|let|var|export|local|set)\s+)?\$?([A-Za-z_]\w{0,127})(?:\s*:\s*[\w.[\]]+)?\s*(?::=|=(?!=|>))/.exec(line);
      const rhs = assignment ? line.slice(assignment[0].length) : line;
      const origin = value => {
        if (sensitive.test(value)) return number;
        if (taint.size) {
          for (const token of value.matchAll(/[A-Za-z_]\w*/g)) {
            if (taint.has(token[0])) return taint.get(token[0]);
          }
        }
        return 0;
      };
      const from = origin(rhs);
      if (assignment && from) {
        if (taint.size >= 4096) {
          if (!seen.has('limit')) emit('taint-limit', 'incomplete', '민감 정보 추적 한도를 초과했습니다.');
          seen.add('limit');
        } else taint.set(assignment[1], from);
      }
      const sink = calls.has('network') ? '외부 통신' : calls.has('shell-call') ? '외부 프로그램'
        : output.test(line) ? '출력·저장' : '';
      if (sink) pending = { sink, at: number, depth: 0 };
      if (pending) {
        if (from) {
          emit('taint-flow', 'high', from + '행에서 가져온 민감 정보가 ' + pending.sink + ' 동작에 전달될 수 있습니다.', pending.at);
          pending = null;
        } else {
          for (const c of line.match(/[()]/g) ?? []) pending.depth += c === '(' ? 1 : -1;
          if (pending.depth <= 0 || number - pending.at >= 16) pending = null;
        }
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
  return { popular, similar, inspect };
})();
if (typeof module !== 'undefined') module.exports = SkillReview;
