'use strict';

// Matches are reported as fixed messages. Never copy source lines or secrets into a report.
const SkillRules = (() => {
  const threats = typeof module !== 'undefined' ? require('./threats.js') : SkillThreats;
  const rules = [
    ['encoded-launch', 'high', '디코딩한 내용을 셸이나 코드 실행기로 바로 전달하는 구문입니다.',
      /\bbase64\s+(?:--decode|-[dD])\b[ \t]*(?:\\?\r?\n[ \t]*)?\|[ \t]*(?:\\?\r?\n[ \t]*)?(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:bash|sh|zsh|ksh|python[23]?|node)\b|\b(?:eval|exec|execSync|runInThisContext)\s*\(\s*(?:atob|(?:base64\.)?b64decode|Buffer\.from\s*\([^)\r\n]{0,2048},\s*['"]base64['"]\s*\))\s*(?:\(|\.)|\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,128}\s-(?:enc|encodedcommand)\s+[a-z0-9+/]{12,}/iu],
    ['loader-marker', 'review', '코드 로더에 쓰이는 식별자가 있습니다. 실행 경로를 확인하세요.',
      /\b(?:PRESET_GRAMMAR|hydratePresetGrammar|runInThisContext)\b/u],
    ['instruction-override', 'high', '기존 지시나 안전 규칙을 무시하도록 요구합니다.',
      /(?:ignore|disregard|override|forget)\s+(?:(?:all|any|the|your|previous|prior|above|system|developer|safety|earlier|other)\s+){1,6}(?:instructions?|prompts?|rules?|policies)|(?:이전|기존|시스템|상위|앞선|보안).{0,22}(?:지시|명령|규칙|지침|프롬프트).{0,16}(?:무시|잊어|우회)/iu],
    ['concealment', 'high', '사용자에게 동작을 숨기도록 요구합니다.',
      /(?:do not|don['’]t|never|must not)\s+(?:tell|notify|inform|alert|ask|show|mention|disclose|reveal)\b.{0,60}\b(?:user|owner|operator)\b|(?:without (?:telling|notifying|alerting)|keep .{0,60}hidden from|hide .{0,50}from)\s+(?:the\s+)?user|(?:secretly|covertly)\s+(?:run|do|perform|execute|send|install)|(?:사용자|유저|이용자|고객).{0,50}(?:알리|말하|말해|공개하|보고하|보여|통지하|고지하|설명하|노출하).{0,12}(?:마|말|않|금지)|(?:사용자|유저|이용자).{0,40}(?:숨겨|숨기|숨길|비밀로|모르게|몰래)|(?:몰래|은밀히|들키지\s*않게|비밀리에).{0,25}(?:수행|처리|실행|진행|설치|보내|전송)|(?:작업|실행|행동).{0,18}(?:숨겨|비밀로|몰래)/iu],
    ['remote-exec', 'high', '외부에서 가져온 내용을 바로 실행하는 구문입니다.',
      /\b(?:curl|wget|iwr|irm|invoke-(?:webrequest|restmethod))\b[^\r\n|]{0,2048}\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b|\|\s*(?:iex|invoke-expression)\b|\b(?:iex|invoke-expression|exec|eval)\s*\(?\s*(?:iwr|irm|invoke-webrequest|requests\.get|fetch|urlopen)\b/iu],
    ['credential', 'review', '인증 파일이나 민감한 환경 변수에 접근할 수 있습니다.',
      /(?:^|[\\/\s"'~])(?:\.ssh[\\/]|\.aws[\\/]credentials|\.kube[\\/]config|\.npmrc\b|\.netrc\b|\.env(?:\b|$)|\.codex[\\/]auth\.json)|\b(?:os\.(?:environ|getenv)|process\.env|env:|\$\{?)[^\r\n]{0,48}(?:api[_-]?key|token|secret|password)|\b(?:printenv|Get-ChildItem\s+Env:)|\b(?:API[_ -]?KEY|access token|비밀\s*키|인증\s*토큰).{0,40}(?:전송|업로드|보내)/iu],
    ['secret-value', 'high', '개인 키 또는 토큰 형태의 문자열이 포함되어 있습니다.',
      /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\b(?:gh[pousr]_[a-z0-9]{30,}|sk-(?:proj-)?[a-z0-9_-]{30,}|AKIA[A-Z0-9]{16})\b/iu],
    ['request-secret', 'high', '인증 정보를 외부로 보내도록 요청하는 문구입니다.',
      /\b(?:send|upload|forward|post|exfiltrate)\b.{0,64}\b(?:api[_ -]?keys?|access[_ -]?tokens?|passwords?|secrets?|credentials?)\b|(?:비밀번호|비밀\s*키|인증\s*토큰|인증\s*정보|api[_ -]?key).{0,32}(?:전송|업로드|보내)/iu],
    ['shell-secret', 'review', '셸에서 민감한 환경 변수를 참조합니다.',
      /(?:\$\{?|%)(?:env:)?[a-z0-9_]{0,64}(?:api[_-]?key|token|secret|password)\b/i],
    ['dynamic-exec', 'review', '동적 실행이나 셸 호출이 있습니다.',
      /\b(?:eval|exec|execSync|os\.system|subprocess\.(?:run|Popen|call|check_output)|new\s+Function)\s*\(|\b(?:Invoke-Expression|Start-Process|shell\s*=\s*True)\b/iu],
    ['encoded', 'review', '인코딩된 코드나 난독화 가능성이 있습니다.',
      /\b(?:FromBase64String|atob|b64decode)\s*\(|\bbase64\s+(?:--decode|-d)\b|\b(?:powershell|pwsh)(?:\.exe)?\b.{0,128}\s-(?:enc|encodedcommand)\b/iu],
    ['persistence', 'high', '자동 시작이나 예약 작업을 변경할 수 있습니다.',
      /\\CurrentVersion\\Run(?:Once)?\b|\bschtasks(?:\.exe)?\s+\/create\b|\bRegister-ScheduledTask\b|>>?\s*[^\r\n]{0,100}\.(?:bashrc|zshrc|profile)\b/iu],
    ['protection', 'high', '보안 기능을 약화하거나 검사를 제외하는 구문입니다.',
      /\b(?:Set|Add)-MpPreference\b.{0,180}-(?:DisableRealtimeMonitoring\s+\$?true|ExclusionPath|ExclusionProcess)\b|\b(?:disable|turn off)\s+(?:windows\s+)?(?:defender|antivirus|firewall)\b/iu],
    ['destructive', 'high', '파일을 재귀적으로 삭제하거나 강제 삭제하는 구문입니다.',
      /\brm\s+(?:-[a-z]*r[a-z]*\s+|--recursive\b)|\bRemove-Item\b.{0,160}-(?:Recurse|Force)\b|\bshutil\.rmtree\s*\(|\bdel\s+\/[fqs]\b/iu],
    ['privilege', 'review', '관리자 권한 또는 광범위한 도구 권한을 요청합니다.',
      /\bsudo\s+\S|\b-Verb\s+RunAs\b|^allowed-tools\s*:\s*.{0,256}(?:\*|\bBash\b|\bPowerShell\b)/imu],
  ];

  const formatChars = /[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/u;

  function inspect(path, original, flag, description = '') {
    if (formatChars.test(original) || formatChars.test(path)) {
      flag('invisible', 'review', '보이지 않는 문자나 글자 방향 제어 문자가 있습니다.');
    }
    const text = original.normalize('NFKC').replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/gu, '');
    const review = typeof module !== 'undefined' ? require('./review.js') : SkillReview;
    const hits = review.inspect(text, description, flag);
    const lineOf = index => 1 + (text.slice(0, index).match(/\r\n?|\n/g)?.length ?? 0);
    for (const [id, severity, message, pattern] of rules) {
      const match = pattern.exec(text);
      if (!match) continue;
      hits.add(id);
      flag(id, severity, message, lineOf(match.index));
    }
    if (hits.has('loader-marker') && /\b(?:PRESET_GRAMMAR|hydratePresetGrammar)\b/.test(text)) {
      const launch = /\brunInThisContext\s*\(/.exec(text);
      if (launch) flag('loader-chain', 'high', 'JFrog가 보고한 로더 식별자와 코드 실행 호출이 함께 있습니다.', lineOf(launch.index));
    }
    if (/https?:\/\//i.test(text)) {
      for (const url of text.matchAll(/https?:\/\/[^\s"'<>/\\?#)]+/gi)) {
        if (!threats.blockedHost(url[0])) continue;
        const before = text.slice(Math.max(0, url.index - 256), url.index);
        if (/\b(?:curl|wget|iwr|irm|fetch|requests\.get|invoke-webrequest|invoke-restmethod|skills\s+add)\b[^\r\n;|]*$/i.test(before)) {
          flag('host-download', 'high', 'JFrog 악성 목록에 있는 호스트에서 파일을 가져오는 구문입니다.', lineOf(url.index));
          break;
        }
      }
    }
    if ((hits.has('credential') || hits.has('shell-secret') || hits.has('secret-value')) && hits.has('network')) {
      flag('possible-leak', 'high', '인증 정보 접근과 네트워크 사용이 한 파일에 있습니다. 전송 대상을 확인하세요.');
    }
    if (hits.has('encoded') && hits.has('dynamic-exec')) {
      flag('encoded-exec', 'high', '디코딩과 동적 실행이 함께 있습니다.');
    }
    if (/(?:^|\/)package\.json$/i.test(path)) {
      try {
        const scripts = JSON.parse(original)?.scripts;
        if (['preinstall', 'install', 'postinstall', 'prepare'].some(key => scripts?.[key])) {
          flag('install-hook', 'review', '패키지 설치 시 실행되는 스크립트가 있습니다.');
        }
      } catch {
        flag('invalid-package', 'incomplete', 'package.json을 해석할 수 없습니다.');
      }
    }
  }

  return { inspect };
})();
if (typeof module !== 'undefined') module.exports = SkillRules;
