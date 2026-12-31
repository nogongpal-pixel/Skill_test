import { constants, lstatSync, openSync, closeSync, fstatSync, opendirSync, readSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import guard from './scanner.js';

function checkParents(path) {
  for (let dir = path; ; dir = dirname(dir)) {
    if (lstatSync(dir).isSymbolicLink()) throw Error('링크 또는 정션을 통한 검사는 지원하지 않습니다.');
    if (dirname(dir) === dir) return;
  }
}

// Refuse links, special files, hard links, and files replaced since discovery.
function readFile(path, original) {
  checkParents(path);
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    function validate() {
      const now = fstatSync(fd, { bigint: true });
      if (!now.isFile() || now.nlink > 1n || now.dev !== original.dev || now.ino !== original.ino
          || now.size !== original.size || now.ctimeNs !== original.ctimeNs || now.mtimeNs !== original.mtimeNs) {
        throw Error('File changed');
      }
    }
    validate();
    const bytes = Buffer.alloc(Number(original.size));
    for (let offset = 0; offset < bytes.length;) {
      const n = readSync(fd, bytes, offset, bytes.length - offset, null);
      if (!n) throw Error('Unexpected end');
      offset += n;
    }
    validate();
    return bytes;
  } finally {
    closeSync(fd);
  }
}

export function scanDirectory(target) {
  const base = resolve(target);
  const root = basename(base);
  if (!root) throw Error('드라이브 전체 대신 스킬 폴더를 선택하세요.');
  checkParents(base);
  if (!lstatSync(base).isDirectory()) throw Error('SKILL.md가 들어 있는 폴더를 지정하세요.');
  const entries = [];
  let truncated = false;
  let visited = 0;
  function walk(directory, prefix, depth) {
    checkParents(directory);
    const dir = opendirSync(directory);
    try {
      let child;
      while (!truncated && (child = dir.readSync())) {
        if (++visited > guard.limits.files * 2 || entries.length >= guard.limits.files) {
          truncated = true;
          break;
        }
        const path = prefix + '/' + child.name;
        const absolute = join(directory, child.name);
        try {
          const stat = lstatSync(absolute, { bigint: true });
          if (stat.isSymbolicLink()) {
            entries.push({ path, error: '심볼릭 링크 또는 정션을 따라가지 않았습니다.' });
          } else if (stat.isDirectory()) {
            if (depth >= guard.limits.depth) entries.push({ path, error: '폴더 깊이 한도를 초과했습니다.' });
            else walk(absolute, path, depth + 1);
          } else if (stat.isFile() && stat.nlink === 1n) {
            entries.push({ path, size: Number(stat.size), read: () => readFile(absolute, stat) });
          } else {
            entries.push({ path, error: '특수 파일 또는 하드 링크를 건너뛰었습니다.' });
          }
        } catch {
          entries.push({ path, error: '접근할 수 없는 경로입니다.' });
        }
      }
    } finally {
      dir.closeSync();
    }
  }
  walk(base, root, 0);
  return guard.scan(root, entries, { truncated });
}

function print(report) {
  const safe = value => value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, c => '\\u{' + c.codePointAt(0).toString(16) + '}');
  if (report.truncated) console.log('파일 또는 폴더 수 한도로 검사가 중단되었습니다.');
  for (const item of report.results) {
    const { origin, severity, incomplete } = item;
    const status = incomplete && severity === 'clear' ? [] : [guard.levels[severity]];
    if (incomplete) status.push(guard.levels.incomplete);
    console.log('\n' + safe(item.root) + '  |  ' + [guard.origins[origin.type], ...status].join(' · '));
    console.log('  파일 ' + item.files + '개 / 지문 비교용 해시 ' + item.hashed + '개 / 텍스트 검사 ' + item.inspected + '개');
    if (origin.repo) console.log('  기준 ' + origin.repo + '@' + origin.revision + '/' + origin.path);
    for (const change of origin.changes ?? []) console.log('  ' + guard.changes[change.kind] + '  ' + safe(change.file));
    for (const f of item.findings) {
      const location = safe(f.file) + (f.line ? ':' + f.line : '');
      console.log('  [' + guard.levels[f.level] + '] ' + location + '  ' + f.message);
    }
  }
  console.log('\n총 ' + report.files + '개 파일 · 정적 검사 결과는 안전을 보장하지 않습니다.');
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const args = process.argv.slice(2);
  const json = args.includes('--json');
  const paths = args.filter(arg => arg !== '--json');
  if (paths.length !== 1 || paths[0].startsWith('-')) {
    console.log('사용법  node cli.mjs <스킬 또는 상위 폴더> [--json]');
    process.exitCode = paths[0] === '--help' ? 0 : 2;
  } else {
    try {
      const report = await scanDirectory(paths[0]);
      if (json) console.log(JSON.stringify(report, null, 2));
      else print(report);
      process.exitCode = report.exitCode;
    } catch (error) {
      const message = error.code ? '대상 폴더에 접근할 수 없습니다. 경로와 권한을 확인하세요.' : error.message;
      if (json) console.log(JSON.stringify({ error: message, exitCode: 2, incomplete: true }));
      else console.error(message);
      process.exitCode = 2;
    }
  }
}
