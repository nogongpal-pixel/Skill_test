import { constants, lstatSync, openSync, closeSync, fstatSync, opendirSync, readSync } from 'node:fs';
import { basename, dirname, join, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import guard from './scanner.js';
import publisher from './publisher.js';
import github from './github.js';
import { preview } from './sandbox.mjs';
import { parseArgs } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';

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

export function scanDirectory(target, snapshot) {
  const base = resolve(target);
  const root = basename(base);
  if (!root) throw Error('드라이브 전체 대신 스킬 폴더를 선택하세요.');
  if (guard.sensitive(base.split(sep).join('/'))) throw Error('민감한 폴더는 검사할 수 없습니다.');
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
            entries.push({ path, size: Number(stat.size), read() {
              const bytes = readFile(absolute, stat);
              if (snapshot && path === root + '/' + snapshot.entry) snapshot.bytes = bytes;
              return bytes;
            } });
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
  if (report.github) {
    const { repo, commit, official, excluded } = report.github;
    console.log('GitHub ' + (official ? '공식 저장소' : '외부 저장소') + ' · ' + repo + (commit ? ' @ ' + commit : ''));
    if (excluded) console.log('스킬 폴더 밖의 파일 ' + excluded + '개 제외');
  }
  if (report.preflight) console.log('악성 출처 목록과 일치해 파일을 받기 전에 차단했습니다.');
  if (report.truncated) console.log('파일 또는 폴더 수 한도로 검사가 중단되었습니다.');
  for (const item of report.results) {
    const { origin, severity, incomplete } = item;
    const status = incomplete && severity === 'clear' ? [] : [guard.levels[severity]];
    if (incomplete) status.push(guard.levels.incomplete);
    console.log('\n' + safe(item.root) + '  |  ' + [guard.origins[origin.type], ...status].join(' · '));
    console.log('  파일 ' + item.files + '개 / 지문 비교용 해시 ' + item.hashed + '개 / 텍스트 검사 ' + item.inspected + '개');
    if (item.clockChecks) console.log('  시작 시 시간만 확인하는 파일 ' + item.clockChecks + '개');
    if (item.publisher?.repo) {
      console.log('  게시자 ' + item.publisher.repo + ' · 계정 생성 후 ' + item.publisher.ageDays + '일');
    }
    if (origin.repo) console.log('  기준 ' + origin.repo + '@' + origin.revision + '/' + origin.path);
    for (const change of origin.changes ?? []) console.log('  ' + guard.changes[change.kind] + '  ' + safe(change.file));
    for (const f of item.findings) {
      const location = safe(f.file) + (f.line ? ':' + f.line : '');
      const related = f.relatedFile ? ' / 관련 ' + safe(f.relatedFile) + (f.relatedLine ? ':' + f.relatedLine : '') : '';
      console.log('  [' + guard.levels[f.level] + '] ' + location + related + '  ' + f.message);
    }
  }
  if (report.sandbox) console.log('  격리 검사 · ' + report.sandbox.message);
  console.log('\n' + publisher.decisions[report.decision] + ' · 총 ' + report.files + '개 파일 · 정적 검사 결과는 안전을 보장하지 않습니다.');
}

function signature(report) {
  return JSON.stringify(report.results.map(r => [r.root, r.fingerprint, r.incomplete, r.files]).sort());
}

// Each invocation owns its snapshot. Approval never carries over to changed bytes.
export async function evaluate(target, options = {}, services = {}) {
  const days = options['min-days'] === undefined ? undefined : Number(options['min-days']);
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(target)) {
    if (options.watch || options.publisher !== undefined || options.sandbox !== undefined || options.image !== undefined) {
      throw Error('GitHub 링크는 일회성 정적 검사만 지원합니다. 게시자는 링크에서 확인합니다.');
    }
    const report = await github.scan(target, { days, request: services.fetch });
    return { report, key: report.github?.commit ?? report.root };
  }
  if (options.publisher !== undefined && !options.publisher.trim()) throw Error('게시자 저장소를 입력하세요.');
  const verifyPublisher = !!options.gate || options.publisher !== undefined || days !== undefined;
  const snapshot = { entry: options.sandbox };
  const report = await scanDirectory(target, snapshot);
  const key = signature(report);
  if (services.previous === key) return null;
  await publisher.apply(report, {
    ...github.source(options.publisher), days,
    required: verifyPublisher,
  }, services.fetch);

  if (options.sandbox !== undefined) {
    const item = report.results[0];
    if (report.incomplete || report.results.length !== 1 || item.root !== report.root
        || item.severity === 'high' || !snapshot.bytes) {
      report.sandbox = { status: 'refused', message: '위험·미완료 항목이 있거나 진입 파일을 단일 스킬에서 확인하지 못했습니다.' };
    } else {
      report.sandbox = preview(snapshot.entry, options.image, snapshot.bytes, services.run);
    }
    if (report.sandbox.status !== 'completed') {
      report.incomplete = item.incomplete = true;
      item.findings.push({ file: 'SKILL.md', id: 'sandbox-incomplete', level: 'incomplete', message: report.sandbox.message });
    }
  }
  if (report.exitCode === 0 && (options.sandbox !== undefined || verifyPublisher)) {
    if (signature(await scanDirectory(target)) !== key) {
      report.incomplete = report.results[0].incomplete = true;
      report.results[0].findings.push({ id: 'changed-during-review', file: 'SKILL.md',
        level: 'incomplete', message: '검사 도중 파일이 바뀌어 결과를 승인할 수 없습니다.' });
    }
  }
  publisher.decide(report);
  return { report, key };
}

const usage = 'node cli.mjs <GitHub 링크> [--json] [--min-days 30]\nnode cli.mjs <폴더> [--json] [--publisher 주인/저장소] [--min-days 30] [--gate] [--watch] [--sandbox scripts/main.js --image sha256:…]';
async function main() {
  const bool = { type: 'boolean' }, str = { type: 'string' };
  const { values, positionals } = parseArgs({ allowPositionals: true, options: {
    json: bool, help: bool, watch: bool, gate: bool, publisher: str, 'min-days': str, sandbox: str, image: str,
  } });
  if (values.help) return console.log(usage);
  if (positionals.length !== 1 || (values.sandbox === undefined) !== (values.image === undefined)) throw Error(usage);
  let previous, lastError, expires = 0;
  do {
    try {
      const result = await evaluate(positionals[0], values, { previous: Date.now() < expires ? previous : undefined });
      if (result) {
        const { report, key } = result;
        if (values.json) console.log(JSON.stringify(report, null, values.watch ? 0 : 2));
        else print(report);
        process.exitCode = report.exitCode;
        // Throttle failed lookups, but allow recovery without a file edit.
        previous = key;
        expires = report.incomplete ? Date.now() + 60000 : report.exitCode === 3 ? Date.now() + 3600000 : Infinity;
        lastError = undefined;
      }
    } catch (error) {
      if (!values.watch) throw error;
      if (!lastError) failure(error);
      previous = undefined;
      lastError = true;
    }
    if (values.watch) await delay(5000);
  } while (values.watch);
}

function failure(error) {
  const message = error.code ? '옵션, 경로와 접근 권한을 확인하세요. ' + usage : error.message;
  if (process.argv.includes('--json')) console.log(JSON.stringify({ error: message, exitCode: 2, incomplete: true }));
  else console.error(message);
  process.exitCode = 2;
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  await main().catch(failure);
}
