// Stage a closed list of resources. Never package the checkout, CLI or repository metadata.
import { lstatSync, mkdirSync, readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { join } from 'node:path';
import feeds from './updates.js';

const here = fileURLToPath(new URL('.', import.meta.url));
const root = join(here, '..');
const read = name => readFileSync(join(root, name), 'utf8').replaceAll('\r\n', '\n');
const html = read('index.html')
  .replace(/      <section id="downloads"[^>]*>[\s\S]*?<\/section>\n/, '')
  .replace(/<script defer src="catalog\.js[^"]*"><\/script>/, '<script defer src="bundled.js"></script>\n  <script defer src="updates.js"></script>')
  .replace(/  <script defer src="threat-data\.js[^"]*"><\/script>\n/, '')
  .replace('</head>', '  <link rel="stylesheet" href="native.css">\n</head>')
  .replace('<section id="blocklist"', '<div class="app-update"><span id="feed-message" role="status">기기에 저장된 검사 목록 사용 중</span><button id="feed-check">목록 갱신</button></div>\n      <section id="blocklist"')
  .replace('브라우저가 전달한', '기기에서 선택한');

export function prepare(out) {
  const version = JSON.parse(read('package.json')).version;
  if (version !== JSON.parse(read('apps/desktop/package.json')).version) throw Error('Version mismatch');
  const bundled = feeds.decode(read('catalog.js'), read('threat-data.js'));
  const resources = new Map([
    ['index.html', html], ['bundled.js', 'const BUNDLED = ' + JSON.stringify(bundled) + ';\n'],
    ['updates.js', read('apps/updates.js')], ['native.css', read('apps/native.css')],
    ['icon.png', readFileSync(join(here, 'icons/512.png'))],
  ]);
  for (const name of ['app.js', 'blocklist-status.js', 'blocklist-browser.js', 'official-browser.js',
    'style.css', 'scanner.svg', 'review.js', 'threats.js', 'publisher.js', 'rules.js', 'scanner.js', 'github.js']) {
    resources.set(name, read(name));
  }
  for (const [, name] of html.matchAll(/(?:src|href)="([a-z0-9.-]+\.(?:js|css|svg))/g)) {
    if (!resources.has(name)) throw Error('Missing resource ' + name);
  }
  if (!html.includes('src="updates.js"') || !html.includes('id="feed-check"')) throw Error('Missing desktop feed controls');

  // Check the entire destination before writing, including links left by an earlier build.
  mkdirSync(out, { recursive: true });
  if (!lstatSync(out).isDirectory()) throw Error('Invalid output directory');
  for (const file of readdirSync(out, { withFileTypes: true })) {
    if (!resources.has(file.name) || !file.isFile() || lstatSync(join(out, file.name)).nlink !== 1) {
      throw Error('Unexpected file in generated web resources');
    }
  }
  for (const [name, body] of resources) writeFileSync(join(out, name), body);
  console.log('Skill Guard ' + version + ' · ' + bundled.catalog.length + ' skills');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  prepare(join(here, 'desktop/web'));
}
