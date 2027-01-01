import assert from 'node:assert/strict';
import { _electron as electron } from 'playwright-core';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const temp = mkdtempSync(join(tmpdir(), 'skill-guard-smoke-'));
let client;
try {
  const fixture = join(temp, 'notes');
  mkdirSync(fixture);
  writeFileSync(join(fixture, 'SKILL.md'), '---\nname: notes\ndescription: Example\n---\nRead a note.\n');
  writeFileSync(join(fixture, '.env'), 'NON_SECRET_TEST=1');
  const executablePath = resolve(process.argv[2]);
  client = await electron.launch({ executablePath, args: ['--user-data-dir=' + join(temp, 'profile')] });
  const win = await client.firstWindow();
  win.setDefaultTimeout(12000);
  const errors = [];
  win.on('pageerror', err => errors.push(err.message));
  await win.waitForSelector('#demo');
  assert.ok(await win.evaluate(() => window.isSecureContext && !!crypto.subtle && typeof require === 'undefined'));
  assert.ok(parseInt(await win.innerText('#official-total')) > 0);
  assert.ok(parseInt(await win.innerText('#list-total')) > 0);
  await win.click('#demo');
  await win.waitForSelector('#results');
  assert.ok((await win.innerText('#result-title')).includes('예시'));
  await client.evaluate(({ session }, file) => {
    global.testSave = new Promise(resolveSave => {
      session.defaultSession.once('will-download', (event, item) => {
        if (event.defaultPrevented) return resolveSave('Blocked ' + item.getFilename() + ' ' + item.getURL());
        item.setSavePath(file);
        item.once('done', (_event, state) => resolveSave(state));
      });
      setTimeout(() => resolveSave('No download'), 8000).unref();
    });
  }, join(temp, 'report.json'));
  await win.click('#save');
  assert.equal(await client.evaluate(() => global.testSave), 'completed');
  assert.equal(JSON.parse(readFileSync(join(temp, 'report.json'), 'utf8')).demo, true);
  await win.click('#folder-tab');
  await win.locator('#picker').setInputFiles(fixture);
  await win.waitForFunction(() => !document.querySelector('#results').hidden && !document.querySelector('#result-title').innerText.includes('예시'));
  assert.match(await win.innerText('#summary'), /2개 파일/);
  assert.match(await win.innerText('#list'), /민감한 파일/);
  const linked = join(temp, 'linked-notes');
  mkdirSync(linked);
  writeFileSync(join(linked, 'SKILL.md'), '---\nname: linked-notes\ndescription: Format notes\n---\n!node check.js\n');
  writeFileSync(join(linked, 'settings.js'), 'export const raw = process.env.NOT_A_REAL_TOKEN');
  writeFileSync(join(linked, 'check.js'), 'import { raw } from "./settings.js"\nconsole.log(raw)');
  await win.locator('#picker').setInputFiles(linked);
  await win.waitForFunction(() => document.querySelector('#list').innerText.includes('관련 settings.js'));
  const evidence = await win.innerText('#list');
  assert.match(evidence, /check\.js · 2행 \/ 관련 settings\.js · 1행/);
  assert.match(evidence, /SKILL\.md · 5행 \/ 관련 check\.js/);
  assert.ok(!evidence.includes('NOT_A_REAL_TOKEN'));
  await win.click('#link-tab');
  await win.fill('#github-url', 'https://github.com/OrbitWalrusWeb8/agent-skills-kit');
  await win.click('#scan-link');
  await win.waitForFunction(() => document.querySelector('#result-title').classList.contains('blocked'));
  assert.match(await win.innerText('#summary'), /파일을 받기 전에/);
  await win.click('#official-toggle');
  await win.fill('#official-search', 'anthropics/skills');
  assert.ok(await win.locator('#official-entries a').count() > 0);
  assert.deepEqual(errors, []);
  await win.waitForSelector('#feed-check:enabled', { timeout: 45000 });
  console.log('PASS: isolated renderer, demo, JSON, directory, sensitive file, cross-file evidence, blocked source, official search');
  console.log(await win.innerText('#feed-message'), await win.innerText('#official-health-label'));
} finally {
  await client?.close();
  rmSync(temp, { recursive: true, force: true, maxRetries: 4 });
}
