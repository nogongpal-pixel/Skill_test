// A portable archive and an unprivileged Debian package can also be assembled on Windows.
import { create, list } from 'tar';
import { createWriteStream, createReadStream } from 'node:fs';
import { cp, copyFile, mkdir, mkdtemp, open, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { pipeline } from 'node:stream/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const root = fileURLToPath(new URL('../../dist/desktop/', import.meta.url));
const app = join(root, 'linux-unpacked');
const meta = JSON.parse(await readFile(new URL('./package.json', import.meta.url)));
const name = 'Skill-Guard-' + meta.version + '-linux-x64';
const tmp = await mkdtemp(join(root, 'deb-'));
const executables = ['skill-guard', 'chrome_crashpad_handler', 'chrome-sandbox'];
const config = {
  strict: true, gzip: { level: 6 }, portable: true, noMtime: true,
  onWriteEntry(entry) {
    const executable = executables.includes(entry.path.split('/').at(-1));
    entry.stat.mode = entry.stat.isDirectory() || executable ? 0o755 : 0o644;
  },
};
const control = 'control.tar.gz', data = 'data.tar.gz';
try {
  const header = Buffer.alloc(20);
  const binary = await open(join(app, 'skill-guard'));
  try { await binary.read(header); } finally { await binary.close(); }
  assert.equal(header.readUInt32BE(), 0x7f454c46);
  assert.equal(header.readUInt16LE(18), 62);
  const portable = join(root, name + '.tar.gz');
  const contents = await readdir(app);
  await create({ ...config, cwd: app, file: portable, prefix: 'skill-guard' }, contents);
  const payload = join(tmp, 'payload');
  const target = join(payload, 'opt', 'skill-guard');
  const menu = join(payload, 'usr', 'share', 'applications');
  await mkdir(target, { recursive: true });
  await mkdir(menu, { recursive: true });
  await cp(app, target, { recursive: true });
  await copyFile(new URL('../icons/512.png', import.meta.url), join(target, 'guard.png'));
  await writeFile(join(menu, 'skill-guard.desktop'), [
    '[Desktop Entry]', 'Name=Skill Guard', 'Type=Application', 'Categories=Utility;',
    'Exec=/opt/skill-guard/skill-guard', 'Icon=/opt/skill-guard/guard.png', 'Terminal=false',
    'StartupWMClass=skill-guard', '',
  ].join('\n'));
  await writeFile(join(tmp, 'control'), [
    'Package: skill-guard', 'Version: ' + meta.version, 'Architecture: amd64',
    'Section: utils', 'Priority: optional', 'Maintainer: ' + meta.build.linux.maintainer,
    'Depends: libgtk-3-0, libnotify4, libnss3, libxss1, libxtst6, libgbm1, libasound2 | libasound2t64, libxkbcommon0, libdrm2, libatspi2.0-0, libx11-xcb1',
    'Homepage: ' + meta.homepage, 'Description: ' + meta.description, '',
  ].join('\n'));
  await writeFile(join(tmp, 'debian-binary'), '2.0\n');
  await create({ ...config, cwd: tmp, file: join(tmp, control) }, ['control']);
  await create({ ...config, cwd: payload, file: join(tmp, data) }, ['opt', 'usr']);
  for (const file of [portable, join(tmp, data)]) {
    const modes = new Map();
    await list({ file, strict: true, onReadEntry(entry) { modes.set(entry.path, entry.mode & 0o7777); } });
    const prefix = file === portable ? 'skill-guard/' : 'opt/skill-guard/';
    for (const program of executables) assert.equal(modes.get(prefix + program), 0o755, program);
    assert.equal(modes.get(prefix + 'resources/app.asar'), 0o644);
  }
  async function* archive() {
    yield '!<arch>\n';
    for (const part of ['debian-binary', control, data]) {
      const file = join(tmp, part);
      const { size } = await stat(file);
      yield (part + '/').padEnd(16) + '0'.padEnd(12) + '0'.padEnd(6) + '0'.padEnd(6)
        + '100644'.padEnd(8) + String(size).padEnd(10) + String.fromCharCode(96) + '\n';
      yield* createReadStream(file);
      if (size % 2) yield '\n';
    }
  }
  await pipeline(archive(), createWriteStream(join(root, name + '.deb')));
  console.log('Verified Linux amd64 ELF and archive modes for ' + name);
} finally {
  await rm(tmp, { recursive: true, force: true });
}
