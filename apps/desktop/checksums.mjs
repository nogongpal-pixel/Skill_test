import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { readFile, readdir, writeFile } from 'node:fs/promises';

const dir = new URL('../../dist/desktop/', import.meta.url);
const { version } = JSON.parse(await readFile(new URL('./package.json', import.meta.url)));
const files = (await readdir(dir)).filter(name => name.startsWith('Skill-Guard-' + version + '-')
  && /-(?:win-x64\.exe|linux-x64\.(?:deb|tar\.gz))$/.test(name)).sort();
if (!files.length) throw Error('No desktop packages found');
const lines = [];
for (const file of files) {
  const digest = createHash('sha256');
  for await (const chunk of createReadStream(new URL(file, dir))) digest.update(chunk);
  lines.push(digest.digest('hex') + '  ' + file);
}
await writeFile(new URL('SHA256SUMS.txt', dir), lines.join('\n') + '\n');
console.log(lines.join('\n'));
