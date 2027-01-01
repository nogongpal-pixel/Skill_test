import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const file = new URL('../blocklist-audit.json', import.meta.url);

export function monthKST(now) {
  return new Date(now.getTime() + 9 * 3600000).toISOString().slice(0, 7);
}

// Record the first audit in each calendar month, plus recovery from a failed audit.
export function due(previous, now, result = 'success') {
  return previous?.month !== monthKST(now) || (previous.status !== 'success' && result === 'success');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let previous;
  try {
    previous = JSON.parse(readFileSync(file, 'utf8'));
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const now = new Date();
  if (process.argv[2] === '--due') {
    console.log('due=' + due(previous, now));
  } else {
    const { RESULT, METRICS, GITHUB_SERVER_URL, GITHUB_REPOSITORY, GITHUB_RUN_ID } = process.env;
    if (!['success', 'failure'].includes(RESULT) || !GITHUB_RUN_ID) throw Error('Missing workflow results');
    if (due(previous, now, RESULT)) {
      const snapshot = RESULT === 'success' ? readFileSync(new URL('../threat-data.js', import.meta.url)) : null;
      const report = {
        month: monthKST(now), checkedAt: now.toISOString(), status: RESULT,
        workflow: GITHUB_SERVER_URL + '/' + GITHUB_REPOSITORY + '/actions/runs/' + GITHUB_RUN_ID,
        feeds: METRICS ? JSON.parse(METRICS) : null,
        verifiedPagesSha256: snapshot && createHash('sha256').update(snapshot).digest('hex'),
      };
      writeFileSync(file, JSON.stringify(report, null, 2) + '\n');
    }
  }
}
