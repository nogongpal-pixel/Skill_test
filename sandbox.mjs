import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { platform } from 'node:os';
import { extname } from 'node:path';

const interpreters = new Map([
  ['.js', ['node', '--input-type=commonjs', '-']],
  ['.cjs', ['node', '--input-type=commonjs', '-']],
  ['.mjs', ['node', '--input-type=module', '-']],
  ['.py', ['python3', '-I', '-B', '-']],
  ['.sh', ['sh', '-s']],
]);

// Do not use PATH, a shell, the current Docker context or a remote daemon.
const windows = platform() === 'win32';
const docker = windows ? 'C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe' : '/usr/bin/docker';
const host = windows ? 'npipe:////./pipe/docker_engine' : 'unix:///var/run/docker.sock';

export function preview(entry, image, bytes, run = spawnSync) {
  const command = interpreters.get(extname(entry));
  if (!command || !/^sha256:[a-f0-9]{64}$/.test(image ?? '') || !bytes?.byteLength) {
    return { status: 'refused', message: '지원되는 진입 파일과 로컬 이미지의 고정 SHA-256 ID가 필요합니다.' };
  }
  const name = 'skill-guard-' + randomUUID();
  const args = ['--host', host, 'run', '--name', name, '--pull=never', '--rm', '--interactive',
    '--network=none', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges',
    '--user=65534:65534', '--pids-limit=32', '--memory=128m', '--memory-swap=128m', '--cpus=0.5',
    '--log-driver=none', '--ipc=none', '--workdir=/tmp', '--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m',
    '--entrypoint=/usr/bin/timeout', image, '-k', '1', '6', '/usr/bin/env', '-i',
    'PATH=/usr/local/bin:/usr/bin:/bin', 'HOME=/tmp', ...command];
  // Only the reviewed entry's bytes go to stdin. No host mounts or script output.
  const opts = { shell: false, windowsHide: true, timeout: 15000, killSignal: 'SIGKILL',
    env: windows ? { SystemRoot: process.env.SystemRoot } : { PATH: '/usr/bin:/bin' },
    stdio: ['pipe', 'ignore', 'ignore'] };
  const result = run(docker, args, { ...opts, input: bytes });
  if (result.error?.code === 'ENOENT') return { status: 'unavailable', message: '로컬 Docker 실행 파일이 없습니다.' };
  if (result.error || result.signal) {
    const cleanup = run(docker, ['--host', host, 'rm', '--force', name], { ...opts, timeout: 5000 });
    return { status: 'failed', message: cleanup.status === 0 ? '격리 실행을 중단했습니다.'
      : '격리 실행 중단 후 컨테이너 정리를 확인하지 못했습니다. ' + name };
  }
  if (result.status !== 0) return { status: 'failed', message: '격리 실행 실패. 이미지, 제한 시간 또는 스크립트 오류를 확인하세요.' };
  return { status: 'completed', message: '격리 환경에서 진입 파일이 종료 코드 0으로 끝났습니다.' };
}
