'use strict';

const BlocklistStatus = (() => {
  const endpoint = 'https://api.github.com/repos/nogongpal-pixel/Skill-Guard/actions/workflows/';
  const schedules = {
    blocklist: { file: 'update-threats.yml', hourUTC: 18 },
    official: { file: 'update-catalog.yml', hourUTC: 19 },
  };
  const hour = 3600000;

  function formatTime(value) {
    const ms = Date.parse(value);
    if (!Number.isFinite(ms)) return '확인 불가';
    const kst = new Date(ms + 9 * hour).toISOString();
    return kst.slice(0, 10).replaceAll('-', '.') + ' ' + kst.slice(11, 16) + ' KST';
  }

  const startTime = run => run.run_started_at || run.created_at;

  function latest(runs, timestamp) {
    let newest;
    let time = -Infinity;
    for (const run of runs) {
      const value = Date.parse(timestamp(run));
      if (!Number.isFinite(value)) throw Error('Invalid workflow timestamp');
      if (value > time) {
        newest = run;
        time = value;
      }
    }
    return newest;
  }

  function classify(workflow, runs, now = Date.now(), source = 'blocklist') {
    if (!Array.isArray(runs) || typeof workflow?.state !== 'string') throw Error('Invalid workflow metadata');
    const last = latest(runs, startTime);
    const completed = runs.filter(r => r.status === 'completed' && r.conclusion === 'success');
    const success = latest(completed, r => r.updated_at)?.updated_at;
    const result = (label, tone, note = '') => ({ label, tone, note, success });
    if (workflow.state.startsWith('disabled')) return result('중지됨', 'bad', 'GitHub Actions의 자동 업데이트가 비활성화되어 있습니다.');
    if (workflow.state !== 'active') throw Error('Unknown state');
    if (!last) return result('기록 없음', 'unknown', '최근 실행 기록이 없어 상태를 판단할 수 없습니다.');
    if (last.status !== 'completed') {
      const started = Date.parse(startTime(last));
      if (now - started > hour) return result('지연', 'warn', '최신 실행이 1시간 넘게 끝나지 않았습니다.');
      return result(last.status === 'in_progress' ? '실행 중' : '대기 중', 'busy');
    }
    if (last.conclusion === 'cancelled') return result('취소됨', 'warn', '마지막 자동 업데이트가 취소됐습니다.');
    if (last.conclusion !== 'success') return result('실패', 'bad', '마지막 업데이트가 실패했습니다. 실행 기록에서 원인을 확인하세요.');

    // Allow two hours for scheduling delays after each workflow's own daily slot.
    const slot = schedules[source].hourUTC * hour + 23 * 60000;
    const due = Math.floor((now - slot - 2 * hour) / (24 * hour)) * 24 * hour + slot;
    // A retry has a new start time, but belongs to the original daily slot.
    const scheduled = latest(runs.filter(r => r.event === 'schedule'), r => r.created_at);
    if (!scheduled && Date.parse(workflow.created_at) >= due) return result('예약됨', 'busy');
    if (!scheduled || Date.parse(scheduled.created_at) < due) {
      return result('지연', 'warn', '예정 시각이 2시간 이상 지났지만 해당 예약 실행을 확인하지 못했습니다.');
    }
    if (scheduled.conclusion !== 'success') return result('점검 필요', 'warn', '최근 예약 실행이 성공하지 못했습니다.');
    return result('정상', 'ok');
  }

  async function read(request = fetch, source = 'blocklist') {
    const options = { credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer',
      signal: AbortSignal.timeout(10000) };
    const get = async path => {
      const res = await request(endpoint + schedules[source].file + path, options);
      if (!res.ok || res.redirected) throw Error('Status unavailable');
      return res.json();
    };
    const [workflow, history] = await Promise.all([get(''), get('/runs?branch=main&per_page=20')]);
    return classify(workflow, history.workflow_runs, Date.now(), source);
  }

  function mount() {
    const el = id => document.getElementById(id);
    const counts = SkillThreats.counts;
    let total = 0;
    for (const [type, count] of Object.entries(counts)) {
      el('count-' + type).textContent = count.toLocaleString('ko-KR');
      total += count;
    }
    el('list-total').textContent = total.toLocaleString('ko-KR') + '건';
    const toggles = document.querySelectorAll('.directory-toggle');
    function showDirectory(active) {
      for (const toggle of toggles) {
        el(toggle.getAttribute('aria-controls')).hidden = toggle !== active;
        toggle.setAttribute('aria-expanded', String(toggle === active));
      }
      if (active) el('blocklist').scrollIntoView({ block: 'start' });
    }
    for (const toggle of toggles) {
      toggle.addEventListener('click', () => showDirectory(toggle.getAttribute('aria-expanded') === 'true' ? null : toggle));
    }
    el('official-shortcut').addEventListener('click', () => {
      showDirectory(el('official-toggle'));
      el('official-search').focus({ preventScroll: true });
    });

    monitor('blocklist', el('list-time'), SkillThreatData.updatedAt);
    monitor('official', el('official-time'), SKILL_CATALOG.updatedAt);
  }

  function monitor(source, time, updatedAt) {
    time.textContent = formatTime(updatedAt);
    if (Number.isFinite(Date.parse(updatedAt))) time.dateTime = updatedAt;
    const row = time.closest('.list-overview');
    const button = row.querySelector('.health-refresh');
    const labelElement = row.querySelector('.health-label');
    const notice = row.querySelector('.health-note');
    const lastSuccess = row.querySelector('.health-success');
    const kstHour = String((schedules[source].hourUTC + 9) % 24).padStart(2, '0');
    const schedule = '매일 ' + kstHour + ':23 KST';
    labelElement.title = schedule;
    function show({ label, tone, note, success }) {
      labelElement.textContent = label;
      labelElement.dataset.tone = tone;
      notice.hidden = !note;
      notice.textContent = note || '';
      lastSuccess.textContent = success ? '최근 성공 ' + formatTime(success) : schedule;
    }
    // Opening the offline scanner must never initiate a network request.
    if (location.origin !== 'https://nogongpal-pixel.github.io' && location.origin !== 'guard://app') {
      button.hidden = true;
      show({ label: '오프라인', tone: 'unknown' });
      return;
    }
    let next = 0;
    async function refresh() {
      if (button.disabled || document.hidden) return;
      button.disabled = true;
      show({ label: '확인 중', tone: 'busy' });
      let state;
      try {
        state = await read(fetch, source);
      } catch {
        state = { label: '조회 불가', tone: 'unknown', note: 'GitHub에 연결할 수 없거나 요청 한도에 도달했습니다. 기존 목록으로 검사할 수 있습니다.' };
      } finally {
        button.disabled = false;
      }
      show(state);
      const running = ['실행 중', '대기 중'].includes(state.label);
      next = Date.now() + (running ? 2 : 30) * 60000;
    }
    button.addEventListener('click', refresh);
    const check = () => { if (Date.now() >= next) refresh(); };
    document.addEventListener('visibilitychange', check);
    setInterval(check, 60000);
    check();
  }
  return { formatTime, classify, read, mount };
})();

if (typeof module !== 'undefined') module.exports = BlocklistStatus;
else BlocklistStatus.mount();
