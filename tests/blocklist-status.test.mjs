import test from 'node:test';
import assert from 'node:assert/strict';
import status from '../blocklist-status.js';
import data from '../threat-data.js';
import threats from '../threats.js';
import catalog from '../catalog.js';

const workflow = { state: 'active', created_at: '2026-10-01T00:00:00Z' };
const run = {
  event: 'schedule', status: 'completed', conclusion: 'success',
  created_at: '2027-01-01T18:24:00Z', updated_at: '2027-01-01T18:24:50Z',
};
const now = Date.parse('2027-01-01T18:30:00Z');
const check = (extra, asOf = now) => status.classify(workflow, [{ ...run, ...extra }], asOf);

test('loaded list carries a valid change time, all five count categories and KST rollover', () => {
  assert.ok(Number.isFinite(Date.parse(data.updatedAt)));
  assert.ok(Number.isFinite(Date.parse(catalog.updatedAt)));
  assert.deepEqual(Object.keys(threats.counts).sort(), ['accounts', 'fingerprints', 'hosts', 'repos', 'versions']);
  assert.equal(status.formatTime('2026-12-31T15:01:20Z'), '2027.01.01 00:01 KST');
  assert.equal(status.formatTime('invalid'), '확인 불가');
});

test('official status uses the separate 04:23 KST schedule and keeps the last successful check', () => {
  const scheduled = { ...run, created_at: '2027-01-01T19:24:00Z', updated_at: '2027-01-01T19:25:00Z' };
  const before = Date.parse('2027-01-02T21:22:59Z');
  const due = before + 1000;
  assert.equal(status.classify(workflow, [scheduled], before).label, '지연');
  assert.equal(status.classify(workflow, [scheduled], before, 'official').label, '정상');
  assert.equal(status.classify(workflow, [scheduled], due, 'official').label, '지연');
  const later = { ...scheduled, created_at: '2027-01-02T19:24:00Z', updated_at: '2027-01-02T19:25:00Z' };
  const failed = status.classify(workflow, [scheduled, { ...later, conclusion: 'failure' }], due, 'official');
  assert.equal(failed.label, '실패');
  assert.equal(failed.success, scheduled.updated_at);
  assert.equal(status.classify(workflow, [scheduled, later], due, 'official').label, '정상');
  assert.equal(status.classify(workflow, [{ ...later, event: 'push' }], due, 'official').label, '지연');
});

test('official status reads only the catalog workflow and recovers after an API denial', async () => {
  const urls = [];
  await assert.rejects(status.read(async () => new Response(null, { status: 403 }), 'official'));
  const result = await status.read(async (url, options) => {
    assert.equal(options.credentials, 'omit');
    urls.push(url);
    return Response.json(url.includes('/runs?') ? { workflow_runs: [] } : workflow);
  }, 'official');
  const endpoint = 'https://api.github.com/repos/nogongpal-pixel/Skill-Guard/actions/workflows/update-catalog.yml';
  assert.deepEqual(urls, [endpoint, endpoint + '/runs?branch=main&per_page=20']);
  assert.equal(result.label, '기록 없음');
});

test('scheduled successes, delays, first schedule, disabled state and missing records are distinct', () => {
  assert.equal(check({}).label, '정상');
  assert.equal(check({}, Date.parse('2027-01-02T20:22:59Z')).label, '정상');
  assert.equal(check({}, Date.parse('2027-01-02T20:23:00Z')).label, '지연');
  assert.equal(status.classify({ ...workflow, state: 'disabled_inactivity' }, [run], now).label, '중지됨');
  assert.equal(status.classify(workflow, [], now).label, '기록 없음');
  assert.equal(status.classify({ ...workflow, created_at: run.created_at }, [{ ...run, event: 'push' }], now).label, '예약됨');
});

test('manual success cannot mask a missed schedule, and a failed run keeps the last successful time', () => {
  const later = { ...run, created_at: '2027-01-02T21:00:00Z', updated_at: '2027-01-02T21:01:00Z' };
  const asOf = Date.parse('2027-01-02T21:05:00Z');
  const failed = status.classify(workflow, [run, { ...later, conclusion: 'failure' }], asOf);
  assert.equal(failed.label, '실패');
  assert.equal(failed.success, run.updated_at);
  assert.equal(status.classify(workflow, [run, { ...later, event: 'workflow_dispatch' }], asOf).label, '지연');
  assert.equal(status.classify(workflow, [run, later], asOf).label, '정상');
  assert.equal(check({ conclusion: 'cancelled' }).label, '취소됨');
  assert.equal(check({ status: 'in_progress', conclusion: null }).label, '실행 중');
  assert.equal(check({ status: 'queued', conclusion: null }).label, '대기 중');
  assert.equal(check({ status: 'in_progress', conclusion: null }, asOf).label, '지연');
});

test('status fetch is anonymous and fails closed on refusal, redirects or bad data', async () => {
  const request = async (url, options) => {
    assert.ok(url.startsWith('https://api.github.com/repos/nogongpal-pixel/Skill-Guard/actions/workflows/update-threats.yml'));
    assert.equal(options.redirect, 'error');
    assert.equal(options.credentials, 'omit');
    assert.equal(options.referrerPolicy, 'no-referrer');
    return Response.json(url.includes('/runs?') ? { workflow_runs: [] } : workflow);
  };
  await assert.rejects(status.read(async () => new Response(null, { status: 403 })));
  await assert.rejects(status.read(async () => ({ ok: true, redirected: true })));
  await assert.rejects(status.read(async () => Response.json({})));
  assert.equal((await status.read(request)).label, '기록 없음');
});

test('retry of an older run cannot displace the most recent scheduled slot', () => {
  const latest = { ...run, created_at: '2027-01-02T18:24:00Z', updated_at: '2027-01-02T18:25:00Z' };
  const retry = { ...run, run_started_at: '2027-01-02T20:50:00Z', updated_at: '2027-01-02T20:51:00Z' };
  const checkedAt = Date.parse('2027-01-02T21:00:00Z');
  const state = status.classify(workflow, [retry, latest], checkedAt);
  assert.equal(state.label, '정상');
  assert.equal(state.success, retry.updated_at);
  assert.equal(status.classify(workflow, [retry, { ...latest, conclusion: 'failure' }], checkedAt).label, '점검 필요');
  const running = { ...retry, status: 'in_progress', conclusion: null };
  assert.equal(status.classify(workflow, [running, latest], checkedAt).label, '실행 중');
});
