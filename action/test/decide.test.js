'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { decidePre, upProblems, decidePost } = require('../lib/decide');

const STATE = { main_pid: 4242, started_at_ms: 1 };
const UP = { ok: true, props: { ActiveState: 'active', SubState: 'running', MainPID: '4242', NRestarts: '0' } };
const LOG = { starts: [{ ms: 2, pid: 4242 }], gaps: [] };

test('the pre: enforce fails on any missing measure, observe goes on unless one is blocking', () => {
  const ok = { state: 'ok', blocking: true };
  const unknown = { state: 'unknown', blocking: false };
  const missing = { state: 'missing', blocking: false };
  const blocking = { state: 'missing', blocking: true };
  assert.deepEqual(decidePre('enforce', [ok, unknown]), { install: true, fail: false });
  assert.deepEqual(decidePre('enforce', [ok, missing]), { install: false, fail: true });
  assert.deepEqual(decidePre('observe', [ok, missing]), { install: true, fail: false });
  assert.deepEqual(decidePre('observe', [ok, missing, blocking]), { install: false, fail: false });
});

test('Guard stayed up: the same process, active, never restarted, one start, no gap', () => {
  assert.deepEqual(upProblems({ state: STATE, status: UP, log: LOG }), []);
  assert.deepEqual(upProblems({ state: STATE, status: UP }), [], 'the main step asks the unit alone');
});

test('every sign that it did not is told', () => {
  assert.deepEqual(upProblems({ state: null, status: UP }), ['Guard was not started in this job']);
  const down = { ok: true, props: { ActiveState: 'activating', MainPID: '4243', NRestarts: '2' } };
  assert.deepEqual(upProblems({ state: STATE, status: down }), [
    'guardd-linux is not running: its unit is activating',
    'systemd restarted guardd-linux 2 times',
    'guardd-linux is not the process the pre started: 4242 then, 4243 now',
  ]);
  assert.deepEqual(upProblems({ state: STATE, status: { ok: false, error: 'exit 1: no' } }), ['systemd could not be asked about guardd-linux-ci.service: exit 1: no']);
  const t = Date.UTC(2027, 0, 15, 8, 0, 0);
  const restarted = { starts: [{ ms: t, pid: 4242 }, { ms: t + 1500, pid: 4243 }], gaps: [{ fromMs: t, toMs: t + 1500, before: 4242, after: 4243 }] };
  assert.deepEqual(upProblems({ state: STATE, status: UP, log: restarted }), [
    'its log shows 2 starts in this job, not one',
    'it was gone for at most 1.5 s, from 2027-01-15T08:00:00.000Z to 2027-01-15T08:00:01.500Z, process 4242 then 4243',
  ]);
  assert.deepEqual(upProblems({ state: STATE, status: UP, log: { starts: [], gaps: [] } }), ['its log shows 0 starts in this job, not one']);
  assert.deepEqual(upProblems({ state: STATE, status: UP, journalError: 'exit 1: no journal' }), ['its record could not be read, so its refusals are lost: exit 1: no journal']);
});

test('the post: observe never fails; enforce fails for a gap, and for a refusal only with on-block fail', () => {
  const cases = [
    [{ mode: 'enforce', onBlock: 'fail', problems: 0, refused: 0 }, false],
    [{ mode: 'enforce', onBlock: 'fail', problems: 0, refused: 3 }, true],
    [{ mode: 'enforce', onBlock: 'tell', problems: 0, refused: 3 }, false],
    [{ mode: 'enforce', onBlock: 'tell', problems: 1, refused: 0 }, true],
    [{ mode: 'observe', onBlock: 'fail', problems: 0, refused: 3 }, false],
    [{ mode: 'observe', onBlock: 'fail', problems: 2, refused: 3 }, false],
  ];
  for (const [given, fail] of cases) assert.equal(decidePost(given).fail, fail, JSON.stringify(given));
  assert.deepEqual(decidePost({ mode: 'enforce', onBlock: 'fail', problems: 1, refused: 1 }).reasons, [
    'Guard was not running for the whole job',
    'Guard refused 1 time in this job, and on-block is fail',
  ]);
});

test('many restarts are told by their number, not a line each', () => {
  const gaps = Array.from({ length: 40 }, (_, i) => ({ fromMs: i * 1000, toMs: i * 1000 + 5, before: i, after: i + 1 }));
  const told = upProblems({ state: STATE, status: UP, log: { starts: LOG.starts, gaps } });
  assert.equal(told.length, 6);
  assert.equal(told.at(-1), 'it was gone 35 more times');
});
