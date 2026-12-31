'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseJournal, recordOf, parseLate, parseStats, readLog, countedRefusals, untold } = require('../lib/record');
const { record, RUN } = require('./machine');

const T0 = 1_800_000_000_000;
const entry = (ms, pid, message) => JSON.stringify({ __REALTIME_TIMESTAMP: String(ms * 1000 + 3), _PID: String(pid), MESSAGE: message });

test("the journal's lines: text, bytes, and lines that cannot be read", () => {
  const text = [
    entry(T0, 4242, 'guardd-linux: started in 2 ms'),
    JSON.stringify({ __REALTIME_TIMESTAMP: String(T0 * 1000 + 9000), _PID: '4242', MESSAGE: [...Buffer.from('bytes \xff')].concat([0xc3, 0xa9]) }),
    '',
    'not json at all',
    JSON.stringify({ _PID: '4242', MESSAGE: 'no time' }),
    JSON.stringify({ __REALTIME_TIMESTAMP: 'soon', MESSAGE: 'a time that is not one' }),
    JSON.stringify({ __REALTIME_TIMESTAMP: '1', MESSAGE: { nested: true } }),
    JSON.stringify({ __REALTIME_TIMESTAMP: '1', MESSAGE: [256] }),
    JSON.stringify(['an', 'array']),
    JSON.stringify({ __REALTIME_TIMESTAMP: '2000', MESSAGE: 'no pid' }),
  ].join('\n');
  const { entries, malformed } = parseJournal(text);
  assert.equal(malformed, 6);
  assert.deepEqual(entries.map((e) => [e.ms, e.pid]), [
    [T0, 4242],
    [T0 + 9, 4242],
    [2, null],
  ]);
  assert.equal(entries[1].message.endsWith('é'), true);
});

test('a refusal record, as guardd-linux writes it, in either mode', () => {
  const r = recordOf(JSON.parse(record()));
  assert.equal(r.ok, true);
  assert.deepEqual(
    { ...r.rec, ms: undefined },
    { ms: undefined, run: RUN, mode: 'enforce', event: 'auth_open', would: 'deny', rule: 'R-001', program: '/usr/bin/cat', pid: 3001, target: '/home/runner/.aws/credentials', kind: 'install_script', session: '3000.1' },
  );
  const observed = recordOf(JSON.parse(record({ mode: 'observe' })));
  assert.equal(observed.ok, true);
  assert.equal(observed.rec.would, 'deny');
});

test('records that disagree with themselves or lack a field are refused', () => {
  const base = JSON.parse(record());
  for (const [change, why] of [
    [{ sent: 'allow' }, /answered allow for deny in enforce mode/],
    [{ mode: 'observe', sent: 'deny' }, /answered deny for deny in observe mode/],
    [{ event: 'notify_exec', would: 'deny', sent: 'deny' }, /notify event/],
    [{ event: 'notify_exec', would: 'deny', sent: 'allow' }, /answered allow for deny/],
    [{ mode: 'observe', late: true, sent: 'deny' }, /answered deny for deny in observe mode/],
    [{ schema: 2 }, /schema 2/],
    [{ ts: 'yesterday' }, /no time/],
    [{ run: '' }, /no run/],
    [{ seq: -1 }, /no sequence/],
    [{ mode: 'audit' }, /no mode/],
    [{ would: 'maybe' }, /no verdict/],
    [{ rule: 7 }, /a rule that is not text/],
    [{ actor: { pid: 1 } }, /no actor/],
    [{ target: 'a path' }, /no target/],
    [{ agent: { kind: 'install_script' } }, /an agent tag/],
  ]) {
    const r = recordOf({ ...base, ...change });
    assert.equal(r.ok, false, JSON.stringify(change));
    assert.match(r.why, why);
  }
  assert.equal(recordOf(null).ok, false);
});

test("a record is taken as model::Record's own check takes it: an answer late, or a notice in observe mode", () => {
  const base = JSON.parse(record());
  for (const change of [{ late: true, sent: 'allow' }, { mode: 'observe', event: 'notify_exec', sent: 'allow' }]) {
    const r = recordOf({ ...base, ...change });
    assert.equal(r.ok, true, r.why);
    assert.equal(r.rec.would, 'deny', 'told with the refusals');
  }
});

test('targets in words', () => {
  const t = (target) => recordOf({ ...JSON.parse(record()), target }).rec.target;
  assert.equal(t({ type: 'file', path: '/tmp/x', alias_of: '/home/runner/.ssh/id_ed25519' }), '/tmp/x (another name for /home/runner/.ssh/id_ed25519)');
  assert.equal(t({ type: 'process', pid: 9, token: '0:0:0:0:0:9:0:1', path: '/usr/local/bin/claude', signing_id: null, team_id: null }), '/usr/local/bin/claude');
  assert.equal(t({ type: 'move', source: '/a', destination: '/b' }), '/a to /b');
  assert.equal(t({ type: 'signal', process: { pid: 77 }, signal: 15 }), 'signal 15 to process 77');
  assert.equal(t({ type: 'file' }), '(unknown)');
});

test("guardd-linux's own lines: its counts and a refusal from the fail-closed path", () => {
  assert.deepEqual(parseStats('stats events=10 opens=8 execs=2 in_session=3 refused=1 own=0 lost=0 late=1 late_refused=1 log_dropped=4 | decision p50 3 us | wait x=9'), {
    events: 10,
    opens: 8,
    execs: 2,
    in_session: 3,
    refused: 1,
    own: 0,
    lost: 0,
    late: 1,
    late_refused: 1,
    log_dropped: 4,
  });
  assert.deepEqual(parseLate('late: pid 3005 /home/runner/.aws/credentials refused from the fail-closed path after 1003 ms'), {
    pid: 3005,
    path: '/home/runner/.aws/credentials',
    afterMs: 1003,
    observe: false,
  });
  const odd = parseLate('late: pid 1 /tmp/a refused from the fail-closed path after 9 ms b refused from the fail-closed path after 1001 ms (observe: allowed)');
  assert.deepEqual(odd, { pid: 1, path: '/tmp/a refused from the fail-closed path after 9 ms b', afterMs: 1001, observe: true });
  assert.equal(parseLate('late: something else'), null);
});

test('a whole log: refusals, sessions, a start, systemd, and malformed lines counted', () => {
  const lines = [
    entry(T0 - 5000, 4000, record({ seq: 99 })), // before this job's start
    entry(T0, 1, 'Started guardd-linux-ci.service - Guard for this CI job.'),
    entry(T0 + 1, 4242, 'guardd-linux: started in 2 ms: mode Enforce'),
    entry(T0 + 2, 4242, record({ seq: 1, event: 'notify_exec', would: 'log', rule: null, program: '/usr/bin/node', target: { type: 'process', pid: 3000, token: '0:0:0:0:0:3000:0:1', path: '/usr/bin/sh', signing_id: null, team_id: null } })),
    entry(T0 + 3, 4242, record({ seq: 2 })),
    entry(T0 + 4, 4242, record({ seq: 3 })),
    entry(T0 + 5, 4242, record({ seq: 4, rule: 'R-012', event: 'auth_exec', program: '/usr/bin/dash', target: { type: 'process', pid: 3002, token: '0:0:0:0:0:3002:0:1', path: '/home/runner/.local/share/claude/versions/2.1.0', signing_id: null, team_id: null } })),
    entry(T0 + 6, 4242, record({ seq: 5, would: 'allow', rule: 'R-001', agent: null })), // the job's own read, allowed
    entry(T0 + 7, 4242, '{"schema":1,"ts":'), // cut short
    entry(T0 + 8, 4242, record({ seq: 6, sent: 'allow' })), // disagrees with itself
    entry(T0 + 9, 4242, 'guardd-linux: late: pid 3009 /home/runner/.docker/config.json refused from the fail-closed path after 1002 ms'),
    entry(T0 + 10, 4242, 'guardd-linux: stats events=40 opens=30 execs=10 in_session=6 refused=4 own=0 lost=1 late=1 late_refused=1 log_dropped=0 | decision x'),
    entry(T0 + 11, 4242, 'guardd-linux: pid 3010 /usr/bin/ssh is not bound for R-002: no digest'),
    entry(T0 + 12, 4242, "thread 'worker' panicked at crates/linux-client/src/daemon.rs:1:1"),
  ].join('\n');
  const { entries, malformed } = parseJournal(lines);
  assert.equal(malformed, 0);
  const log = readLog(entries, T0);
  assert.equal(log.systemd, 1);
  assert.deepEqual(log.starts, [{ ms: T0 + 1, pid: 4242 }]);
  assert.deepEqual(log.gaps, []);
  assert.equal(log.malformed, 2);
  assert.deepEqual(log.unrecognised, ["thread 'worker' panicked at crates/linux-client/src/daemon.rs:1:1"]);
  assert.deepEqual(log.other, ['pid 3010 /usr/bin/ssh is not bound for R-002: no digest']);
  assert.deepEqual(log.sessions.map((s) => [s.kind, s.program]), [['install_script', '/usr/bin/node']]);
  assert.deepEqual(
    log.refusals.map((r) => [r.rule, r.program, r.target]),
    [
      ['R-001', '/usr/bin/cat', '/home/runner/.aws/credentials'],
      ['R-001', '/usr/bin/cat', '/home/runner/.aws/credentials'],
      ['R-012', '/usr/bin/dash', '/home/runner/.local/share/claude/versions/2.1.0'],
      ['fail-closed path', 'process 3009', '/home/runner/.docker/config.json'],
    ],
  );
  assert.equal(log.stats.get(4242).counts.lost, 1);
});

test('a restart shows as a gap from the old process to the new, whatever the new one says first', () => {
  const lines = [
    entry(T0, 4242, 'guardd-linux: started in 2 ms'),
    entry(T0 + 5000, 4242, 'guardd-linux: stats events=1 | x'),
    entry(T0 + 6000, 1, 'guardd-linux-ci.service: Main process exited, code=killed, status=9/KILL'),
    entry(T0 + 6030, 4243, 'guardd-linux: could not mark the file system of /home/runner: made up'),
    entry(T0 + 6040, 4243, 'guardd-linux: started in 3 ms'),
  ].join('\n');
  const log = readLog(parseJournal(lines).entries, T0);
  assert.deepEqual(log.starts.map((s) => s.pid), [4242, 4243]);
  assert.deepEqual(log.gaps, [{ fromMs: T0 + 5000, toMs: T0 + 6030, before: 4242, after: 4243 }]);
});

test('a line journald cut at its limit is put together again before it is read', () => {
  // Cut inside the two bytes of the e acute, as a limit in bytes may.
  const whole = Buffer.from(record({ target: { type: 'file', path: `/tmp/${'a'.repeat(900)}\u00e9/.aws/credentials` } }));
  const at = whole.indexOf(0xc3) + 1;
  const part = (pid, bytes, more) => JSON.stringify({ __REALTIME_TIMESTAMP: String(T0 * 1000), _PID: String(pid), MESSAGE: [...bytes], ...(more ? { _LINE_BREAK: 'line-max' } : {}) });
  const text = [part(4242, whole.subarray(0, 500), true), part(4242, whole.subarray(500, at), true), part(4242, whole.subarray(at), false), entry(T0 + 1, 4242, 'guardd-linux: started in 2 ms')].join('\n');
  const { entries, malformed } = parseJournal(text);
  assert.equal(malformed, 0);
  assert.equal(entries.length, 2);
  assert.equal(entries[0].message, whole.toString('utf8'));
  assert.equal(readLog(entries, T0).refusals.length, 1);

  // Another process's line does not finish it, and a last part that never came leaves it cut.
  const cut = parseJournal([part(4242, whole.subarray(0, 500), true), entry(T0, 4243, 'guardd-linux: started in 2 ms')].join('\n')).entries;
  assert.equal(cut.length, 2);
  assert.equal(readLog(cut, T0).malformed, 1);
});

test('what guardd-linux counted as refused, over each process it had, and what it says it lost', () => {
  const log = readLog(
    parseJournal(
      [
        entry(T0, 4242, 'guardd-linux: stats held_by=fanotify outside=refusing events=9 refused=1 late_refused=0 outside_refused=0 outside_dropped=0 log_dropped=0 records_lost=0 | x'),
        entry(T0 + 5, 4242, 'guardd-linux: stats held_by=fanotify outside=refusing events=20 refused=3 late_refused=1 outside_refused=2 outside_dropped=0 log_dropped=4 records_lost=0 | refused=9'),
        entry(T0 + 9, 4243, 'guardd-linux: stats held_by=fanotify outside=refusing events=2 refused=1 late_refused=0 outside_refused=0 outside_dropped=5 log_dropped=0 records_lost=6 | x'),
      ].join('\n'),
    ).entries,
  );
  assert.equal(countedRefusals(log), 7);
  assert.equal(untold(log), 15);
});
