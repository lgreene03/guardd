'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { groupRefusals, annotations, fit, summaryMarkdown, SUMMARY_LIMIT } = require('../lib/summary');

const refusal = (rule, program, target) => ({ rule, program, target, mode: 'enforce', kind: 'install_script', ms: 0 });
const LOG = (refusals = [], extra = {}) => ({ refusals, sessions: [], starts: [], gaps: [], stats: new Map(), malformed: 0, unrecognised: [], other: [], systemd: 0, lines: 0, ...extra });

test('refusals grouped by rule, program and target, most first', () => {
  const g = groupRefusals([refusal('R-001', '/usr/bin/cat', '/a'), refusal('R-002', '/usr/bin/ssh', '/k'), refusal('R-002', '/usr/bin/ssh', '/k')]);
  assert.deepEqual(g.map((x) => [x.rule, x.count]), [
    ['R-002', 2],
    ['R-001', 1],
  ]);
});

test('one annotation for each rule and program: an error in enforce mode, a warning in observe mode', () => {
  const r = [refusal('R-001', '/usr/bin/cat', '/home/runner/.aws/credentials'), refusal('R-001', '/usr/bin/cat', '/home/runner/.aws/config'), refusal('R-003', '/usr/bin/cat', '/home/runner/.npmrc')];
  const a = annotations(r, 'enforce');
  assert.deepEqual(a, [
    {
      level: 'error',
      title: 'Guard refused a session under R-001',
      message: 'Guard refused /usr/bin/cat under R-001, 2 times: /home/runner/.aws/credentials and 1 other. The job summary lists each.',
    },
    { level: 'error', title: 'Guard refused a session under R-003', message: 'Guard refused /usr/bin/cat under R-003, 1 time: /home/runner/.npmrc. The job summary lists each.' },
  ]);
  const o = annotations(r, 'observe');
  assert.deepEqual(o.map((x) => x.level), ['warning', 'warning']);
  assert.match(o[0].title, /would have refused/);
  assert.deepEqual(annotations([], 'enforce'), []);
});

test('annotations stop at the limit and send the rest to the summary', () => {
  const many = Array.from({ length: 12 }, (_, i) => refusal('R-001', `/tmp/copy-${i}/cat`, '/a'));
  const a = annotations(many, 'enforce', 5);
  assert.equal(a.length, 5, 'the last says how many more');
  assert.equal(a.at(-1).message, '8 more rule and program pairs; the job summary lists each.');
  assert.equal(annotations(many, 'enforce', 12).length, 12);
  assert.equal(annotations(many, 'enforce', 0).length, 1);
});

test('the summary tells refusals, sessions and gaps, every value escaped', () => {
  const hostile = '/tmp/x|y <img src=a>\n## Forged';
  const log = LOG([refusal('R-001', '/usr/bin/cat', '/home/runner/.aws/credentials'), refusal('R-001', '/usr/bin/cat', hostile)], {
    sessions: [{ kind: 'install_script', program: '/usr/bin/node', ms: 0 }],
    malformed: 2,
    unrecognised: ["thread 'worker' panicked"],
    stats: new Map([[4242, { ms: 0, counts: { log_dropped: 3, lost: 0 } }]]),
  });
  const text = summaryMarkdown({ mode: 'enforce', onBlock: 'fail', secretVariables: 1, log, problems: [] });
  assert.ok(text.startsWith('## Guard\n'));
  assert.ok(text.includes('guardd-linux ran from the start of the job to its end, never restarted.'));
  assert.ok(text.includes('### Refused (2)'));
  assert.ok(text.includes('| R&#45;001 | &#47;usr&#47;bin&#47;cat | &#47;home&#47;runner&#47;&#46;aws&#47;credentials | 1 |'));
  // The hostile path stays in its one cell of its one row.
  const row = text.split('\n').find((l) => l.includes('img'));
  assert.equal(row.split('|').length, 6);
  assert.equal(text.includes('<img'), false);
  assert.equal(text.includes('\n## Forged'), false);
  assert.ok(text.includes('| install&#95;script | &#47;usr&#47;bin&#47;node | 1 |'));
  assert.ok(text.includes('2 lines of the record could not be read.'));
  assert.ok(text.includes('guardd-linux says 3 lines or records of its own were lost'));
  assert.ok(text.includes('removed from every session: 1 the workflow named, and every name'));
});

test('observe mode, a gap, and a record that could not be read', () => {
  const observed = summaryMarkdown({ mode: 'observe', onBlock: 'fail', secretVariables: 0, log: LOG([refusal('R-001', '/usr/bin/cat', '/a')]), problems: ['it was gone for at most 1.0 s'] });
  assert.ok(observed.includes('### Would have been refused (1)'));
  assert.ok(observed.includes('**guardd-linux was not running for the whole job.**'));
  assert.ok(observed.includes('- it was gone for at most 1&#46;0 s'));
  const unread = summaryMarkdown({ mode: 'enforce', onBlock: 'fail', secretVariables: 0, log: null, problems: ['its record could not be read, so its refusals are lost: x'] });
  assert.ok(unread.includes('Not known: the record could not be read.'));
});

test('a summary over the limit is cut, saying how many rows were left out', () => {
  const many = Array.from({ length: 5000 }, (_, i) => refusal('R-001', '/usr/bin/cat', `/home/runner/.aws/credentials-${i}`));
  const limit = 20_000;
  const text = summaryMarkdown({ mode: 'enforce', onBlock: 'fail', secretVariables: 0, log: LOG(many), problems: [], limit });
  assert.ok(Buffer.byteLength(text) <= limit, `${Buffer.byteLength(text)} bytes`);
  const m = /_(\d+) rows left out, to fit the limit on a step’s summary\._/.exec(text);
  assert.ok(m);
  const kept = text.split('\n').filter((l) => l.startsWith('| R&#45;001 |')).length;
  assert.equal(kept + Number(m[1]), 5000);
  assert.ok(text.includes('### Not in this summary'), 'the tail is kept whole');

  const whole = summaryMarkdown({ mode: 'enforce', onBlock: 'fail', secretVariables: 0, log: LOG(many), problems: [] });
  assert.ok(Buffer.byteLength(whole) <= SUMMARY_LIMIT);
  assert.equal(whole.includes('left out'), false, '5,000 rows fit in 1 MiB');

  const t = fit('H\n', [{ heading: 'T', header: '| a |\n|---|', empty: 'None.', rows: ['| 1 |', '| 2 |'] }], 'Z\n', 10_000);
  assert.equal(t, 'H\n\n### T\n\n| a |\n|---|\n| 1 |\n| 2 |\nZ\n');
});

test('a hostile name as long as a path can be hides neither the other rows nor that Guard went down', () => {
  const long = (c) => `/tmp/${c}${'\u0001'.repeat(4000)}`;
  const rows = [...Array.from({ length: 300 }, (_, i) => refusal('R-001', long(`p${i}`), long(`t${i}`))), refusal('R-009', '/usr/bin/cat', '/home/runner/.aws/credentials')];
  const text = summaryMarkdown({ mode: 'enforce', onBlock: 'fail', secretVariables: 0, log: LOG(rows), problems: ['it was gone'] });
  assert.ok(Buffer.byteLength(text) <= SUMMARY_LIMIT);
  assert.ok(text.includes('| R&#45;009 | &#47;usr&#47;bin&#47;cat |'));
  assert.ok(text.includes('- it was gone'));
  assert.ok(text.includes('more characters'));

  // And with the refusals over the limit, the faults come before them.
  const small = summaryMarkdown({ mode: 'enforce', onBlock: 'fail', secretVariables: 0, log: LOG(rows), problems: ['it was gone'], limit: 20_000 });
  assert.ok(small.includes('- it was gone'));
  assert.ok(small.includes('rows left out'));
  const a = annotations(rows, 'enforce', 400);
  assert.ok(a.every((x) => x.message.length < 1200), String(Math.max(...a.map((x) => x.message.length))));
});
