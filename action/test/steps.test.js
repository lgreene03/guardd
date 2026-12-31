'use strict';

// The three steps end to end, on the stand-in runner: pre, main and post as
// a job runs them, in enforce and observe mode, failing and telling.

const test = require('node:test');
const assert = require('node:assert/strict');
const { pre, START_WAIT_MS } = require('../pre');
const { main } = require('../main');
const { post } = require('../post');
const { Machine, record, RUNNER_UID, ACTION, RUNNER, RUN, CLAIM } = require('./machine');

const STATE = '/opt/guard/var/state.json';
const SUMMARY = '/home/runner/work/_temp/_runner_file_commands/step_summary';
const errors = (m) => m.out.filter((l) => l.startsWith('::error'));
const warnings = (m) => m.out.filter((l) => l.startsWith('::warning'));

function started(env = {}) {
  const m = new Machine({ env });
  assert.equal(pre(m.sys()), 0, m.out.join('\n'));
  m.out.length = 0;
  return m;
}

test('pre installs Guard root-only, starts guardd-linux and keeps what it started', () => {
  const m = new Machine({ env: { 'INPUT_SECRET-VARIABLES': 'DEPLOY_TOKEN SERVICE_CONN', DEPLOY_TOKEN: 'made-up-value' } });
  assert.equal(pre(m.sys()), 0, m.out.join('\n'));
  assert.deepEqual(errors(m), []);
  assert.deepEqual(warnings(m), []);
  for (const p of ['/opt/guard/bin/guardd-linux', '/opt/guard/bin/guard-session', '/opt/guard/bin/guard-shell', '/opt/guard/etc/job.json', STATE, '/run/systemd/system/guardd-linux-ci.service']) {
    assert.equal(m.sys().lstat(p).uid, 0, p);
  }
  assert.ok(m.text('/run/systemd/system/guardd-linux-ci.service').includes('--enforce --marks filesystem --default-roots --stats-every 5 --run github-1234567890-1-build'));
  assert.ok(m.text('/opt/guard/bin/guard-shell').includes("--secret 'DEPLOY_TOKEN' --secret 'SERVICE_CONN'"));
  const state = JSON.parse(m.text(STATE));
  assert.deepEqual(
    { ...state, started_at_ms: typeof state.started_at_ms },
    {
      version: 1,
      job: { run: RUN, pid: 1700, start: '5150' },
      mode: 'enforce',
      on_block: 'fail',
      secret_variables: 2,
      unit: 'guardd-linux-ci.service',
      started_at_ms: 'number',
      main_pid: 4242,
    },
  );
  // Names only, anywhere Guard wrote.
  for (const [p, f] of m.files) if (f.type === 'file' && p.startsWith('/opt/guard')) assert.equal(f.data.includes('made-up-value'), false, p);
  assert.ok(m.out.includes('Guard: guardd-linux is running as guardd-linux-ci.service, process 4242, in enforce mode'));
});

test('pre refuses missing programs, and tampered ones, before writing anything as root', () => {
  for (const change of [(m) => m.files.delete(`${ACTION}/bin/SHA256SUMS`), (m) => m.file(`${ACTION}/bin/x86_64/guardd-linux`, 'changed', RUNNER_UID, 0o755)]) {
    for (const mode of ['enforce', 'observe']) {
      const m = new Machine({ env: { INPUT_MODE: mode } });
      change(m);
      assert.equal(pre(m.sys()), mode === 'enforce' ? 1 : 0, mode);
      assert.match((mode === 'enforce' ? errors(m) : warnings(m))[0], /^::[a-z]+ title=Guard's programs are refused::/);
      assert.deepEqual(m.rootCalls().filter((c) => c[0] !== '/usr/bin/true' && c[0] !== '/usr/bin/cat'), [], 'nothing but the checks ran as root');
      assert.equal(m.files.has('/opt/guard'), false);
    }
  }
});

test('pre in enforce mode fails on a missing measure and installs nothing; observe mode installs and warns', () => {
  const e = new Machine();
  e.lsm = 'lockdown,capability,yama';
  assert.equal(pre(e.sys()), 1);
  assert.ok(errors(e).some((l) => l.includes('Landlock among the active security modules: missing')));
  assert.ok(errors(e).some((l) => l.includes('Guard did not start: in enforce mode a missing measure fails the job')));
  assert.equal(e.files.has('/opt/guard'), false);
  assert.equal(e.unit.active, false);

  const o = new Machine({ env: { INPUT_MODE: 'observe' } });
  o.lsm = 'lockdown,capability,yama';
  assert.equal(pre(o.sys()), 0);
  assert.deepEqual(errors(o), []);
  assert.ok(warnings(o).some((l) => l.includes('Landlock among the active security modules: missing')));
  assert.equal(o.unit.active, true);
  assert.ok(o.text('/run/systemd/system/guardd-linux-ci.service').includes('guardd-linux --observe'));
});

test('pre: not Linux, or no sudo, starts nothing in either mode', () => {
  for (const [machine, why] of [
    [() => new Machine({ platform: 'darwin' }), 'Linux: missing'],
    [() => Object.assign(new Machine(), { sudo: false }), 'sudo without a password: missing'],
  ]) {
    const e = machine();
    assert.equal(pre(e.sys()), 1);
    assert.ok(errors(e).some((l) => l.includes(why)));
    const o = machine();
    o.env.INPUT_MODE = 'observe';
    assert.equal(pre(o.sys()), 0);
    assert.ok(warnings(o).some((l) => l.includes('Guard did not start: a measure it cannot do without is missing')));
    assert.equal(o.files.has('/opt/guard'), false);
  }
});

test('pre: lock-runner and credential-files are not built, so enforce mode fails on them', () => {
  const m = new Machine({ env: { 'INPUT_LOCK-RUNNER': 'true' } });
  assert.equal(pre(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('lock-runner') && l.includes('not built')));
  const c = new Machine({ env: { 'INPUT_CREDENTIAL-FILES': '/home/runner/work/app/gha-creds.json', INPUT_MODE: 'observe' } });
  assert.equal(pre(c.sys()), 0);
  assert.ok(warnings(c).some((l) => l.includes('credential-files, 1 named: missing')));
});

test("pre closes the runner's temporary folder and the command files' folder to sessions", () => {
  const m = started();
  const unit = m.text('/run/systemd/system/guardd-linux-ci.service');
  assert.ok(unit.includes(`--run ${RUN} --closed /home/runner/work/_temp --closed /home/runner/work/_temp/_runner_file_commands --closed ${ACTION}\n`));
  const p = new Machine();
  assert.equal(pre(p.sys()), 0);
  assert.ok(p.out.includes(`Guard: the runner's temporary folder, the job's command files and this action, closed to sessions: ok, /home/runner/work/_temp, /home/runner/work/_temp/_runner_file_commands, ${ACTION}`));
  const both = `/home/runner/work/_temp, /home/runner/work/_temp/_runner_file_commands, ${ACTION}`;
  assert.ok(
    p.out.includes(
      `Guard: in each step that takes Guard's shell, nothing under ${both} but the step's own script can be reached, and guardd-linux refuses the step's every other open there (R-026); in a step that names its own shell, guardd-linux refuses the scripts and agents it recognises every open there, but not a rename, removal or hard link, which opens nothing`,
    ),
  );
  // guard-shell and the probe session hide the same folders; guard-shell
  // names the step's script to keep, and the probe has none.
  const closing = ` --closed '/home/runner/work/_temp' --closed '/home/runner/work/_temp/_runner_file_commands' --closed '${ACTION}' --readable "$1" --read-only '${RUNNER}' --read-only '/home/runner/work/_actions' -- bash`;
  assert.ok(p.text('/opt/guard/bin/guard-shell').includes(closing));
  assert.ok(p.calls.some((c) => c.join(' ') === `/opt/guard/bin/guard-session --closed /home/runner/work/_temp --closed /home/runner/work/_temp/_runner_file_commands --closed ${ACTION} --read-only ${RUNNER} --read-only /home/runner/work/_actions -- /usr/bin/true`));
  assert.ok(p.out.includes(`Guard: the runner's own programs and the job's actions, read-only in sessions: ok, ${RUNNER}, /home/runner/work/_actions`), p.out.join('\n'));
});

test("pre: the runner's own programs that cannot be named are a missing measure, and in observe mode nothing is made read-only", () => {
  const m = new Machine();
  m.node = '/home/runner/my node/node';
  for (const d of ['/home/runner/my node']) m.dir(d, RUNNER_UID, 0o755);
  m.file(m.node, 'x', RUNNER_UID, 0o755);
  assert.equal(pre(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes("read-only in sessions: missing")), m.out.join('\n'));
  const o = new Machine({ env: { INPUT_MODE: 'observe' } });
  assert.equal(pre(o.sys()), 0);
  assert.equal(o.text('/opt/guard/bin/guard-shell').includes('--read-only'), false);
});

test('pre gives guard-shell the on-block input, fail by default', () => {
  const m = new Machine();
  assert.equal(pre(m.sys()), 0);
  assert.ok(m.text('/opt/guard/bin/guard-shell').includes("exec /opt/guard/bin/guard-session$agents --on-block 'fail' "));
  const t = new Machine({ env: { 'INPUT_ON-BLOCK': 'tell' } });
  assert.equal(pre(t.sys()), 0);
  assert.ok(t.text('/opt/guard/bin/guard-shell').includes("exec /opt/guard/bin/guard-session$agents --on-block 'tell' "));
});

test("pre closes GITHUB_ARTIFACTS's folder, and in enforce mode keeps the artifacts list readable in each step", () => {
  const COMMANDS = '/home/runner/work/_temp/_runner_file_commands';
  const LIST = `${COMMANDS}/artifacts_list.json`;
  const env = { GITHUB_ARTIFACTS: `${COMMANDS}/artifacts_1a2b`, GITHUB_ARTIFACTS_LIST: LIST };
  const m = new Machine({ env });
  assert.equal(pre(m.sys()), 0);
  assert.ok(m.text('/run/systemd/system/guardd-linux-ci.service').includes(`--closed /home/runner/work/_temp --closed ${COMMANDS} --closed ${ACTION}\n`));
  assert.ok(m.text('/opt/guard/bin/guard-shell').includes(` --closed '/home/runner/work/_temp' --closed '${COMMANDS}' --closed '${ACTION}' --readable '${LIST}' --readable "$1" --read-only '${RUNNER}' --read-only '/home/runner/work/_actions' -- bash`));
  assert.ok(m.calls.some((c) => c.join(' ') === `/opt/guard/bin/guard-session --closed /home/runner/work/_temp --closed ${COMMANDS} --closed ${ACTION} --readable ${LIST} --read-only ${RUNNER} --read-only /home/runner/work/_actions -- /usr/bin/true`));
  assert.ok(m.out.includes(`Guard: the runner's temporary folder, the job's command files and this action, closed to sessions: ok, /home/runner/work/_temp, ${COMMANDS}, ${ACTION}; kept readable in them: ${LIST}`));
  assert.ok(m.out.some((l) => l.includes(`nothing under /home/runner/work/_temp, ${COMMANDS}, ${ACTION} but the step's own script and, read-only, ${LIST} can be reached`)));
  // Observe mode hides nothing, but guardd-linux, which opens each step's
  // session, still lets the step's own commands through to the files kept.
  const o = new Machine({ env: { ...env, INPUT_MODE: 'observe' } });
  assert.equal(pre(o.sys()), 0);
  assert.ok(o.text('/opt/guard/bin/guard-shell').includes(` --readable '${LIST}' --readable "$1" -- bash`));
  assert.equal(o.text('/opt/guard/bin/guard-shell').includes('--closed'), false);
  assert.ok(o.calls.some((c) => c.join(' ') === `/opt/guard/bin/guard-session --readable ${LIST} -- /usr/bin/true`));
  // A list reached through a link is a missing measure, which fails enforce mode.
  const l = new Machine({ env });
  l.link(LIST);
  assert.equal(pre(l.sys()), 1);
  assert.ok(errors(l).some((x) => x.includes('closed to sessions: missing, GITHUB_ARTIFACTS_LIST is a symbolic link')));
  assert.equal(l.files.has('/opt/guard'), false);
});

test('pre: with no RUNNER_TEMP, enforce mode fails before installing; observe mode warns and closes what it can', () => {
  const e = new Machine({ env: { RUNNER_TEMP: '' } });
  assert.equal(pre(e.sys()), 1);
  assert.ok(errors(e).some((l) => l.includes('closed to sessions: missing, RUNNER_TEMP is not set')));
  assert.equal(e.files.has('/opt/guard'), false);
  assert.equal(e.unit.active, false);

  const o = new Machine({ env: { RUNNER_TEMP: '', INPUT_MODE: 'observe' } });
  assert.equal(pre(o.sys()), 0);
  assert.ok(warnings(o).some((l) => l.includes('closed to sessions: missing, RUNNER_TEMP is not set')));
  const unit = o.text('/run/systemd/system/guardd-linux-ci.service');
  assert.ok(unit.includes(`--run ${RUN} --closed /home/runner/work/_temp/_runner_file_commands --closed ${ACTION}\n`));
});

test('pre: observe mode hides nothing from a step, and guardd-linux still tells opens there', () => {
  const o = new Machine({ env: { INPUT_MODE: 'observe' } });
  assert.equal(pre(o.sys()), 0);
  const unit = o.text('/run/systemd/system/guardd-linux-ci.service');
  assert.ok(unit.includes(`--closed /home/runner/work/_temp --closed /home/runner/work/_temp/_runner_file_commands --closed ${ACTION}\n`));
  assert.equal(o.text('/opt/guard/bin/guard-shell').includes('--closed'), false);
  // Named with --observed instead, so that an
  // artifact declaration of a file there is told.
  assert.ok(o.text('/opt/guard/bin/guard-shell').includes(` --observed '/home/runner/work/_temp' --observed '/home/runner/work/_temp/_runner_file_commands' --observed '${ACTION}'`));
  assert.ok(o.text('/opt/guard/bin/guard-shell').includes(' --readable "$1" -- bash'), "the step's script is kept in observe mode too");
  assert.ok(o.calls.some((c) => c.join(' ') === '/opt/guard/bin/guard-session -- /usr/bin/true'));
  assert.ok(
    o.out.includes(
      `Guard: in observe mode nothing under /home/runner/work/_temp, /home/runner/work/_temp/_runner_file_commands, ${ACTION} is hidden from a step: guardd-linux tells each open there that a step's session, or a script or agent it recognises, makes (R-026), but for the step's own script, and lets it through`,
    ),
  );
});

test('pre: a wrong input starts nothing, and fails enforce mode', () => {
  for (const env of [{ INPUT_MODE: 'audit' }, { INPUT_MODE: 'observe', 'INPUT_SECRET-VARIABLES': 'A=B' }]) {
    const m = new Machine({ env });
    assert.equal(pre(m.sys()), env.INPUT_MODE === 'observe' ? 0 : 1);
    assert.match(m.out[0], /^::(error|warning) title=Guard%3A an input is wrong::/);
    assert.deepEqual(m.calls, []);
  }
});

test("pre: a folder someone else owns is refused, not trusted", () => {
  const m = new Machine();
  m.dir('/opt/guard', RUNNER_UID, 0o755);
  assert.equal(pre(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('/opt/guard is owned by user 1001')));
  assert.equal(m.unit.active, false);
});

test('pre: a session that cannot have every measure fails enforce mode, and guardd-linux is stopped', () => {
  const m = new Machine();
  m.probe = { status: 125, stderr: 'guard-session: not applied: a PID namespace (made up)\n' };
  assert.equal(pre(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('a session, with every measure applied: missing, a PID namespace (made up)')));
  assert.equal(m.unit.active, false);
  assert.equal(m.unit.stopped, true);
  assert.equal(m.files.has(STATE), false, 'no state is left for the post');
  // The probe comes once guardd-linux runs, since guard-session asks it to
  // open each session.
  const g = new Machine();
  g.probe = { status: 125, stderr: 'guard-session: not applied: the session opened in guardd-linux (made up)\n' };
  assert.equal(pre(g.sys()), 1);
  assert.ok(errors(g).some((l) => l.includes('missing, the session opened in guardd-linux (made up)')));
  const order = g.calls.map((c) => c.join(' '));
  const started = order.findIndex((c) => c.includes('systemctl') && c.includes('start'));
  const probed = order.findIndex((c) => c.endsWith('-- /usr/bin/true'));
  assert.ok(started >= 0 && probed > started, order.join('\n'));

  const o = new Machine({ env: { INPUT_MODE: 'observe' } });
  o.probe = m.probe;
  assert.equal(pre(o.sys()), 0);
  assert.ok(warnings(o).some((l) => l.includes('guard-session runs no step while a measure is missing, in observe mode too')));
  assert.equal(o.unit.active, true);
});

test('pre: guardd-linux that never starts is stopped and told, with what it said', () => {
  for (const mode of ['enforce', 'observe']) {
    const m = new Machine({ env: { INPUT_MODE: mode } });
    m.onStart = (x) => x.log(x.unit.pid, 'guardd-linux: fanotify_init for permission events failed: made up');
    const before = m.clock;
    assert.equal(pre(m.sys()), mode === 'enforce' ? 1 : 0);
    assert.ok(m.clock - before >= START_WAIT_MS, 'it waited its time');
    const told = mode === 'enforce' ? errors(m) : warnings(m);
    assert.ok(told.some((l) => l.includes('guardd-linux did not start: not within 60 s')));
    assert.ok(told.some((l) => l.includes('guardd-linux said: fanotify_init for permission events failed: made up')));
    assert.equal(m.unit.stopped, true);
    assert.equal(m.files.has(STATE), false);
  }
});

test('pre: a start line from a process that has since died is not a start', () => {
  // guardd-linux writes its start line, then dies at once; systemd starts
  // another, which has written nothing yet.
  const dies = (m) => {
    m.onStart = (x) => {
      x.log(x.unit.pid, 'guardd-linux: started in 2 ms');
      x.unit.restarts += 1;
      x.unit.pid = x.unit.nextPid++;
    };
  };
  const m = new Machine();
  dies(m);
  assert.equal(pre(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('guardd-linux did not start: not within 60 s')));

  // The new process starts a second later: that one is what the pre keeps.
  const n = new Machine();
  dies(n);
  n.tick = (x) => {
    if (x.unit.pid === 4243 && !x.journal.some((l) => l.includes('"_PID":"4243"'))) x.log(4243, 'guardd-linux: started in 3 ms');
  };
  assert.equal(pre(n.sys()), 0, n.out.join('\n'));
  assert.equal(JSON.parse(n.text(STATE)).main_pid, 4243);
  n.out.length = 0;
  assert.equal(post(n.sys()), 1, 'it restarted after the pre asked for it, so the post says so');
  assert.ok(errors(n).some((l) => l.includes('systemd restarted guardd-linux 1 time')));
});

test('main: running, or not', () => {
  const m = started({ 'INPUT_SECRET-VARIABLES': 'DEPLOY_TOKEN' });
  assert.equal(main(m.sys()), 0);
  assert.deepEqual(errors(m), []);
  assert.ok(m.out.some((l) => l.includes('/opt/guard/bin/guard-shell {0}, runs as a session')));
  assert.ok(
    m.out.some(
      (l) =>
        l.includes("every open in the runner's temporary folder, the command files' folder and this action's own (R-026)") &&
        l.includes("hides those folders too, but for the step's own script") &&
        l.includes('a rename, removal or hard link in those folders opens nothing') &&
        l.includes("setup-node's .npmrc, cannot be read") &&
        l.includes('a file that a credential variable of the step names (R-032)') &&
        !l.includes('docs/'),
    ),
  );

  m.out.length = 0;
  m.unit.active = false;
  assert.equal(main(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('guardd-linux is not running: its unit is inactive')));

  const o = started({ INPUT_MODE: 'observe' });
  o.unit.active = false;
  assert.equal(main(o.sys()), 0);
  assert.equal(warnings(o).length > 0, true);

  const none = new Machine();
  assert.equal(main(none.sys()), 1);
  assert.match(errors(none)[0], /Guard was not started: \/opt\/guard is missing/);
});

test('post: nothing refused, Guard up throughout: a summary, guardd-linux stopped, the job passes', () => {
  const m = started();
  assert.equal(post(m.sys()), 0, m.out.join('\n'));
  assert.deepEqual(errors(m), []);
  assert.deepEqual(warnings(m), []);
  const summary = m.text(SUMMARY);
  assert.ok(summary.includes('### Refused (0)'));
  assert.ok(summary.includes('never restarted'));
  assert.equal(m.unit.stopped, true);
});

test('post: refusals in enforce mode fail the job with on-block fail, and are told with tell', () => {
  for (const [onBlock, exit] of [
    ['fail', 1],
    ['tell', 0],
  ]) {
    const m = started({ 'INPUT_ON-BLOCK': onBlock });
    m.log(4242, record({ seq: 1 }));
    m.log(4242, record({ seq: 2, rule: 'R-002', target: { type: 'file', path: '/home/runner/.ssh/id_ed25519' } }));
    assert.equal(post(m.sys()), exit, onBlock);
    assert.ok(errors(m).some((l) => l.startsWith('::error title=Guard refused a session under R-001::Guard refused /usr/bin/cat under R-001, 1 time: /home/runner/.aws/credentials.')));
    assert.equal(errors(m).some((l) => l.includes('the job fails')), onBlock === 'fail');
    assert.ok(m.text(SUMMARY).includes('### Refused (2)'));
  }
});

test('post: observe mode warns and never fails', () => {
  const m = started({ INPUT_MODE: 'observe' });
  m.log(4242, record({ mode: 'observe' }));
  m.restart();
  assert.equal(post(m.sys()), 0);
  assert.deepEqual(errors(m), []);
  assert.ok(warnings(m).some((l) => l.includes('Guard would have refused /usr/bin/cat under R-001')));
  assert.ok(warnings(m).some((l) => l.includes('systemd restarted guardd-linux 1 time')));
  assert.ok(m.text(SUMMARY).includes('### Would have been refused (1)'));
});

test('post: a restart during the job fails enforce mode and says how long Guard was gone', () => {
  const m = started({ 'INPUT_ON-BLOCK': 'tell' });
  m.clock += 5000;
  m.log(4242, 'guardd-linux: stats events=1 refused=0 lost=0 log_dropped=0 | x');
  m.restart(40);
  assert.equal(post(m.sys()), 1);
  const told = errors(m).join('\n');
  assert.match(told, /systemd restarted guardd-linux 1 time/);
  assert.match(told, /guardd-linux is not the process the pre started: 4242 then, 4243 now/);
  assert.match(told, /its log shows 2 starts in this job, not one/);
  assert.match(told, /it was gone for at most 0\.0 s/);
  assert.match(told, /the job fails: Guard was not running for the whole job/);
  assert.ok(m.text(SUMMARY).includes('**guardd-linux was not running for the whole job.**'));
});

test('post: malformed lines in the record are told, and the rest still decides', () => {
  const m = started();
  m.journal.push('not json');
  m.log(4242, '{"schema":1');
  m.log(4242, record({ seq: 3 }));
  assert.equal(post(m.sys()), 1);
  assert.ok(warnings(m).some((l) => l.includes('2 lines of guardd-linux') && l.includes('could not be read')));
  assert.ok(m.text(SUMMARY).includes('2 lines of the record could not be read.'));
  assert.ok(m.text(SUMMARY).includes('### Refused (1)'));
});

test('post: no state from this job is no Guard, whatever the cause', () => {
  // Never started.
  const none = new Machine();
  assert.equal(post(none.sys()), 1);
  assert.ok(errors(none).some((l) => l.includes('Guard was not started in this job: /opt/guard is missing')));
  assert.ok(none.text(SUMMARY).includes('Not known: the record could not be read.'));
  assert.equal(none.unit.stopped, false, 'nothing to stop');

  // A state another job left.
  const other = started();
  other.env.GITHUB_RUN_ID = '999';
  assert.equal(post(other.sys()), 1);
  assert.ok(errors(other).some((l) => l.includes('state.json is from another job')));

  // A state someone other than root could have written.
  const forged = started({ INPUT_MODE: 'observe' });
  forged.files.get(STATE).uid = RUNNER_UID;
  forged.env.INPUT_MODE = 'enforce';
  assert.equal(post(forged.sys()), 1, 'the mode falls back to the input, enforce');
  assert.ok(errors(forged).some((l) => l.includes('state.json is owned by user 1001')));
  assert.equal(forged.unit.stopped, true, 'its unit is stopped all the same');
});

test('post: a record that cannot be read fails enforce mode', () => {
  const m = started();
  const run = m.program.bind(m);
  m.program = (file, args, opts) => (args[1] === '/usr/bin/journalctl' ? { status: 1, signal: null, stdout: '', stderr: 'Failed to open journal\n', error: null } : run(file, args, opts));
  assert.equal(post(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('its record could not be read, so its refusals are lost: exit 1: Failed to open journal')));
});

// Where guardd-linux says it keeps a decision log, root's alone, as
// packaging/linux/selfhosted/install.sh has it on a machine that keeps its
// jobs' records, the records are read from it, this job's alone, and the
// journal gives the rest. Its own line says so, not the folder, which may
// hold another part of Guard's files.
const DECISION_DIR = '/var/lib/guard-linux';
const DECISION_LOG = `${DECISION_DIR}/decisions.jsonl`;
const KEPT = `guardd-linux: decision log at ${DECISION_LOG}: each record is written there, root's alone, and none to the journal`;
const NOT_KEPT = 'guardd-linux: no --decision-log, so each decision record is a line of standard output, in the journal, as the CI action reads them';

test('post: where guardd-linux keeps a decision log, the refusals are read from it, the journal giving the rest', () => {
  const m = started({ 'INPUT_ON-BLOCK': 'fail' });
  m.dir(DECISION_DIR, 0, 0o700);
  m.file(DECISION_LOG, `${record({ seq: 1, ts: '2027-01-15T07:00:00Z' })}\n${record({ seq: 2 })}\nnot json\n`, 0, 0o600);
  m.log(4242, KEPT);
  m.log(4242, 'guardd-linux: stats events=1 refused=1 lost=0 log_dropped=0 records_lost=0 | x');
  assert.equal(post(m.sys()), 1, m.out.join('\n'));
  assert.ok(m.rootCalls().some((c) => c[0] === '/usr/bin/cat' && c[c.length - 1] === DECISION_LOG), 'read as root');
  assert.ok(m.text(SUMMARY).includes('### Refused (1)'), "an earlier job's record is not this one's");
  assert.ok(errors(m).some((l) => l.includes('Guard refused /usr/bin/cat under R-001, 1 time: /home/runner/.aws/credentials.')));
  assert.ok(warnings(m).some((l) => l.startsWith('::warning') && l.includes('1 lines of guardd-linux')), m.out.join('\n'));
  assert.ok(m.text(SUMMARY).includes('never restarted'), 'the journal still says Guard stayed up');
});

test('post: a decision log that cannot be read, or that guardd-linux could not open, fails enforce mode rather than counting nothing', () => {
  const m = started({ 'INPUT_ON-BLOCK': 'tell' });
  m.dir(DECISION_DIR, 0, 0o700);
  m.log(4242, KEPT);
  assert.equal(post(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes(`its decision log, ${DECISION_LOG}, could not be read`)), m.out.join('\n'));
  const lost = started({ 'INPUT_ON-BLOCK': 'tell' });
  lost.log(4242, `guardd-linux: warning: no decision log at ${DECISION_LOG}, so each record is counted and lost, and none goes to the journal: its folder is owned by uid 1001`);
  assert.equal(post(lost.sys()), 1);
  assert.ok(errors(lost).some((l) => l.includes('guardd-linux kept no decision log, so its refusals are not known')), lost.out.join('\n'));
  const elsewhere = started({ 'INPUT_ON-BLOCK': 'tell' });
  elsewhere.log(4242, 'guardd-linux: decision log at /tmp/d.jsonl: each record is written there, root\'s alone, and none to the journal');
  assert.equal(post(elsewhere.sys()), 1);
  assert.ok(!elsewhere.rootCalls().some((c) => c[0] === '/usr/bin/cat' && c[c.length - 1] === '/tmp/d.jsonl'), 'no other path is read as root');
});

test('post: with no decision log, as on a hosted runner, only the journal is read, whatever else Guard keeps there', () => {
  for (const said of [null, NOT_KEPT]) {
    const m = started();
    // Another part of Guard's own files, in the same folder.
    m.dir(DECISION_DIR, 0, 0o700);
    m.file(`${DECISION_DIR}/hold.json`, '{}\n', 0, 0o600);
    if (said) m.log(4242, said);
    assert.equal(post(m.sys()), 0, m.out.join('\n'));
    assert.ok(!m.rootCalls().some((c) => c[0] === '/usr/bin/cat' && c[c.length - 1] === DECISION_LOG));
  }
});

test('post: no summary file is told, and the decision stands', () => {
  const m = started();
  delete m.env.GITHUB_STEP_SUMMARY;
  assert.equal(post(m.sys()), 0);
  assert.ok(warnings(m).some((l) => l.includes('GITHUB_STEP_SUMMARY is not set')));
});

test("pre: a hosted runner's /opt, which its image leaves writable by everyone, is taken back before anything goes in it", () => {
  const hosted = new Machine({ env: { RUNNER_ENVIRONMENT: 'github-hosted' } });
  hosted.dir('/opt', 0, 0o777);
  assert.equal(pre(hosted.sys()), 0, hosted.out.join('\n'));
  assert.equal(hosted.sys().lstat('/opt').mode & 0o7777, 0o755);
  assert.ok(hosted.out.some((l) => l.startsWith("Guard: took others' write from /opt")), 'and says so');
  const calls = hosted.rootCalls().map((c) => c.join(' '));
  assert.ok(calls.findIndex((c) => c === '/usr/bin/chmod 0755 -- /opt') < calls.findIndex((c) => c.startsWith('/usr/bin/install')));

  // What someone made there while it was open is still refused.
  const planted = new Machine({ env: { RUNNER_ENVIRONMENT: 'github-hosted' } });
  planted.dir('/opt', 0, 0o777);
  planted.dir('/opt/guard', RUNNER_UID, 0o755);
  assert.equal(pre(planted.sys()), 1);
  assert.ok(errors(planted).some((l) => l.includes('/opt/guard is owned by user 1001')));

  // Another machine's folder is its owner's to change: refused, saying how.
  const own = new Machine({ env: { RUNNER_ENVIRONMENT: 'self-hosted' } });
  own.dir('/opt', 0, 0o777);
  assert.equal(pre(own.sys()), 1);
  assert.equal(own.sys().lstat('/opt').mode & 0o7777, 0o777);
  assert.ok(errors(own).some((l) => l.includes('/opt is writable by others than root (mode 777)')) && errors(own).some((l) => l.includes('chmod go-w /opt')), own.out.join('\n'));
});

test('every program the action starts is bounded, one that is root by a timeout that is root too', () => {
  const m = started();
  assert.equal(main(m.sys()), 0);
  assert.equal(post(m.sys()), 0);
  assert.equal(m.limits.length, m.calls.length);
  m.calls.forEach((c, i) => {
    const wanted = c[0] === '/usr/bin/sudo' ? 2 : 1;
    assert.equal(m.limits[i].length, wanted, c.join(' '));
    assert.ok(m.limits[i].every((s) => s > 0 && s <= 100), c.join(' '));
    if (wanted === 2) assert.ok(m.limits[i][0] > m.limits[i][1], 'the inner one, which can end what it started, comes first');
  });
  // A cancelled job's post has five minutes before the server ends it.
  const p = started();
  p.limits.length = 0;
  post(p.sys());
  assert.ok(p.limits.reduce((n, l) => n + l.at(-1), 0) <= 240, String(p.limits));
});

test('a program that had to be ended is told as that', () => {
  const m = started();
  const run = m.program.bind(m);
  m.program = (file, args, opts) => (args[1] === '/usr/bin/journalctl' ? { status: 124, signal: null, stdout: '', stderr: '', error: null } : run(file, args, opts));
  assert.equal(post(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('its record could not be read, so its refusals are lost: it had not ended within 90 s')), m.out.join('\n'));
});

// The next job on the same machine: its own run, runner and runner's process.
function nextJob(m, env = {}) {
  Object.assign(m.env, { GITHUB_RUN_ID: '777', RUNNER_NAME: 'second', ...env });
  m.ppid = 1800;
  m.process(1800, 9999);
  m.out.length = 0;
  m.calls.length = 0;
}

// Where another Guard is here, its shell works, by its own settings.
const BY_THE_OTHER = "a run step that takes Guard's shell runs by the settings of the Guard already here, refused and failed by it if that is in enforce mode, since one guardd-linux judges the whole machine; it fails if that Guard is not running";

test("pre: another job's Guard on the same machine is neither stopped nor written over, by the pre or the post", () => {
  for (const [mode, exit] of [['enforce', 1], ['observe', 0]]) {
    const m = started({ RUNNER_NAME: 'first' });
    const before = ['/run/systemd/system/guardd-linux-ci.service', '/opt/guard/bin/guard-shell', STATE].map((p) => m.text(p));
    // The same matrix job, on a second runner.
    nextJob(m, { GITHUB_RUN_ID: '1234567890', INPUT_MODE: mode });
    assert.equal(pre(m.sys()), exit);
    assert.ok([...errors(m), ...warnings(m)].some((l) => /Guard is running for another job on this machine, github-1234567890-1-build-[0-9a-f]{16},/.test(l)), m.out.join('\n'));
    assert.equal(post(m.sys()), exit);
    if (mode === 'observe') assert.ok(warnings(m).some((l) => l.includes(BY_THE_OTHER)), m.out.join('\n'));
    assert.equal(m.unit.active, true);
    assert.equal(m.unit.stopped, false);
    assert.deepEqual(['/run/systemd/system/guardd-linux-ci.service', '/opt/guard/bin/guard-shell', STATE].map((p) => m.text(p)), before);
    // And the first job's own post still finds its Guard up throughout.
    Object.assign(m.env, { RUNNER_NAME: 'first', INPUT_MODE: 'enforce' });
    m.ppid = 1700;
    m.out.length = 0;
    assert.equal(post(m.sys()), 0, m.out.join('\n'));
    assert.equal(m.unit.stopped, true);
  }
});

test('pre: a claim that could not be written is not told as another Guard, and one another job took is', () => {
  const m = new Machine();
  m.env.INPUT_MODE = 'observe';
  m.claimFails = 'sh: cannot create /run/guard-ci-job.json.new: No space left on device';
  assert.equal(pre(m.sys()), 0);
  const [said] = warnings(m).filter((l) => l.includes('Guard did not start'));
  assert.match(said, /could not be written/);
  assert.ok(said.includes('each run step that takes its shell will fail'), said);
  assert.equal(said.includes(BY_THE_OTHER), false, said);
  const taken = new Machine();
  taken.env.INPUT_MODE = 'observe';
  taken.process(1600, 1);
  taken.swap = (n) => n.file(CLAIM, '{"run":"first","pid":1600,"start":"1"}\n', 0, 0o644);
  assert.equal(pre(taken.sys()), 0);
  assert.ok(warnings(taken).some((l) => l.includes('took it at this moment') && l.includes(BY_THE_OTHER)), taken.out.join('\n'));
});

test('post: a claim that could not be given up is told in words', () => {
  const m = started();
  m.claimFails = 'sh: made up';
  post(m.sys());
  assert.ok(m.out.some((l) => /guard-ci-job\.json could not be written: .*sh: made up/.test(l)), m.out.join('\n'));
  assert.equal(m.out.some((l) => l.includes('[object')), false);
});

test('pre: a Guard left running by a job that has ended is stopped and this job has its own', () => {
  const m = started();
  nextJob(m);
  // The runner's process for that job is gone, its number since given to another.
  m.process(1700, 7777);
  assert.equal(pre(m.sys()), 0, m.out.join('\n'));
  assert.ok(warnings(m).some((l) => l.includes(`stopped the Guard a job that has ended left running, ${RUN}`)));
  assert.match(JSON.parse(m.text(STATE)).job.run, /^github-777-1-build-/);
  assert.equal(m.unit.pid, 4243);

  // Or is there no more.
  const gone = started();
  nextJob(gone);
  gone.files.delete('/proc/1700/stat');
  assert.equal(pre(gone.sys()), 0, gone.out.join('\n'));
});

test('pre: a Guard whose job cannot be told, or cannot be seen to have ended, is left running, saying how to end it', () => {
  const none = (m) => m.files.delete(CLAIM);
  const claims = (text, uid = 0) => (m) => m.file(CLAIM, text, uid, 0o644);
  const job = { run: 'r', pid: 1700, start: '5150' };
  for (const [what, spoil] of Object.entries({
    none,
    'not in its form': claims('[Service]\n'),
    'a folder': (m) => m.dir(CLAIM, 0, 0o755),
    empty: claims(''),
    'with no start': claims(JSON.stringify({ ...job, start: null })),
    "not root's": claims(JSON.stringify({ ...job, pid: 9 }), RUNNER_UID),
  })) {
    const m = started();
    spoil(m);
    nextJob(m);
    assert.equal(pre(m.sys()), 1, what);
    assert.ok(errors(m).some((l) => l.includes('is not known') && l.includes('sudo systemctl stop guardd-linux-ci.service')), `${what}: ${m.out.join('\n')}`);
    assert.equal(m.unit.active, true, what);
  }

  // Its process is there, but not even root can read what it is.
  const m = started();
  nextJob(m);
  const run = m.program.bind(m);
  m.program = (file, args, opts) => (args.at(-1) === '/proc/1700/stat' ? { status: 1, signal: null, stdout: '', stderr: 'cat: /proc/1700/stat: Permission denied\n', error: null } : run(file, args, opts));
  assert.equal(pre(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('whether that job still runs could not be told')), m.out.join('\n'));
  assert.equal(m.unit.active, true);

  // On its way up, or down, is not idle.
  for (const state of ['activating', 'deactivating', 'reloading']) {
    const w = new Machine();
    w.unit.state = state;
    assert.equal(pre(w.sys()), 1, state);
    assert.ok(errors(w).some((l) => l.includes('guardd-linux-ci.service is running, and which job made it so is not known')), w.out.join('\n'));
    assert.equal(w.files.has('/opt/guard'), false);
  }
});

test('two jobs whose names are the same are told apart by the runner that has each', () => {
  const m = started();
  const kept = m.text('/opt/guard/bin/guard-shell');
  nextJob(m, { GITHUB_RUN_ID: '1234567890', RUNNER_NAME: undefined });
  assert.equal(pre(m.sys()), 1);
  assert.equal(post(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('state.json is from another job')), m.out.join('\n'));
  assert.equal(m.unit.stopped, false, "the first job's Guard is not the second's to stop");
  assert.equal(m.text('/opt/guard/bin/guard-shell'), kept);
  // The same number, given to another process since.
  const again = started();
  again.process(1700, 6000);
  assert.equal(post(again.sys()), 1);
  assert.equal(again.unit.stopped, false);
});

test('two jobs that start at the same moment: one has Guard, in its own mode, and the other writes nothing', () => {
  const m = new Machine();
  const first = JSON.stringify({ run: 'first', pid: 1600, start: '1' });
  m.process(1600, 1);
  // Taken after this job looked, before it wrote.
  m.swap = (n) => {
    n.swap = null;
    n.file(CLAIM, `${first}\n`, 0, 0o644);
  };
  assert.equal(pre(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('another job on this machine took it at this moment')), m.out.join('\n'));
  assert.equal(m.files.has('/opt/guard'), false);
  assert.equal(m.unit.active, false);
  assert.equal(m.text(CLAIM), `${first}\n`);

  // And one that has claimed the machine but not started Guard yet has it.
  m.out.length = 0;
  assert.equal(pre(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('Guard is running for another job on this machine, first')), m.out.join('\n'));
  assert.equal(m.files.has('/opt/guard'), false);
});

test('the claim is given up when Guard does not start, and at the end of the job, but not while Guard still runs', () => {
  const m = started();
  assert.deepEqual(JSON.parse(m.text(CLAIM)), { run: RUN, pid: 1700, start: '5150' });
  assert.equal(post(m.sys()), 0);
  assert.equal(m.files.has(CLAIM), false);

  const n = new Machine();
  n.onStart = () => {};
  assert.equal(pre(n.sys()), 1);
  assert.equal(n.files.has(CLAIM), false);

  const s = started();
  const run = s.program.bind(s);
  s.program = (file, args, opts) => (args[2] === 'stop' ? { status: 1, signal: null, stdout: '', stderr: 'no\n', error: null } : run(file, args, opts));
  post(s.sys());
  assert.equal(s.files.has(CLAIM), true);
});

test('pre: on a machine with Guard installed for all its jobs, the action starts no second one', () => {
  for (const state of ['active', 'inactive', 'failed', 'activating']) {
    const m = new Machine();
    m.installed = state;
    for (const d of ['/opt/guard', '/opt/guard/bin', '/opt/guard/etc', '/opt/guard/var']) m.dir(d, 0, 0o755);
    m.file('/opt/guard/bin/guardd-linux', 'the installed one', 0, 0o755);
    const before = JSON.stringify([...m.files]);
    assert.equal(pre(m.sys()), 1, state);
    assert.ok(errors(m).some((l) => l.includes('Guard is installed on this machine already, as guardd-linux.service')));
    assert.equal(JSON.stringify([...m.files]), before, `${state}: nothing changed`);
    assert.equal(m.unit.active, false);
    assert.equal(post(m.sys()), 1);
    assert.equal(m.files.has('/opt/guard/bin/guardd-linux'), true);
    const o = new Machine({ env: { INPUT_MODE: 'observe' } });
    o.installed = state;
    assert.equal(pre(o.sys()), 0);
    assert.ok(warnings(o).some((l) => l.includes(BY_THE_OTHER)), o.out.join('\n'));
    assert.equal(o.out.some((l) => l.includes('will fail')), false);
  }
});

test('post: a pre ended half way, with its unit started and no state kept, leaves nothing running', () => {
  const m = started();
  m.files.delete(STATE);
  assert.equal(post(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('Guard was not started in this job')));
  assert.equal(m.unit.active, false);
});

test("an error nobody foresaw is told as Guard's own, fails enforce mode, and leaves nothing running", () => {
  for (const [mode, exit] of [['enforce', 1], ['observe', 0]]) {
    // Half way through the pre, with guardd-linux started.
    const m = new Machine({ env: { INPUT_MODE: mode } });
    const run = m.program.bind(m);
    m.program = (file, args, opts) => {
      if (args[1] === '/usr/bin/tee' && args.at(-1).startsWith(STATE)) throw new Error('made up\n::error::forged');
      return run(file, args, opts);
    };
    assert.equal(pre(m.sys()), exit);
    const told = mode === 'enforce' ? errors(m) : warnings(m);
    assert.ok(told.some((l) => l.includes('Guard met an error of its own in the pre: made up\\u{A}::error::forged')), m.out.join('\n'));
    assert.equal(m.unit.active, false);
    assert.equal(m.files.has(STATE), false);

    const n = started({ INPUT_MODE: mode });
    const sys = n.sys();
    sys.lstat = () => {
      throw new Error('made up');
    };
    assert.equal(main(sys), exit);

    const p = started({ INPUT_MODE: mode });
    const read = p.program.bind(p);
    p.program = (file, args, opts) => {
      if (args[1] === '/usr/bin/journalctl') throw new Error('made up');
      return read(file, args, opts);
    };
    assert.equal(post(p.sys()), exit);
    assert.equal(p.unit.active, false);
  }
});

test('pre: an install that fails half way starts nothing, and the post says Guard was not started', () => {
  const m = new Machine();
  const run = m.program.bind(m);
  m.program = (file, args, opts) => (args[1] === '/usr/bin/mv' && args.at(-1) === '/opt/guard/bin/guard-shell' ? { status: 1, signal: null, stdout: '', stderr: 'mv: No space left on device\n', error: null } : run(file, args, opts));
  assert.equal(pre(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('could not write /opt/guard/bin/guard-shell (/usr/bin/mv): exit 1: mv: No space left on device')));
  assert.equal(m.unit.active, false);
  assert.equal(m.files.has('/opt/guard/bin/guard-shell'), false, 'a step that takes the shell cannot start');
  assert.equal(m.files.has(CLAIM), false, 'another job on this machine may have it');
  m.out.length = 0;
  assert.equal(post(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('Guard was not started in this job')));
});

test('post: a refusal guardd-linux counted and the record lacks still fails the job, and is said', () => {
  const m = started();
  m.log(4242, record({ seq: 1 }));
  m.log(4242, 'guardd-linux: stats events=9 refused=3 late_refused=0 outside_refused=0 log_dropped=2 records_lost=0 | x');
  assert.equal(post(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('the job fails: Guard refused 3 times in this job')));
  assert.ok(warnings(m).some((l) => l.includes('guardd-linux counted 3 refusals and its record tells 1')));
  assert.ok(warnings(m).some((l) => l.includes('guardd-linux says 2 lines or records of its own were lost')));
  assert.ok(m.text(SUMMARY).includes('guardd-linux counted 3 refusals and its record tells 1'));

  const none = started();
  none.log(4242, 'guardd-linux: stats events=9 refused=1 | x');
  assert.equal(post(none.sys()), 1);
  assert.equal(none.text(SUMMARY).includes('Nothing.'), false, 'never a clean summary');

  const told = started({ 'INPUT_ON-BLOCK': 'tell' });
  told.log(4242, 'guardd-linux: stats events=9 refused=1 | x');
  assert.equal(post(told.sys()), 0);
  assert.ok(warnings(told).some((l) => l.includes('counted 1 refusal and its record tells 0')));
});

test("post: the journal is written out before it is read, and one that cannot be is told", () => {
  const m = started();
  m.calls.length = 0;
  assert.equal(post(m.sys()), 0);
  const calls = m.rootCalls().map((c) => c.join(' '));
  assert.ok(calls.indexOf('/usr/bin/journalctl --sync') >= 0);
  assert.ok(calls.indexOf('/usr/bin/journalctl --sync') < calls.findIndex((c) => c.startsWith('/usr/bin/journalctl --unit=')));

  const n = started();
  const run = n.program.bind(n);
  n.program = (file, args, opts) => (args[2] === '--sync' ? { status: 1, signal: null, stdout: '', stderr: 'made up\n', error: null } : run(file, args, opts));
  assert.equal(post(n.sys()), 0);
  assert.ok(warnings(n).some((l) => l.includes('its last lines may be missing from the record: exit 1: made up')));
});

test('post: what fails the job is told before the refusals, however many there are', () => {
  const m = started();
  for (let i = 0; i < 30; i += 1) m.log(4242, record({ seq: i + 1, program: `/tmp/copy-${i}` }));
  m.restart();
  assert.equal(post(m.sys()), 1);
  const told = errors(m);
  assert.equal(told.length, 10, 'as many as GitHub keeps for one step');
  assert.ok(told[0].includes('the job fails: Guard was not running for the whole job'));
  assert.ok(told[1].includes('the job fails: Guard refused 30 times'));
  assert.match(told.at(-1), /more rule and program pairs; the job summary lists each/);
});

test("pre closes the action's own files to sessions, which run as the account that owns them", () => {
  const m = started();
  assert.ok(m.text('/run/systemd/system/guardd-linux-ci.service').includes(` --closed ${ACTION}\n`));
  assert.ok(m.text('/opt/guard/bin/guard-shell').includes(` --closed '${ACTION}' `), 'or a step could rewrite the post that tells of it');
  assert.ok(m.calls.some((c) => c[0] === '/opt/guard/bin/guard-session' && c.join(' ').includes(` --closed ${ACTION} `)));

  // Root's alone, they need no closing.
  const r = new Machine({ env: { RUNNER_TEMP: '/srv/work/_temp' } });
  const own = '/srv/work/_actions/action';
  r.actionDir = own;
  for (const d of ['/srv', '/srv/work', '/srv/work/_actions', own, `${own}/bin`, `${own}/bin/x86_64`]) r.dir(d, 0, 0o755);
  r.dir('/srv/work/_temp', RUNNER_UID, 0o755);
  for (const f of ['bin/SHA256SUMS', 'bin/x86_64/guardd-linux', 'bin/x86_64/guard-session']) r.file(`${own}/${f}`, r.files.get(`${ACTION}/${f}`).data, 0, 0o755);
  assert.equal(pre(r.sys()), 0, r.out.join('\n'));
  assert.equal(r.text('/run/systemd/system/guardd-linux-ci.service').includes(own), false);

  // In a folder that cannot be closed: a missing measure.
  const w = new Machine();
  w.actionDir = '/home/runner/work/app/app/action';
  w.dir('/home/runner/work/app', RUNNER_UID, 0o755);
  w.link('/home/runner/work/app/app');
  w.dir(w.actionDir, RUNNER_UID, 0o755);
  assert.equal(pre(w.sys()), 1);
  assert.ok(errors(w).some((l) => l.includes("closed to sessions: missing, this action's own folder is reached through a symbolic link")), w.out.join('\n'));
});

test('pre: a guardd-linux that ends at once each time is told so without waiting out its time', () => {
  const m = new Machine();
  m.onStart = (x) => x.log(x.unit.pid, 'guardd-linux: made up');
  m.tick = (x) => {
    if (x.unit.active) x.restart(0);
  };
  const before = m.clock;
  assert.equal(pre(m.sys()), 1);
  assert.ok(m.clock - before < START_WAIT_MS / 2, `${m.clock - before} ms`);
  assert.ok(errors(m).some((l) => /guardd-linux did not start: it ended at once \d+ times/.test(l)), m.out.join('\n'));
  assert.ok(errors(m).some((l) => l.includes('guardd-linux said: made up')));
  assert.equal(m.unit.active, false);
});

test('pre: what guardd-linux warns of as it starts is told, since it runs with less', () => {
  const m = new Machine();
  m.onStart = (x) => {
    x.log(x.unit.pid, 'guardd-linux: warning: no control socket at /run/guard-linux/control.sock: made up');
    x.log(x.unit.pid, 'guardd-linux: started in 2 ms');
  };
  assert.equal(pre(m.sys()), 0);
  assert.ok(warnings(m).some((l) => l.includes('no control socket at /run/guard-linux/control.sock: made up')));
});

test('post: a record that stops long before the end of the job is no clean record', () => {
  const m = started({ 'INPUT_ON-BLOCK': 'tell' });
  m.clock += 600_000;
  assert.equal(post(m.sys()), 1);
  assert.ok(errors(m).some((l) => l.includes('its record stops 600 s before the end of the job, though it writes a line every 5 s')), m.out.join('\n'));

  const n = started({ 'INPUT_ON-BLOCK': 'tell' });
  n.clock += 600_000;
  n.log(4242, 'guardd-linux: stats events=1 | x', n.clock - 6000);
  assert.equal(post(n.sys()), 0, n.out.join('\n'));
});

test('observe mode fails no job for a wrong input, refused programs or a failed install, but still for files that are not root\'s alone', () => {
  const observe = (spoil, env = {}) => {
    const m = new Machine({ env: { INPUT_MODE: 'observe', ...env } });
    spoil(m);
    const exit = pre(m.sys());
    assert.equal(m.unit.active, false);
    assert.equal(m.files.has(CLAIM), false);
    return { exit, m };
  };
  const failing = (word, last) => (m) => {
    const run = m.program.bind(m);
    m.program = (file, args, opts) => (args[1] === word && (!last || args.at(-1) === last) ? { status: 1, signal: null, stdout: '', stderr: 'made up\n', error: null } : run(file, args, opts));
  };
  for (const [what, spoil, env] of [
    ['a wrong input', () => {}, { 'INPUT_ON-BLOCK': 'perhaps' }],
    ['programs missing', (m) => m.files.delete(`${ACTION}/bin/SHA256SUMS`)],
    ['a tampered program', (m) => m.file(`${ACTION}/bin/x86_64/guardd-linux`, 'other', RUNNER_UID, 0o755)],
    ['a failed write', failing('/usr/bin/mv', '/opt/guard/bin/guard-shell')],
    ['a failed folder', failing('/usr/bin/install')],
  ]) {
    const { exit, m } = observe(spoil, env);
    assert.equal(exit, 0, `${what}: ${m.out.join('\n')}`);
    assert.deepEqual(errors(m), [], what);
    assert.ok(warnings(m).some((l) => l.includes('Guard did not start') && l.includes('each run step that takes its shell will fail')), `${what}: ${m.out.join('\n')}`);
  }
  for (const [what, spoil] of [
    ['a folder of another', (m) => m.dir('/opt/guard', RUNNER_UID, 0o755)],
    ['a file changed as it was written', (m) => (m.teeFilter = (p, b) => (p.startsWith('/opt/guard/bin/guardd-linux') ? Buffer.from('other') : b))],
  ]) {
    const { exit, m } = observe(spoil);
    assert.equal(exit, 1, what);
    assert.ok(errors(m).length > 0, what);
  }
  // A mode that cannot be read is enforce.
  assert.equal(observe(() => {}, { INPUT_MODE: 'watch' }).exit, 1);
});

test('post: a record too large to read is told as refusals lost, in either mode, and never as none', () => {
  for (const [mode, exit] of [['enforce', 1], ['observe', 0]]) {
    const m = started({ INPUT_MODE: mode });
    const run = m.program.bind(m);
    m.program = (file, args, opts) => (args[1] === '/usr/bin/journalctl' && args.includes('--output=json') ? { status: null, signal: 'SIGKILL', stdout: 'x', stderr: '', error: 'spawnSync /usr/bin/timeout ENOBUFS' } : run(file, args, opts));
    assert.equal(post(m.sys()), exit);
    const told = mode === 'enforce' ? errors(m) : warnings(m);
    assert.ok(told.some((l) => l.includes('its record could not be read, so its refusals are lost: it gave more than 256 MiB')), m.out.join('\n'));
    assert.equal(m.out.some((l) => /\b0 refusals recorded/.test(l)), false, m.out.join('\n'));
    if (!exit) assert.ok(m.out.some((l) => l.includes('what it refused, or would have, is not known')));
    assert.ok(m.text(SUMMARY).includes('Not known: the record could not be read.'));
  }
});

test('post: however slow each part is, it ends within the time GitHub gives a cancelled job, and still stops guardd-linux', () => {
  const m = started();
  // Each reading the post can be asked for, the last of a decision log.
  m.log(4242, 'guardd-linux: decision log at /var/lib/guard-linux/decisions.jsonl: each record is written there');
  const from = m.clock;
  const run = m.run.bind(m);
  let stopping = 0;
  m.run = (file, args, opts) => {
    if (args.includes('stop')) {
      // The outer limit is the longest a run can take.
      stopping = Number(args[1]);
      return run(file, args, opts);
    }
    m.clock += Number(args[1]) * 1000 + 5000;
    if (args.includes('--output=json')) return run(file, args, opts);
    return { status: 124, signal: null, stdout: '', stderr: '', error: null };
  };
  assert.equal(post(m.sys()), 1);
  assert.equal(m.unit.active, false);
  assert.ok(stopping >= 35, `${stopping} s to stop in`);
  assert.ok(m.clock - from <= 270_000, `${(m.clock - from) / 1000} s`);
  assert.ok(m.text(SUMMARY).includes('Guard'));
});

test('the names given in secret-variables are in the shell alone, and a count elsewhere', () => {
  const m = new Machine({ env: { 'INPUT_SECRET-VARIABLES': 'DEPLOY_TOKEN hunter2hunter2' } });
  assert.equal(pre(m.sys()), 0);
  main(m.sys());
  post(m.sys());
  assert.ok(m.text('/opt/guard/bin/guard-shell').includes("--secret 'hunter2hunter2'"));
  for (const [p, f] of m.files) if (f.type === 'file' && p !== '/opt/guard/bin/guard-shell') assert.equal(f.data.includes('hunter2'), false, p);
  assert.equal(m.out.join('\n').includes('hunter2'), false);
  assert.ok(m.text(SUMMARY).includes('2 the workflow named'));
});

test('post: a decision log that cannot be read is not told at the end as no refusals', () => {
  const m = started({ INPUT_MODE: 'observe' });
  m.log(4242, 'guardd-linux: decision log at /var/lib/guard-linux/decisions.jsonl: each record is written there');
  const run = m.program.bind(m);
  m.program = (file, args, opts) => (args.includes('/var/lib/guard-linux/decisions.jsonl') ? { status: null, signal: 'SIGKILL', stdout: 'x', stderr: '', error: 'spawnSync /usr/bin/timeout ENOBUFS' } : run(file, args, opts));
  assert.equal(post(m.sys()), 0);
  assert.ok(warnings(m).some((l) => l.includes('so its refusals are not known')), m.out.join('\n'));
  assert.equal(m.out.some((l) => /refusals? recorded/.test(l)), false, m.out.join('\n'));
  assert.ok(m.out.some((l) => l.includes('what it refused, or would have, is not all known')));
});

test('pre: a unit that was never loaded leaves no claim, though systemd will not stop it', () => {
  for (const word of ['daemon-reload', 'start']) {
    const m = new Machine();
    const run = m.program.bind(m);
    m.program = (file, args, opts) => {
      if (args[2] === word) return { status: 1, signal: null, stdout: '', stderr: 'made up\n', error: null };
      if (args[2] === 'stop') return { status: 5, signal: null, stdout: '', stderr: `Failed to stop ${args[3]}: Unit ${args[3]} not loaded.\n`, error: null };
      return run(file, args, opts);
    };
    assert.equal(pre(m.sys()), 1);
    assert.equal(m.files.has(CLAIM), false, word);
    assert.equal(m.out.some((l) => l.includes('Failed to stop')), false, m.out.join('\n'));
  }
});

test("the main step says what this action's post rests on", () => {
  const m = started();
  m.out.length = 0;
  assert.equal(main(m.sys()), 0);
  const rests = m.out.find((l) => l.includes("Guard's post can be trusted only if nothing a session could write is run outside Guard's shell before it"));
  assert.ok(rests, m.out.join('\n'));
  // What GitHub's image leaves writable by everyone is named among it.
  for (const p of ['/opt/hostedtoolcache', '/usr/share']) assert.ok(rests.includes(p), p);
});
