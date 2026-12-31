'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { SWAP, LOCKED, closedPaths, closedCheck, runnerPrograms, programsCheck, sameJob, runIdOf, unitText, startUnit, stopUnit, parseShow, unitStatus, readJournal } = require('../lib/unit');
const { Machine, RUNNER, NODE } = require('./machine');

const TEMP = '/home/runner/work/_temp';
const COMMANDS = `${TEMP}/_runner_file_commands`;
const FOUR = ['GITHUB_ENV', 'GITHUB_PATH', 'GITHUB_OUTPUT', 'GITHUB_STEP_SUMMARY'];

test("the runner's temporary folder and each command file's folder are closed, each once", () => {
  const m = new Machine({ env: { GITHUB_STATE: `${COMMANDS}/save_state_1a2b` } });
  const c = closedPaths(m.env, m.sys().lstat);
  assert.deepEqual(c, { paths: [TEMP, COMMANDS], readable: [], problems: [] });
  assert.deepEqual(closedCheck(c), {
    what: "the runner's temporary folder, the job's command files and this action, closed to sessions",
    state: 'ok',
    detail: `${TEMP}, ${COMMANDS}`,
    blocking: false,
  });
  // A trailing slash is left off; a command file kept elsewhere is closed where it is.
  const elsewhere = new Machine({ env: { RUNNER_TEMP: `${TEMP}/`, GITHUB_OUTPUT: '/home/runner/work/_outputs/set_output_1a2b' } });
  elsewhere.dir('/home/runner/work/_outputs', 1001, 0o755);
  assert.deepEqual(closedPaths(elsewhere.env, elsewhere.sys().lstat).paths, [TEMP, COMMANDS, '/home/runner/work/_outputs']);
});

test('a closed path that is missing, not a folder, not a safe word, or holding what sessions need is a missing measure', () => {
  const problems = (env, change = () => {}) => {
    const m = new Machine({ env });
    change(m);
    return closedPaths(m.env, m.sys().lstat).problems;
  };
  assert.deepEqual(problems({ RUNNER_TEMP: '' }), ['RUNNER_TEMP is not set']);
  const linked = problems({}, (m) => m.link(TEMP));
  assert.equal(linked[0], 'RUNNER_TEMP is not a folder');
  assert.deepEqual(linked.slice(1), FOUR.map((n) => `${n}'s folder is reached through a symbolic link, so its path is not its real path`));
  assert.deepEqual(problems({}, (m) => m.files.delete(TEMP)), ['RUNNER_TEMP is not a folder']);
  const none = { GITHUB_ENV: '', GITHUB_PATH: '', GITHUB_OUTPUT: '', GITHUB_STEP_SUMMARY: '' };
  assert.deepEqual(problems(none), ['none of GITHUB_ENV, GITHUB_PATH, GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, GITHUB_STATE, GITHUB_ARTIFACTS is set']);
  for (const odd of ['/home/runner/work/my temp/set_env_1', '/home/runner/%h/set_env_1', '/home/runner/$HOME/set_env_1', '/home/runner/../x/set_env_1', 'set_env_1', '/tmp/set_env_1', '/set_env_1']) {
    assert.deepEqual(problems({ GITHUB_ENV: odd }), ["GITHUB_ENV's folder is not an absolute path of letters, digits, '.', '_', '-' and '/', two parts deep or more"], odd);
  }
  assert.deepEqual(problems({ GITHUB_PATH: '/home/runner/add_path_1' }), ["GITHUB_PATH's folder holds the home folder, which sessions need"]);
  assert.deepEqual(problems({ GITHUB_OUTPUT: '/home/runner/work/set_output_1' }), ["GITHUB_OUTPUT's folder holds the workspace, which sessions need"]);
  assert.equal(closedCheck({ paths: [TEMP], problems: ['RUNNER_TEMP is not set'] }).state, 'missing');
});

test("a closed path reached through a symbolic link, or a command file's folder that is not a folder, is a missing measure", () => {
  // A link above RUNNER_TEMP: the path given is not the real path, which
  // guardd-linux and guard-session would close, and which the checks for
  // the home folder and the workspace would have to compare.
  const above = new Machine();
  above.link('/home/runner/work');
  assert.deepEqual(closedPaths(above.env, above.sys().lstat), {
    paths: [],
    readable: [],
    problems: [`RUNNER_TEMP is reached through a symbolic link, so its path is not its real path`, ...FOUR.map((n) => `${n}'s folder is reached through a symbolic link, so its path is not its real path`)],
  });
  // The command files' folder a link itself, or not there.
  for (const change of [(m) => m.link(COMMANDS), (m) => m.files.delete(COMMANDS), (m) => m.file(COMMANDS, 'x', 1001, 0o644)]) {
    const m = new Machine();
    change(m);
    assert.deepEqual(closedPaths(m.env, m.sys().lstat), { paths: [TEMP], readable: [], problems: FOUR.map((n) => `${n}'s folder is not a folder`) });
  }
});

test("GITHUB_ARTIFACTS's folder is closed as found, and the artifacts list below a closed folder is kept readable", () => {
  const LIST = `${COMMANDS}/artifacts_list.json`;
  // In the command files' folder, as the harness keeps both: closed once,
  // and the list, there or not yet, kept readable.
  const m = new Machine({ env: { GITHUB_ARTIFACTS: `${COMMANDS}/artifacts_1a2b`, GITHUB_ARTIFACTS_LIST: LIST } });
  const c = closedPaths(m.env, m.sys().lstat);
  assert.deepEqual(c, { paths: [TEMP, COMMANDS], readable: [LIST], problems: [] });
  assert.equal(closedCheck(c).detail, `${TEMP}, ${COMMANDS}; kept readable in them: ${LIST}`);
  m.file(LIST, '{"version":1,"subjects":[]}\n', 1001, 0o444);
  assert.deepEqual(closedPaths(m.env, m.sys().lstat).readable, [LIST]);
  // GITHUB_ARTIFACTS alone is enough of a command file to close its folder.
  const alone = { GITHUB_ENV: '', GITHUB_PATH: '', GITHUB_OUTPUT: '', GITHUB_STEP_SUMMARY: '', GITHUB_ARTIFACTS: `${COMMANDS}/artifacts_1a2b` };
  const a = new Machine({ env: alone });
  assert.deepEqual(closedPaths(a.env, a.sys().lstat), { paths: [TEMP, COMMANDS], readable: [], problems: [] });
  // Elsewhere: its own folder is closed, and a list beside every closed
  // folder is hidden by nothing, so there is nothing to keep.
  const e = new Machine({ env: { GITHUB_ARTIFACTS: '/home/runner/work/_artifacts/step_1a2b/declared', GITHUB_ARTIFACTS_LIST: '/home/runner/work/_artifacts_list.json' } });
  e.dir('/home/runner/work/_artifacts', 1001, 0o755);
  e.dir('/home/runner/work/_artifacts/step_1a2b', 1001, 0o755);
  assert.deepEqual(closedPaths(e.env, e.sys().lstat), { paths: [TEMP, COMMANDS, '/home/runner/work/_artifacts/step_1a2b'], readable: [], problems: [] });
  assert.equal(closedCheck(closedPaths(e.env, e.sys().lstat)).detail, `${TEMP}, ${COMMANDS}, /home/runner/work/_artifacts/step_1a2b`);
});

test('an artifacts list that is not a safe word, is a symbolic link or is reached through one is a missing measure', () => {
  const problems = (list, change = () => {}) => {
    const m = new Machine({ env: { GITHUB_ARTIFACTS_LIST: list } });
    change(m);
    const c = closedPaths(m.env, m.sys().lstat);
    assert.deepEqual(c.readable, [], list);
    return c.problems;
  };
  const LIST = `${COMMANDS}/artifacts_list.json`;
  for (const odd of [`${COMMANDS}/my list.json`, `${COMMANDS}/%h.json`, `${COMMANDS}/../x.json`, 'artifacts_list.json', '/list.json']) {
    assert.deepEqual(problems(odd), ["GITHUB_ARTIFACTS_LIST is not an absolute path of letters, digits, '.', '_', '-' and '/', two parts deep or more"], odd);
  }
  assert.deepEqual(problems(LIST, (m) => m.link(LIST)), ['GITHUB_ARTIFACTS_LIST is a symbolic link, so its path is not its real path']);
  // A link along its path: the command files' folder replaced by one.
  const along = new Machine({ env: { GITHUB_ARTIFACTS_LIST: LIST, GITHUB_ENV: '', GITHUB_PATH: '', GITHUB_OUTPUT: '', GITHUB_STEP_SUMMARY: '', GITHUB_STATE: '/home/runner/work/_state/save_state_1' } });
  along.dir('/home/runner/work/_state', 1001, 0o755);
  along.link(COMMANDS);
  assert.deepEqual(closedPaths(along.env, along.sys().lstat), {
    paths: [TEMP, '/home/runner/work/_state'],
    readable: [],
    problems: ['GITHUB_ARTIFACTS_LIST is reached through a symbolic link, so its path is not its real path'],
  });
  assert.equal(closedCheck({ paths: [TEMP], readable: [LIST], problems: ['x'] }).state, 'missing');
});

const WORK = '/home/runner/work';
const ACTIONS = `${WORK}/_actions`;

test("the runner's own folder and the job's actions are read-only in sessions, a work folder inside the runner's writable", () => {
  const m = new Machine();
  const of = (env = {}, node = NODE, parent = m.parent) => runnerPrograms({ ...m.sys(), env: { ...m.env, ...env }, node, parent });
  assert.deepEqual(of(), { readOnly: [RUNNER, ACTIONS], writable: [], problems: [] });
  // Updated by itself, the runner keeps its programs under a name with a
  // version, behind a link in the same folder.
  for (const d of ['externals', 'bin']) m.dir(`${RUNNER}/${d}.2.330.0`, 1001, 0o755);
  m.file(`${RUNNER}/externals.2.330.0/node`, 'x', 1001, 0o755);
  m.file(`${RUNNER}/bin.2.330.0/Runner.Worker`, 'x', 1001, 0o755);
  assert.deepEqual(of({}, `${RUNNER}/externals.2.330.0/node`, `${RUNNER}/bin.2.330.0/Runner.Worker`), of());
  // The work folder in the runner's.
  const inside = { RUNNER_TEMP: `${RUNNER}/_work/_temp`, GITHUB_WORKSPACE: `${RUNNER}/_work/app/app` };
  for (const d of ['_work', '_work/_actions', '_work/_actions/a']) m.dir(`${RUNNER}/${d}`, 1001, 0o755);
  m.actionDir = `${RUNNER}/_work/_actions/a`;
  m.link(`${RUNNER}/_work/_actions/b`, `${RUNNER}/_work/_actions/a`);
  assert.deepEqual(of(inside), { readOnly: [RUNNER, `${RUNNER}/_work/_actions`], writable: [`${RUNNER}/_work`], problems: [] });
  m.actionDir = `${ACTIONS}/a`;
  // A workspace that would become read-only, or the home folder: the two
  // folders of programs alone.
  const two = { readOnly: [`${RUNNER}/externals`, `${RUNNER}/bin`, ACTIONS], writable: [], problems: [] };
  assert.deepEqual(of({ GITHUB_WORKSPACE: `${RUNNER}/ws` }), two);
  assert.deepEqual(of({ HOME: RUNNER }), two);
  // There, a link in their place could be replaced.
  m.link(`${RUNNER}/bin`);
  assert.deepEqual(of({ HOME: RUNNER }).problems, [`${RUNNER}/bin is not a folder`]);
  // Root's own programs need nothing, and one of no known place its folder.
  for (const d of ['/usr', '/usr/bin']) m.dir(d, 0, 0o755);
  m.file('/usr/bin/node', 'x', 0, 0o755);
  assert.deepEqual(of({}, '/usr/bin/node', '/usr/bin/node'), { readOnly: [ACTIONS], writable: [], problems: [] });
  m.dir('/home/runner/n', 1001, 0o755);
  m.file('/home/runner/n/node', 'x', 1001, 0o755);
  assert.deepEqual(of({}, '/home/runner/n/node', '/usr/bin/node').readOnly, ['/home/runner/n', ACTIONS]);
  assert.match(of({}, '/home/runner/node').problems[0], /holds the home folder/);
});

test("the runner's folder is known by its own process too, where its node is a link out of it", () => {
  const m = new Machine();
  m.dir('/home/runner/n', 1001, 0o755);
  m.file('/home/runner/n/node', 'x', 1001, 0o755);
  m.node = '/home/runner/n/node';
  assert.deepEqual(runnerPrograms(m.sys()).readOnly, ['/home/runner/n', RUNNER, ACTIONS]);
  // One inside a folder named already adds nothing.
  m.node = NODE;
  m.parent = NODE;
  assert.deepEqual(runnerPrograms(m.sys()).readOnly, [RUNNER, ACTIONS]);
  m.parent = null;
  assert.deepEqual(runnerPrograms(m.sys()).problems, ["the runner's own process, which started this action, could not be read"]);
  assert.deepEqual(runnerPrograms(m.sys()).readOnly, []);
});

// The runner may link an action to a cache outside its work folder.
test('what a link in the place of an action leads to is read-only too', () => {
  const cache = '/opt/actionarchivecache';
  const cached = (m, name, at, uid = 0) => {
    const to = `${cache}/${name}`;
    const parts = to.split('/');
    for (let i = 3; i <= parts.length; i += 1) if (!m.files.has(parts.slice(0, i).join('/'))) m.dir(parts.slice(0, i).join('/'), uid, 0o777);
    m.link(`${ACTIONS}/${at}`, to);
    return to;
  };
  const m = new Machine();
  for (const d of ['a', 'a/one', 'a/two', 'a/two/releases', 'b']) m.dir(`${ACTIONS}/${d}`, 1001, 0o755);
  // At the ref, a ref of more than one name, the repository and the owner.
  const targets = [cached(m, 'a_one/1/a-one-1', 'a/one/v4'), cached(m, 'a_two/2/a-two-2', 'a/two/releases/v1'), cached(m, 'b_x', 'b/x'), cached(m, 'c', 'c')];
  // And a link at the ref in one of those.
  m.dir(`${cache}/c/y`, 0, 0o777);
  m.dir('/srv', 0, 0o755);
  m.dir('/srv/y', 1001, 0o755);
  m.link(`${cache}/c/y/v1`, '/srv/y');
  assert.deepEqual(runnerPrograms(m.sys()).problems, []);
  assert.deepEqual([...runnerPrograms(m.sys()).readOnly].sort(), [RUNNER, ACTIONS, ...targets, '/srv/y'].sort());

  // One at the repository, whose folder holds another at a ref; and two folders
  // outside that link to each other, each named once.
  const deep = new Machine();
  for (const d of ['a', 'b']) deep.dir(`${ACTIONS}/${d}`, 1001, 0o755);
  for (const d of ['/srv', '/srv/repo', '/srv/ref', '/srv/one', '/srv/two']) deep.dir(d, 0, 0o755);
  deep.link(`${ACTIONS}/a/repo`, '/srv/repo');
  deep.link('/srv/repo/v1', '/srv/ref');
  deep.link(`${ACTIONS}/b/one`, '/srv/one');
  deep.link(`${ACTIONS}/b/two`, '/srv/two');
  deep.link('/srv/one/v1', '/srv/two');
  deep.link('/srv/two/v1', '/srv/one');
  assert.deepEqual(runnerPrograms(deep.sys()).problems, []);
  assert.deepEqual([...runnerPrograms(deep.sys()).readOnly].sort(), [RUNNER, ACTIONS, '/srv/repo', '/srv/ref', '/srv/one', '/srv/two'].sort());

  // What an unpacked action's own links lead to is its own, and one that
  // stays in the folder is read-only with it.
  const own = new Machine();
  for (const d of ['a', 'a/one', 'a/one/v4', 'a/one/main']) own.dir(`${ACTIONS}/${d}`, 1001, 0o755);
  own.file(`${ACTIONS}/a/one/v4.completed`, '', 1001, 0o644);
  own.link(`${ACTIONS}/a/one/v4/node`, '/home/runner');
  own.link(`${ACTIONS}/a/one/latest`, `${ACTIONS}/a/one/v4`);
  assert.deepEqual(runnerPrograms(own.sys()), { readOnly: [RUNNER, ACTIONS], writable: [], problems: [] });
});

test('a link in the place of an action whose end cannot be made read-only is a missing measure', () => {
  const problemsOf = (change) => {
    const m = new Machine();
    for (const d of ['a', 'a/one']) m.dir(`${ACTIONS}/${d}`, 1001, 0o755);
    change(m);
    const p = runnerPrograms(m.sys());
    assert.equal(programsCheck(p).state, 'missing');
    assert.deepEqual(p.readOnly, []);
    return p.problems;
  };
  assert.deepEqual(problemsOf((m) => m.link(`${ACTIONS}/a/one/v4`)), [`${ACTIONS}/a/one/v4 is a link that leads nowhere, so a session could make what the runner finds there`]);
  assert.match(problemsOf((m) => m.link(`${ACTIONS}/a/one/v4`, '/home/runner'))[0], /^\/home\/runner holds the home folder/);
  assert.match(problemsOf((m) => { m.file('/opt/x', '', 0, 0o644); m.link(`${ACTIONS}/a/one/v4`, '/opt/x'); })[0], /^\/opt\/x is not a folder/);
  assert.match(problemsOf((m) => { m.dir('/opt/a b', 0, 0o755); m.link(`${ACTIONS}/a/one/v4`, '/opt/a b'); })[0], /is not an absolute path of letters/);
  assert.deepEqual(problemsOf((m) => m.unreadable.add(`${ACTIONS}/a`)), [`${ACTIONS}/a could not be read, so where the actions in it are is not known`]);
  assert.deepEqual(problemsOf((m) => {
    const sys = m.sys.bind(m);
    m.sys = (...a) => { const s = sys(...a); return { ...s, readdir: (p) => (p === `${ACTIONS}/a` ? [...s.readdir(p), 'odd'] : s.readdir(p)) }; };
  }), [`${ACTIONS}/a/odd could not be looked at, so whether it is a link is not known`]);
  assert.match(problemsOf((m) => { for (let i = 0; i < 20001; i += 1) m.file(`${ACTIONS}/a/one/f${i}`, '', 1001, 0o644); })[0], /holds more than 20000 names/);
});

test('this action may itself be behind such a link', () => {
  const m = new Machine();
  const to = '/opt/actionarchivecache/o_guard/1/o-guard-1';
  for (const d of ['/opt/actionarchivecache', '/opt/actionarchivecache/o_guard', '/opt/actionarchivecache/o_guard/1', to, `${to}/action`]) m.dir(d, 0, 0o777);
  m.link(`${ACTIONS}/o/guard/v1`, to);
  for (const dir of [to, `${to}/action`]) {
    m.actionDir = dir;
    assert.deepEqual(runnerPrograms(m.sys()), { readOnly: [RUNNER, ACTIONS, to], writable: [], problems: [] });
  }
});

test("actions kept where the runner's work folder is not are a missing measure", () => {
  const m = new Machine();
  m.actionDir = '/home/runner/elsewhere/guard/action';
  assert.deepEqual(runnerPrograms(m.sys()).problems, ["this action's own folder is not in the work folder's _actions, so where the job's other actions are is not known"]);
  assert.equal(programsCheck(runnerPrograms(m.sys())).state, 'missing');
});

test('two runs of one name at once are two jobs, by the number and the start of their processes', () => {
  const job = { run: 'r', pid: 5, start: '9' };
  assert.equal(sameJob(job, { ...job }), true);
  for (const other of [{ run: 'x' }, { pid: 6 }, { start: '8' }]) assert.equal(sameJob(job, { ...job, ...other }), false);
});

test("the claim's lock is made for root alone, so that no other account can hold it", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-lock-'));
  const [lock, claim, flock] = ['lock', 'claim', 'flock'].map((n) => path.join(dir, n));
  // flock's part here: make the file, then run what comes after its options.
  fs.writeFileSync(flock, '#!/bin/sh\n[ "$1 $2 $3 $4" = "-w 20 -E 4" ] || exit 9\n: >> "$5"\nshift 5\nexec "$@"\n', { mode: 0o755 });
  const r = spawnSync('/bin/sh', ['-c', LOCKED, 'sh', flock, lock, '/bin/sh', SWAP, claim, '', "it's"], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(fs.statSync(lock).mode & 0o777, 0o600);
  assert.equal(fs.statSync(claim).mode & 0o777, 0o644);
  assert.equal(fs.readFileSync(claim, 'utf8'), "it's\n");
  fs.rmSync(dir, { recursive: true });
});

test('the unit closes each path to sessions with --closed, and refuses one that is not a safe word', () => {
  const text = unitText({ mode: 'enforce', run: 'r', closed: [TEMP, COMMANDS] });
  assert.ok(text.split('\n').includes(`ExecStart=/opt/guard/bin/guardd-linux --enforce --marks filesystem --default-roots --stats-every 5 --run r --closed ${TEMP} --closed ${COMMANDS}`));
  for (const bad of ['/home/runner/my temp', '/tmp', '/', 'relative/_temp', '/home/runner/%h', '/home/runner/work/../_temp']) {
    assert.throws(() => unitText({ mode: 'enforce', run: 'r', closed: [bad] }), /closed path/, bad);
  }
});

test("a run id from the runner's variables is one safe word", () => {
  assert.equal(runIdOf({ GITHUB_RUN_ID: '1234567890', GITHUB_RUN_ATTEMPT: '2', GITHUB_JOB: 'build' }).replace(/[0-9a-f]{16}$/, '*'), 'github-1234567890-2-build-*');
  assert.match(runIdOf({}), /^github-run-1-job-[0-9a-f]{16}$/);
  const odd = runIdOf({ GITHUB_RUN_ID: '1', GITHUB_RUN_ATTEMPT: '1', GITHUB_JOB: 'a %h $HOME "q";\nb' });
  assert.match(odd, /^[A-Za-z0-9._-]+$/);
  assert.match(odd, /^github-1-1-a__h__HOME__q___b-[0-9a-f]{16}$/);
});

test("the unit runs the installed guardd-linux in the job's mode, restarted however often it ends", () => {
  const text = unitText({ mode: 'enforce', run: 'github-1-1-build' });
  const lines = text.split('\n');
  assert.ok(lines.includes('ExecStart=/opt/guard/bin/guardd-linux --enforce --marks filesystem --default-roots --stats-every 5 --run github-1-1-build'));
  for (const l of ['Type=simple', 'Restart=always', 'RestartSec=0', 'StartLimitIntervalSec=0', 'StandardOutput=journal', 'LimitNOFILE=1048576', 'OOMScoreAdjust=-1000', 'CPUWeight=1000', 'Nice=-10', 'KillMode=process', 'LogRateLimitIntervalSec=0']) {
    assert.ok(lines.includes(l), l);
  }
  assert.equal(lines.some((l) => l.startsWith('WantedBy=')), false, 'never enabled');
  assert.ok(unitText({ mode: 'observe', run: 'r' }).includes('guardd-linux --observe --marks'));
  assert.throws(() => unitText({ mode: 'audit', run: 'r' }));
  assert.throws(() => unitText({ mode: 'enforce', run: 'r %h' }));
});

test("the unit keeps the packaged service's settings", () => {
  const packaged = fs.readFileSync(path.join(__dirname, '..', '..', 'packaging', 'linux', 'guardd-linux.service'), 'utf8');
  const ours = unitText({ mode: 'enforce', run: 'r' });
  for (const key of ['Type', 'Restart', 'RestartSec', 'StartLimitIntervalSec', 'LimitNOFILE', 'OOMScoreAdjust', 'CPUWeight', 'Nice', 'KillMode', 'StandardOutput', 'StandardError']) {
    const line = packaged.split('\n').find((l) => l.startsWith(`${key}=`));
    assert.ok(line, key);
    assert.ok(ours.split('\n').includes(line), line);
  }
});

// A session that keeps every processor busy must not starve the daemon, and
// what a stuck daemon starts before it ends itself must outlive it.
test('each unit of the daemon has the same share of the processors and is ended by its own process alone', () => {
  for (const file of ['guardd-linux.service', 'guard-setup.sh', path.join('selfhosted', 'install.sh')]) {
    const lines = fs.readFileSync(path.join(__dirname, '..', '..', 'packaging', 'linux', file), 'utf8').split('\n');
    const start = lines.findIndex((l) => l.startsWith('ExecStart=') && l.includes('/guardd-linux '));
    const service = lines.slice(start, lines.indexOf('StandardOutput=journal', start));
    for (const want of ['CPUWeight=1000', 'Nice=-10', 'KillMode=process', 'OOMScoreAdjust=-1000']) {
      assert.equal(service.filter((l) => l === want).length, 1, `${file}: ${want}`);
    }
    assert.equal(service.some((l) => /^(CPUScheduling|IOScheduling|AmbientCapabilities)/.test(l)), false, `${file}: no real-time scheduling, no capability more`);
  }
});

test('starting writes the unit as root, reloads systemd and starts it', () => {
  const m = new Machine();
  assert.deepEqual(startUnit(m.sys(), unitText({ mode: 'enforce', run: 'r' })), []);
  const st = m.sys().lstat('/run/systemd/system/guardd-linux-ci.service');
  assert.deepEqual([st.uid, st.mode & 0o7777], [0, 0o644]);
  assert.deepEqual(m.rootCalls().slice(-2), [
    ['/usr/bin/systemctl', 'daemon-reload'],
    ['/usr/bin/systemctl', 'start', 'guardd-linux-ci.service'],
  ]);
  assert.equal(m.unit.active, true);
  assert.deepEqual(stopUnit(m.sys()), []);
  assert.equal(m.unit.active, false);
});

test("systemd's unit folder must be root-only before a unit goes in it", () => {
  const m = new Machine();
  m.dir('/run/systemd/system', 1001, 0o755);
  assert.match(startUnit(m.sys(), unitText({ mode: 'enforce', run: 'r' }))[0], /owned by user 1001/);
  assert.equal(m.unit.active, false);
});

test('two jobs whose names differ in any letter have run ids of their own', () => {
  const env = { GITHUB_REPOSITORY: 'o/r', GITHUB_RUN_ID: '1', GITHUB_RUN_ATTEMPT: '1', GITHUB_JOB: 'build', RUNNER_NAME: `${'fleet-of-many-runners-in-one-building-'.repeat(2)}1` };
  const ids = [env, ...Object.keys(env).map((k) => ({ ...env, [k]: `${env[k]}2` })), { ...env, GITHUB_JOB: 'build$' }, { ...env, GITHUB_JOB: 'build_' }].map(runIdOf);
  assert.equal(new Set(ids).size, ids.length, ids.join('\n'));
  assert.equal(runIdOf({ ...env }), ids[0]);
});

test('the claim is changed only from what it was, by a script root runs whole', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'action-claim-'));
  const claim = path.join(dir, 'claim');
  const swap = (was, now) => spawnSync('/bin/sh', ['-c', SWAP, 'sh', claim, was, now], { encoding: 'utf8' });
  const odd = JSON.stringify({ run: "a'$(id)`%s\\n", pid: 1, start: '2' });
  assert.equal(swap('', odd).status, 0);
  assert.equal(fs.readFileSync(claim, 'utf8'), `${odd}\n`);
  assert.equal(fs.statSync(claim).mode & 0o777, 0o644);
  assert.equal(swap('', 'x').status, 3, 'somebody has it');
  assert.equal(swap('another', '').status, 3);
  assert.equal(fs.readFileSync(claim, 'utf8'), `${odd}\n`);
  assert.equal(swap(odd, 'next').status, 0);
  assert.equal(swap('next', '').status, 0);
  assert.deepEqual(fs.readdirSync(dir), []);
  fs.rmdirSync(dir);
});

test("systemctl show's lines, and the unit's status", () => {
  assert.deepEqual(parseShow('ActiveState=active\nMainPID=4242\nNRestarts=0\nEnvironment=A=B\n\nnoise\n'), {
    ActiveState: 'active',
    MainPID: '4242',
    NRestarts: '0',
    Environment: 'A=B',
  });
  const m = new Machine();
  assert.deepEqual(unitStatus(m.sys()).props, { LoadState: 'not-found', ActiveState: 'inactive', SubState: 'dead', MainPID: '0', NRestarts: '0' });
  m.sudo = false;
  assert.deepEqual(unitStatus(m.sys()), { ok: false, error: 'exit 1: sudo: a password is required', props: {} });
});

test("the journal is read as root, as JSON, for the unit alone", () => {
  const m = new Machine();
  m.log(4242, 'guardd-linux: started in 2 ms');
  const j = readJournal(m.sys(), 1_800_000_000_999);
  assert.equal(j.ok, true);
  assert.equal(JSON.parse(j.text.trim()).MESSAGE, 'guardd-linux: started in 2 ms');
  assert.deepEqual(m.rootCalls().at(-1), ['/usr/bin/journalctl', '--unit=guardd-linux-ci.service', '--since=@1800000000', '--output=json', '--output-fields=MESSAGE,_PID,_LINE_BREAK', '--all', '--no-pager', '--quiet']);
});

test('a record too large to read is said as that', () => {
  const m = new Machine();
  m.program = () => ({ status: null, signal: 'SIGKILL', stdout: '', stderr: '', error: 'spawnSync /usr/bin/timeout ENOBUFS' });
  assert.equal(readJournal(m.sys(), 0).error, 'it gave more than 256 MiB, which is more than is read');
});
