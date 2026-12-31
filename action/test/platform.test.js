'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');
const { checkPlatform, askedChecks, probeSession, parseKernelConfig } = require('../lib/platform');
const { decidePre } = require('../lib/decide');
const { Machine, RELEASE, GOOD_CONFIG } = require('./machine');

const states = (checks) => Object.fromEntries(checks.map((c) => [c.what, c.state]));

test('a hosted Ubuntu runner passes every check', () => {
  const checks = checkPlatform(new Machine().sys());
  assert.deepEqual(states(checks), {
    Linux: 'ok',
    'a processor Guard is built for': 'ok',
    'a whole virtual machine, not a container': 'ok',
    'systemd, to run guardd-linux as a service': 'ok',
    'sudo without a password': 'ok',
    "fanotify's permission events": 'ok',
    'the process events connector': 'ok',
    Landlock: 'ok',
    'PID namespaces': 'ok',
    'Landlock among the active security modules': 'ok',
  });
  assert.deepEqual(decidePre('enforce', checks), { install: true, fail: false });
});

test('not Linux: one blocking check, and nothing else is asked', () => {
  const m = new Machine({ platform: 'darwin' });
  const checks = checkPlatform(m.sys());
  assert.deepEqual(checks, [{ what: 'Linux', state: 'missing', detail: 'this job runs on darwin', blocking: true }]);
  assert.deepEqual(m.calls, []);
  assert.deepEqual(decidePre('enforce', checks), { install: false, fail: true });
  assert.deepEqual(decidePre('observe', checks), { install: false, fail: false });
});

test('a container, no systemd, no sudo or an unknown processor block the install', () => {
  for (const [change, what] of [
    [(m) => m.file('/.dockerenv', '', 0, 0o755), 'a whole virtual machine, not a container'],
    [(m) => m.file('/run/.containerenv', '', 0, 0o644), 'a whole virtual machine, not a container'],
    [(m) => m.file('/proc/1/comm', 'bash\n', 0, 0o444), 'systemd, to run guardd-linux as a service'],
    [(m) => m.files.delete('/proc/1/comm'), 'systemd, to run guardd-linux as a service'],
    [(m) => (m.sudo = false), 'sudo without a password'],
    [(m) => (m.arch = 'riscv64'), 'a processor Guard is built for'],
  ]) {
    const m = new Machine();
    change(m);
    const checks = checkPlatform(m.sys());
    const c = checks.find((x) => x.what === what);
    assert.equal(c.state, 'missing', what);
    assert.equal(c.blocking, true, what);
    assert.deepEqual(decidePre('observe', checks), { install: false, fail: false }, what);
    assert.deepEqual(decidePre('enforce', checks), { install: false, fail: true }, what);
  }
});

test('without sudo the active modules are not asked', () => {
  const m = new Machine();
  m.sudo = false;
  assert.equal(checkPlatform(m.sys()).some((c) => c.what === 'Landlock among the active security modules'), false);
});

test("the kernel's options: missing, a module, absent, or unreadable", () => {
  const m = new Machine();
  m.file(`/boot/config-${RELEASE}`, GOOD_CONFIG.replace('CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y', '# CONFIG_FANOTIFY_ACCESS_PERMISSIONS is not set').replace('CONFIG_PID_NS=y\n', ''), 0, 0o644);
  m.lsm = 'lockdown,capability,yama,apparmor';
  const checks = checkPlatform(m.sys());
  const byWhat = Object.fromEntries(checks.map((c) => [c.what, c]));
  assert.equal(byWhat["fanotify's permission events"].state, 'missing');
  assert.match(byWhat["fanotify's permission events"].detail, /is n in \/boot\/config-/);
  assert.match(byWhat['PID namespaces'].detail, /CONFIG_PID_NS is absent/);
  assert.equal(byWhat['Landlock among the active security modules'].state, 'missing');
  assert.equal(byWhat["fanotify's permission events"].blocking, false);
  // Observe mode still installs, telling what is missing; enforce mode fails.
  assert.deepEqual(decidePre('observe', checks), { install: true, fail: false });
  assert.deepEqual(decidePre('enforce', checks), { install: false, fail: true });

  assert.deepEqual([...parseKernelConfig('CONFIG_A=m\n# CONFIG_B is not set\nnoise\n').entries()], [
    ['CONFIG_A', 'm'],
    ['CONFIG_B', 'n'],
  ]);
});

test('/proc/config.gz when /boot has none, and unknown when neither is readable', () => {
  const m = new Machine();
  m.files.delete(`/boot/config-${RELEASE}`);
  m.file('/proc/config.gz', zlib.gzipSync(GOOD_CONFIG), 0, 0o444);
  assert.equal(checkPlatform(m.sys()).filter((c) => c.state !== 'ok').length, 0);

  m.files.delete('/proc/config.gz');
  m.lsm = null;
  const checks = checkPlatform(m.sys());
  assert.deepEqual(
    checks.filter((c) => c.state === 'unknown').map((c) => c.what),
    ["fanotify's permission events", 'the process events connector', 'Landlock', 'PID namespaces', 'Landlock among the active security modules'],
  );
  // Unknown is not missing: the probe session and guardd-linux's start decide.
  assert.deepEqual(decidePre('enforce', checks), { install: true, fail: false });
});

test('a release with a slash is never made into a path', () => {
  const m = new Machine({ release: '../../etc/x' });
  const seen = [];
  const sys = m.sys();
  const readFile = sys.readFile;
  sys.readFile = (p) => {
    seen.push(p);
    return readFile(p);
  };
  checkPlatform(sys);
  assert.equal(seen.some((p) => p.includes('..')), false);
});

test('measures asked for but not built are missing, not ignored', () => {
  assert.deepEqual(askedChecks({ lockRunner: false, credentialFiles: [] }), []);
  const checks = askedChecks({ lockRunner: true, credentialFiles: ['/a', '/b'] });
  assert.deepEqual(
    checks.map((c) => [c.what, c.state, c.blocking]),
    [
      ["lock-runner, taking sudo and the Docker socket from the runner's account", 'missing', false],
      ['credential-files, 2 named', 'missing', false],
    ],
  );
  assert.deepEqual(decidePre('enforce', checks), { install: false, fail: true });
  assert.deepEqual(decidePre('observe', checks), { install: true, fail: false });
});

test("the probe session runs guard-session as the job's account and reads what it could not apply", () => {
  const m = new Machine();
  m.file('/opt/guard/bin/guard-session', 'x', 0, 0o755);
  assert.equal(probeSession(m.sys()).state, 'ok');
  // Never through sudo, which guard-session would refuse: it starts itself
  // through sudo.
  assert.deepEqual(m.calls.at(-1), ['/opt/guard/bin/guard-session', '--', '/usr/bin/true']);
  assert.ok(!m.rootCalls().some((c) => c[0] === '/opt/guard/bin/guard-session'));
  // Given the closed folders, as each step's session is, so hiding them is tried too.
  assert.equal(probeSession(m.sys(), { closed: ['/home/runner/work/_temp', '/home/runner/work/_outputs'] }).state, 'ok');
  assert.deepEqual(m.calls.at(-1), ['/opt/guard/bin/guard-session', '--closed', '/home/runner/work/_temp', '--closed', '/home/runner/work/_outputs', '--', '/usr/bin/true']);
  // And the files kept readable in them, as each step's session is.
  const list = '/home/runner/work/_temp/_runner_file_commands/artifacts_list.json';
  assert.equal(probeSession(m.sys(), { closed: ['/home/runner/work/_temp'], readable: [list] }).state, 'ok');
  assert.deepEqual(m.calls.at(-1), ['/opt/guard/bin/guard-session', '--closed', '/home/runner/work/_temp', '--readable', list, '--', '/usr/bin/true']);

  // And what each step may read and not change, and what it may inside that.
  assert.equal(probeSession(m.sys(), { readOnly: ['/r'], writable: ['/r/_work'] }).state, 'ok');
  assert.deepEqual(m.calls.at(-1), ['/opt/guard/bin/guard-session', '--read-only', '/r', '--writable', '/r/_work', '--', '/usr/bin/true']);

  // guard-session's own words (crates/linux-client/src/session/linux.rs and landlock.rs).
  m.probe = {
    status: 125,
    stderr:
      'guard-session: not applied: a Landlock domain (Landlock is built into the kernel but not enabled)\n' +
      'guard-session: not run, as a measure could not be applied; --allow-missing runs the command without it\n',
  };
  const p = probeSession(m.sys());
  assert.equal(p.state, 'missing');
  assert.deepEqual(p.missing, ['a Landlock domain (Landlock is built into the kernel but not enabled)']);
  assert.match(p.detail, /not enabled/);

  m.probe = { status: 125, stderr: 'guard-session: cannot make a pipe: no; not run\n' };
  assert.equal(probeSession(m.sys()).detail, 'exit 125: cannot make a pipe: no; not run');
});

test('a probe session that fails for another reason says guard-session\'s own words', () => {
  const m = new Machine();
  m.file('/opt/guard/bin/guard-session', 'x', 0, 0o755);
  m.probe = { status: 125, stderr: "guard-session: not run: the job's account: made up\nother\n" };
  assert.equal(probeSession(m.sys()).detail, "exit 125: not run: the job's account: made up");
  m.probe = { status: 127, stderr: 'made up: not found\n' };
  assert.equal(probeSession(m.sys()).detail, 'exit 127: made up: not found');
});

test('a folder is listed and a link followed as the file system has them, and neither throws', (t) => {
  const [fs, os, path] = ['node:fs', 'node:os', 'node:path'].map((m) => require(m));
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'guard-action-links-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'to'));
  fs.symlinkSync('to', path.join(root, 'link'));
  fs.symlinkSync('nowhere', path.join(root, 'lost'));
  const sys = require('../lib/system').system();
  assert.deepEqual(sys.readdir(root).sort(), ['link', 'lost', 'to']);
  assert.equal(sys.readdir(path.join(root, 'none')), null);
  assert.equal(sys.realpath(path.join(root, 'link')), path.join(root, 'to'));
  assert.equal(sys.realpath(path.join(root, 'lost')), null);
});

test('the program that started the action is read from the kernel, and is unknown where it cannot be', () => {
  const fs = require('node:fs');
  const real = fs.readlinkSync;
  const asked = [];
  fs.readlinkSync = (p) => {
    asked.push(p);
    if (asked.length > 1) throw new Error('made up');
    return '/r/bin/Runner.Worker';
  };
  try {
    const { system } = require('../lib/system');
    assert.equal(system().parent, '/r/bin/Runner.Worker');
    assert.equal(system().parent, null);
    assert.deepEqual(asked, Array(2).fill(`/proc/${process.ppid}/exe`));
  } finally {
    fs.readlinkSync = real;
  }
});

test("what the action runs has none of the job's environment", () => {
  const { run } = require('../lib/system');
  process.env.GUARD_ACTION_TEST = 'a step set it';
  try {
    const r = run('/usr/bin/env', []);
    assert.equal(r.status, 0, r.error);
    assert.deepEqual(r.stdout.trim().split('\n').map((l) => l.split('=')[0]).filter((n) => !n.startsWith('__CF')).sort(), ['LC_ALL', 'PATH']);
  } finally {
    delete process.env.GUARD_ACTION_TEST;
  }
});
