'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { parseSums, verifyBinaries, shellScript, settingsJson, checkExisting, install, verifyInstalled, sha256 } = require('../lib/install');
const { readFile, lstat } = require('../lib/system');
const { Machine, RUNNER_UID, ACTION } = require('./machine');

const INPUTS = { mode: 'enforce', onBlock: 'fail', secretVariables: ['DEPLOY_TOKEN', 'SERVICE_CONN'], credentialFiles: [], lockRunner: false };

test("SHA256SUMS is read in sha256sum's form, and paths outside bin/ are refused", () => {
  const d = 'ab'.repeat(32);
  const { sums, errors } = parseSums(`${d}  x86_64/guardd-linux\n${d} *aarch64/guard-session\n\n`);
  assert.deepEqual(errors, []);
  assert.deepEqual([...sums.keys()], ['x86_64/guardd-linux', 'aarch64/guard-session']);
  for (const [text, why] of [
    [`${d} x86_64/guardd-linux`, /is not "DIGEST  PATH"/],
    [`${d.toUpperCase()}  x86_64/guardd-linux`, /is not "DIGEST  PATH"/],
    [`${d}  ../guardd-linux`, /outside bin/],
    [`${d}  /usr/bin/guardd-linux`, /outside bin/],
    [`${d}  x86_64//guardd-linux`, /outside bin/],
    [`${d}  a\n${d}  a`, /names a twice/],
  ]) {
    assert.match(parseSums(text).errors[0], why, text);
  }
});

test("the programs for this processor, each read once and matched", () => {
  const m = new Machine();
  const r = verifyBinaries(m.sys(), 'x86_64');
  assert.deepEqual(r.errors, []);
  assert.deepEqual(r.files.map((f) => f.name), ['guardd-linux', 'guard-session']);
  assert.equal(r.files[0].bytes.toString(), 'stand-in guardd-linux for x86_64\n');
  assert.equal(r.files[0].sha256, sha256(r.files[0].bytes));
});

test('a missing SHA256SUMS, a missing program or a missing line refuses them all', () => {
  const none = new Machine({ programs: false });
  const r = verifyBinaries(none.sys(), 'x86_64');
  assert.deepEqual(r.files, []);
  assert.match(r.errors[0], /SHA256SUMS is missing: this copy of the action carries no Guard programs/);

  const m = new Machine();
  m.files.delete(`${ACTION}/bin/x86_64/guard-session`);
  const missing = verifyBinaries(m.sys(), 'x86_64');
  assert.deepEqual(missing.files, [], 'no program is handed on when one is missing');
  assert.match(missing.errors[0], /guard-session is missing/);

  const m2 = new Machine();
  m2.file(`${ACTION}/bin/SHA256SUMS`, m2.text(`${ACTION}/bin/SHA256SUMS`).split('\n').filter((l) => !l.endsWith('aarch64/guardd-linux')).join('\n'), RUNNER_UID, 0o644);
  assert.match(verifyBinaries(m2.sys(), 'aarch64').errors[0], /no line for aarch64\/guardd-linux/);
});

test('a tampered program, or one that is a link, is refused', () => {
  const m = new Machine();
  m.file(`${ACTION}/bin/x86_64/guardd-linux`, 'stand-in guardd-linux for x86_64, changed\n', RUNNER_UID, 0o755);
  const r = verifyBinaries(m.sys(), 'x86_64');
  assert.deepEqual(r.files, []);
  assert.match(r.errors[0], /guardd-linux does not match SHA256SUMS: its SHA-256 is [0-9a-f]{64}, not [0-9a-f]{64}/);

  const l = new Machine();
  l.link(`${ACTION}/bin/x86_64/guard-session`);
  assert.match(verifyBinaries(l.sys(), 'x86_64').errors[0], /guard-session is not a plain file/);
});

test('the same checks on real files', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-action-'));
  try {
    fs.mkdirSync(path.join(dir, 'bin', 'x86_64'), { recursive: true });
    const lines = [];
    for (const name of ['guardd-linux', 'guard-session']) {
      const bytes = Buffer.from(`made-up ${name}\n`);
      fs.writeFileSync(path.join(dir, 'bin', 'x86_64', name), bytes);
      lines.push(`${sha256(bytes)}  x86_64/${name}`);
    }
    fs.writeFileSync(path.join(dir, 'bin', 'SHA256SUMS'), `${lines.join('\n')}\n`);
    const sys = { actionDir: dir, readFile, lstat };
    assert.deepEqual(verifyBinaries(sys, 'x86_64').errors, []);

    fs.appendFileSync(path.join(dir, 'bin', 'x86_64', 'guard-session'), 'x');
    assert.match(verifyBinaries(sys, 'x86_64').errors[0], /guard-session does not match/);

    fs.rmSync(path.join(dir, 'bin', 'x86_64', 'guard-session'));
    fs.symlinkSync('/bin/sh', path.join(dir, 'bin', 'x86_64', 'guard-session'));
    assert.match(verifyBinaries(sys, 'x86_64').errors[0], /is not a plain file/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("guard-shell starts guard-session as the job's account, with the job's names, then bash as GitHub runs it", () => {
  const text = shellScript(INPUTS);
  assert.ok(text.startsWith('#!/bin/sh\n'));
  assert.ok(
    text.includes(
      `exec /opt/guard/bin/guard-session$agents --on-block 'fail' --secret 'DEPLOY_TOKEN' --secret 'SERVICE_CONN' -- bash --noprofile --norc -eo pipefail "$1"\n`,
    ),
  );
  // guard-session starts itself through sudo; guard-shell never calls sudo,
  // which guard-session would refuse.
  assert.ok(!text.split('\n').some((l) => !l.startsWith('#') && l.includes('sudo')));
  assert.ok(shellScript({ secretVariables: [] }).includes('/opt/guard/bin/guard-session$agents -- bash'));
  // on-block goes to guard-session, which fails a step with refusals in
  // enforce mode when it is fail.
  assert.ok(shellScript({ ...INPUTS, onBlock: 'tell' }).includes("guard-session$agents --on-block 'tell' --secret"));
  assert.throws(() => shellScript({ ...INPUTS, onBlock: "fail'; id; '" }), /not an on-block/);
  assert.throws(() => shellScript({ secretVariables: ["X'; id; '"] }), /not a variable's name/);
  // guard-session refuses a step's start of a
  // coding agent unless the workflow's allow-agents input is true.
  assert.equal(/exec .*--allow-agents/.test(text), false);
  assert.ok(shellScript({ ...INPUTS, allowAgents: true }).includes("guard-session$agents --on-block 'fail' --allow-agents --secret"));
  assert.throws(() => shellScript({ ...INPUTS, allowAgents: 'yes' }), /not true or false/);
  // Nothing hidden, so nothing to keep: the step's script is not named.
  assert.equal(text.includes('--readable'), false);
  // The folders closed to sessions, which guard-session hides from the step,
  // and the step's script, which it keeps readable only when named so.
  const closing = shellScript({ ...INPUTS, closed: ['/home/runner/work/_temp', '/home/runner/work/_temp/_runner_file_commands'] });
  assert.ok(
    closing.includes(
      `exec /opt/guard/bin/guard-session$agents --on-block 'fail' --secret 'DEPLOY_TOKEN' --secret 'SERVICE_CONN' --closed '/home/runner/work/_temp' --closed '/home/runner/work/_temp/_runner_file_commands' --readable "$1" -- bash --noprofile --norc -eo pipefail "$1"\n`,
    ),
  );
  for (const bad of ['/tmp', "/home/runner/x'; id; '", '/home/runner/my temp', 'relative/_temp']) {
    assert.throws(() => shellScript({ ...INPUTS, closed: [bad] }), /not a closed path/, bad);
  }
  assert.equal(spawnSync('/bin/sh', ['-n'], { input: closing }).status, 0);
  // The artifacts list, kept readable in the folders guard-session hides.
  const list = '/home/runner/work/_temp/_runner_file_commands/artifacts_list.json';
  const keeping = shellScript({ ...INPUTS, closed: ['/home/runner/work/_temp'], readable: [list] });
  assert.ok(
    keeping.includes(
      `exec /opt/guard/bin/guard-session$agents --on-block 'fail' --secret 'DEPLOY_TOKEN' --secret 'SERVICE_CONN' --closed '/home/runner/work/_temp' --readable '${list}' --readable "$1" -- bash --noprofile --norc -eo pipefail "$1"\n`,
    ),
  );
  assert.ok(shellScript({ ...INPUTS, readOnly: ['/home/runner/actions-runner'] }).includes(" --read-only '/home/runner/actions-runner' -- bash"));
  assert.throws(() => shellScript({ ...INPUTS, readOnly: ["/home/runner/x'; id; '"] }), /not a read-only path/);
  assert.ok(shellScript({ ...INPUTS, readOnly: ['/home/runner/r'], writable: ['/home/runner/r/_work'] }).includes(" --read-only '/home/runner/r' --writable '/home/runner/r/_work' -- bash"));
  assert.throws(() => shellScript({ ...INPUTS, writable: ["/home/runner/x'; id; '"] }), /not a writable path/);
  // The artifacts list alone, with nothing hidden, never names the script.
  assert.equal(shellScript({ ...INPUTS, readable: [list] }).includes('--readable "$1"'), false);
  // In observe mode nothing is hidden, but the step's script is still kept,
  // for guardd-linux, which opens the step's session.
  const observing = shellScript({ ...INPUTS, readable: [list], keepScript: true });
  assert.ok(observing.includes(` --readable '${list}' --readable "$1" -- bash`));
  assert.equal(observing.includes('--closed'), false);
  for (const bad of ["/home/runner/x'; id; '.json", '/home/runner/my list.json', 'relative/list.json']) {
    assert.throws(() => shellScript({ ...INPUTS, readable: [bad] }), /not a readable path/, bad);
  }
  assert.equal(spawnSync('/bin/sh', ['-n'], { input: keeping }).status, 0);
  const syntax = spawnSync('/bin/sh', ['-n'], { input: text });
  assert.equal(syntax.status, 0, String(syntax.stderr));
});

test('guard-shell hands the step script on as one word, its environment untouched', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-shell-'));
  try {
    // A stand-in for guard-session that prints each argument on a line of
    // its own, then its PATH and HOME, which guard-session carries through
    // its own sudo.
    const standIn = path.join(dir, 'guard-session');
    fs.writeFileSync(
      standIn,
      '#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done\nprintf "PATH=%s\\nHOME=%s\\n" "$PATH" "$HOME"\n',
      { mode: 0o755 },
    );
    const shell = path.join(dir, 'guard-shell');
    fs.writeFileSync(shell, shellScript(INPUTS).replace('/opt/guard/bin/guard-session', standIn), { mode: 0o755 });

    const script = path.join(dir, 'a step $HOME; with spaces.sh');
    const r = spawnSync(shell, [script], { env: { PATH: '/made/up/bin:/usr/bin:/bin', HOME: '/home/made-up' } });
    assert.equal(r.status, 0, String(r.stderr));
    assert.deepEqual(String(r.stdout).split('\n').slice(0, -1), [
      '--on-block',
      'fail',
      '--secret',
      'DEPLOY_TOKEN',
      '--secret',
      'SERVICE_CONN',
      '--',
      'bash',
      '--noprofile',
      '--norc',
      '-eo',
      'pipefail',
      script,
      'PATH=/made/up/bin:/usr/bin:/bin',
      'HOME=/home/made-up',
    ]);

    // With a folder hidden, the same word also goes as --readable, before
    // the command, so guard-session keeps the script and nothing else.
    const hiding = path.join(dir, 'guard-shell-hiding');
    const temp = '/home/runner/work/_temp';
    fs.writeFileSync(hiding, shellScript({ ...INPUTS, closed: [temp] }).replace('/opt/guard/bin/guard-session', standIn), { mode: 0o755 });
    const h = spawnSync(hiding, [script], { env: { PATH: '/made/up/bin:/usr/bin:/bin', HOME: '/home/made-up' } });
    assert.equal(h.status, 0, String(h.stderr));
    assert.deepEqual(String(h.stdout).split('\n').slice(0, -1), [
      '--on-block',
      'fail',
      '--secret',
      'DEPLOY_TOKEN',
      '--secret',
      'SERVICE_CONN',
      '--closed',
      temp,
      '--readable',
      script,
      '--',
      'bash',
      '--noprofile',
      '--norc',
      '-eo',
      'pipefail',
      script,
      'PATH=/made/up/bin:/usr/bin:/bin',
      'HOME=/home/made-up',
    ]);

    // The form guard-session itself tells a workflow to use for a step that
    // may start an agent: shell: /opt/guard/bin/guard-shell --allow-agents {0}
    const agents = spawnSync(shell, ['--allow-agents', script], { env: { PATH: '/usr/bin:/bin' } });
    assert.equal(agents.status, 0, String(agents.stderr));
    const words = String(agents.stdout).split('\n');
    assert.ok(words.indexOf('--allow-agents') >= 0 && words.indexOf('--allow-agents') < words.indexOf('--'));
    assert.equal(words[words.indexOf('pipefail') + 1], script);
    assert.equal(words.filter((w) => w === script).length, 1);
    for (const wrong of [['--allow-agents'], [script, '--allow-agents'], [script, script]]) {
      assert.equal(spawnSync(shell, wrong, { env: { PATH: '/usr/bin:/bin' } }).status, 125, wrong.join(' '));
    }

    const none = spawnSync(shell, [], { env: { PATH: '/usr/bin:/bin' } });
    assert.equal(none.status, 125);
    assert.match(String(none.stderr), /give the step's script/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("the job's settings hold names, never values", () => {
  const env = { DEPLOY_TOKEN: 'made-up-value-1', SERVICE_CONN: 'made-up-value-2' };
  const text = settingsJson({ ...INPUTS, credentialFiles: ['/home/runner/work/app/gha-creds.json'] }, 'github-1-1-build');
  assert.deepEqual(JSON.parse(text), {
    version: 1,
    run: 'github-1-1-build',
    mode: 'enforce',
    on_block: 'fail',
    secret_variables: 2,
    credential_files: 1,
    lock_runner: false,
  });
  for (const v of Object.values(env)) assert.equal(text.includes(v), false);
});

test('what is there already must be root-only: a fresh runner has nothing', () => {
  assert.deepEqual(checkExisting(new Machine().sys()), []);
  for (const [change, why] of [
    [(m) => m.dir('/opt/guard', RUNNER_UID, 0o755), /\/opt\/guard is owned by user 1001, not root/],
    [(m) => (m.dir('/opt/guard', 0, 0o755), m.dir('/opt/guard/bin', 0, 0o777)), /\/opt\/guard\/bin is writable by others than root \(mode 777\)/],
    [(m) => m.link('/opt/guard'), /\/opt\/guard is a symbolic link/],
    [(m) => m.dir('/opt', 0, 0o775), /\/opt is writable by others than root/],
    [(m) => m.file('/opt/guard', 'x', 0, 0o644), /\/opt\/guard is not a folder/],
  ]) {
    const m = new Machine();
    change(m);
    assert.match(checkExisting(m.sys()).join('\n'), why);
  }
});

test('the install writes root-only files holding exactly the bytes checked', () => {
  const m = new Machine();
  const files = verifyBinaries(m.sys(), 'x86_64').files;
  const payload = { files, shell: shellScript(INPUTS), settings: settingsJson(INPUTS, 'github-1-1-build') };
  assert.deepEqual(install(m.sys(), payload), []);
  assert.deepEqual(verifyInstalled(m.sys(), payload), []);
  for (const [p, mode] of [
    ['/opt/guard/bin/guardd-linux', 0o755],
    ['/opt/guard/bin/guard-session', 0o755],
    ['/opt/guard/bin/guard-shell', 0o755],
    ['/opt/guard/etc/job.json', 0o644],
  ]) {
    const st = m.sys().lstat(p);
    assert.deepEqual([st.uid, st.mode & 0o7777, st.file], [0, mode, true], p);
  }
  assert.equal(m.text('/opt/guard/bin/guardd-linux'), 'stand-in guardd-linux for x86_64\n');
  assert.equal(m.files.has('/opt/guard/bin/guardd-linux.new'), false);
  // Written to a new name, then renamed over the old.
  assert.deepEqual(m.rootCalls().slice(1, 4), [
    ['/usr/bin/tee', '--', '/opt/guard/bin/guardd-linux.new'],
    ['/usr/bin/chmod', '0755', '--', '/opt/guard/bin/guardd-linux.new'],
    ['/usr/bin/mv', '-f', '-T', '--', '/opt/guard/bin/guardd-linux.new', '/opt/guard/bin/guardd-linux'],
  ]);
});

test('an install that does not hold what was meant is caught on reading back', () => {
  const m = new Machine();
  m.teeFilter = (p, input) => (p.endsWith('guard-session.new') ? Buffer.from('something else') : input);
  const payload = { files: verifyBinaries(m.sys(), 'x86_64').files, shell: shellScript(INPUTS), settings: settingsJson(INPUTS, 'r') };
  assert.deepEqual(install(m.sys(), payload), []);
  assert.deepEqual(verifyInstalled(m.sys(), payload), ['/opt/guard/bin/guard-session does not hold what was written']);

  const n = new Machine();
  const p2 = { files: verifyBinaries(n.sys(), 'x86_64').files, shell: shellScript(INPUTS), settings: settingsJson(INPUTS, 'r') };
  install(n.sys(), p2);
  n.files.get('/opt/guard/bin/guard-shell').uid = RUNNER_UID;
  assert.deepEqual(verifyInstalled(n.sys(), p2), ['/opt/guard/bin/guard-shell is owned by user 1001, not root']);
});

test('a failed write as root is told with its reason', () => {
  const m = new Machine();
  m.sudo = false;
  const payload = { files: verifyBinaries(m.sys(), 'x86_64').files, shell: shellScript(INPUTS), settings: settingsJson(INPUTS, 'r') };
  assert.deepEqual(install(m.sys(), payload), ['could not make /opt/guard: exit 1: sudo: a password is required']);
});
