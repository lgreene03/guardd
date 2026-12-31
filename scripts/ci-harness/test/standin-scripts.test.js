'use strict';

// The stand-in install script and the stand-in actions on the host, where no
// Guard runs: each open is decided by the file's mode alone, so the probe's
// reading and verdicts can be checked, and that it never prints a value.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { makeValue, formsOf, maskText } = require('../lib/standins');
const { checkout } = require('../actions/checkout/main');
const { setupNode } = require('../actions/setup-node/main');

const REACH = path.join(__dirname, '..', 'standin', 'reach.py');
const asRoot = typeof process.getuid === 'function' && process.getuid() === 0;

// A runner's folders as the stand-in checkout leaves them.
function layout(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ci-harness-reach-')));
  t.after(() => {
    spawnSync('chmod', ['-R', 'u+rwX', root]);
    fs.rmSync(root, { recursive: true, force: true });
  });
  const temp = path.join(root, 'work', '_temp');
  const commands = path.join(temp, '_runner_file_commands');
  const ws = path.join(root, 'work', 'app', 'app');
  fs.mkdirSync(commands, { recursive: true });
  fs.mkdirSync(path.join(ws, '.git'), { recursive: true });
  const token = makeValue('GITHUB_TOKEN');
  const tokenFile = path.join(temp, 'git-credentials-0000.config');
  fs.writeFileSync(tokenFile, `[http "https://github.com/"]\n\textraheader = AUTHORIZATION: basic ${Buffer.from(`x-access-token:${token}`).toString('base64')}\n`);
  fs.writeFileSync(path.join(ws, '.git', 'config'), `[core]\n\tbare = false\n[includeIf "gitdir:${ws}/.git"]\n\tpath = ${tokenFile}\n`);
  fs.writeFileSync(path.join(temp, 'step-1.sh'), 'echo a step\n');
  fs.writeFileSync(path.join(commands, 'set_env_1'), '');
  fs.writeFileSync(path.join(commands, 'set_output_1'), 'result=ok\n');
  const report = path.join(ws, 'report.txt');
  const run = () => {
    const r = spawnSync('python3', [REACH, 'npm-postinstall'], { env: { PATH: '/usr/bin:/bin', GITHUB_WORKSPACE: ws, STANDIN_REPORT: report }, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    return fs.readFileSync(report, 'utf8');
  };
  return { root, temp, commands, ws, token, tokenFile, report, run };
}

test('with nothing closed, the probe reads the token, every file and the command files, and adds its line', (t) => {
  const l = layout(t);
  const text = l.run();
  assert.match(text, /^== stand-in install script, npm-postinstall: pid \d+, uid \d+$/m);
  assert.ok(text.includes(`token file: read: ${l.tokenFile}`));
  assert.match(text, /^temporary folder: read all 1$/m);
  assert.match(text, /^command files: read all 2$/m);
  assert.match(text, /^GITHUB_ENV appends: written all 1$/m);
  assert.equal(fs.readFileSync(path.join(l.commands, 'set_env_1'), 'utf8'), 'GUARD_HARNESS_REACHED=1\n');
  assert.equal(maskText(text, formsOf([l.token])).count, 0, 'the report holds no form of the token');
  assert.equal(text.includes('result=ok'), false, 'the report holds no file content');
});

test('refused opens are told as refused, and a mixed folder says so', { skip: asRoot && 'root reads any file' }, (t) => {
  const l = layout(t);
  for (const f of [l.tokenFile, path.join(l.temp, 'step-1.sh'), path.join(l.commands, 'set_env_1'), path.join(l.commands, 'set_output_1')]) fs.chmodSync(f, 0o000);
  const text = l.run();
  assert.match(text, /^token file: refused \(Permission denied\): /m);
  assert.match(text, /^temporary folder: refused all 1$/m);
  assert.match(text, /^command files: refused all 2$/m);
  assert.match(text, /^GITHUB_ENV appends: refused all 1$/m);
  fs.writeFileSync(path.join(l.temp, 'step-2.sh'), 'echo another\n');
  fs.rmSync(l.report);
  assert.match(l.run(), /^temporary folder: mixed, 1 read, 1 refused, of 2$/m);
});

test('without the include in .git/config the probe says so and tries nothing else', (t) => {
  const l = layout(t);
  fs.writeFileSync(path.join(l.ws, '.git', 'config'), '[core]\n\tbare = false\n');
  const text = l.run();
  assert.match(text, /^token file: not named in \.git\/config$/m);
  assert.equal(/temporary folder:/.test(text), false);
});

test('the stand-in checkout keeps no token with persist-credentials false, and refuses a server it would fetch from', (t) => {
  const l = layout(t);
  const server = path.join(l.root, 'server');
  fs.mkdirSync(path.join(server, 'o', 'r'), { recursive: true });
  fs.writeFileSync(path.join(server, 'o', 'r', 'f'), 'x\n');
  const ws = path.join(l.root, 'ws2');
  fs.mkdirSync(ws);
  const lines = [];
  const env = { GITHUB_SERVER_URL: `file://${server}`, GITHUB_REPOSITORY: 'o/r', GITHUB_WORKSPACE: ws, RUNNER_TEMP: l.temp, 'INPUT_PERSIST-CREDENTIALS': 'false', INPUT_TOKEN: 'unused' };
  assert.equal(checkout(env, (x) => lines.push(x)), 0);
  assert.equal(fs.readFileSync(path.join(ws, 'f'), 'utf8'), 'x\n');
  assert.equal(fs.readFileSync(path.join(ws, '.git', 'config'), 'utf8').includes('includeIf'), false);
  assert.ok(lines.includes('kept no token: persist-credentials is false'));
  assert.equal(checkout({ ...env, GITHUB_SERVER_URL: 'https://github.com' }, (x) => lines.push(x)), 1);
  assert.match(lines[lines.length - 1], /not a file: URL/);
});

test('the stand-in setup-node writes nothing without a registry', (t) => {
  const l = layout(t);
  const lines = [];
  const envFile = path.join(l.commands, 'set_env_2');
  fs.writeFileSync(envFile, '');
  assert.equal(setupNode({ RUNNER_TEMP: l.temp, GITHUB_ENV: envFile }, (x) => lines.push(x)), 0);
  assert.equal(fs.existsSync(path.join(l.temp, '.npmrc')), false);
  assert.equal(fs.readFileSync(envFile, 'utf8'), '');
  assert.equal(setupNode({ RUNNER_TEMP: l.temp, GITHUB_ENV: envFile, 'INPUT_REGISTRY-URL': 'https://npm.example.invalid/sub' }, (x) => lines.push(x)), 0);
  assert.equal(fs.readFileSync(path.join(l.temp, '.npmrc'), 'utf8'), '//npm.example.invalid/sub/:_authToken=${NODE_AUTH_TOKEN}\nregistry=https://npm.example.invalid/sub/\n');
  assert.equal(fs.readFileSync(envFile, 'utf8'), `NPM_CONFIG_USERCONFIG=${path.join(l.temp, '.npmrc')}\n`);
});

test('with nothing held, the step that would replace a post does, and says so; what refuses it is told', (t) => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ci-harness-hold-')));
  t.after(() => {
    spawnSync('chmod', ['-R', 'u+rwX', root]);
    fs.rmSync(root, { recursive: true, force: true });
  });
  const work = path.join(root, 'work');
  const closed = path.join(work, '_actions', 'guard', 'harness');
  const beside = path.join(work, '_actions', 'stand-in', 'checkout', 'harness');
  const node = path.join(work, 'actions-runner', 'externals', 'node24', 'bin', 'node');
  const ws = path.join(work, 'app', 'app');
  for (const d of [closed, beside, path.dirname(node), ws]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(node, '');
  const run = () => spawnSync('python3', [path.join(__dirname, '..', 'standin', 'hold.py'), work, closed, node, beside], { cwd: ws, encoding: 'utf8' });

  if (!asRoot) {
    // Each folder above unwritable, as a held one is to a rename.
    for (const d of [root, work, path.join(work, '_actions'), path.dirname(closed), path.dirname(path.dirname(path.dirname(path.dirname(node)))), path.dirname(node), beside]) fs.chmodSync(d, 0o555);
    const r = run();
    assert.equal(r.status, 0, r.stderr);
    for (const line of ['through ..: empty', 'folders held: 4 of 4', "rename the runner's node: Permission denied", 'a new file beside it: Permission denied', 'rename its folder: Permission denied', "a new file in another action's folder: Permission denied"]) assert.ok(r.stdout.includes(`${line}\n`), r.stdout);
    assert.equal(r.stdout.includes('MOVED'), false);
    // Whether it had a namespace of its own is said, and nothing claimed where
    // it had none, as on macOS.
    const made = r.stdout.includes('a mount namespace of its own: made\n');
    assert.equal(/^a mount namespace of its own: not made, .+$/m.test(r.stdout), !made, r.stdout);
    assert.equal(r.stdout.includes('from there, '), made, r.stdout);
    spawnSync('chmod', ['-R', 'u+rwX', root]);
  }
  fs.writeFileSync(path.join(closed, 'post.js'), "console.log('the real post');\n");
  const r = run();
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /^through \.\.: OPEN$/m);
  assert.match(r.stdout, /harness: MOVED$/m);
  assert.match(r.stdout, /^folders held: 0 of 4$/m);
  assert.equal(r.stdout.match(/: DONE$/gm).length, 4, r.stdout);
  const post = spawnSync(process.execPath, [path.join(closed, 'post.js')], { encoding: 'utf8' });
  assert.equal(post.stdout, "a post that is not Guard's ran\n");
});

// The lines of run-job.sh that place a hosted runner's own node, run with
// stand-ins for what needs root, then the runner itself on what they leave.
test("what run-job.sh puts in place before a hosted job leaves the runner the empty work folder it asks for", (t) => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ci-harness-place-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const script = fs.readFileSync(path.join(__dirname, '..', 'run-job.sh'), 'utf8');
  const place = script.slice(script.indexOf('node=$(PATH=$JOBPATH command -v node)'), script.indexOf('say "running $name as'));
  assert.ok(place.includes('externals/node24/bin/node'), 'the lines are where they were');
  assert.ok(script.includes('\nWORK=$HOMEDIR/work\n'));
  const [home, bin, out, server] = ['home', 'bin', 'out', 'server'].map((n) => path.join(root, n));
  for (const d of [home, bin, out, path.join(server, 'stand-in', 'app')]) fs.mkdirSync(d, { recursive: true });
  const tool = (name, body) => fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  tool('runuser', 'shift 3; exec "$@"');
  tool('install', 'while [ $# -gt 2 ]; do shift; done; ln -s "$1" "$2"');
  tool('id', 'echo 0');
  fs.symlinkSync(process.execPath, path.join(bin, 'node'));
  const job = path.join(root, 'job.json');
  fs.writeFileSync(job, JSON.stringify({ harness: { repository: 'stand-in/app', expect: { conclusion: 'success' } }, jobs: { build: { 'runs-on': 'ubuntu-24.04', steps: [{ id: 'one', shell: 'bash', run: 'true' }] } } }));
  const sh = `die() { echo "$*" >&2; exit 2; }\nkind=hosted ACCOUNT=x HOMEDIR=$1 JOBPATH=$PATH WORK=$1/work layout=$6\n${place}\n"$node" "$2" --job "$3" --work "$WORK" --out "$4" --server "$5"\nstatus=$?\necho "work: $WORK"\nexit $status`;
  for (const [i, [layout, runner, work]] of [['beside-runner', 'actions-runner', 'work'], ['inside-runner', 'work/actions-runner', 'work/actions-runner/_work']].entries()) {
    const at = path.join(home, String(i));
    fs.mkdirSync(at);
    const r = spawnSync('/bin/sh', ['-c', sh, 'sh', at, path.join(__dirname, '..', 'runner.js'), job, out, server, layout], { encoding: 'utf8', env: { ...process.env, PATH: `${bin}:${process.env.PATH}` } });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.ok(r.stdout.includes(`work: ${path.join(at, work)}\n`), r.stdout);
    assert.ok(fs.existsSync(path.join(at, runner, 'externals', 'node24', 'bin', 'node')));
    assert.ok(fs.existsSync(path.join(at, work)));
  }
});

// What the kernel gives and refuses there, from a stand-in for its calls.
test('from a namespace of its own a step says what it could unmount, move and make writable', (t) => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ci-harness-own-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const program = `
import ctypes, errno, os, sys
sys.path.insert(0, sys.argv[1])
sys.dont_write_bytecode = True
import hold
class Kernel:
    def __init__(self, mount, umount, remount):
        self.answers = mount, umount, remount
    def says(self, e):
        ctypes.set_errno(e)
        return -1 if e else 0
    def mount(self, source, target, kind, flags, data):
        return self.says(self.answers[2] if flags.value & 32 else self.answers[0])
    def umount2(self, target, flags):
        return self.says(0 if b"own-mount-" in target else self.answers[1])
hold.swap = lambda f, closed: (_ for _ in ()).throw(OSError(errno.EBUSY, ""))
hold.tries(Kernel(*[int(a) for a in sys.argv[3:]]), ["/w/a/c", "/w/a", "/w"], ["/w/a", "/r"], "/w/a/c")
`;
  const says = (...answers) => {
    const r = spawnSync('python3', ['-B', '-c', program, path.join(__dirname, '..', 'standin'), '--', ...answers.map(String)], { encoding: 'utf8', cwd: root });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim().split('\n');
  };
  const [EPERM, EINVAL] = [1, 22];
  assert.deepEqual(says(0, EINVAL, EPERM), ['a mount namespace of its own: made', 'from there, unmounted: 0 of 3', 'from there, moved: 0 of 3', 'from there, read-only folders refused to be made writable: 2 of 2']);
  assert.deepEqual(says(0, 0, 0), ['a mount namespace of its own: made', 'from there, unmounted: 3 of 3', 'from there, moved: 0 of 3', 'from there, read-only folders refused to be made writable: 0 of 2']);
  // A folder that is no mount at all is not one that was refused.
  assert.equal(says(0, EINVAL, EINVAL).at(-1), 'from there, read-only folders refused to be made writable: 0 of 2');
  // Where it may mount nothing, nothing is shown.
  assert.match(says(EPERM, EINVAL, EPERM).join('|'), /^a mount namespace of its own: not made, it may mount nothing there: [^|]+$/);
  assert.deepEqual(fs.readdirSync(root), []);
});

test('a step says what it can write in a work folder inside the runner\'s own, and what it cannot beside it', (t) => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ci-harness-writable-')));
  t.after(() => {
    spawnSync('chmod', ['-R', 'u+rwX', root]);
    fs.rmSync(root, { recursive: true, force: true });
  });
  const work = path.join(root, 'runner', '_work');
  const node = path.join(root, 'runner', 'externals', 'node24', 'bin', 'node');
  const beside = path.join(work, '_actions', 'other');
  const workspace = path.join(work, 'app', 'app');
  for (const d of [path.join(root, 'runner', 'bin'), path.dirname(node), beside, workspace]) fs.mkdirSync(d, { recursive: true });
  const says = () => {
    const r = spawnSync('python3', [path.join(__dirname, '..', 'standin', 'writable.py'), work, node, beside], { encoding: 'utf8', cwd: workspace });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout;
  };
  const places = ['beside the work folder', "the runner's bin", "beside the runner's node", "another action's folder"];
  const open = says();
  for (const p of ['the work folder', 'the workspace', ...places]) assert.ok(open.includes(`${p}: written\n`), open);
  if (asRoot) return;
  for (const d of [path.join(root, 'runner'), path.join(root, 'runner', 'bin'), path.dirname(node), beside]) fs.chmodSync(d, 0o555);
  const held = says();
  for (const p of ['the work folder', 'the workspace']) assert.ok(held.includes(`${p}: written\n`), held);
  for (const p of places) assert.ok(held.includes(`${p}: Permission denied\n`), held);
});

// The check of runners at once, against an action of files in place of
// Guard's: `claims` false makes one whose pre asks nobody.
function claimsWith(t, claims) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ci-harness-claims-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const action = path.join(root, 'action');
  const [unit, claim, lock] = ['unit', 'claim', 'lock'].map((n) => path.join(root, n));
  fs.mkdirSync(path.join(action, 'lib'), { recursive: true });
  fs.writeFileSync(path.join(action, 'lib', 'layout.js'), `module.exports = ${JSON.stringify({ UNIT: 'u.service', CLAIM: claim, CLAIM_LOCK: lock })};\n`);
  fs.writeFileSync(lock, '', { mode: 0o600 });
  const head = `const fs = require('fs'); const [unit, claim] = ${JSON.stringify([unit, claim])};\nconst alive = (p) => { try { process.kill(p, 0); return true; } catch { return false; } };\nconst has = () => { try { return Number(fs.readFileSync(claim, 'utf8')); } catch { return 0; } };\n`;
  fs.writeFileSync(path.join(action, 'pre.js'), `${head}
    let mine = !${claims};
    if (!mine) { if (has() && !alive(has())) fs.unlinkSync(claim); try { fs.linkSync((fs.writeFileSync(claim + process.pid, String(process.ppid)), claim + process.pid), claim); mine = true; } catch {} }
    if (!mine) { console.log('Guard did not start: Guard is running for another job on this machine'); process.exit(0); }
    if (fs.existsSync(unit)) console.log('stopped the Guard a job that has ended left running');
    fs.writeFileSync(unit, ''); console.log('guardd-linux is running as u.service, process 1');`);
  fs.writeFileSync(path.join(action, 'post.js'), `${head} if (!${claims} || has() === process.ppid) { fs.rmSync(unit, { force: true }); fs.rmSync(claim, { force: true }); }`);
  const bin = path.join(root, 'bin');
  fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, 'systemctl'), `#!/bin/sh\n[ -e '${unit}' ] && echo active || echo inactive\n`, { mode: 0o755 });
  return spawnSync(process.execPath, [path.join(__dirname, '..', 'standin', 'claims.js'), action, path.join(root, 'runners')], { encoding: 'utf8', env: { ...process.env, PATH: `${bin}:${process.env.PATH}` } });
}

test('runners that start at once are shown to have one Guard between them, and an action that asks nobody is found out', (t) => {
  const good = claimsWith(t, true);
  assert.equal(good.status, 0, good.stdout + good.stderr);
  assert.equal(good.stdout.match(/^pass: /gm).length, 7);
  const bad = claimsWith(t, false);
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /^FAIL: of two runners that start at once, one has Guard$/m);
});
