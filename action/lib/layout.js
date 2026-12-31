'use strict';

// Where Guard goes on the runner, and how the action acts as root.
//
// /opt/guard is a folder only root can write, where /usr/local/bin is mode 777
// on the hosted image. Every
// program the action runs is named by its full path, so a folder a step put
// in front of PATH (GITHUB_PATH) cannot stand in for one.

const ROOT = '/opt/guard';
const BIN = `${ROOT}/bin`;
const ETC = `${ROOT}/etc`;
const VAR = `${ROOT}/var`;
const FOLDERS = ['/', '/opt', ROOT, BIN, ETC, VAR];

// The programs the action carries, by the names cargo gives them.
const PROGRAMS = ['guardd-linux', 'guard-session'];
const SHELL = `${BIN}/guard-shell`;
const SETTINGS = `${ETC}/job.json`;
const STATE = `${VAR}/state.json`;

const UNIT = 'guardd-linux-ci.service';
// An installed Guard's unit, which serves every job of a machine that is kept.
const INSTALLED_UNIT = 'guardd-linux.service';
const UNIT_FOLDER = '/run/systemd/system';
const UNIT_PATH = `${UNIT_FOLDER}/${UNIT}`;

// Which job has the action's Guard on this machine, root's to write, and the
// lock its changes are made under. Gone at the next boot, as the unit is.
const CLAIM = '/run/guard-ci-job.json';
const CLAIM_LOCK = '/run/guard-ci-job.lock';

// guardd-linux's decision log where an install keeps one, root's alone, as
// packaging/linux/selfhosted/install.sh does on a machine that keeps its
// jobs (control::paths::LINUX_DECISION_LOG). The action's own unit names
// none, so on a hosted runner its records are in the journal.
const DECISION_DIR = '/var/lib/guard-linux';
const DECISION_LOG = `${DECISION_DIR}/decisions.jsonl`;

// Ubuntu's places for them; /bin is a link to /usr/bin there.
const TOOLS = Object.freeze({
  sudo: '/usr/bin/sudo',
  timeout: '/usr/bin/timeout',
  flock: '/usr/bin/flock',
  sh: '/usr/bin/sh',
  true: '/usr/bin/true',
  cat: '/usr/bin/cat',
  install: '/usr/bin/install',
  tee: '/usr/bin/tee',
  chmod: '/usr/bin/chmod',
  mv: '/usr/bin/mv',
  rm: '/usr/bin/rm',
  systemctl: '/usr/bin/systemctl',
  journalctl: '/usr/bin/journalctl',
});

// Map Node's name for the processor to the folder the action carries.
const ARCH = Object.freeze({ x64: 'x86_64', arm64: 'aarch64' });

// The folders from / down to `path`, `path` included: /opt/guard/bin gives
// /, /opt, /opt/guard and /opt/guard/bin.
function chain(path) {
  const parts = path.split('/').filter(Boolean);
  return ['/', ...parts.map((_, i) => `/${parts.slice(0, i + 1).join('/')}`)];
}

// Why a file system entry is not root's alone, or null if it is: it must not
// be a link, must be owned by root, and must be writable by no one else.
function notRootOnly(st) {
  if (!st) return 'is missing';
  if (st.link) return 'is a symbolic link';
  if (st.uid !== 0) return `is owned by user ${st.uid}, not root`;
  if ((st.mode & 0o022) !== 0) return `is writable by others than root (mode ${(st.mode & 0o7777).toString(8)})`;
  return null;
}

// Each problem with `path` and every folder above it: each must be root's
// alone, and a folder; `path` itself may be a file when `file` is set.
// With `missingOk`, a path not there yet is no problem, since root makes it.
function checkChain(lstat, path, { file = false, missingOk = false } = {}) {
  const problems = [];
  const folders = chain(path);
  folders.forEach((p, i) => {
    const st = lstat(p);
    const last = i === folders.length - 1;
    if (!st && missingOk) return;
    const why = notRootOnly(st);
    if (why) problems.push(`${p} ${why}`);
    else if (last && file ? !st.file : !st.dir) problems.push(`${p} is not a ${last && file ? 'file' : 'folder'}`);
  });
  return problems;
}

// A command under coreutils' timeout: SIGTERM after `seconds`, SIGKILL five
// seconds later.
function within(seconds, args) {
  return [TOOLS.timeout, '--kill-after=5', String(seconds), ...args];
}

// How much longer than the command its sudo may take, and than that sudo the
// run as a whole, before each is ended in turn.
const SLACK_S = 10;

// Run a program for at most `seconds`. Node's own limit alone is not enough
// for one that becomes root: node may not signal it, and then waits for it
// without end. So timeout, which node may always end, is what node starts.
function bounded(sys, seconds, args, opts = {}) {
  const [file, ...rest] = within(seconds, args);
  const r = sys.run(file, rest, { ...opts, timeoutMs: (seconds + SLACK_S) * 1000 });
  if (/ENOBUFS/.test(r.error || '') && opts.maxBuffer) return { ...r, error: `it gave more than ${opts.maxBuffer / 1024 / 1024} MiB, which is more than is read` };
  // timeout's own status for a command it ended.
  if (!r.error && (r.status === 124 || r.status === 137)) return { ...r, error: `it had not ended within ${seconds} s` };
  return r;
}

// Run a program as root through sudo, which must not ask for a password. The
// inner timeout is root too, so what it ends is gone. Where `sys.until` says
// when all must have ended, no program is given longer than is left.
function sudo(sys, args, { seconds: most = 60, ...opts } = {}) {
  const seconds = sys.until === undefined ? most : Math.min(most, Math.floor((sys.until - sys.now()) / 1000));
  if (seconds < 1) return { status: null, signal: null, stdout: '', stderr: '', error: 'no time was left for it' };
  const r = bounded(sys, seconds + SLACK_S, [TOOLS.sudo, '-n', ...within(seconds, args)], opts);
  return r.error && r.status !== null ? { ...r, error: `it had not ended within ${seconds} s` } : r;
}

// Why a run failed, in one line, or null if it exited 0.
function failure(r) {
  if (r.error) return r.error;
  if (r.status === 0) return null;
  const first = String(r.stderr || '').split('\n').find((l) => l.trim() !== '') || '';
  const how = r.status === null ? `ended by ${r.signal || 'a signal'}` : `exit ${r.status}`;
  return first ? `${how}: ${first.trim()}` : how;
}

// Write `data` to `file` as root with `mode`: to a new name in the same
// root-only folder, then renamed over the old one, so a running program is
// never written into and a reader never sees half a file.
function writeAsRoot(sys, file, data, mode) {
  const fresh = `${file}.new`;
  const steps = [
    [[TOOLS.tee, '--', fresh], { input: data, quiet: true }],
    [[TOOLS.chmod, mode, '--', fresh], {}],
    [[TOOLS.mv, '-f', '-T', '--', fresh, file], {}],
  ];
  for (const [args, opts] of steps) {
    const why = failure(sudo(sys, args, opts));
    if (why) return `could not write ${file} (${args[0]}): ${why}`;
  }
  return null;
}

module.exports = {
  ROOT,
  BIN,
  ETC,
  VAR,
  FOLDERS,
  PROGRAMS,
  SHELL,
  SETTINGS,
  STATE,
  UNIT,
  INSTALLED_UNIT,
  UNIT_FOLDER,
  UNIT_PATH,
  CLAIM,
  CLAIM_LOCK,
  DECISION_DIR,
  DECISION_LOG,
  TOOLS,
  ARCH,
  chain,
  notRootOnly,
  checkChain,
  bounded,
  sudo,
  failure,
  writeAsRoot,
};
