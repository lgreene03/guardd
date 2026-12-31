'use strict';

// The pre's checks of the platform: Linux,
// on a whole virtual machine rather than a container, with systemd, sudo
// without a password, and a kernel that offers fanotify's permission events,
// the process events connector, Landlock and PID namespaces.
//
// Each check is ok, missing, or unknown when it could not be read. A
// blocking check is one without which nothing can be installed or started.
// The kernel's own answer comes later: the probe session after the install
// (`probeSession`) and guardd-linux's start.

const zlib = require('node:zlib');
const { ARCH, TOOLS, BIN, bounded, sudo, failure } = require('./layout');

// Files a container runtime leaves at the root (Docker's and Podman's).
// Whether the hosted runners' containers have one is unverified.
const CONTAINER_MARKERS = ['/.dockerenv', '/run/.containerenv'];

// What guardd-linux and guard-session need of the kernel, by its build
// options, as scripts/linux/kernel-facts.sh reads them.
const KERNEL_OPTIONS = [
  ['CONFIG_FANOTIFY_ACCESS_PERMISSIONS', "fanotify's permission events"],
  ['CONFIG_PROC_EVENTS', 'the process events connector'],
  ['CONFIG_SECURITY_LANDLOCK', 'Landlock'],
  ['CONFIG_PID_NS', 'PID namespaces'],
];

// guard-session gives guardd-linux 10 s for each of its two answers, and
// itself 10 s to open what the session keeps.
const PROBE_S = 45;

// `CONFIG_X=value` lines, and `# CONFIG_X is not set`, as `n`.
function parseKernelConfig(text) {
  const options = new Map();
  for (const line of String(text).split('\n')) {
    let m = /^(CONFIG_[A-Z0-9_]+)=(.*)$/.exec(line);
    if (m) options.set(m[1], m[2]);
    else if ((m = /^# (CONFIG_[A-Z0-9_]+) is not set$/.exec(line))) options.set(m[1], 'n');
  }
  return options;
}

// The kernel's build options, from /boot or /proc/config.gz, or null.
function kernelConfig(sys) {
  if (/^[A-Za-z0-9._+-]+$/.test(sys.release || '')) {
    const path = `/boot/config-${sys.release}`;
    const text = sys.readFile(path);
    if (text) return { from: path, options: parseKernelConfig(text.toString('utf8')) };
  }
  const gz = sys.readFile('/proc/config.gz');
  if (gz) {
    try {
      return { from: '/proc/config.gz', options: parseKernelConfig(zlib.gunzipSync(gz).toString('utf8')) };
    } catch {
      return null;
    }
  }
  return null;
}

function checkPlatform(sys) {
  const checks = [];
  const add = (what, state, detail, blocking) => checks.push({ what, state, detail: detail || '', blocking });

  if (sys.platform !== 'linux') {
    add('Linux', 'missing', `this job runs on ${sys.platform}`, true);
    return checks;
  }
  add('Linux', 'ok', '', true);

  const arch = ARCH[sys.arch];
  add('a processor Guard is built for', arch ? 'ok' : 'missing', arch || `${sys.arch} is neither x64 nor arm64`, true);

  const marker = CONTAINER_MARKERS.find((p) => sys.lstat(p) !== null);
  add('a whole virtual machine, not a container', marker ? 'missing' : 'ok', marker ? `${marker} is present` : '', true);

  const comm = sys.readFile('/proc/1/comm');
  const init = comm ? comm.toString('utf8').trim() : null;
  add(
    'systemd, to run guardd-linux as a service',
    init === 'systemd' ? 'ok' : 'missing',
    init === null ? 'cannot read /proc/1/comm' : init === 'systemd' ? '' : `the first process is ${init}`,
    true,
  );

  const root = sudo(sys, [TOOLS.true]);
  const sudoOk = root.status === 0 && !root.error;
  add('sudo without a password', sudoOk ? 'ok' : 'missing', sudoOk ? '' : 'sudo -n true failed', true);

  const config = kernelConfig(sys);
  for (const [option, what] of KERNEL_OPTIONS) {
    if (!config) {
      add(what, 'unknown', "the kernel's build options could not be read", false);
      continue;
    }
    const v = config.options.get(option);
    add(what, v === 'y' ? 'ok' : 'missing', v === 'y' ? '' : `${option} is ${v === undefined ? 'absent' : v} in ${config.from}`, false);
  }

  // Built in is not enough: Landlock must be among the active modules.
  if (sudoOk) {
    const lsm = sudo(sys, [TOOLS.cat, '/sys/kernel/security/lsm']);
    if (lsm.status === 0 && !lsm.error) {
      const active = lsm.stdout.trim().split(',');
      add('Landlock among the active security modules', active.includes('landlock') ? 'ok' : 'missing', active.includes('landlock') ? '' : `active: ${lsm.stdout.trim()}`, false);
    } else {
      add('Landlock among the active security modules', 'unknown', '/sys/kernel/security/lsm could not be read', false);
    }
  }
  return checks;
}

// The measures the workflow asked for that this build cannot apply. Each is
// missing, as a platform's missing measure is: enforce mode fails the job.
function askedChecks(inputs) {
  const checks = [];
  if (inputs.lockRunner) {
    checks.push({
      what: "lock-runner, taking sudo and the Docker socket from the runner's account",
      state: 'missing',
      detail: 'not built in this version of the action',
      blocking: false,
    });
  }
  if (inputs.credentialFiles.length) {
    checks.push({
      what: `credential-files, ${inputs.credentialFiles.length} named`,
      state: 'missing',
      detail: 'guardd-linux cannot yet refuse the files a workflow names',
      blocking: false,
    });
  }
  return checks;
}

// A session of `true`, run as the steps' sessions will be: as the job's
// account, so guard-session starts itself again as root through sudo and
// runs the command as that account. Started through sudo here instead, it
// would refuse, since it trusts the sudo caller's account only when it made
// that sudo run itself. It is given the
// folders closed to sessions, the files kept readable in them and the
// folders that are read-only or writable, as each step's is, so that each is
// tried too. It applies every measure or names each it could not, one line each, and exits 125
// (crates/linux-client/src/session/linux.rs).
function probeSession(sys, { closed = [], readable = [], readOnly = [], writable = [] } = {}) {
  const each = (option, paths) => paths.flatMap((p) => [option, p]);
  const args = [`${BIN}/guard-session`, ...each('--closed', closed), ...each('--readable', readable), ...each('--read-only', readOnly), ...each('--writable', writable), '--', TOOLS.true];
  const r = bounded(sys, PROBE_S, args);
  if (r.status === 0 && !r.error) return { what: 'a session, with every measure applied', state: 'ok', detail: '', blocking: false, missing: [] };
  const missing = String(r.stderr || '')
    .split('\n')
    .map((l) => /^guard-session: not applied: (.*)$/.exec(l))
    .filter(Boolean)
    .map((m) => m[1]);
  const why = missing.length ? missing.join('; ') : failure(r).replace('guard-session: ', '');
  return { what: 'a session, with every measure applied', state: 'missing', detail: why, blocking: false, missing };
}

module.exports = { checkPlatform, askedChecks, probeSession, parseKernelConfig, kernelConfig, CONTAINER_MARKERS, KERNEL_OPTIONS };
