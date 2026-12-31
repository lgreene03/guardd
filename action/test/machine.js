'use strict';

// A stand-in Linux runner for the action's tests: a file system in memory,
// sudo and the programs the action runs through it, systemd's answers and a
// journal. Nothing here touches the real machine, and every value is made
// up. Not a test file itself: the tests require it.

const crypto = require('node:crypto');

const RUNNER_UID = 1001;
const UNIT = 'guardd-linux-ci.service';
// Where the runner keeps this action's files, its own account's.
const ACTION = '/home/runner/work/_actions/o/guard/0123abc/action';
// The runner's own folder and its node, its account's too.
const RUNNER = '/home/runner/actions-runner';
const NODE = `${RUNNER}/externals/node24/bin/node`;
const CLAIM = '/run/guard-ci-job.json';
// The run id of this stand-in's job, as runIdOf gives it.
const RUN = 'github-1234567890-1-build-29978a441f72f19e';
const RELEASE = '6.8.0-1017-azure';

const GOOD_CONFIG = `${[
  'CONFIG_FANOTIFY=y',
  'CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y',
  'CONFIG_CONNECTOR=y',
  'CONFIG_PROC_EVENTS=y',
  'CONFIG_SECURITY_LANDLOCK=y',
  'CONFIG_PID_NS=y',
].join('\n')}\n`;

const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');

// What guardd-linux writes for one decision, in model::Record's form
// (crates/model/src/lib.rs), with made-up processes and paths.
function record({
  seq = 1,
  mode = 'enforce',
  event = 'auth_open',
  would = 'deny',
  sent,
  rule = 'R-001',
  program = '/usr/bin/cat',
  pid = 3001,
  target = { type: 'file', path: '/home/runner/.aws/credentials' },
  agent = { kind: 'install_script', session: '3000.1', root_token: '0:0:0:0:0:3000:0:1' },
  ts = '2027-01-15T10:00:01Z',
} = {}) {
  const answer = sent || (mode === 'enforce' && would === 'deny' ? 'deny' : 'allow');
  return JSON.stringify({
    schema: 1,
    ts,
    run: RUN,
    seq,
    mode,
    event,
    msg_version: 0,
    actor: { pid, token: `0:0:0:0:0:${pid}:0:1`, path: program, signing_id: null, team_id: null },
    target,
    parent_token: null,
    responsible_token: null,
    agent,
    marker: null,
    would,
    sent: answer,
    cache: false,
    rule,
    latency_us: 20,
    case: null,
  });
}

class Machine {
  constructor({ env = {}, platform = 'linux', arch = 'x64', release = RELEASE, programs = true } = {}) {
    this.env = {
      GITHUB_RUN_ID: '1234567890',
      GITHUB_RUN_ATTEMPT: '1',
      GITHUB_JOB: 'build',
      HOME: '/home/runner',
      GITHUB_WORKSPACE: '/home/runner/work/app/app',
      RUNNER_TEMP: '/home/runner/work/_temp',
      GITHUB_ENV: '/home/runner/work/_temp/_runner_file_commands/set_env_1a2b',
      GITHUB_PATH: '/home/runner/work/_temp/_runner_file_commands/add_path_1a2b',
      GITHUB_OUTPUT: '/home/runner/work/_temp/_runner_file_commands/set_output_1a2b',
      GITHUB_STEP_SUMMARY: '/home/runner/work/_temp/_runner_file_commands/step_summary',
      ...env,
    };
    this.platform = platform;
    this.arch = arch;
    this.release = release;
    this.files = new Map();
    this.actionDir = ACTION;
    this.node = NODE;
    this.parent = `${RUNNER}/bin/Runner.Worker`;
    this.out = [];
    this.calls = [];
    // Each run's limits, outermost first, in seconds.
    this.limits = [];
    this.clock = 1_800_000_000_000;
    this.sudo = true;
    this.lsm = 'lockdown,capability,landlock,yama,apparmor';
    this.probe = { status: 0, stderr: '' };
    // `state`, given, is what systemd says of the unit instead.
    this.unit = { state: null, active: false, pid: 0, restarts: 0, nextPid: 4242, stopped: false };
    this.journal = [];
    // How guardd-linux.service, Guard installed here for every job, is: null
    // where there is none, or its state.
    this.installed = null;
    // The runner's process for this job.
    this.ppid = 1700;
    // What guardd-linux does when systemd starts it: by default, start.
    this.onStart = (m) => m.log(m.unit.pid, `guardd-linux: started in 2 ms: mode Enforce, run ${RUN}`);
    // A hook to change what tee writes, as a stand-in for a tampered write.
    this.teeFilter = null;
    // Folders the runner's account cannot list.
    this.unreadable = new Set();
    // What the claim's program says as it fails, where it does.
    this.claimFails = null;
    // A hook called each time the action sleeps, for what happens meanwhile.
    this.tick = null;

    for (const d of ['/', '/opt', '/run', '/run/systemd', '/run/systemd/system', '/proc', '/proc/1', '/boot', '/home']) this.dir(d, 0, 0o755);
    for (const d of ['/home/runner', '/home/runner/work', '/home/runner/work/_temp', '/home/runner/work/_temp/_runner_file_commands']) {
      this.dir(d, RUNNER_UID, 0o755);
    }
    for (const d of [RUNNER, `${RUNNER}/bin`, `${RUNNER}/externals`, `${RUNNER}/externals/node24`, `${RUNNER}/externals/node24/bin`]) this.dir(d, RUNNER_UID, 0o755);
    this.file(NODE, 'stand-in node', RUNNER_UID, 0o755);
    this.file(this.parent, 'stand-in runner', RUNNER_UID, 0o755);
    this.process(1700, 5150);
    this.file('/proc/1/comm', 'systemd\n', 0, 0o444);
    this.file(`/boot/config-${RELEASE}`, GOOD_CONFIG, 0, 0o644);
    for (const d of ['/home/runner/work/_actions', '/home/runner/work/_actions/o', '/home/runner/work/_actions/o/guard', '/home/runner/work/_actions/o/guard/0123abc', ACTION, `${ACTION}/bin`, `${ACTION}/bin/x86_64`, `${ACTION}/bin/aarch64`]) this.dir(d, RUNNER_UID, 0o755);
    if (programs) {
      const sums = [];
      for (const arch of ['x86_64', 'aarch64']) {
        for (const name of ['guardd-linux', 'guard-session']) {
          const bytes = Buffer.from(`stand-in ${name} for ${arch}\n`);
          this.file(`${ACTION}/bin/${arch}/${name}`, bytes, RUNNER_UID, 0o755);
          sums.push(`${sha256(bytes)}  ${arch}/${name}`);
        }
      }
      this.file(`${ACTION}/bin/SHA256SUMS`, `${sums.join('\n')}\n`, RUNNER_UID, 0o644);
    }
  }

  dir(p, uid, mode) {
    this.files.set(p, { type: 'dir', uid, mode: 0o040000 | mode });
  }

  file(p, data, uid, mode) {
    this.files.set(p, { type: 'file', uid, mode: 0o100000 | mode, data: Buffer.from(data) });
  }

  // A process's /proc/PID/stat, its name as awkward as one may be.
  process(pid, start) {
    this.file(`/proc/${pid}/stat`, `${pid} (Runner ) R 1 (x) S 1 1 1 0 -1 4194304 1 0 0 0 1 1 0 0 20 0 9 0 ${start} 1 1\n`, 0, 0o444);
  }

  link(p, to = null) {
    this.files.set(p, { type: 'link', uid: RUNNER_UID, mode: 0o120777, to });
  }

  // The real path of `p`, or null where it leads nowhere.
  real(p) {
    let at = '';
    for (const name of p.split('/').slice(1)) {
      const f = this.files.get(`${at}/${name}`);
      if (!f || (f.type === 'link' && !f.to)) return null;
      at = f.type === 'link' ? this.real(f.to) : `${at}/${name}`;
      if (!at) return null;
    }
    return at;
  }

  // A line in the unit's journal, as journalctl --output=json prints it.
  log(pid, message, ms = this.clock) {
    this.journal.push(JSON.stringify({ __REALTIME_TIMESTAMP: String(ms * 1000 + 7), _PID: String(pid), _SYSTEMD_UNIT: UNIT, MESSAGE: message }));
  }

  // systemd restarts guardd-linux: a new process, which starts again.
  restart(afterMs = 40) {
    this.clock += afterMs;
    this.unit.restarts += 1;
    this.unit.pid = this.unit.nextPid++;
    this.onStart(this);
  }

  text(p) {
    const f = this.files.get(p);
    return f && f.type === 'file' ? f.data.toString('utf8') : null;
  }

  sys() {
    return {
      env: this.env,
      platform: this.platform,
      arch: this.arch,
      release: this.release,
      ppid: this.ppid,
      actionDir: this.actionDir,
      node: this.node,
      parent: this.parent,
      out: (line) => this.out.push(line),
      readFile: (p) => {
        const f = this.files.get(p);
        return f && f.type === 'file' ? Buffer.from(f.data) : null;
      },
      lstat: (p) => {
        const f = this.files.get(p);
        return f ? { uid: f.uid, mode: f.mode, file: f.type === 'file', dir: f.type === 'dir', link: f.type === 'link' } : null;
      },
      readdir: (p) => ((this.files.get(p) || {}).type === 'dir' && !this.unreadable.has(p) ? [...this.files.keys()].filter((q) => q.startsWith(`${p}/`) && !q.slice(p.length + 1).includes('/')).map((q) => q.slice(p.length + 1)) : null),
      realpath: (p) => this.real(p),
      appendFile: (p, t) => {
        const f = this.files.get(p);
        this.file(p, Buffer.concat([f ? f.data : Buffer.alloc(0), Buffer.from(t)]), RUNNER_UID, 0o644);
      },
      run: (file, args, opts = {}) => this.run(file, args, opts || {}),
      now: () => this.clock,
      sleep: (ms) => {
        this.clock += ms;
        if (this.tick) this.tick(this);
      },
    };
  }

  // Each command run as root, as a list of words, sudo's own left out.
  rootCalls() {
    return this.calls.filter((c) => c[0] === '/usr/bin/sudo').map((c) => c.slice(2));
  }

  run(file, args, opts) {
    // Each timeout taken off, as the program it runs sees nothing of it.
    const limits = [];
    let words = [file, ...args];
    for (;;) {
      const i = words[0] === '/usr/bin/sudo' ? 2 : 0;
      if (words[i] !== '/usr/bin/timeout') break;
      limits.push(Number(words[i + 2]));
      words = [...words.slice(0, i), ...words.slice(i + 3)];
    }
    this.limits.push(limits);
    return this.program(words[0], words.slice(1), opts);
  }

  program(file, args, opts) {
    this.calls.push([file, ...args]);
    const ok = (stdout = '') => ({ status: 0, signal: null, stdout, stderr: '', error: null });
    const fail = (stderr, status = 1) => ({ status, signal: null, stdout: '', stderr, error: null });
    // guard-session run as the job's account: it starts itself through sudo,
    // which must allow it without a password.
    if (file === '/opt/guard/bin/guard-session') {
      if (!this.files.has(file)) return fail(`${file}: No such file or directory`, 127);
      if (!this.sudo) {
        return fail('guard-session: not applied: root, since sudo asks for a password\nguard-session: not run\n', 125);
      }
      return { status: this.probe.status, signal: null, stdout: '', stderr: this.probe.stderr, error: null };
    }
    if (file !== '/usr/bin/sudo' || args[0] !== '-n') return fail(`${file}: not on this stand-in`, 127);
    if (!this.sudo) return fail('sudo: a password is required');
    const [cmd, ...rest] = args.slice(1);
    const parentOk = (p) => {
      const parent = p.slice(0, p.lastIndexOf('/')) || '/';
      const f = this.files.get(parent);
      return f && f.type === 'dir';
    };
    switch (cmd) {
      case '/usr/bin/true':
        return ok();
      case '/usr/bin/cat': {
        if (rest[0] === '/sys/kernel/security/lsm') return this.lsm !== null ? ok(this.lsm) : fail('cat: No such file or directory');
        // Any other file, as root reads it: `cat -- PATH`.
        const t = rest[0] === '--' ? this.text(rest[1]) : null;
        return t === null ? fail(`cat: ${rest[rest.length - 1]}: No such file or directory`) : ok(t);
      }
      case '/usr/bin/install': {
        for (const p of rest.slice(rest.indexOf('--') + 1)) {
          const parts = p.split('/').filter(Boolean);
          for (let i = 1; i <= parts.length; i += 1) {
            const q = `/${parts.slice(0, i).join('/')}`;
            const f = this.files.get(q);
            if (f && f.type !== 'dir') return fail(`install: cannot make ${q}: File exists`);
            if (!f || i === parts.length) this.dir(q, 0, 0o755);
          }
        }
        return ok();
      }
      case '/usr/bin/tee': {
        const p = rest[1];
        if (!parentOk(p)) return fail(`tee: ${p}: No such file or directory`);
        this.file(p, this.teeFilter ? this.teeFilter(p, opts.input) : opts.input, 0, 0o644);
        return ok();
      }
      case '/usr/bin/chmod': {
        const f = this.files.get(rest[2]);
        if (!f) return fail('chmod: No such file or directory');
        f.mode = (f.mode & ~0o7777) | parseInt(rest[0], 8);
        return ok();
      }
      case '/usr/bin/mv': {
        const [from, to] = rest.slice(3);
        const f = this.files.get(from);
        if (!f || !parentOk(to)) return fail('mv: No such file or directory');
        const there = this.files.get(to);
        if (there && there.type === 'dir') return fail('mv: cannot overwrite directory');
        this.files.set(to, f);
        this.files.delete(from);
        return ok();
      }
      case '/usr/bin/rm':
        this.files.delete(rest[2]);
        return ok();
      case '/opt/guard/bin/guard-session':
        if (!this.files.has(cmd)) return fail(`sudo: ${cmd}: command not found`);
        return { status: this.probe.status, signal: null, stdout: '', stderr: this.probe.stderr, error: null };
      // The claim's change, its lock taken by a shell.
      case '/usr/bin/sh': {
        const [claim, was, now] = rest.slice(-3);
        if (this.claimFails) return fail(this.claimFails, 1);
        if (this.swap) this.swap(this);
        if ((this.text(claim) || '').trim() !== was) return fail('', 3);
        if (now) this.file(claim, `${now}\n`, 0, 0o644);
        else this.files.delete(claim);
        return ok();
      }
      case '/usr/bin/systemctl':
        return this.systemctl(rest, ok, fail);
      case '/usr/bin/journalctl':
        return ok(this.journal.length ? `${this.journal.join('\n')}\n` : '');
      default:
        return fail(`sudo: ${cmd}: command not found`);
    }
  }

  // Only what is asked for, as systemd does.
  show(unit, asked) {
    const u = this.unit;
    const props =
      unit === UNIT
        ? { LoadState: this.files.has(`/run/systemd/system/${UNIT}`) ? 'loaded' : 'not-found', ActiveState: u.state || (u.active ? 'active' : 'inactive'), SubState: u.active ? 'running' : 'dead', MainPID: u.active ? u.pid : 0, NRestarts: u.restarts }
        : { LoadState: this.installed ? 'loaded' : 'not-found', ActiveState: this.installed || 'inactive', SubState: 'dead', MainPID: 0, NRestarts: 0 };
    return asked.map((k) => `${k}=${props[k] === undefined ? '' : props[k]}\n`).join('');
  }

  systemctl([verb, unit, ...rest], ok, fail) {
    switch (verb) {
      case 'daemon-reload':
        return ok();
      case 'start':
        if (this.unit.active) return ok();
        if (!this.files.has(`/run/systemd/system/${unit}`)) return fail(`Failed to start ${unit}: Unit ${unit} not found.`, 5);
        this.unit.active = true;
        this.unit.pid = this.unit.nextPid++;
        this.onStart(this);
        return ok();
      case 'stop':
        this.unit.active = false;
        this.unit.stopped = true;
        return ok();
      case 'show':
        return ok(this.show(unit, rest.filter((w) => w !== '-p')));
      default:
        return fail(`systemctl: ${verb}: not on this stand-in`);
    }
  }
}

module.exports = { Machine, RUN, CLAIM, ACTION, RUNNER, NODE, record, sha256, RUNNER_UID, UNIT, RELEASE, GOOD_CONFIG };
