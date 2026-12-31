'use strict';

// The real runner, for pre.js, main.js and post.js. Every other module takes
// what it needs from an object of this shape, so the tests hand them a fake
// one: no root, no runner and no GitHub needed.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

// The environment of every program the action runs: none of the job's, so a
// variable a step set for later steps (GITHUB_ENV) never reaches sudo,
// systemctl or journalctl.
const CHILD_ENV = Object.freeze({ PATH: '/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL: 'C.UTF-8' });

function run(file, args, opts = {}) {
  const r = spawnSync(file, args, {
    input: opts.input,
    env: CHILD_ENV,
    stdio: ['pipe', opts.quiet ? 'ignore' : 'pipe', 'pipe'],
    maxBuffer: opts.maxBuffer || 16 * 1024 * 1024,
    timeout: opts.timeoutMs,
    killSignal: 'SIGKILL',
  });
  return {
    status: r.status,
    signal: r.signal,
    stdout: r.stdout ? r.stdout.toString('utf8') : '',
    stderr: r.stderr ? r.stderr.toString('utf8') : '',
    error: r.error ? r.error.message : null,
  };
}

function readFile(p) {
  try {
    return fs.readFileSync(p);
  } catch {
    return null;
  }
}

function lstat(p) {
  try {
    const s = fs.lstatSync(p);
    return { uid: s.uid, mode: s.mode, file: s.isFile(), dir: s.isDirectory(), link: s.isSymbolicLink() };
  } catch {
    return null;
  }
}

// The names in a folder, or null.
function readdir(p) {
  try {
    return fs.readdirSync(p);
  } catch {
    return null;
  }
}

// The path with every link followed, or null where it leads nowhere.
function realpath(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    return null;
  }
}

// The program a process runs, by its real path, or null.
function programOf(pid) {
  try {
    return fs.readlinkSync(`/proc/${pid}/exe`);
  } catch {
    return null;
  }
}

function sleep(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function system() {
  return {
    env: process.env,
    platform: process.platform,
    arch: process.arch,
    ppid: process.ppid,
    release: os.release(),
    actionDir: path.resolve(__dirname, '..'),
    node: process.execPath,
    parent: programOf(process.ppid),
    out: (line) => process.stdout.write(`${line}\n`),
    readFile,
    lstat,
    readdir,
    realpath,
    appendFile: (p, text) => fs.appendFileSync(p, text),
    run,
    now: () => Date.now(),
    sleep,
  };
}

module.exports = { system, run, readFile, lstat, CHILD_ENV };
