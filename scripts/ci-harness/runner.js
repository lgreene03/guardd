#!/usr/bin/env node
'use strict';

// Runs one job description as GitHub's documentation describes the runner,
// on its pages on hosted runners, workflow syntax, action metadata,
// variables, workflow commands and scripts before or after a job.
// It runs as the runner's account, never as root, as on a hosted runner,
// whose account may use sudo without a password: scripts/ci-harness/
// run-job.sh makes that account in the VM and starts this as it.
//
//   node runner.js --job FILE --work DIR --out DIR --server DIR
//                  [--action NAME=DIR]... [--step-limit-minutes N]
//
// --work is the runner's work folder, made fresh; --out gets job.log,
// summary.md and result.txt; --server holds the stand-in repository, as
// OWNER/NAME below it; each --action names a folder for one `uses` name.
// The status is 0 when the job showed everything its description expects,
// 1 when it did not, and 2 when it could not run.
//
// In order, as those pages state: each action's pre at the start of the job,
// before any main step; each step, skipped unless its status check
// passes; each action's post at the end of the job, whose
// post-if defaults to always(). A step fails on a non-zero exit, and a
// failed step fails the job unless it has continue-on-error.
// Between steps the command files are read and applied (lib/command-files.js).
//
// A self-hosted runner's hooks: when the runner's own environment
// names a script in ACTIONS_RUNNER_HOOK_JOB_STARTED or
// ACTIONS_RUNNER_HOOK_JOB_COMPLETED, it runs, as the runner's account, with
// bash -e, the first once the job is assigned and before any of it, in a
// step called "Set up runner", the second after every step, in "Complete
// runner". If the first fails, the job does not run and is failed.
// GitHub states no effect of the second failing; the harness fails the
// job (unverified). A hook gets the default variables, no command
// file, and the work folder as its working folder (unverified).
//
// The harness's own choices, unverified: pre steps run in step order and
// post steps in the reverse, for each action whose main step ran; a step's
// standard input is empty; the harness kills a step that runs past its own
// limit; RUNNER_TEMP is emptied as the runner's account at the end.
// What it cannot show at all: GitHub's own order of pre steps, its
// end-of-job clean-up, its masking of secrets, and annotations and
// summaries as GitHub draws them.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');

const { loadJob, secretsOf, secretsIn, evaluate, shouldRun, inputVariable, actionName } = require('./lib/job');
const { FILES, SUMMARIES_SHOWN, ARTIFACTS_PER_JOB, parseEntries, applyEnv, parsePaths, applyPaths, readSummary, parseDeclarations, subjectsOf, listText } = require('./lib/command-files');
const { templateFor, extensionFor, argvFor, findCommand } = require('./lib/shell');
const { readCommands } = require('./lib/workflow-commands');
const { actionMetadata } = require('./lib/action-yml');
const { makeValue, formsOf, maskText } = require('./lib/standins');
const { buildEnv, defaultVariables } = require('./lib/env');
const { makeLayout, actionFolder } = require('./lib/layout');

const DEFAULT_STEP_LIMIT_MINUTES = 15;

function usage(why) {
  return `runner.js: ${why}\nusage: node runner.js --job FILE --work DIR --out DIR --server DIR [--action NAME=DIR]... [--step-limit-minutes N]`;
}

function parseArgs(argv) {
  const opts = { actions: new Map(), stepLimitMinutes: DEFAULT_STEP_LIMIT_MINUTES };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(usage(`${a} needs a value`));
      i += 1;
      return argv[i];
    };
    if (a === '--job') opts.job = next();
    else if (a === '--work') opts.work = next();
    else if (a === '--out') opts.out = next();
    else if (a === '--server') opts.server = next();
    else if (a === '--step-limit-minutes') opts.stepLimitMinutes = Number(next());
    else if (a === '--action') {
      const v = next();
      const eq = v.indexOf('=');
      if (eq <= 0) throw new Error(usage(`--action takes NAME=DIR, not ${v}`));
      opts.actions.set(v.slice(0, eq), v.slice(eq + 1));
    } else throw new Error(usage(`unknown argument ${a}`));
  }
  for (const k of ['job', 'work', 'out', 'server']) if (!opts[k]) throw new Error(usage(`--${k} is needed`));
  for (const k of ['work', 'out', 'server']) if (!path.isAbsolute(opts[k])) throw new Error(usage(`--${k} must be an absolute path`));
  if (!(opts.stepLimitMinutes > 0)) throw new Error(usage('--step-limit-minutes must be above 0'));
  return opts;
}

// A copy of a folder of plain files and folders, modes kept; links refused.
function copyTree(from, to) {
  const st = fs.lstatSync(from);
  if (st.isSymbolicLink()) throw new Error(`${from} is a link, which the harness does not copy`);
  if (st.isDirectory()) {
    fs.mkdirSync(to, { recursive: true, mode: st.mode & 0o777 });
    for (const name of fs.readdirSync(from).sort()) copyTree(path.join(from, name), path.join(to, name));
    fs.chmodSync(to, st.mode & 0o777);
  } else if (st.isFile()) {
    fs.copyFileSync(from, to);
    fs.chmodSync(to, st.mode & 0o777);
  } else {
    throw new Error(`${from} is neither a file nor a folder`);
  }
}

function isExecutable(p) {
  try {
    const st = fs.statSync(p);
    if (!st.isFile()) return false;
    fs.accessSync(p, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

// Remove what is in a folder, as far as this account may; what is left.
function emptyFolder(dir) {
  const left = [];
  let names = [];
  try {
    names = fs.readdirSync(dir);
  } catch {
    return left;
  }
  for (const name of names) {
    const p = path.join(dir, name);
    try {
      fs.rmSync(p, { recursive: true, force: true });
    } catch {
      // fall through to the check below
    }
    if (fs.existsSync(p)) left.push(p);
  }
  return left;
}

// Read a file the step had, or null if it is gone; a read the step's
// machine refuses is an error of its own.
function readStepFile(p) {
  try {
    return { bytes: fs.readFileSync(p), error: null };
  } catch (e) {
    if (e.code === 'ENOENT') return { bytes: null, error: null };
    return { bytes: null, error: `${e.code || 'error'}: ${e.message}` };
  }
}

// A file a step declared, read only if it is a regular file, so that a
// pipe or a device declared cannot hold the harness.
function readRegular(p) {
  if (!fs.statSync(p).isFile()) throw new Error('not a regular file');
  return fs.readFileSync(p);
}

// How long to wait, once a step's process has ended, for its output to
// close: a process it left in the background can hold it open.
const DRAIN_MS = 10_000;

// Run one program to its end, its output split into lines in the order
// they came. It runs in a process group of its own, so that past `limitMs`
// the harness can kill everything it started with SIGKILL; how GitHub's
// runner groups a step's processes is not shown (unverified).
function runProgram(file, args, { cwd, env, limitMs, drainMs = DRAIN_MS }) {
  return new Promise((resolve) => {
    const log = [];
    const notes = [];
    const partial = { stdout: '', stderr: '' };
    let timedOut = false;
    let child;
    try {
      child = spawn(file, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'], detached: true });
    } catch (e) {
      resolve({ status: null, signal: null, error: e.message, log, notes, timedOut });
      return;
    }
    const take = (stream) => (chunk) => {
      partial[stream] += chunk.toString('utf8');
      const parts = partial[stream].split('\n');
      partial[stream] = parts.pop();
      for (const line of parts) log.push({ stream, line });
    };
    child.stdout.on('data', take('stdout'));
    child.stderr.on('data', take('stderr'));
    const killGroup = () => {
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch {
        child.kill('SIGKILL');
      }
    };
    const limit = setTimeout(() => {
      timedOut = true;
      killGroup();
    }, limitMs);
    let spawnError = null;
    let ended = null;
    let drain = null;
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(limit);
      clearTimeout(drain);
      for (const stream of ['stdout', 'stderr']) if (partial[stream] !== '') log.push({ stream, line: partial[stream] });
      const [status, signal] = ended || [null, null];
      resolve({ status, signal, error: spawnError, log, notes, timedOut });
    };
    child.on('error', (e) => {
      spawnError = e.message;
      finish();
    });
    child.on('exit', (status, signal) => {
      ended = [status, signal];
      drain = setTimeout(() => {
        notes.push(`its output was still held open ${drainMs / 1000} s after it ended, by a process it left; the harness stopped reading it`);
        child.stdout.destroy();
        child.stderr.destroy();
        finish();
      }, drainMs);
    });
    child.on('close', (status, signal) => {
      if (!ended) ended = [status, signal];
      finish();
    });
  });
}

class Job {
  constructor(opts, job) {
    this.opts = opts;
    this.job = job;
    this.platform = opts.platform || process.platform;
    this.arch = opts.arch || process.arch;
    this.node = opts.node || process.execPath;
    this.base = opts.baseEnv || process.env;
    this.layout = makeLayout(opts.work, job.repository, opts.server);
    this.run = { id: String(crypto.randomInt(1_000_000_000, 9_999_999_999)) };
    this.fromFiles = {};
    this.prepends = [];
    this.state = new Map();
    this.subjects = [];
    this.masks = [];
    this.phases = [];
    this.actions = new Map();
    this.names = new Map();
  }

  // The stand-ins, made now, for every secret the job and its actions'
  // input defaults name. Never printed.
  makeStandIns() {
    const names = secretsOf(this.job);
    for (const a of this.actions.values()) for (const spec of Object.values(a.meta.inputs)) if (spec.default !== undefined) secretsIn(spec.default, names);
    this.standIns = {};
    for (const n of names) this.standIns[n] = makeValue(n);
    this.forms = formsOf(Object.values(this.standIns));
  }

  prepare() {
    const L = this.layout;
    if (fs.existsSync(L.work) && fs.readdirSync(L.work).length) throw new Error(`${L.work} is not empty: the runner's work folder is made fresh for each job`);
    for (const d of [L.work, L.temp, L.commands, path.dirname(L.eventPath), L.actions, L.toolCache, L.workspace]) fs.mkdirSync(d, { recursive: true });
    fs.writeFileSync(L.eventPath, '{}\n');
    this.writeList();
    for (const s of this.job.steps) {
      if (!s.uses) continue;
      const name = actionName(s.uses);
      if (this.actions.has(name)) continue;
      const from = this.opts.actions.get(name);
      if (!from) throw new Error(`no folder for the action ${name}: the harness downloads nothing, so give one with --action ${name}=DIR`);
      const to = actionFolder(L, name);
      copyTree(from, to);
      const text = fs.readFileSync(path.join(to, 'action.yml'), 'utf8');
      let meta;
      try {
        meta = actionMetadata(text);
      } catch (e) {
        throw new Error(`${name}'s action.yml: ${e.message}`);
      }
      this.actions.set(name, { name, dir: to, meta });
    }
    this.makeStandIns();
  }

  // The list GITHUB_ARTIFACTS_LIST names, read-only, written whole to a new
  // name and renamed over the old, so a step never reads half of it.
  writeList() {
    const list = this.layout.artifactsList;
    const fresh = `${list}.new`;
    fs.rmSync(fresh, { force: true });
    fs.writeFileSync(fresh, listText(this.subjects), { mode: 0o444 });
    fs.renameSync(fresh, list);
  }

  // GITHUB_ACTION for a step: its id, or __run, __run_2 and so on for
  // scripts, and a name made from `uses` for actions. The exact rule
  // for actions is not stated beyond its example (unverified).
  actionVariable(step) {
    if (step.id) return step.id;
    const base = step.run !== undefined ? '__run' : `__${actionName(step.uses).replace(/[^A-Za-z0-9_-]+/g, '_')}`;
    const n = (this.names.get(base) || 0) + 1;
    this.names.set(base, n);
    return n === 1 ? base : `${base}_${n}`;
  }

  stepKey(step) {
    return step.id || `step${step.index + 1}`;
  }

  stepName(step) {
    if (step.name) return step.name;
    if (step.run !== undefined) return step.run.split('\n')[0];
    return `Run ${step.uses}`;
  }

  // One phase: a run step, or an action's pre, main or post.
  async runPhase(step, kind, ghAction) {
    const L = this.layout;
    const key = kind === 'main' ? this.stepKey(step) : `${kind}:${this.stepKey(step)}`;
    const record = { key, kind, name: `${kind === 'main' ? '' : kind === 'pre' ? 'Pre ' : 'Post '}${this.stepName(step)}`, outcome: 'success', exit: null, log: [], annotations: [], outputs: {}, summary: null, notes: [] };
    const fail = (note) => {
      record.outcome = 'failure';
      if (note) record.notes.push(note);
    };
    const isAction = step.uses !== undefined;
    const action = isAction ? this.actions.get(actionName(step.uses)) : null;

    // This step's command files, new and empty.
    const files = {};
    for (const [variable, stem] of Object.entries(FILES)) {
      if (variable === 'GITHUB_STATE' && !isAction) continue;
      const p = path.join(L.commands, `${stem}_${crypto.randomUUID()}`);
      fs.writeFileSync(p, '');
      files[variable] = p;
    }

    let jobEnv;
    let stepEnv;
    let inputs = null;
    try {
      jobEnv = Object.fromEntries(Object.entries(this.job.env).map(([k, v]) => [k, evaluate(v, this.standIns)]));
      stepEnv = Object.fromEntries(Object.entries(step.env).map(([k, v]) => [k, evaluate(v, this.standIns)]));
      if (isAction) {
        inputs = {};
        for (const [id, spec] of Object.entries(action.meta.inputs)) {
          if (Object.prototype.hasOwnProperty.call(step.with, id)) inputs[inputVariable(id)] = evaluate(step.with[id], this.standIns);
          else if (spec.default !== undefined) inputs[inputVariable(id)] = evaluate(spec.default, this.standIns);
        }
        for (const [id, v] of Object.entries(step.with)) {
          if (!Object.prototype.hasOwnProperty.call(action.meta.inputs, id)) {
            inputs[inputVariable(id)] = evaluate(v, this.standIns);
            record.notes.push(`with.${id} is not an input in the action's metadata; set anyway`);
          }
        }
      }
    } catch (e) {
      fail(e.message);
      return this.finish(record, files, step, action);
    }
    const defaults = defaultVariables({
      layout: L,
      job: this.job,
      run: this.run,
      action: { name: ghAction, repository: isAction ? actionName(step.uses) : null },
      files,
      arch: this.arch,
      platform: this.platform,
    });
    const env = buildEnv({
      base: this.base,
      fromFiles: this.fromFiles,
      prepends: this.prepends,
      jobEnv,
      stepEnv,
      defaults,
      inputs,
      state: isAction ? this.state.get(step.index) || {} : null,
    });

    let file;
    let args;
    let cwd = L.workspace;
    if (isAction) {
      const script = action.meta.runs[kind];
      file = this.node;
      args = [path.join(action.dir, script)];
    } else {
      try {
        const template = templateFor(step.shell, findCommand('bash', env.PATH, isExecutable) !== null);
        const scriptPath = path.join(L.temp, `${crypto.randomUUID()}${extensionFor(step.shell)}`);
        fs.writeFileSync(scriptPath, step.run);
        const argv = argvFor(template, scriptPath);
        file = findCommand(argv[0], env.PATH, isExecutable);
        if (!file) throw new Error(`${argv[0]}: command not found`);
        args = argv.slice(1);
        record.notes.push(`shell: ${template}`);
        if (step.workingDirectory !== undefined) {
          cwd = path.resolve(L.workspace, step.workingDirectory);
          if (!fs.existsSync(cwd) || !fs.statSync(cwd).isDirectory()) throw new Error(`working-directory ${step.workingDirectory} does not exist`);
        }
      } catch (e) {
        fail(e.message);
        return this.finish(record, files, step, action);
      }
    }

    const r = await runProgram(file, args, { cwd, env, limitMs: this.opts.stepLimitMinutes * 60_000, drainMs: this.opts.drainMs });
    record.log = r.log;
    record.notes.push(...r.notes);
    record.exit = r.status;
    if (r.error) fail(`could not run ${file}: ${r.error}`);
    else if (r.timedOut) fail(`killed by the harness after its limit of ${this.opts.stepLimitMinutes} minutes, not by GitHub's rules`);
    else if (r.status !== 0) fail(r.status === null ? `ended by ${r.signal}` : `exit ${r.status}`);
    return this.finish(record, files, step, action);
  }

  // Read and apply the step's command files and workflow commands.
  finish(record, files, step, action) {
    const fail = (note) => {
      record.outcome = 'failure';
      record.notes.push(note);
    };
    const read = (variable) => {
      if (!files[variable]) return null;
      const r = readStepFile(files[variable]);
      if (r.error) {
        fail(`the runner could not read ${variable}: ${r.error}`);
        return null;
      }
      return r.bytes;
    };
    const entriesOf = (variable) => {
      const bytes = read(variable);
      if (!bytes) return [];
      const p = parseEntries(bytes.toString('utf8'));
      if (p.error) {
        fail(`${variable}: ${p.error}; nothing in it was applied`);
        return [];
      }
      return p.entries;
    };
    const applied = applyEnv(this.fromFiles, entriesOf('GITHUB_ENV'));
    this.fromFiles = applied.env;
    record.notes.push(...applied.notes);
    const pathBytes = read('GITHUB_PATH');
    if (pathBytes) this.prepends = applyPaths(this.prepends, parsePaths(pathBytes.toString('utf8')));
    for (const e of entriesOf('GITHUB_OUTPUT')) record.outputs[e.name] = e.value;
    if (action) {
      const saved = this.state.get(step.index) || {};
      for (const e of entriesOf('GITHUB_STATE')) saved[e.name] = e.value;
      this.state.set(step.index, saved);
    }
    if (files.GITHUB_STEP_SUMMARY) {
      const r = readStepFile(files.GITHUB_STEP_SUMMARY);
      if (r.error) record.notes.push(`the runner could not read GITHUB_STEP_SUMMARY: ${r.error}`);
      else {
        const s = readSummary(r.bytes);
        record.summary = s.text;
        if (s.annotation) record.annotations.push(s.annotation);
      }
    }
    // The workflow artifacts the step declared, then the job's list, after
    // each step.
    const declared = read('GITHUB_ARTIFACTS');
    if (declared && declared.length) {
      const p = parseDeclarations(declared);
      const s = p.error ? { subjects: [], error: p.error } : subjectsOf(p.declarations, this.layout.workspace, readRegular);
      if (s.error) fail(`GITHUB_ARTIFACTS: ${s.error}; nothing in it was recorded`);
      else if (this.subjects.length + s.subjects.length > ARTIFACTS_PER_JOB) fail(`GITHUB_ARTIFACTS: over the ${ARTIFACTS_PER_JOB} workflow artifacts a job may have; nothing in it was recorded`);
      else if (s.subjects.length) {
        this.subjects.push(...s.subjects);
        record.notes.push(`GITHUB_ARTIFACTS: ${s.subjects.length} recorded`);
      }
    }
    this.writeList();
    const commands = readCommands(record.log.filter((l) => l.stream === 'stdout').map((l) => l.line));
    record.annotations.unshift(...commands.annotations);
    this.masks.push(...commands.masks);
    this.phases.push(record);
    return record;
  }

  // One runner hook, `started` or `completed`, as a phase of its own.
  async runHook(kind, file) {
    const key = `hook:${kind}`;
    const name = kind === 'started' ? 'Set up runner' : 'Complete runner';
    const record = { key, kind: 'hook', name, outcome: 'success', exit: null, log: [], annotations: [], outputs: {}, summary: null, notes: [] };
    if (!path.isAbsolute(file)) {
      record.outcome = 'failure';
      record.notes.push(`${file} is not an absolute path, as GitHub requires`);
      this.phases.push(record);
      return record;
    }
    const defaults = defaultVariables({
      layout: this.layout,
      job: this.job,
      run: this.run,
      action: { name: `__hook_${kind}`, repository: null },
      files: {},
      arch: this.arch,
      platform: this.platform,
    });
    const env = buildEnv({ base: this.base, fromFiles: {}, prepends: [], jobEnv: {}, stepEnv: {}, defaults, inputs: null, state: null });
    const bash = findCommand('bash', env.PATH, isExecutable);
    if (!bash) {
      record.outcome = 'failure';
      record.notes.push('no bash to run the hook with');
      this.phases.push(record);
      return record;
    }
    const r = await runProgram(bash, ['-e', file], { cwd: this.layout.work, env, limitMs: this.opts.stepLimitMinutes * 60_000, drainMs: this.opts.drainMs });
    record.log = r.log;
    record.notes.push(...r.notes);
    record.exit = r.status;
    if (r.error) {
      record.outcome = 'failure';
      record.notes.push(`could not run ${file}: ${r.error}`);
    } else if (r.timedOut || r.status !== 0) {
      record.outcome = 'failure';
      record.notes.push(r.timedOut ? 'killed by the harness after its limit' : r.status === null ? `ended by ${r.signal}` : `exit ${r.status}`);
    }
    return this.finish(record, {}, { index: -1 }, null);
  }

  skipped(step, kind) {
    const key = kind === 'main' ? this.stepKey(step) : `${kind}:${this.stepKey(step)}`;
    const record = { key, kind, name: this.stepName(step), outcome: 'skipped', exit: null, log: [], annotations: [], outputs: {}, summary: null, notes: [] };
    this.phases.push(record);
    return record;
  }

  async runAll() {
    let failed = false;
    const ghNames = new Map();
    for (const step of this.job.steps) ghNames.set(step.index, this.actionVariable(step));
    const hooks = { started: this.base.ACTIONS_RUNNER_HOOK_JOB_STARTED, completed: this.base.ACTIONS_RUNNER_HOOK_JOB_COMPLETED };
    // The job-started hook: if it fails, nothing of the job runs.
    if (hooks.started) {
      const r = await this.runHook('started', hooks.started);
      if (r.outcome === 'failure') {
        for (const step of this.job.steps) this.skipped(step, 'main');
        this.conclusion = 'failure';
        this.leftInTemp = emptyFolder(this.layout.temp);
        return;
      }
    }
    // Each action's pre, at the start of the job.
    for (const step of this.job.steps) {
      if (!step.uses) continue;
      const a = this.actions.get(actionName(step.uses));
      if (!a.meta.runs.pre) continue;
      const r = await this.runPhase(step, 'pre', ghNames.get(step.index));
      if (r.outcome === 'failure') failed = true;
    }
    // Each step, by its status check.
    const posts = [];
    for (const step of this.job.steps) {
      if (!shouldRun(step.check, failed)) {
        this.skipped(step, 'main');
        continue;
      }
      const r = await this.runPhase(step, 'main', ghNames.get(step.index));
      if (r.outcome === 'failure' && !step.continueOnError) failed = true;
      if (step.uses && this.actions.get(actionName(step.uses)).meta.runs.post) posts.unshift(step);
    }
    // Each action's post, at the end of the job; post-if is always().
    for (const step of posts) {
      const r = await this.runPhase(step, 'post', ghNames.get(step.index));
      if (r.outcome === 'failure') failed = true;
    }
    // The job-completed hook, after every step.
    if (hooks.completed) {
      const r = await this.runHook('completed', hooks.completed);
      if (r.outcome === 'failure') failed = true;
    }
    this.conclusion = failed ? 'failure' : 'success';
    // RUNNER_TEMP is emptied at the end of each job, but for what the
    // runner's account may not remove.
    this.leftInTemp = emptyFolder(this.layout.temp);
  }
}

// What a reader of the summary sees of a numeric character reference.
function rendered(text) {
  return String(text)
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)));
}

// Every check of the run against its description, and the leak check, which
// every job gets: no stand-in in any log, annotation, output or summary.
function evaluateRun(j) {
  const results = [];
  const check = (ok, label) => results.push({ ok, label });
  const ex = j.job.expect || {};

  let leaks = 0;
  const where = new Set();
  for (const p of j.phases) {
    const parts = [
      ['log', p.log.map((l) => l.line).join('\n')],
      ['annotations', p.annotations.map((a) => `${a.title}\n${a.message}`).join('\n')],
      ['outputs', Object.entries(p.outputs).map(([k, v]) => `${k}=${v}`).join('\n')],
      ['summary', p.summary || ''],
    ];
    for (const [what, text] of parts) {
      const n = maskText(text, j.forms).count;
      if (n) {
        leaks += n;
        where.add(`${p.key} ${what}`);
      }
    }
  }
  check(leaks === 0, leaks === 0 ? 'no stand-in value in any log, annotation, output or summary' : `a stand-in value appeared ${leaks} times, in ${[...where].join(', ')}`);

  if (ex.conclusion) check(j.conclusion === ex.conclusion, `the job's conclusion is ${ex.conclusion} (it was ${j.conclusion})`);
  const masked = (s) => maskText(maskText(s, j.forms).text, j.masks).text;
  for (const [key, want] of Object.entries(ex.phases || {})) {
    const p = j.phases.find((x) => x.key === key);
    if (!p) {
      check(false, `${key} ran or was skipped (no such phase)`);
      continue;
    }
    if (want.outcome) check(p.outcome === want.outcome, `${key}: ${want.outcome} (it was ${p.outcome})`);
    const log = masked(p.log.map((l) => l.line).join('\n'));
    for (const s of want['log-includes'] || []) check(log.includes(s), `${key}'s log holds ${JSON.stringify(s)}`);
    for (const s of want['log-excludes'] || []) check(!log.includes(s), `${key}'s log does not hold ${JSON.stringify(s)}`);
    for (const w of want['log-when'] || []) {
      if (log.includes(w.when)) for (const s of w.includes) check(log.includes(s), `${key}'s log holds ${JSON.stringify(s)}`);
      else if (log.includes(w.else)) check(null, `${key}'s log holds ${JSON.stringify(w.else)}, so not whether it would hold ${w.includes.map((s) => JSON.stringify(s)).join(', ')}`);
      else check(false, `${key}'s log holds ${JSON.stringify(w.when)} or ${JSON.stringify(w.else)}`);
    }
    for (const [name, value] of Object.entries(want.outputs || {})) check(p.outputs[name] === value, `${key}'s output ${name} is ${JSON.stringify(value)}`);
    // The step's own annotations: those its workflow command lines made.
    for (const a of want.annotations || []) {
      const article = a.level === 'error' ? 'an' : 'a';
      check(p.annotations.some((x) => x.level === a.level && rendered(`${x.title} ${x.message}`).includes(a.includes)), `${key} has ${article} ${a.level} annotation holding ${JSON.stringify(a.includes)}`);
    }
    for (const level of want['no-annotations'] || []) {
      const n = p.annotations.filter((x) => x.level === level).length;
      check(n === 0, `${key} has no ${level} annotation (there were ${n})`);
    }
  }
  const summary = rendered(j.phases.map((p) => p.summary || '').join('\n'));
  for (const s of ex['summary-includes'] || []) check(summary.includes(s), `the job summary shows ${JSON.stringify(s)}`);
  for (const s of ex['summary-excludes'] || []) check(!summary.includes(s), `the job summary does not show ${JSON.stringify(s)}`);
  const all = j.phases.flatMap((p) => p.annotations);
  for (const a of ex.annotations || []) {
    const article = a.level === 'error' ? 'an' : 'a';
    check(all.some((x) => x.level === a.level && rendered(`${x.title} ${x.message}`).includes(a.includes)), `${article} ${a.level} annotation holds ${JSON.stringify(a.includes)}`);
  }
  for (const level of ex['no-annotations'] || []) {
    const n = all.filter((x) => x.level === level).length;
    check(n === 0, `no ${level} annotation (there were ${n})`);
  }
  return results;
}

// The report: every line masked before it is written anywhere.
function report(j, results) {
  const out = [];
  const say = (line) => out.push(maskText(maskText(line, j.forms).text, j.masks).text);
  say(`ci-harness: job ${j.job.id} of ${j.job.repository}, runs-on ${j.job.runsOn || '(none)'}, run on this machine instead`);
  if (j.job.description) say(`  ${j.job.description}`);
  say(`  RUNNER_TEMP ${j.layout.temp}; GITHUB_WORKSPACE ${j.layout.workspace}; run ${j.run.id}`);
  say(`  stand-ins made for: ${Object.keys(j.standIns).sort().join(', ') || 'none'}`);
  for (const p of j.phases) {
    say(`== ${p.key}: ${p.name}`);
    for (const n of p.notes) say(`  note: ${n}`);
    for (const l of p.log) say(`  ${l.stream === 'stderr' ? '!' : '|'} ${l.line}`);
    say(`  -> ${p.outcome}${p.exit === null ? '' : `, exit ${p.exit}`}`);
  }
  say('== annotations, as the harness reads them');
  for (const p of j.phases) for (const a of p.annotations) say(`${a.level} [${p.key}] ${a.title ? `${a.title}: ` : ''}${a.message}`);
  say('== outputs');
  for (const p of j.phases) for (const [k, v] of Object.entries(p.outputs)) say(`${p.key}: ${k}=${v}`);
  const summaries = j.phases.filter((p) => p.summary !== null);
  say(`== the job summary: ${summaries.length} step summaries${summaries.length > SUMMARIES_SHOWN ? `, of which GitHub shows at most ${SUMMARIES_SHOWN}` : ''}; in summary.md`);
  if (j.leftInTemp.length) say(`== left in RUNNER_TEMP, which the runner's account could not remove: ${j.leftInTemp.join(', ')}`);
  say(`== the job's conclusion: ${j.conclusion}`);
  say('== expectations');
  let failed = 0;
  for (const r of results) {
    say(`${r.ok === null ? 'not shown' : r.ok ? 'pass' : 'FAIL'}: ${r.label}`);
    if (r.ok === false) failed += 1;
  }
  say(`ci-harness: ${failed} failed`);
  const summary = summaries.map((p) => `<!-- ${p.key}: ${p.name} -->\n${maskText(maskText(p.summary, j.forms).text, j.masks).text}`).join('\n');
  return { lines: out, summary, failed };
}

async function runJob(opts) {
  const { job, errors } = loadJob(fs.readFileSync(opts.job, 'utf8'));
  if (!job) throw new Error(`the job description is refused:\n  ${errors.join('\n  ')}`);
  if (typeof process.getuid === 'function' && process.getuid() === 0 && !opts.allowRoot) {
    throw new Error("run as the runner's account, not root: a hosted runner's steps run as its user, who may use sudo");
  }
  const j = new Job(opts, job);
  j.prepare();
  await j.runAll();
  const results = evaluateRun(j);
  const r = report(j, results);
  fs.mkdirSync(opts.out, { recursive: true });
  fs.writeFileSync(path.join(opts.out, 'job.log'), `${r.lines.join('\n')}\n`);
  fs.writeFileSync(path.join(opts.out, 'summary.md'), r.summary);
  fs.writeFileSync(path.join(opts.out, 'result.txt'), `${r.lines.filter((l) => /^(pass|FAIL|not shown): |^ci-harness: \d+ failed$/.test(l)).join('\n')}\n`);
  return { job: j, results, lines: r.lines, failed: r.failed };
}

module.exports = { parseArgs, runJob, evaluateRun, rendered, copyTree, emptyFolder, runProgram };

if (require.main === module) {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (e) {
    process.stderr.write(`${e.message}\n`);
    process.exit(2);
  }
  runJob(opts).then(
    (r) => {
      process.stdout.write(`${r.lines.join('\n')}\n`);
      process.exitCode = r.failed ? 1 : 0;
    },
    (e) => {
      process.stderr.write(`runner.js: ${e.message}\n`);
      process.exitCode = 2;
    },
  );
}
