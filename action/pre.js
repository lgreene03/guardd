'use strict';

// The action's pre, at the start of the job, before any step: check the platform, install Guard's programs into
// /opt/guard, root's alone, with the shell the job's run steps take, then
// start guardd-linux as a systemd service and wait until it is deciding.

const { teller } = require('./lib/commands');
const { readInputs } = require('./lib/inputs');
const { checkPlatform, askedChecks, probeSession } = require('./lib/platform');
const { verifyBinaries, shellScript, settingsJson, takeHolder, checkExisting, install, verifyInstalled } = require('./lib/install');
const { closedPaths, closedCheck, runnerPrograms, programsCheck, jobOf, takeUnit, giveUp, endUnit, stopOurs, unitText, startUnit, unitStatus, readJournal } = require('./lib/unit');
const { parseJournal, readLog } = require('./lib/record');
const { decidePre } = require('./lib/decide');
const { writeState, clearState } = require('./lib/state');
const { step } = require('./lib/step');
const { ARCH, BIN, UNIT, SHELL } = require('./lib/layout');

// Starts of up to 9 s were seen in the test machines; a hosted runner has two
// processors and more in its home.
const START_WAIT_MS = 60_000;
const POLL_MS = 250;
const ENDED_AT_ONCE = 10;
const WARNING = 'warning: ';

function tellChecks(t, mode, checks) {
  for (const c of checks) {
    const line = `${c.what}: ${c.state}${c.detail ? `, ${c.detail}` : ''}`;
    if (c.state === 'missing') (mode === 'enforce' ? t.error : t.warning)(line, 'Guard: a measure is missing');
    else t.info(line);
  }
}

// Wait until guardd-linux has written its start line and its unit is active
// with that same process, until it has ended at once too often to be starting,
// or until START_WAIT_MS has passed.
function waitForStart(sys, sinceMs) {
  const deadline = sys.now() + START_WAIT_MS;
  for (;;) {
    const j = readJournal(sys, sinceMs);
    const s = unitStatus(sys);
    let lines = [];
    if (j.ok) {
      const log = readLog(parseJournal(j.text).entries, sinceMs);
      const start = log.starts[log.starts.length - 1];
      if (start && s.ok && s.props.ActiveState === 'active' && s.props.MainPID === String(start.pid)) {
        return { ok: true, pid: start.pid, warnings: log.other.filter((l) => l.startsWith(WARNING)).map((l) => l.slice(WARNING.length)) };
      }
      lines = [...log.other, ...log.unrecognised].slice(-5);
    }
    const ended = Number(s.props.NRestarts) || 0;
    if (ended >= ENDED_AT_ONCE) return { ok: false, lines, why: `it ended at once ${ended} times` };
    if (sys.now() >= deadline) return { ok: false, lines, why: `not within ${START_WAIT_MS / 1000} s${j.ok ? '' : `; its log could not be read: ${j.error}`}` };
    sys.sleep(POLL_MS);
  }
}

function prepare(sys) {
  const t = teller(sys.out);
  const { inputs, errors } = readInputs(sys.env);
  const { mode } = inputs;
  const enforce = mode === 'enforce';
  const tell = enforce ? t.error : t.warning;
  const notStarted = (why, another = false) => {
    const goesOn = another
      ? "in observe mode the job goes on, and a run step that takes Guard's shell runs by the settings of the Guard already here, refused and failed by it if that is in enforce mode, since one guardd-linux judges the whole machine; it fails if that Guard is not running"
      : 'in observe mode the job goes on, but each run step that takes its shell will fail';
    tell(`Guard did not start: ${why}${enforce ? '' : `; ${goesOn}`}`, 'Guard did not start');
    return enforce ? 1 : 0;
  };
  if (errors.length) {
    for (const e of errors) tell(e, 'Guard: an input is wrong');
    return notStarted('an input is wrong');
  }
  t.info(`mode ${mode}; on a refusal, ${inputs.onBlock}; ${inputs.secretVariables.length} secret variable names given`);

  // The platform, the measures asked for that this build cannot apply, and
  // the runner's folders that guardd-linux and guard-session are to close to
  // sessions.
  const closed = closedPaths(sys.env, sys.lstat, sys.actionDir);
  const programs = runnerPrograms(sys);
  const checks = [...checkPlatform(sys), ...askedChecks(inputs), closedCheck(closed), programsCheck(programs)];
  tellChecks(t, mode, checks);
  const d = decidePre(mode, checks);
  if (d.fail) return notStarted('in enforce mode a missing measure fails the job rather than letting it run unguarded');
  if (!d.install) return notStarted('a measure it cannot do without is missing');

  // Its programs, checked before anything is written.
  const bins = verifyBinaries(sys, ARCH[sys.arch]);
  if (bins.errors.length) {
    for (const e of bins.errors) tell(e, "Guard's programs are refused");
    return notStarted('its programs are refused');
  }
  const unit = takeUnit(sys);
  if (unit.error) return notStarted(unit.error, unit.another);
  if (unit.said) t.warning(unit.said, 'Guard: an earlier job left it running');
  const begun = begin(sys, t, { inputs, bins, closed, programs, notStarted });
  // Nothing of it runs, so another job on this machine may have it.
  if (!begun.runs) for (const e of giveUp(sys)) tell(e, 'Guard: this machine is still kept for this job');
  return begun.exit;
}

// Install Guard and start it, once this job has the claim: whether it runs,
// and the pre's own exit status. Files of Guard's that somebody but root could
// have written, or that do not hold what root wrote, fail the job in either
// mode: root would run them.
function begin(sys, t, { inputs, bins, closed, programs, notStarted }) {
  const { mode } = inputs;
  const enforce = mode === 'enforce';
  const tell = enforce ? t.error : t.warning;
  const not = (why, runs = false) => ({ runs, exit: notStarted(why) });
  const holder = takeHolder(sys);
  if (holder.said) t.info(holder.said);
  const existing = holder.error ? [holder.error] : checkExisting(sys);
  if (existing.length) {
    for (const e of existing) t.error(e, 'Guard: its folder is not root-only');
    return { runs: false, exit: 1 };
  }
  clearState(sys);

  // Hiding the closed folders cannot be observed, only done, and it would
  // break a step that reads them in observe mode, whose purpose is to show
  // what enforce mode would refuse while the job goes on. So guard-session
  // hides them in enforce mode only; in observe mode guardd-linux tells each
  // open a session makes there under R-026 instead. guardd-linux lets a
  // step's own commands through to the files kept readable, the step's
  // script and the artifacts list, so they are named in both modes, and
  // observe mode does not tell a step's read of its own script.
  const hidden = enforce ? closed.paths : [];
  const observed = enforce ? [] : closed.paths;
  const readable = closed.readable;
  const { readOnly, writable } = enforce ? programs : { readOnly: [], writable: [] };
  const keepScript = closed.paths.length > 0;

  // The install, read back before it is trusted.
  const job = jobOf(sys);
  const { run } = job;
  const payload = { files: bins.files, shell: shellScript({ ...inputs, closed: hidden, observed, readable, readOnly, writable, keepScript }), settings: settingsJson(inputs, run) };
  const undone = install(sys, payload);
  for (const e of undone) tell(e, 'Guard: the install failed');
  if (undone.length) return not('it could not be installed');
  const wrong = verifyInstalled(sys, payload);
  if (wrong.length) {
    for (const e of wrong) t.error(e, 'Guard: what is installed is not what was written');
    return { runs: false, exit: 1 };
  }
  t.info(`installed guardd-linux, guard-session and guard-shell in ${BIN}, root's alone`);

  // guardd-linux, as a service, until it says it has started. It comes
  // before the probe, since guard-session asks it to open each session.
  const sinceMs = sys.now();
  const failed = startUnit(sys, unitText({ mode, run, closed: closed.paths }));
  let pid = null;
  if (!failed.length) {
    const w = waitForStart(sys, sinceMs);
    if (w.ok) {
      pid = w.pid;
      for (const line of w.warnings) t.warning(line, 'guardd-linux warned as it started');
    } else {
      failed.push(`guardd-linux did not start: ${w.why}`);
      for (const line of w.lines) failed.push(`guardd-linux said: ${line}`);
    }
  }
  if (!failed.length) {
    const wrote = writeState(sys, { job, mode, onBlock: inputs.onBlock, secretVariables: inputs.secretVariables, unit: UNIT, startedAtMs: sinceMs, mainPid: pid });
    if (wrote) failed.push(wrote);
  }
  if (failed.length) {
    const left = endUnit(sys);
    for (const e of [...failed, ...left]) tell(e, 'Guard did not start');
    return not('guardd-linux is not running', left.length > 0);
  }
  t.info(`guardd-linux is running as ${UNIT}, process ${pid}, in ${mode} mode`);

  // The kernel's and guardd-linux's own answer: a session with every measure
  // applied, the closed folders hidden and the session opened in
  // guardd-linux among them.
  const probe = probeSession(sys, { closed: hidden, readable, readOnly, writable });
  tellChecks(t, mode, [probe]);
  if (probe.state === 'missing') {
    if (enforce) {
      const left = endUnit(sys);
      for (const e of left) tell(e, 'Guard: guardd-linux was not stopped');
      clearState(sys);
      return not('a session could not be made with every measure applied', left.length > 0);
    }
    t.warning(
      'guard-session runs no step while a measure is missing, in observe mode too',
      'Guard: sessions will be refused',
    );
  }
  if (hidden.length) {
    t.info(
      `in each step that takes Guard's shell, nothing under ${hidden.join(', ')} but the step's own script${readable.length ? ` and, read-only, ${readable.join(', ')}` : ''} can be reached, and guardd-linux refuses the step's every other open there (R-026); in a step that names its own shell, guardd-linux refuses the scripts and agents it recognises every open there, but not a rename, removal or hard link, which opens nothing`,
    );
  } else if (closed.paths.length) {
    t.info(
      `in observe mode nothing under ${closed.paths.join(', ')} is hidden from a step: guardd-linux tells each open there that a step's session, or a script or agent it recognises, makes (R-026), but for the step's own script${readable.length ? ` and ${readable.join(', ')}` : ''}, and lets it through`,
    );
  }
  t.info(`each run step that takes the job's default shell runs as a session; the workflow sets it with defaults.run.shell: ${SHELL} {0}`);
  return { runs: true, exit: 0 };
}

const pre = step('pre', prepare, (sys) => {
  const left = stopOurs(sys);
  clearState(sys);
  return left;
});

module.exports = { pre, waitForStart, START_WAIT_MS, WARNING };

if (require.main === module) process.exitCode = pre(require('./lib/system').system());
