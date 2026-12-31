'use strict';

// The decisions: whether the pre installs and starts Guard, whether Guard
// stayed up, and whether the job fails.

const { UNIT } = require('./layout');
const { STATS_EVERY_S } = require('./unit');

// How long guardd-linux may have written nothing before its record is taken as
// cut off: many times the interval of its counts, so a busy machine is not.
const SILENT_MS = 60_000;

// In enforce mode a missing measure fails the job rather than letting it run
// unguarded; in observe mode it is told, and Guard is installed unless a
// blocking one, without which nothing can run, is missing.
function decidePre(mode, checks) {
  const missing = checks.filter((c) => c.state === 'missing');
  if (missing.length === 0) return { install: true, fail: false };
  if (mode === 'enforce') return { install: false, fail: true };
  return { install: !missing.some((c) => c.blocking), fail: false };
}

// How many gaps are told one by one, the first of them.
const GAPS_TOLD = 5;

// Every sign that guardd-linux was not running for the whole job: no state
// from this job's pre, its unit not active, a restart counted by systemd, a
// main process other than the one the pre started, other than one start in
// its log, or a gap where its lines pass to another process. Without `log`,
// only the unit is asked, as the main step does.
function upProblems({ state, status, log, journalError, nowMs }) {
  if (!state) return ['Guard was not started in this job'];
  const problems = [];
  if (!status.ok) {
    problems.push(`systemd could not be asked about ${UNIT}: ${status.error}`);
  } else {
    const p = status.props;
    if (p.ActiveState !== 'active') problems.push(`guardd-linux is not running: its unit is ${p.ActiveState || 'unknown'}`);
    const restarts = Number(p.NRestarts);
    if (Number.isFinite(restarts) && restarts > 0) problems.push(`systemd restarted guardd-linux ${restarts} time${restarts === 1 ? '' : 's'}`);
    if (String(p.MainPID) !== String(state.main_pid)) {
      problems.push(`guardd-linux is not the process the pre started: ${state.main_pid} then, ${p.MainPID || 'none'} now`);
    }
  }
  if (journalError) problems.push(`its record could not be read, so its refusals are lost: ${journalError}`);
  if (log) {
    if (log.starts.length !== 1) problems.push(`its log shows ${log.starts.length} starts in this job, not one`);
    for (const g of log.gaps.slice(0, GAPS_TOLD)) {
      problems.push(
        `it was gone for at most ${((g.toMs - g.fromMs) / 1000).toFixed(1)} s, from ${new Date(g.fromMs).toISOString()} to ${new Date(g.toMs).toISOString()}, process ${g.before} then ${g.after}`,
      );
    }
    const silent = nowMs - log.lastMs;
    if (log.lines && silent > SILENT_MS) problems.push(`its record stops ${Math.round(silent / 1000)} s before the end of the job, though it writes a line every ${STATS_EVERY_S} s`);
    const more = log.gaps.length - GAPS_TOLD;
    if (more > 0) problems.push(`it was gone ${more} more time${more === 1 ? '' : 's'}`);
  }
  return problems;
}

// Whether the post fails the job. In enforce mode it does if Guard was not
// running throughout, and, with on-block fail, if anything was refused:
// guard-session fails the step of a refusal itself, but a step that names its
// own shell has no guard-session, and its refusals are seen here alone.
// In observe mode nothing fails; everything is told as a warning.
function decidePost({ mode, onBlock, problems, refused }) {
  const reasons = [];
  if (mode === 'enforce') {
    if (problems > 0) reasons.push('Guard was not running for the whole job');
    if (refused > 0 && onBlock === 'fail') reasons.push(`Guard refused ${refused} time${refused === 1 ? '' : 's'} in this job, and on-block is fail`);
  }
  return { fail: reasons.length > 0, reasons };
}

module.exports = { decidePre, upProblems, decidePost };
