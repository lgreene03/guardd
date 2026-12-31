'use strict';

// What the pre started, kept for the main step and the post in a file only
// root can write, /opt/guard/var/state.json, rather than in the runner's own
// state for actions, so no step without root can change it.

const { STATE, TOOLS, checkChain, sudo, writeAsRoot } = require('./layout');
const { jobOf, sameJob, isJob } = require('./unit');

function stateJson({ job, mode, onBlock, secretVariables, unit, startedAtMs, mainPid }) {
  return `${JSON.stringify(
    { version: 1, job, mode, on_block: onBlock, secret_variables: secretVariables.length, unit, started_at_ms: startedAtMs, main_pid: mainPid },
    null,
    2,
  )}\n`;
}

function writeState(sys, fields) {
  return writeAsRoot(sys, STATE, Buffer.from(stateJson(fields)), '0644');
}

// A state left by an earlier job on a reused machine must never be read as
// this job's.
function clearState(sys) {
  sudo(sys, [TOOLS.rm, '-f', '--', STATE]);
}

// This job's state, or why there is none: the file and every folder above it
// root's alone, its form as written, and the job this one, by its names and by
// the runner's process for it.
function readState(sys) {
  const problems = checkChain(sys.lstat, STATE, { file: true });
  if (problems.length) return { state: null, why: problems[0] };
  const bytes = sys.readFile(STATE);
  let s;
  try {
    s = JSON.parse(bytes ? bytes.toString('utf8') : '');
  } catch {
    return { state: null, why: `${STATE} could not be read` };
  }
  const ok =
    s !== null &&
    typeof s === 'object' &&
    s.version === 1 &&
    isJob(s.job) &&
    (s.mode === 'enforce' || s.mode === 'observe') &&
    (s.on_block === 'fail' || s.on_block === 'tell') &&
    Number.isSafeInteger(s.secret_variables) &&
    typeof s.unit === 'string' &&
    Number.isSafeInteger(s.started_at_ms) &&
    Number.isSafeInteger(s.main_pid) &&
    s.main_pid > 0;
  if (!ok) return { state: null, why: `${STATE} is not in the form the pre writes` };
  if (!sameJob(s.job, jobOf(sys))) return { state: null, why: `${STATE} is from another job` };
  return { state: s, why: null };
}

module.exports = { stateJson, writeState, clearState, readState };
