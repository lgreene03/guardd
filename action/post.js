'use strict';

// The action's post, at the end of the job, run even after a failed step:
// read guardd-linux's own
// record, check that it stayed up, make an annotation for each rule and
// program refused, write the job summary, decide whether the job fails, then
// stop guardd-linux.

const { teller } = require('./lib/commands');
const { readInputs } = require('./lib/inputs');
const { readState } = require('./lib/state');
const { unitStatus, syncJournal, readJournal, readDecisionLog, endUnit, stopOurs } = require('./lib/unit');
const { parseJournal, readLog, addRecords, decisionLogOf, countedRefusals, untold } = require('./lib/record');
const { upProblems, decidePost } = require('./lib/decide');
const { annotations, summaryMarkdown, countedMore } = require('./lib/summary');
const { step } = require('./lib/step');
const { DECISION_LOG } = require('./lib/layout');

// GitHub gives a cancelled job's steps five minutes in all. Everything that is
// read ends within the first, and guardd-linux is stopped within the second,
// so that even a slow reading leaves the time to stop it; a program that has
// to be killed may take 20 s more.
const READ_S = 180;
const POST_S = 240;

function finish(whole) {
  const sys = { ...whole, until: whole.until - (POST_S - READ_S) * 1000 };
  const t = teller(sys.out);
  const { state, why } = readState(sys);
  const asked = readInputs(sys.env).inputs;
  const mode = state ? state.mode : asked.mode;
  const onBlock = state ? state.on_block : asked.onBlock;
  const tell = mode === 'enforce' ? t.error : t.warning;

  // The record and the unit, read before guardd-linux is stopped, so the
  // stop is not taken for a gap.
  let log = null;
  let unread = false;
  let problems;
  if (state) {
    const status = unitStatus(sys);
    const unsynced = syncJournal(sys);
    if (unsynced) t.warning(`the journal could not be written out, so its last lines may be missing from the record: ${unsynced}`, 'Guard: part of the record may be missing');
    const nowMs = sys.now();
    const j = readJournal(sys, state.started_at_ms);
    let journalError = null;
    let said = null;
    if (j.ok) {
      const parsed = parseJournal(j.text);
      log = readLog(parsed.entries, state.started_at_ms);
      log.malformed += parsed.malformed;
      said = decisionLogOf(parsed.entries);
    } else {
      journalError = j.error;
    }
    problems = upProblems({ state, status, log, journalError, nowMs });
    // Where guardd-linux says it keeps a decision log, as a self-hosted
    // runner's install has it, the records are there and not in the
    // journal; one that cannot be read, or that it could not open, counts
    // nothing, so it is a fault, never zero refusals. Only Guard's own path
    // is read as root.
    unread = Boolean(said);
    if (said && said.lost) {
      problems.push(`guardd-linux kept no decision log, so its refusals are not known: it could not open ${said.lost}`);
    } else if (said && said.kept !== DECISION_LOG) {
      problems.push(`guardd-linux keeps its decision log at ${said.kept}, not ${DECISION_LOG}, so its refusals are not read`);
    } else if (said) {
      const d = readDecisionLog(sys);
      unread = !d.ok;
      if (d.ok && log) addRecords(log, d.text, state.started_at_ms);
      else if (!d.ok) problems.push(`its decision log, ${DECISION_LOG}, could not be read, so its refusals are not known: ${d.error}`);
    }
  } else {
    problems = [`Guard was not started in this job: ${why}`];
  }

  const refusals = log ? log.refusals : [];
  // The larger of what the record tells and what guardd-linux counted: a line
  // that was lost must not make a refusal look like none.
  const refused = log ? Math.max(refusals.length, countedRefusals(log)) : 0;
  const d = decidePost({ mode, onBlock, problems: problems.length, refused });
  // What fails the job first, then each fault, then the refusals, since GitHub
  // makes annotations of a step's first few alone.
  for (const r of d.reasons) t.error(`the job fails: ${r}`, 'Guard fails the job');
  for (const p of problems) tell(p, 'Guard was not running throughout');
  if (refused > refusals.length) t.warning(`${countedMore(refused, refusals.length)}, so what it refused is not all known`, 'Guard: part of the record is missing');
  if (log && untold(log)) t.warning(`guardd-linux says ${untold(log)} lines or records of its own were lost, so the job summary may lack them`, 'Guard: part of the record is missing');
  for (const a of annotations(refusals, mode, t.room(mode === 'enforce' ? 'error' : 'warning'))) (a.level === 'error' ? t.error : t.warning)(a.message, a.title);
  if (log && (log.malformed || log.unrecognised.length)) {
    t.warning(
      `${log.malformed} lines of guardd-linux's record could not be read, and ${log.unrecognised.length} had a form Guard does not know; the job summary says more`,
      'Guard: part of the record is unreadable',
    );
  }

  const summaryFile = sys.env.GITHUB_STEP_SUMMARY;
  if (summaryFile) {
    const text = summaryMarkdown({ mode, onBlock, secretVariables: state ? state.secret_variables : asked.secretVariables.length, log, problems });
    try {
      sys.appendFile(summaryFile, text);
    } catch (e) {
      t.warning(`the job summary could not be written: ${e.message}`, 'Guard: no job summary');
    }
  } else {
    t.warning('GITHUB_STEP_SUMMARY is not set, so no job summary was written', 'Guard: no job summary');
  }

  // Stopped whenever this job has it, even if the pre never finished or its
  // state cannot be trusted, so a machine that is kept is not left with it
  // running; another job's is that job's to stop.
  for (const p of state ? endUnit(whole) : stopOurs(whole)) t.warning(p, 'Guard: guardd-linux was not stopped');
  if (!d.fail && (!log || unread || refused > refusals.length)) t.info(`the job goes on, in ${mode} mode; what it refused, or would have, is not ${log ? 'all ' : ''}known`);
  else if (!d.fail) t.info(`${refusals.length} refusal${refusals.length === 1 ? '' : 's'} recorded in ${mode} mode; the job summary lists each`);
  else t.info(`the job fails: ${d.reasons.join('; ')}`);
  return d.fail ? 1 : 0;
}

const post = (sys) => step('post', finish, stopOurs)({ ...sys, until: sys.now() + POST_S * 1000 });

module.exports = { post };

if (require.main === module) process.exitCode = post(require('./lib/system').system());
