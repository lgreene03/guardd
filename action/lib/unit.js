'use strict';

// guardd-linux as a systemd service for the job, from the daemon's unit,
// packaging/linux/guardd-linux.service:
// restarted at once however often it ends, its lines in the journal.
//
// The unit is a runtime one, in /run/systemd/system: never enabled, and gone
// at the next boot. Started by systemd, guardd-linux is no step's child and
// carries none of a step's environment, so the runner's end-of-job clean-up,
// which kills processes carrying the job's RUNNER_TRACKING_ID, should pass it
// by. The forms used of systemctl and journalctl have run in the Ubuntu test
// machine, not yet on a hosted runner, but for the time limits, --sync,
// --since and --output-fields.

const crypto = require('node:crypto');
const { BIN, TOOLS, CLAIM, CLAIM_LOCK, UNIT, UNIT_FOLDER, UNIT_PATH, INSTALLED_UNIT, DECISION_LOG, chain, checkChain, sudo, failure, writeAsRoot } = require('./layout');

// How often guardd-linux writes its counts: the heartbeat that bounds how
// long a gap in its log can hide.
const STATS_EVERY_S = 5;

// How long systemd gives guardd-linux to end before it kills it. A cancelled
// job's post has five minutes in all.
const STOP_S = 20;

// A run id for guardd-linux's records, from the runner's variables: words to
// read it by, holding only letters, digits, `.`, `_` and `-`, so that it is a
// single safe word in the unit's ExecStart line, where `%`, `$`, quotes and
// spaces mean something, and a digest of the names exactly as they are, since
// those words are cut and two jobs may share them. Two jobs of one matrix have
// the same names but for the runner's.
function runIdOf(env) {
  const names = ['GITHUB_REPOSITORY', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT', 'GITHUB_JOB', 'RUNNER_NAME'].map((n) => String(env[n] || ''));
  const part = (v, fallback) => v.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 40) || fallback;
  const digest = crypto.createHash('sha256').update(JSON.stringify(names)).digest('hex').slice(0, 16);
  return `github-${part(names[1], 'run')}-${part(names[2], '1')}-${part(names[3], 'job')}-${digest}`;
}

// The job's command files. Their folders are
// closed to sessions with the runner's temporary folder. GITHUB_ARTIFACTS,
// where a step declares workflow artifacts, is a fresh file for each step,
// and no page opened says in which folder: its folder is closed as the pre
// finds it, as the others' are.
const COMMAND_FILES = ['GITHUB_ENV', 'GITHUB_PATH', 'GITHUB_OUTPUT', 'GITHUB_STEP_SUMMARY', 'GITHUB_STATE', 'GITHUB_ARTIFACTS'];

// The read-only file of the job's workflow artifacts, names and digests,
// which the runner updates after each step.
// It is no credential, so a session keeps it readable where it is below a
// closed folder.
const ARTIFACTS_LIST = 'GITHUB_ARTIFACTS_LIST';

// A path that is one safe word in the unit's ExecStart line, where `%`, `$`,
// quotes and spaces mean something, and that guardd-linux takes for
// --closed: absolute, of letters, digits, `.`, `_`, `-` and `/`, with no
// `.` or `..` part, and two parts deep or more, so never / or /tmp.
function safePath(p) {
  return typeof p === 'string' && /^(\/[A-Za-z0-9._-]+){2,}$/.test(p) && !p.split('/').some((part) => part === '.' || part === '..');
}

const holds = (p, inner) => Boolean(inner) && (inner === p || inner.startsWith(`${p}/`));
const neededBy = (env) => [['/tmp', '/tmp'], ['the home folder', env.HOME], ['the workspace', env.GITHUB_WORKSPACE]];

// Why the folder `p` cannot be closed to sessions, or kept from their
// changes, or null: `needed` are the places they must have.
function folderProblem(env, lstat, p, needed) {
  if (!safePath(p)) return "is not an absolute path of letters, digits, '.', '_', '-' and '/', two parts deep or more";
  const st = lstat(p);
  if (!st || st.link || !st.dir) return 'is not a folder';
  if (chain(p).some((q) => (lstat(q) || {}).link)) return 'is reached through a symbolic link, so its path is not its real path';
  const held = needed.find(([, inner]) => holds(p, inner));
  return held ? `holds ${held[0]}, which sessions need` : null;
}

// The paths guardd-linux and guard-session close to sessions (R-026): the
// runner's temporary folder, RUNNER_TEMP, and the folder of each command file
// the pre's own environment names, each once. Where the
// runner keeps the command files is its own choice: the stand-ins here keep
// them in RUNNER_TEMP's _runner_file_commands, which is unverified on a
// hosted runner, so each folder is given as the pre finds it. Each must be a
// folder reached through no symbolic link, so that the path given is its
// real path: the one guardd-linux and guard-session close, and the one the
// checks below compare. Each problem is named, never a value: no
// RUNNER_TEMP; no command file named; or a path that is not a safe word,
// not a folder, reached through a link, or that holds /tmp, the home folder
// or the workspace, which closing would refuse sessions their own work.
//
// `readable` is the file GITHUB_ARTIFACTS_LIST names, where it is below a
// closed path, for guard-session to keep readable in the step. It too is
// taken from the pre's own environment alone, and passed only as a safe
// word that is no symbolic link and is reached through none, so that its
// path is its real path; anything else is a problem like the folders'. It
// need not be there yet: the runner updates it after each step.
//
// `actionDir` is this action's own folder, which the runner's account owns on
// a hosted runner, and a session runs as that account: one that could write
// there could rewrite the post, which then says what it likes. It is closed
// too unless it is root's alone. Closing it holds what is in it;
// guard-session is to hold each folder above it in its place as well.
function closedPaths(env, lstat, actionDir) {
  const paths = [];
  const readable = [];
  const problems = [];
  // `what` names the path in a problem: RUNNER_TEMP, or a command file's folder.
  const add = (what, p) => {
    const why = folderProblem(env, lstat, p, neededBy(env));
    if (why) problems.push(`${what} ${why}`);
    else if (!paths.includes(p)) paths.push(p);
  };
  const temp = String(env.RUNNER_TEMP || '').replace(/\/+$/, '');
  if (!temp) problems.push('RUNNER_TEMP is not set');
  else add('RUNNER_TEMP', temp);
  const named = COMMAND_FILES.filter((name) => env[name]);
  if (named.length === 0) problems.push(`none of ${COMMAND_FILES.join(', ')} is set`);
  for (const name of named) {
    const i = env[name].lastIndexOf('/');
    add(`${name}'s folder`, i > 0 ? env[name].slice(0, i) : '');
  }
  if (actionDir && checkChain(lstat, actionDir).length) add("this action's own folder", actionDir);
  const list = env[ARTIFACTS_LIST];
  if (list) {
    if (!safePath(list)) problems.push(`${ARTIFACTS_LIST} is not an absolute path of letters, digits, '.', '_', '-' and '/', two parts deep or more`);
    else if ((lstat(list) || {}).link) problems.push(`${ARTIFACTS_LIST} is a symbolic link, so its path is not its real path`);
    else if (chain(list).some((q) => (lstat(q) || {}).link)) problems.push(`${ARTIFACTS_LIST} is reached through a symbolic link, so its path is not its real path`);
    else if (paths.some((p) => list.startsWith(`${p}/`))) readable.push(list);
  }
  return { paths, readable, problems };
}

// What the links in `_actions` lead to outside it. The runner puts an action at
// OWNER/REPOSITORY/REF there, a ref of several names, such as releases/v1, in
// as many folders, or, set so, a link there to a cache of its own, whose files
// a session could change by their own path. An action it unpacked has a file
// REF.completed beside it, and what links that one holds are its own business.
const MOST_NAMES = 20_000;
function linkedActions({ lstat, readdir, realpath }, actions) {
  const [targets, problems] = [[], []];
  let names = 0;
  // `above` is how many names below _actions `dir` is.
  const look = (dir, above) => {
    const here = readdir(dir);
    if (!here) return problems.push(`${dir} could not be read, so where the actions in it are is not known`);
    names += here.length;
    if (names > MOST_NAMES) return problems.push(`${actions} holds more than ${MOST_NAMES} names, so where its actions are is not known`);
    const beside = new Set(here);
    for (const name of here) {
      const p = `${dir}/${name}`;
      const st = lstat(p);
      const isRef = above >= 2;
      if (!st) problems.push(`${p} could not be looked at, so whether it is a link is not known`);
      else if (st.link) {
        const to = realpath(p);
        if (!to) problems.push(`${p} is a link that leads nowhere, so a session could make what the runner finds there`);
        else if (!holds(actions, to) && !targets.includes(to)) {
          targets.push(to);
          if (!isRef && (lstat(to) || {}).dir) look(to, above + 1);
        }
      } else if (st.dir && !(isRef && beside.has(`${name}.completed`))) look(p, above + 1);
      if (names > MOST_NAMES) return undefined;
    }
    return undefined;
  };
  look(actions, 0);
  return { targets, problems };
}

// The folders sessions may read and never change: the runner's own programs,
// since the runner starts every action's post with the node there, and the
// job's actions, `_actions` in the runner's work folder, since each one's post
// runs outside every session, before this one's; with what links there lead to.
// `writable` is what they must
// still be able to change inside those.
//
// The runner is known by `sys.node`, which runs this, and by `sys.parent`,
// the program that started it, as the first may be a link's end somewhere
// else; one that is root's alone needs nothing. The runner keeps node in
// `externals` and its own programs in `bin`, or under those names with a
// version once it has updated itself, with links to the newest in its own
// folder, so the whole of that folder is meant, and its work folder may be
// inside it. Where the whole would take from sessions what they need, the
// folders of programs are named alone, and a link in the place of either is a
// problem, since a session could replace it.
function runnerPrograms(sys) {
  const { env, lstat, node, parent, actionDir } = sys;
  const above = (p) => p.slice(0, p.lastIndexOf('/'));
  const work = above(String(env.RUNNER_TEMP || '').replace(/\/+$/, ''));
  const [readOnly, writable, problems] = [[], [], []];
  const add = (p, needed) => {
    if (readOnly.some((q) => holds(q, p)) && !writable.some((w) => holds(w, p))) return;
    const why = folderProblem(env, lstat, p, needed);
    const said = `${p} ${why}`;
    if (!why) readOnly.push(p);
    else if (!problems.includes(said)) problems.push(said);
  };
  const keep = (program, form, parts) => {
    if (!checkChain(lstat, program, { file: true }).length) return;
    const root = (form.exec(program) || [])[1];
    const kept = root && work.startsWith(`${root}/`) && holds(work, env.GITHUB_WORKSPACE);
    const needed = neededBy(env).filter(([, inner]) => !(kept && inner === env.GITHUB_WORKSPACE));
    if (root && !folderProblem(env, lstat, root, needed)) {
      add(root, needed);
      if (kept && !writable.includes(work)) writable.push(work);
    } else {
      for (const p of root ? parts(root) : [above(program)]) add(p, neededBy(env));
    }
  };
  keep(node, /^(\/.*)\/externals[^/]*\//, (root) => [`${root}/externals`, `${root}/bin`]);
  if (parent) keep(parent, /^(\/.*)\/bin[^/]*\/[^/]+$/, () => [above(parent)]);
  else problems.push("the runner's own process, which started this action, could not be read");
  const actions = `${work}/_actions`;
  const linked = lstat(actions) ? linkedActions(sys, actions) : { targets: [], problems: [] };
  if (String(actionDir).startsWith(`${actions}/`) || linked.targets.some((p) => holds(p, actionDir))) {
    for (const p of [actions, ...linked.targets]) add(p, neededBy(env));
    problems.push(...linked.problems);
  } else problems.push("this action's own folder is not in the work folder's _actions, so where the job's other actions are is not known");
  return problems.length ? { readOnly: [], writable: [], problems } : { readOnly, writable, problems };
}

function programsCheck({ readOnly, problems }) {
  return {
    what: "the runner's own programs and the job's actions, read-only in sessions",
    state: problems.length ? 'missing' : 'ok',
    detail: problems.length ? problems.join('; ') : readOnly.join(', '),
    blocking: false,
  };
}

// The closed paths as one of the pre's checks: missing, as a platform's
// missing measure is, when any problem was found.
function closedCheck({ paths, readable = [], problems }) {
  const kept = readable.length ? `; kept readable in them: ${readable.join(', ')}` : '';
  return {
    what: "the runner's temporary folder, the job's command files and this action, closed to sessions",
    state: problems.length ? 'missing' : 'ok',
    detail: problems.length ? problems.join('; ') : `${paths.join(', ')}${kept}`,
    blocking: false,
  };
}

// The start of a process, from its /proc/PID/stat, or null. The program's
// name, in brackets, may hold anything; the start is the 20th field after it.
function startIn(stat) {
  const m = /^\d+ \(.*\) (.*)$/s.exec(String(stat).trim());
  const start = m ? m[1].split(' ')[19] : undefined;
  return /^\d+$/.test(start || '') ? start : null;
}

// This job, by its run id and by the runner's process for it, which outlives
// every step: its number and its start, since numbers are given again.
function jobOf(sys) {
  const stat = sys.readFile(`/proc/${sys.ppid}/stat`);
  return { run: runIdOf(sys.env), pid: sys.ppid, start: stat && startIn(stat) };
}

const sameJob = (a, b) => a.run === b.run && a.pid === b.pid && a.start === b.start;
const isJob = (c) => c !== null && typeof c === 'object' && typeof c.run === 'string' && Number.isSafeInteger(c.pid) && c.pid > 0 && /^\d+$/.test(c.start || '');

// Whether a job still runs, asked as root, since a machine may hide one
// account's processes from another's: gone only if its process is not there,
// or is another by now. Returns true or false, or why it cannot be told.
function stillRuns(sys, job) {
  const r = sudo(sys, [TOOLS.cat, '--', `/proc/${job.pid}/stat`]);
  const why = failure(r);
  if (why) return /: No such (file or directory|process)$/.test(why) ? false : why;
  const start = startIn(r.stdout);
  return start === null ? 'its process has no start that can be read' : start === job.start;
}

// The claim: who has it, and its text exactly, `text` empty where there is
// none. `job` is null where it cannot be trusted or read.
function claimOf(sys) {
  if (!sys.lstat(CLAIM)) return { text: '', job: null };
  const bytes = checkChain(sys.lstat, CLAIM, { file: true }).length ? null : sys.readFile(CLAIM);
  const text = String(bytes || '').trim();
  try {
    const job = JSON.parse(text);
    return { text, job: isJob(job) ? job : null };
  } catch {
    return { text: text || '?', job: null };
  }
}

// Change the claim from `was` to `now`, each its text, empty for none, in one
// step that no other job's action can come between. Returns why not, with
// whether it is that another job has it, or null.
const SWAP = [
  'now=$(cat -- "$1" 2> /dev/null)',
  '[ "$now" = "$2" ] || exit 3',
  '[ -n "$3" ] || exec rm -f -- "$1"',
  'umask 022 && printf "%s\\n" "$3" > "$1.new" && exec mv -f -- "$1.new" "$1"',
].join('\n');
// The lock is made for root alone, as whoever can open it can hold it.
const LOCKED = 'umask 077 && exec "$1" -w 20 -E 4 "$2" "$3" -c "$4" sh "$5" "$6" "$7"';
function swapClaim(sys, was, now) {
  const r = sudo(sys, [TOOLS.sh, '-c', LOCKED, 'sh', TOOLS.flock, CLAIM_LOCK, TOOLS.sh, SWAP, CLAIM, was, now]);
  if (!r.error && r.status === 3) return { error: 'another job on this machine took it at this moment', another: true };
  if (!r.error && r.status === 4) return { error: 'another job on this machine kept its lock too long', another: true };
  const why = failure(r);
  return why && { error: `${CLAIM} could not be written: ${why}` };
}

// Whether this job may start Guard here, and if so the claim is its own from
// then on. A hosted runner is this job's alone; a machine that is kept may
// have Guard installed for all its jobs, running or not, or another runner's
// job under Guard now, which this one must neither stop nor write over. What
// a job that has ended left running is stopped. Returns what is wrong, with
// nothing changed, and whether it is that another Guard is here, or what was
// done.
function takeUnit(sys) {
  const installed = unitStatus(sys, INSTALLED_UNIT);
  if (!installed.ok) return { error: `systemd could not be asked whether Guard is installed here: ${installed.error}` };
  if (installed.props.LoadState !== 'not-found') {
    return { error: `Guard is installed on this machine already, as ${INSTALLED_UNIT}, running or not, and this action would write over it: leave this action out of the workflow and keep the installed Guard's shell`, another: true };
  }
  const me = jobOf(sys);
  if (!isJob(me)) return { error: "the runner's process for this job could not be read, so this job's Guard could not be told from another's" };
  const { text, job } = claimOf(sys);
  const ends = `once no job runs on this machine, sudo systemctl stop ${UNIT} ends it, and sudo rm -f ${CLAIM} forgets it`;
  if (job) {
    const runs = stillRuns(sys, job);
    if (runs === true) return { error: `Guard is running for another job on this machine, ${job.run}, or this workflow lists the action twice: one job at a time can have it`, another: true };
    if (runs !== false) return { error: `Guard was started here by another job, ${job.run}, and whether that job still runs could not be told: ${runs}; ${ends}`, another: true };
  }
  const running = unitStatus(sys);
  if (!running.ok) return { error: `systemd could not be asked whether Guard runs here already: ${running.error}` };
  const idle = ['inactive', 'failed'].includes(running.props.ActiveState);
  if (!job && (text || !idle)) return { error: `${text ? `${CLAIM} is there` : `${UNIT} is running`}, and which job made it so is not known: ${ends}`, another: true };
  const refused = swapClaim(sys, text, JSON.stringify(me));
  if (refused) return refused;
  if (idle) return {};
  const left = stopUnit(sys);
  if (!left.length) return { said: `stopped the Guard a job that has ended left running, ${job.run}` };
  return { error: [`Guard was left running by a job that has ended, ${job.run}, and could not be stopped: ${left[0]}`, ...giveUp(sys)].join('; '), another: true };
}

// Give the claim up, if it is this job's. Returns what went wrong.
function giveUp(sys) {
  const { text, job } = claimOf(sys);
  const why = job && sameJob(job, jobOf(sys)) ? swapClaim(sys, text, '') : null;
  return why ? [why.error] : [];
}

// Stop this job's guardd-linux, and give the claim up once it has ended.
// Returns what went wrong.
function endUnit(sys) {
  const left = stopUnit(sys);
  return left.length ? left : giveUp(sys);
}

// The same, if the claim says this job has it.
function stopOurs(sys) {
  const { job } = claimOf(sys);
  return job && sameJob(job, jobOf(sys)) ? endUnit(sys) : [];
}

function unitText({ mode, run, closed = [] }) {
  if (mode !== 'enforce' && mode !== 'observe') throw new Error(`mode ${JSON.stringify(mode)}`);
  if (!/^[A-Za-z0-9._-]+$/.test(run)) throw new Error(`run id ${JSON.stringify(run)}`);
  for (const p of closed) if (!safePath(p)) throw new Error(`closed path ${JSON.stringify(p)}`);
  const closing = closed.map((p) => ` --closed ${p}`).join('');
  return [
    "# guardd-linux for one CI job, written by Guard's action. A runtime unit:",
    '# never enabled, and gone at the next boot.',
    '# fanotify lets every open still waiting through when its listener ends,',
    '# so systemd starts it again at once, however often it ends. Its lines go',
    "# to the journal, where the action's post reads them.",
    '',
    '[Unit]',
    'Description=Guard for this CI job: guardd-linux (prototype)',
    'After=local-fs.target',
    '# Never give up restarting it.',
    'StartLimitIntervalSec=0',
    '',
    '[Service]',
    'Type=simple',
    `ExecStart=${BIN}/guardd-linux --${mode} --marks filesystem --default-roots --stats-every ${STATS_EVERY_S} --run ${run}${closing}`,
    'Restart=always',
    'RestartSec=0',
    '# Its own process alone is ended with it: a daemon that ends itself, stuck,',
    '# first starts what refuses a session its files until the next one judges.',
    'KillMode=process',
    `TimeoutStopSec=${STOP_S}`,
    '# Each event waiting for its answer holds a descriptor.',
    'LimitNOFILE=1048576',
    '# The last process the kernel ends when memory runs out.',
    'OOMScoreAdjust=-1000',
    '# Its share of the processors while others keep them busy: ten times the usual',
    "# against the system's other services, a job's among them, and a priority over",
    '# what shares its cgroup or, with no cpu controller, its autogroup. Set by',
    '# systemd, so the daemon needs no capability for them.',
    'CPUWeight=1000',
    'Nice=-10',
    'StandardOutput=journal',
    'StandardError=journal',
    "# The record is the job's summary: none of it may be dropped for a burst.",
    'LogRateLimitIntervalSec=0',
    '',
  ].join('\n');
}

// Write the unit and start it.
function startUnit(sys, text) {
  const problems = checkChain(sys.lstat, UNIT_FOLDER);
  if (problems.length) return problems;
  const wrote = writeAsRoot(sys, UNIT_PATH, Buffer.from(text), '0644');
  if (wrote) return [wrote];
  for (const args of [[TOOLS.systemctl, 'daemon-reload'], [TOOLS.systemctl, 'start', UNIT]]) {
    const why = failure(sudo(sys, args));
    if (why) return [`${args.slice(1).join(' ')} failed: ${why}`];
  }
  return [];
}

function stopUnit(sys) {
  const why = failure(sudo(sys, [TOOLS.systemctl, 'stop', UNIT], { seconds: STOP_S + 15 }));
  if (!why) return [];
  // systemd fails to stop a unit it never loaded, which runs nothing.
  const s = unitStatus(sys);
  return !(s.ok && ['inactive', 'failed'].includes(s.props.ActiveState)) ? [`systemctl stop ${UNIT} failed: ${why}`] : [];
}

// `systemctl show`'s KEY=VALUE lines.
function parseShow(text) {
  const props = {};
  for (const line of String(text).split('\n')) {
    const i = line.indexOf('=');
    if (i > 0) props[line.slice(0, i)] = line.slice(i + 1);
  }
  return props;
}

function unitStatus(sys, unit = UNIT) {
  const args = [TOOLS.systemctl, 'show', unit];
  for (const p of ['LoadState', 'ActiveState', 'SubState', 'MainPID', 'NRestarts']) args.push('-p', p);
  const r = sudo(sys, args, { seconds: 15 });
  const why = failure(r);
  return why ? { ok: false, error: why, props: {} } : { ok: true, props: parseShow(r.stdout) };
}

// Have journald write out what it still holds, so that a read after this has
// every line said before it.
function syncJournal(sys) {
  return failure(sudo(sys, [TOOLS.journalctl, '--sync'], { seconds: 30 }));
}

// The unit's journal from `sinceMs` on, one JSON object a line, with the
// fields record.js reads alone. --all keeps long and unprintable ones whole.
function readJournal(sys, sinceMs) {
  const args = [`--unit=${UNIT}`, `--since=@${Math.floor(sinceMs / 1000)}`, '--output=json', '--output-fields=MESSAGE,_PID,_LINE_BREAK', '--all', '--no-pager', '--quiet'];
  const r = sudo(sys, [TOOLS.journalctl, ...args], {
    seconds: 90,
    maxBuffer: 256 * 1024 * 1024,
  });
  const why = failure(r);
  return why ? { ok: false, error: why, text: '' } : { ok: true, text: r.stdout };
}

// The decision log, root's alone, read as root, where guardd-linux says it
// keeps one (`decisionLogOf` in record.js); never because its folder is
// there, since the folder may hold other parts of Guard's files.
function readDecisionLog(sys) {
  const r = sudo(sys, [TOOLS.cat, '--', DECISION_LOG], { seconds: 60, maxBuffer: 256 * 1024 * 1024 });
  const why = failure(r);
  return why ? { ok: false, error: why, text: '' } : { ok: true, text: r.stdout };
}

module.exports = {
  STATS_EVERY_S,
  SWAP,
  LOCKED,
  COMMAND_FILES,
  ARTIFACTS_LIST,
  safePath,
  closedPaths,
  closedCheck,
  runnerPrograms,
  programsCheck,
  runIdOf,
  jobOf,
  sameJob,
  isJob,
  takeUnit,
  giveUp,
  endUnit,
  stopOurs,
  unitText,
  startUnit,
  stopUnit,
  parseShow,
  unitStatus,
  syncJournal,
  readJournal,
  readDecisionLog,
};
