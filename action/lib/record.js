'use strict';

// guardd-linux's own log, as the journal keeps it: the record the job
// summary is written from.
//
// guardd-linux writes every line to standard output, which its unit sends to
// the journal (crates/linux-client/src/daemon.rs). A line is either a
// decision-log record, one JSON object in the form `model::Record` writes, or
// one of its own lines, which start "guardd-linux: ": its start, its counts
// ("stats ..."), a refusal from the fail-closed path ("late: ...") and
// others. The journal is read as `journalctl --output=json`, one object a
// line, of which only MESSAGE, _PID, _LINE_BREAK and __REALTIME_TIMESTAMP are
// used.
//
// A line that cannot be read is counted, never guessed at.

const PREFIX = 'guardd-linux: ';
const MODES = new Set(['enforce', 'observe']);
const VERDICTS = new Set(['allow', 'deny', 'log']);
const ANSWERS = new Set(['allow', 'deny']);

const isObject = (o) => o !== null && typeof o === 'object' && !Array.isArray(o);

// The journal gives a field that is not printable text as an array of bytes.
function bytesOf(m) {
  if (typeof m === 'string') return Buffer.from(m);
  if (Array.isArray(m) && m.every((b) => Number.isInteger(b) && b >= 0 && b <= 255)) return Buffer.from(m);
  return null;
}

// The journal's lines: each with its time in milliseconds, its process and
// its text. Lines that are not such objects are counted as malformed.
// journald cuts a line at its limit, 48 KiB unless set, which a record of two
// long names can pass; each part but the last says so, and they are put
// together as bytes, since the cut may fall inside a character.
function parseJournal(text) {
  const entries = [];
  let malformed = 0;
  let open = null;
  const close = () => {
    if (open) entries.push({ ms: open.ms, pid: open.pid, message: Buffer.concat(open.parts).toString('utf8') });
    open = null;
  };
  for (const line of String(text).split('\n')) {
    if (line.trim() === '') continue;
    let o;
    try {
      o = JSON.parse(line);
    } catch {
      malformed += 1;
      continue;
    }
    const us = isObject(o) && typeof o.__REALTIME_TIMESTAMP === 'string' && /^\d{1,16}$/.test(o.__REALTIME_TIMESTAMP) ? Number(o.__REALTIME_TIMESTAMP) : NaN;
    const bytes = isObject(o) ? bytesOf(o.MESSAGE) : null;
    if (!Number.isFinite(us) || bytes === null) {
      malformed += 1;
      continue;
    }
    const pid = typeof o._PID === 'string' && /^\d+$/.test(o._PID) ? Number(o._PID) : null;
    if (open && open.pid !== pid) close();
    if (!open) open = { ms: Math.floor(us / 1000), pid, parts: [] };
    open.parts.push(bytes);
    if (o._LINE_BREAK !== 'line-max') close();
  }
  close();
  return { entries, malformed };
}

// What a record's target names, in words for the summary.
function targetOf(t) {
  const str = (v) => (typeof v === 'string' ? v : '(unknown)');
  switch (t.type) {
    case 'file':
    case 'socket':
      return typeof t.alias_of === 'string' ? `${str(t.path)} (another name for ${t.alias_of})` : str(t.path);
    case 'process':
      return str(t.path);
    case 'move':
      return `${str(t.source)} to ${str(t.destination)}`;
    case 'signal':
      return `signal ${Number(t.signal)} to process ${isObject(t.process) ? Number(t.process.pid) : '(unknown)'}`;
    default:
      return String(t.type);
  }
}

// One decision-log record, checked as `model::Record::validate` checks what
// it can see here: the schema, the mode, and an answer that agrees with the
// verdict in that mode. Returns the record in the summary's terms, or why
// not.
function recordOf(o) {
  const bad = (why) => ({ ok: false, why });
  if (!isObject(o)) return bad('not an object');
  if (o.schema !== 1) return bad(`schema ${JSON.stringify(o.schema)}`);
  if (typeof o.ts !== 'string' || Number.isNaN(Date.parse(o.ts))) return bad('no time');
  if (typeof o.run !== 'string' || o.run === '') return bad('no run');
  if (!Number.isSafeInteger(o.seq) || o.seq < 0) return bad('no sequence number');
  if (!MODES.has(o.mode)) return bad('no mode');
  if (typeof o.event !== 'string' || !/^[a-z_]+$/.test(o.event)) return bad('no event');
  if (!VERDICTS.has(o.would) || !ANSWERS.has(o.sent)) return bad('no verdict or answer');
  if (o.event.startsWith('notify_') && o.sent === 'deny') return bad('a notify event cannot be refused');
  // One answered late, by another than the rules, may differ in enforce mode.
  const answer = o.mode === 'enforce' && o.would === 'deny' ? 'deny' : 'allow';
  if (o.sent !== answer && !(o.mode === 'enforce' && o.late === true)) return bad(`answered ${o.sent} for ${o.would} in ${o.mode} mode`);
  if (!(o.rule === undefined || o.rule === null || typeof o.rule === 'string')) return bad('a rule that is not text');
  if (!isObject(o.actor) || typeof o.actor.path !== 'string' || !Number.isSafeInteger(o.actor.pid)) return bad('no actor');
  if (!isObject(o.target) || typeof o.target.type !== 'string') return bad('no target');
  const agent = o.agent === undefined ? null : o.agent;
  if (agent !== null && (!isObject(agent) || typeof agent.kind !== 'string' || typeof agent.session !== 'string')) return bad('an agent tag without a kind or session');
  return {
    ok: true,
    rec: {
      ms: Date.parse(o.ts),
      run: o.run,
      mode: o.mode,
      event: o.event,
      would: o.would,
      rule: typeof o.rule === 'string' ? o.rule : null,
      program: o.actor.path,
      pid: o.actor.pid,
      target: targetOf(o.target),
      kind: agent ? agent.kind : null,
      session: agent ? agent.session : null,
    },
  };
}

// `stats events=1 opens=2 ... log_dropped=0 | decision ...`: the counts
// before the first `|`.
function parseStats(rest) {
  const counts = {};
  for (const word of rest.split(' | ')[0].split(' ').slice(1)) {
    const m = /^([a-z_]+)=(\d+)$/.exec(word);
    if (m) counts[m[1]] = Number(m[2]);
  }
  return counts;
}

// The last count of each process guardd-linux had, added up.
function total(log, names) {
  let n = 0;
  for (const { counts } of log.stats.values()) for (const name of names) n += counts[name] || 0;
  return n;
}

// What guardd-linux counted as refused: at each open or run it judged, from
// the fail-closed path, and by its BPF programs. Counted apart from the lines
// that tell of each, so a line that was lost cannot hide its refusal.
const countedRefusals = (log) => total(log, ['refused', 'late_refused', 'outside_refused']);

// What it says it could not tell: lines its queue would not take, records not
// written, and what its BPF programs' queue would not take.
const untold = (log) => total(log, ['log_dropped', 'records_lost', 'outside_dropped']);

// `late: pid N PATH refused from the fail-closed path after N ms`, with
// ` (observe: allowed)` in observe mode (daemon.rs, `FailClosed::late`).
function parseLate(rest) {
  const m = /^late: pid (\d+) (.*) refused from the fail-closed path after (\d+) ms( \(observe: allowed\))?$/s.exec(rest);
  return m ? { pid: Number(m[1]), path: m[2], afterMs: Number(m[3]), observe: Boolean(m[4]) } : null;
}

// Read the log from `sinceMs` on. Lines from process 1 are systemd's own
// about the unit and are counted apart; the rest are guardd-linux's. A gap
// is where its lines pass from one process to another: from the old one's
// last line to the new one's first, which bounds how long it was gone.
function readLog(entries, sinceMs = 0) {
  const log = {
    refusals: [],
    sessions: [],
    starts: [],
    gaps: [],
    stats: new Map(),
    malformed: 0,
    unrecognised: [],
    other: [],
    systemd: 0,
    lines: 0,
    lastMs: null,
  };
  let last = null;
  for (const e of entries) {
    if (e.ms < sinceMs) continue;
    if (e.pid === 1) {
      log.systemd += 1;
      continue;
    }
    log.lines += 1;
    log.lastMs = e.ms;
    if (e.pid !== null) {
      if (last && last.pid !== e.pid) log.gaps.push({ fromMs: last.ms, toMs: e.ms, before: last.pid, after: e.pid });
      last = { ms: e.ms, pid: e.pid };
    }
    const m = e.message;
    if (m.startsWith('{')) {
      takeRecord(log, m, -Infinity);
    } else if (m.startsWith(PREFIX)) {
      const rest = m.slice(PREFIX.length);
      let late;
      if (rest.startsWith('started in ')) {
        log.starts.push({ ms: e.ms, pid: e.pid });
      } else if (rest.startsWith('stats ')) {
        log.stats.set(e.pid, { ms: e.ms, counts: parseStats(rest) });
      } else if ((late = parseLate(rest))) {
        log.refusals.push({ rule: 'fail-closed path', program: `process ${late.pid}`, target: late.path, mode: late.observe ? 'observe' : 'enforce', kind: null, ms: e.ms });
      } else {
        log.other.push(rest);
      }
    } else {
      log.unrecognised.push(m);
    }
  }
  return log;
}

// One record's line, into `log`: a refusal, a session's start, or a line
// counted as malformed; one made before `sinceMs` is another job's, passed
// over.
function takeRecord(log, line, sinceMs) {
  let o;
  try {
    o = JSON.parse(line);
  } catch {
    log.malformed += 1;
    return;
  }
  const r = recordOf(o);
  if (!r.ok) {
    log.malformed += 1;
    return;
  }
  const rec = r.rec;
  if (rec.ms < sinceMs) return;
  if (rec.would === 'deny') log.refusals.push({ rule: rec.rule || '(no rule)', program: rec.program, target: rec.target, mode: rec.mode, kind: rec.kind, ms: rec.ms });
  else if (rec.event === 'notify_exec' && rec.kind) log.sessions.push({ kind: rec.kind, program: rec.program, ms: rec.ms });
}

// The decision log's lines, where an install keeps one (a file of root's,
// one record a line, as `dlog` writes it), added to `log`, which the
// journal gave: that journal then has guardd-linux's lines in words and
// late refusals, the file its records. Only this job's, by each record's
// time, are taken, since the file keeps every job's.
function addRecords(log, text, sinceMs) {
  for (const line of String(text).split('\n')) {
    if (line.trim() !== '') takeRecord(log, line, sinceMs);
  }
  log.refusals.sort((a, b) => a.ms - b.ms);
  log.sessions.sort((a, b) => a.ms - b.ms);
  return log;
}

// Where guardd-linux last said its records go, by its own line at its start
// (crates/linux-client/src/daemon.rs): `{ kept: PATH }` for a decision log
// it opened, `{ lost: PATH }` for one it could not, or null for none named,
// when its records are in the journal. Its lines at any time count, since a
// daemon that keeps the machine's jobs started before this job.
function decisionLogOf(entries) {
  let said = null;
  for (const e of entries) {
    const m = e.message;
    if (!m.startsWith(PREFIX)) continue;
    const rest = m.slice(PREFIX.length);
    let k;
    if ((k = /^decision log at (\/[^:]*): each record is written there/.exec(rest))) said = { kept: k[1] };
    else if ((k = /^warning: no decision log at (\/[^,]*), so each record is counted and lost/.exec(rest))) said = { lost: k[1] };
    else if (rest.startsWith('no --decision-log')) said = null;
  }
  return said;
}

module.exports = { parseJournal, recordOf, targetOf, parseStats, parseLate, readLog, addRecords, decisionLogOf, countedRefusals, untold };
