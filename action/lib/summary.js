'use strict';

// The job summary and the annotations, from guardd-linux's record. A step's
// summary may be at most 1 MiB, so the tables are cut to fit, saying how many
// rows were left out. Names, paths and programs only: the record holds no value, and every
// one of them is escaped (`md`) before it goes into the Markdown.

const { md, cut } = require('./commands');
const { countedRefusals, untold } = require('./record');
const { SHELL } = require('./layout');

const SUMMARY_LIMIT = 1024 * 1024;

// How much of a program's or a file's name is told: a path may be 4 KiB, and
// each character of one, escaped, a dozen or more.
const NAME_IN_ROW = 300;
const NAME_IN_ANNOTATION = 200;

const countedMore = (counted, told) => `guardd-linux counted ${counted} refusal${counted === 1 ? '' : 's'} and its record tells ${told}`;

// The first row of each rule before the rest, so that no number of names under
// one rule can leave another rule out.
function eachRuleFirst(rows) {
  const first = new Map();
  for (const r of rows) if (!first.has(r.rule)) first.set(r.rule, r);
  return [...first.values(), ...rows.filter((r) => first.get(r.rule) !== r)];
}

// Refusals grouped by rule, program and target: each rule's most frequent
// first, then the rest, most first.
function groupRefusals(refusals) {
  const groups = new Map();
  for (const r of refusals) {
    const key = JSON.stringify([r.rule, r.program, r.target]);
    const g = groups.get(key) || { rule: r.rule, program: r.program, target: r.target, count: 0 };
    g.count += 1;
    groups.set(key, g);
  }
  return eachRuleFirst([...groups.values()].sort((a, b) => b.count - a.count || a.rule.localeCompare(b.rule) || a.program.localeCompare(b.program) || a.target.localeCompare(b.target)));
}

// One annotation for each rule and program refused: an error in enforce
// mode, a warning in observe mode, where nothing was refused. At most `room`
// of them, the last saying how many more there are.
function annotations(refusals, mode, room) {
  const pairs = new Map();
  for (const r of refusals) {
    const key = JSON.stringify([r.rule, r.program]);
    const p = pairs.get(key) || { rule: r.rule, program: r.program, count: 0, targets: new Set() };
    p.count += 1;
    p.targets.add(r.target);
    pairs.set(key, p);
  }
  const level = mode === 'enforce' ? 'error' : 'warning';
  const done = mode === 'enforce' ? 'refused' : 'would have refused';
  const list = eachRuleFirst([...pairs.values()].sort((a, b) => b.count - a.count || a.rule.localeCompare(b.rule) || a.program.localeCompare(b.program)));
  const shown = list.length > room ? Math.max(room - 1, 0) : list.length;
  const short = (name) => cut(name, NAME_IN_ANNOTATION);
  const out = list.slice(0, shown).map((p) => {
    const first = short([...p.targets][0]);
    const others = p.targets.size - 1;
    return {
      level,
      title: `Guard ${done} a session under ${p.rule}`,
      message: `Guard ${done} ${short(p.program)} under ${p.rule}, ${p.count} time${p.count === 1 ? '' : 's'}: ${first}${others ? ` and ${others} other${others === 1 ? '' : 's'}` : ''}. The job summary lists each.`,
    };
  });
  if (list.length > shown) {
    out.push({ level, title: 'Guard: more in the job summary', message: `${list.length - shown} more rule and program pairs; the job summary lists each.` });
  }
  return out;
}

// Sessions guardd-linux recognised, by kind and program.
function groupSessions(sessions) {
  const groups = new Map();
  for (const s of sessions) {
    const key = JSON.stringify([s.kind, s.program]);
    const g = groups.get(key) || { kind: s.kind, program: s.program, count: 0 };
    g.count += 1;
    groups.set(key, g);
  }
  return [...groups.values()].sort((a, b) => b.count - a.count || a.kind.localeCompare(b.kind) || a.program.localeCompare(b.program));
}

const bytes = (s) => Buffer.byteLength(s, 'utf8');
const leftOut = (n) => `\n_${n} row${n === 1 ? '' : 's'} left out, to fit the limit on a step’s summary._\n`;
// The longest a left-out line can be, so room is kept for it.
const LEFT_OUT_ROOM = bytes(leftOut(10 ** 12));

// Join a head, tables and a tail within `limit` bytes. Rows go in table by
// table, in order, while they fit; each cut table says how many it left out.
function fit(head, tables, tail, limit) {
  const frame = (t) => `\n### ${t.heading}\n\n${t.rows.length ? (t.header ? `${t.header}\n` : '') : `${t.empty}\n`}`;
  let room = limit - bytes(head) - bytes(tail) - tables.reduce((n, t) => n + bytes(frame(t)) + LEFT_OUT_ROOM, 0);
  let text = head;
  for (const t of tables) {
    text += frame(t);
    let kept = 0;
    for (const row of t.rows) {
      const n = bytes(row) + 1;
      if (n > room) break;
      text += `${row}\n`;
      room -= n;
      kept += 1;
    }
    if (kept < t.rows.length) text += leftOut(t.rows.length - kept);
  }
  return text + tail;
}

// The summary, as Markdown. `log` is guardd-linux's record read by
// `readLog`; `secretVariables` counts the names given; `problems` are the signs it was not up throughout.
function summaryMarkdown({ mode, onBlock, secretVariables, log, problems, limit = SUMMARY_LIMIT }) {
  const enforce = mode === 'enforce';
  const refusals = log ? log.refusals : [];
  const head = [
    '## Guard',
    '',
    `Mode: **${md(mode)}**. On a refusal: **${md(onBlock)}**. ${problems.length ? '**guardd-linux was not running for the whole job.**' : 'guardd-linux ran from the start of the job to its end, never restarted.'}`,
    '',
    'Written from guardd-linux’s own record, which no session can reach. Names, paths and programs only; never a value.',
    '',
  ].join('\n');

  const name = (v) => md(cut(v, NAME_IN_ROW));
  const refusedRows = groupRefusals(refusals).map((g) => `| ${md(g.rule)} | ${name(g.program)} | ${name(g.target)} | ${g.count} |`);
  const sessionRows = log ? groupSessions(log.sessions).map((g) => `| ${md(g.kind)} | ${name(g.program)} | ${g.count} |`) : [];
  const problemRows = problems.map((p) => `- ${md(p)}`);
  // First, so that no number of refusals can leave it out.
  const tables = [
    { heading: 'Whether Guard stayed up', header: '', empty: 'It did.', rows: problemRows },
    {
      heading: `${enforce ? 'Refused' : 'Would have been refused'} (${refusals.length})`,
      header: '| Rule | Program | What | Count |\n|---|---|---|---|',
      empty: log ? (countedRefusals(log) ? 'Not told; see below.' : 'Nothing.') : 'Not known: the record could not be read.',
      rows: refusedRows,
    },
    {
      heading: `Install and build scripts and agents guardd-linux recognised (${log ? log.sessions.length : 0})`,
      header: '| Kind | Program | Count |\n|---|---|---|',
      empty: log ? 'None.' : 'Not known: the record could not be read.',
      rows: sessionRows,
    },
  ];

  const notes = [];
  if (log && log.malformed) notes.push(`- ${log.malformed} line${log.malformed === 1 ? '' : 's'} of the record could not be read.`);
  if (log && log.unrecognised.length) {
    notes.push(`- ${log.unrecognised.length} line${log.unrecognised.length === 1 ? '' : 's'} of the record had a form Guard does not know; the first begins: ${md(log.unrecognised[0].slice(0, 200))}`);
  }
  if (log) {
    if (countedRefusals(log) > refusals.length) notes.push(`- ${countedMore(countedRefusals(log), refusals.length)}, so what it refused is not all known.`);
    const dropped = untold(log);
    const lost = [...log.stats.values()].reduce((n, s) => n + (s.counts.lost || 0), 0);
    if (dropped) notes.push(`- guardd-linux says ${dropped} line${dropped === 1 ? '' : 's'} or record${dropped === 1 ? '' : 's'} of its own were lost, so this summary may lack them.`);
    if (lost) notes.push(`- The process events connector lost events ${lost} time${lost === 1 ? '' : 's'}; guardd-linux read lineage again from /proc each time.`);
  }
  const tail = [
    ...(notes.length ? ['', '### The record itself', '', ...notes] : []),
    '',
    '### Not in this summary',
    '',
    `- Each run step’s own session, with its times, and the variables and PATH entries it set or kept; the step’s own log says what was refused to it.`,
    `- Which run steps took Guard’s shell, ${md(SHELL)}. A step that names its own shell runs outside every session.`,
    `- The secret variables removed from every session: ${secretVariables} the workflow named, and every name guard-launch’s patterns match.`,
    '',
  ].join('\n');

  return fit(head, tables, tail, limit);
}

module.exports = { SUMMARY_LIMIT, groupRefusals, groupSessions, annotations, countedMore, fit, summaryMarkdown };
