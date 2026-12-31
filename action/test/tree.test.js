'use strict';

// What the action takes for granted of Guard's other parts, read in their own
// sources: every other test here runs against stand-ins, which would go on
// passing if a name, an option, a path or a line changed there. Only what the
// action uses, and where a line has a form, the action's own reader is given
// the line as its source writes it.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { unitText, STATS_EVERY_S } = require('../lib/unit');
const { shellScript } = require('../lib/install');
const { probeSession } = require('../lib/platform');
const { parseLate, readLog, parseJournal, countedRefusals, untold, decisionLogOf, recordOf } = require('../lib/record');
const { WARNING } = require('../pre');
const layout = require('../lib/layout');
const { Machine, record } = require('./machine');

const ROOT = path.join(__dirname, '..', '..');

// A Rust source without its comments and its tests, each string that goes over
// a line's end put on one line.
function rust(file) {
  const text = fs.readFileSync(path.join(ROOT, 'crates', file), 'utf8');
  const tests = text.search(/^#\[cfg\(test\)\]\nmod tests/m);
  return (tests < 0 ? text : text.slice(0, tests))
    .split('\n')
    .filter((l) => !/^\s*\/\//.test(l))
    .join('\n')
    .replace(/\\\n\s*/g, '');
}

const DAEMON = rust('linux-client/src/daemon.rs');
const LOGGING = rust('linux-client/src/logging.rs');
const CONFIG = rust('linux-client/src/config.rs');
const SESSION_ARGS = rust('linux-client/src/session/args.rs');
const SESSION = rust('linux-client/src/session/linux.rs');
const MODEL = rust('model/src/lib.rs');
const INSTALLER = fs.readFileSync(path.join(ROOT, 'packaging', 'linux', 'selfhosted', 'install.sh'), 'utf8');

// The one string of a source that starts so, its `{...}` filled by `fill`.
function written(source, start, fill) {
  const found = [...source.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]).filter((s) => s.startsWith(start));
  assert.equal(found.length, 1, `one string that starts ${JSON.stringify(start)}, not ${found.length}`);
  return found[0].replace(/\{([^{}]*)\}/g, (_, name) => fill(name));
}

// The options a program's own reader of its arguments takes.
const taken = (source) => new Set([...source.matchAll(/^\s*((?:"--[a-z-]+"(?:\s*\|\s*)?)+)\s*=>/gm)].flatMap((m) => m[1].match(/--[a-z-]+/g)));

const line = (rest) => parseJournal(JSON.stringify({ __REALTIME_TIMESTAMP: '2000', _PID: '4242', MESSAGE: `guardd-linux: ${rest}` })).entries;

test('the programs have the names cargo gives them', () => {
  const cargo = fs.readFileSync(path.join(ROOT, 'crates', 'linux-client', 'Cargo.toml'), 'utf8');
  for (const name of layout.PROGRAMS) assert.ok(cargo.includes(`[[bin]]\nname = "${name}"\n`), name);
});

test("guardd-linux takes every option of the unit's, with the values given", () => {
  const options = taken(CONFIG);
  for (const mode of ['enforce', 'observe']) {
    const exec = unitText({ mode, run: 'r', closed: ['/w/_temp'] }).split('\n').find((l) => l.startsWith('ExecStart='));
    const given = exec.match(/--[a-z-]+/g);
    assert.deepEqual(given, [`--${mode}`, '--marks', '--default-roots', '--stats-every', '--run', '--closed']);
    for (const o of given) assert.ok(options.has(o), o);
  }
  assert.ok(CONFIG.includes('"filesystem" => Marks::Filesystem'));
  assert.ok(Number.isInteger(STATS_EVERY_S));
});

test("guard-session takes every option of guard-shell's and the probe's, with the values given", () => {
  const options = taken(SESSION_ARGS);
  const shell = shellScript({ secretVariables: ['A'], onBlock: 'fail', allowAgents: true, closed: ['/w/_temp'], observed: ['/w/_temp'], readable: ['/w/_temp/list'], readOnly: ['/r/x'], writable: ['/r/x/_work'] });
  const exec = shell.split('\n').find((l) => l.startsWith('exec '));
  const given = [...new Set(exec.slice(0, exec.indexOf(' -- ')).match(/--[a-z-]+/g))].sort();
  assert.deepEqual(given, ['--allow-agents', '--closed', '--observed', '--on-block', '--read-only', '--readable', '--secret', '--writable']);
  for (const o of given) assert.ok(options.has(o), o);
  const onBlock = SESSION_ARGS.slice(SESSION_ARGS.indexOf('"--on-block" =>'));
  for (const v of ['fail', 'tell']) assert.ok(onBlock.slice(0, 600).includes(`"${v}" =>`), v);
  // The form guard-session tells a workflow to use, which guard-shell takes.
  assert.ok(rust('linux-client/src/session/guard.rs').includes('name guard-shell --allow-agents {0}'));
  assert.ok(shell.includes('[ "$1" = --allow-agents ]'));
});

test("guard-session's own lines and paths are the ones the probe and guard-shell rely on", () => {
  assert.ok(SESSION.includes('"guard-session: not applied: {measure} ({why})"'));
  assert.ok(rust('linux-client/src/session/status.rs').includes('"guard-session: not run: {why}"'));
  assert.ok(rust('linux-client/src/session/sudo.rs').includes(`pub const SUDO: &str = "${layout.TOOLS.sudo}";`));
  const m = new Machine();
  m.file('/opt/guard/bin/guard-session', 'x', 0, 0o755);
  m.probe = { status: 125, stderr: `${written(SESSION, 'guard-session: not applied: ', (n) => n)}\n` };
  assert.deepEqual(probeSession(m.sys()).missing, ['measure (why)']);
});

test("guardd-linux's start, its warnings and its counts are read as it writes them", () => {
  assert.ok(LOGGING.includes('format!("guardd-linux: {}", s.as_ref())'));
  assert.ok(LOGGING.includes(`format!("guardd-linux: ${WARNING}{}", s.as_ref())`));
  assert.equal(readLog(line(written(DAEMON, 'started in ', () => '2'))).starts.length, 1);

  // Every count a different power of two, so each one is seen to be in its sum.
  const names = [];
  const stats = written(DAEMON, 'stats held_by=', () => '0').replace(/([a-z_]+)=0/g, (_, name) => `${name}=${2 ** (names.push(name) - 1)}`);
  const sum = (...of) =>
    of.reduce((n, name) => {
      assert.ok(names.includes(name), name);
      return n + 2 ** names.indexOf(name);
    }, 0);
  const log = readLog(line(stats));
  assert.equal(countedRefusals(log), sum('refused', 'late_refused', 'outside_refused'));
  assert.equal(untold(log), sum('log_dropped', 'records_lost', 'outside_dropped'));
  assert.equal(log.stats.get(4242).counts.lost, sum('lost'));
});

test('a refusal from the fail-closed path is read as it is written', () => {
  for (const observe of [false, true]) {
    const said = written(LOGGING, 'late: pid {pid} ', (n) => ({ pid: '7', path: '/a b', waited_ms: '1003', observe: observe ? ' (observe: allowed)' : '' })[n]);
    assert.deepEqual(parseLate(said), { pid: 7, path: '/a b', afterMs: 1003, observe });
  }
  assert.ok(LOGGING.includes('" (observe: allowed)"'));
});

test('where the records go is read as guardd-linux says it, and is where an install keeps them', () => {
  const at = () => layout.DECISION_LOG;
  assert.deepEqual(decisionLogOf(line(written(DAEMON, 'decision log at ', at))), { kept: layout.DECISION_LOG });
  assert.deepEqual(decisionLogOf(line(`${WARNING}${written(DAEMON, 'no decision log at ', at)}`)), { lost: layout.DECISION_LOG });
  assert.equal(decisionLogOf([...line(`decision log at ${layout.DECISION_LOG}: each record is written there`), ...line(written(DAEMON, 'no --decision-log', at))]), null);
  const installer = INSTALLER.split('\n');
  assert.ok(installer.includes(`DECISION_DIR=${layout.DECISION_DIR}`));
  assert.ok(installer.includes(`DECISION_LOG=$DECISION_DIR${layout.DECISION_LOG.slice(layout.DECISION_DIR.length)}`));
});

test("a record has the fields, the words and the schema the action reads", () => {
  const struct = (name) => {
    const from = MODEL.indexOf(`pub struct ${name} {`);
    assert.ok(from >= 0, name);
    return MODEL.slice(from, MODEL.indexOf('\n}', from));
  };
  const variants = (name) => {
    const m = new RegExp(`#\\[serde\\(rename_all = "snake_case"\\)\\]\\npub enum ${name} \\{([^}]*)\\}`).exec(MODEL);
    assert.ok(m, name);
    assert.doesNotMatch(m[1], /serde/, name);
    return m[1].match(/[A-Z][A-Za-z]*/g).map((v) => v.toLowerCase()).sort();
  };
  // A field under its own name, whatever else is said of it: serde may leave
  // out one that is empty, but not every one, nor give it another name.
  const field = (body, f, what) => {
    const lines = (body.includes('\n') ? body : body.replace(/[{,]/g, '$&\n')).split('\n');
    const at = lines.findIndex((l) => new RegExp(`^\\s*(pub )?${f}`).test(l));
    assert.ok(at >= 0, what);
    for (let i = at - 1; i >= 0 && lines[i].trim().startsWith('#['); i -= 1) assert.doesNotMatch(lines[i], /\b(rename|flatten|skip|skip_serializing|with|serialize_with)\b/, what);
  };
  for (const f of ['schema: u32', 'ts: String', 'run: String', 'seq: u64', 'mode: Mode', 'event: EventKind', 'actor: ProcessInfo', 'target: Target', 'agent: Option<AgentTag>', 'would: Verdict', 'sent: Answer', 'rule: Option<String>', 'late: bool']) {
    field(struct('Record'), `${f.replace(/[<>]/g, '.')},`, f);
  }
  assert.ok(MODEL.includes('pub const SCHEMA: u32 = 1;'));
  assert.deepEqual(variants('Mode'), ['enforce', 'observe']);
  assert.deepEqual(variants('Verdict'), ['allow', 'deny', 'log']);
  assert.deepEqual(variants('Answer'), ['allow', 'deny']);
  for (const f of ['pid', 'path']) field(struct('ProcessInfo'), `${f}: `, f);
  for (const f of ['kind', 'session']) field(struct('AgentTag'), `${f}: `, f);
  for (const name of ['Record', 'ProcessInfo', 'AgentTag']) {
    const lines = MODEL.slice(0, MODEL.indexOf(`pub struct ${name} {`)).split('\n').slice(0, -1);
    for (let i = lines.length - 1; lines[i].startsWith('#['); i -= 1) assert.doesNotMatch(lines[i], /rename|serde\(.*(from|into|remote|transparent)/, name);
  }
  for (const [name, fields] of [['File', ['path', 'alias_of']], ['Socket', ['path', 'alias_of']], ['Move', ['source', 'destination']], ['Signal', ['process', 'signal']]]) {
    const from = MODEL.indexOf(`    ${name} {`, MODEL.indexOf('pub enum Target {'));
    assert.ok(from >= 0, name);
    const body = MODEL.slice(from, MODEL.indexOf('}', from));
    for (const f of fields) field(body, `${f}: `, `${name} ${f}`);
  }
  assert.match(MODEL, /#\[serde\(tag = "type", rename_all = "snake_case"\)\]\npub enum Target \{/);
  const kinds = MODEL.slice(MODEL.indexOf('pub enum EventKind {'));
  field(kinds.slice(0, kinds.indexOf('\n}')), 'NotifyExec,', 'NotifyExec');
  const targets = MODEL.slice(MODEL.indexOf('pub enum Target {'));
  for (const v of ['File', 'Socket', 'Move', 'Signal']) field(targets.slice(0, targets.indexOf('\n}')), `${v} \\{`, v);
  assert.equal(recordOf(JSON.parse(record())).ok, true);
});

test('the installed Guard this action must not start beside is known by its unit', () => {
  assert.ok(INSTALLER.split('\n').includes(`UNIT=${layout.INSTALLED_UNIT}`));
  assert.ok(fs.existsSync(path.join(ROOT, 'packaging', 'linux', layout.INSTALLED_UNIT)));
});
