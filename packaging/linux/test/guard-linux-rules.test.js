'use strict';
// The polkit rule guard-setup.sh installs (packaging/linux/guard-linux.rules),
// run against a stand-in for polkit's own `polkit` object:
// a request from a process in a session is refused, and so is one
// guardd-linux gives no answer for while it runs; any other, and every one
// while guardd-linux is not running, is left to the next rule.
// Run with `node --test packaging/linux/test`.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const GUARDD = '/opt/guard/bin/guardd-linux';

function load(answer) {
  const text = fs.readFileSync(path.join(__dirname, '..', 'guard-linux.rules'), 'utf8').replaceAll('@GUARDD_LINUX@', GUARDD);
  const rules = [];
  const logs = [];
  const calls = [];
  const polkit = {
    Result: { NO: 'no', YES: 'yes', AUTH_ADMIN: 'auth_admin', NOT_HANDLED: null },
    addRule: (f) => rules.push(f),
    log: (m) => logs.push(m),
    spawn: (argv) => {
      calls.push(argv);
      return answer(argv);
    },
  };
  vm.runInNewContext(text, { polkit });
  assert.strictEqual(rules.length, 1, 'one rule');
  return { rule: rules[0], logs, calls };
}

const stop = { id: 'org.freedesktop.systemd1.manage-units' };
const subject = { pid: 4242, user: 'dev', local: true, active: true };

test('a request from a process in a session is refused, and said', () => {
  const r = load(() => 'session\n');
  assert.strictEqual(r.rule(stop, subject), 'no');
  // The rule's array is made in polkit's own context, so it is compared
  // by its content.
  assert.strictEqual(JSON.stringify(r.calls), JSON.stringify([[GUARDD, '--polkit-ask', '4242']]));
  assert.match(r.logs[0], /org\.freedesktop\.systemd1\.manage-units refused to pid 4242, which is in a Guard session/);
});

test('a request from a process in no session is left to the next rule', () => {
  const r = load(() => 'none\n');
  assert.strictEqual(r.rule(stop, subject), null);
  assert.deepStrictEqual(r.logs, []);
});

test('with guardd-linux not running, a request is left to the next rule, and said, as decided', () => {
  const r = load(() => 'not running\n');
  assert.strictEqual(r.rule(stop, subject), null);
  assert.strictEqual(r.logs.length, 1);
  assert.match(r.logs[0], /guardd-linux is not running, so org\.freedesktop\.systemd1\.manage-units for pid 4242 is left to polkit's other rules/);
  for (const odd of ['not running', 'not running\nnone\n', 'Not running\n']) {
    assert.strictEqual(load(() => odd).rule(stop, subject), 'no', JSON.stringify(odd));
  }
});

test('no answer, or one not understood, is a refusal, failing closed', () => {
  const thrown = load(() => {
    throw new Error('exited with status 1');
  });
  assert.strictEqual(thrown.rule(stop, subject), 'no');
  assert.match(thrown.logs[0], /guardd-linux gave no answer/);
  for (const odd of ['', 'none', 'yes\n', 'none\nnone\n', 'session']) {
    assert.strictEqual(load(() => odd).rule(stop, subject), 'no', JSON.stringify(odd));
  }
});

test('the installer writes the rule as it is here, its mark first and the program named', () => {
  const setup = fs.readFileSync(path.join(__dirname, '..', 'guard-setup.sh'), 'utf8');
  const held = setup.match(/<< GUARD_LINUX_RULES\n([\s\S]*?)\nGUARD_LINUX_RULES\n/);
  assert.ok(held, 'guard-setup.sh holds the rule');
  const lines = held[1].split('\n');
  assert.strictEqual(lines[0], '// $MARK_TEXT');
  const template = fs.readFileSync(path.join(__dirname, '..', 'guard-linux.rules'), 'utf8').replaceAll('@GUARDD_LINUX@', '$BIN/guardd-linux');
  assert.strictEqual(lines.slice(1).join('\n') + '\n', template);
});

test('the program is named by the installer, never left as the placeholder', () => {
  const text = fs.readFileSync(path.join(__dirname, '..', 'guard-linux.rules'), 'utf8');
  assert.match(text, /@GUARDD_LINUX@/);
  assert.doesNotMatch(text.replaceAll('@GUARDD_LINUX@', GUARDD), /@/);
});
