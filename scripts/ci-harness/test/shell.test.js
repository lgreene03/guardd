'use strict';

// The shell template, as the workflow syntax page gives it.

const test = require('node:test');
const assert = require('node:assert/strict');
const { templateFor, extensionFor, argvFor, findCommand } = require('../lib/shell');

test('the built-in names on Linux, and no shell named', () => {
  assert.equal(templateFor('bash', true), 'bash --noprofile --norc -eo pipefail {0}');
  assert.equal(templateFor('sh', true), 'sh -e {0}');
  assert.equal(templateFor('python', true), 'python {0}');
  assert.equal(templateFor(undefined, true), 'bash -e {0}');
  assert.equal(templateFor(undefined, false), 'sh -e {0}');
  assert.equal(templateFor('', true), 'bash -e {0}');
  for (const s of ['pwsh', 'powershell', 'cmd']) assert.throws(() => templateFor(s, true), /not on this harness's Linux runner/);
});

test("Guard's shell is a custom template: its command, then the script at {0}", () => {
  const t = templateFor('/opt/guard/bin/guard-shell {0}', true);
  assert.deepEqual(argvFor(t, '/w/_temp/abc.sh'), ['/opt/guard/bin/guard-shell', '/w/_temp/abc.sh']);
  assert.deepEqual(argvFor(templateFor('bash', true), '/t/s.sh'), ['bash', '--noprofile', '--norc', '-eo', 'pipefail', '/t/s.sh']);
  assert.deepEqual(argvFor('perl -w {0} --after', '/t/s.sh'), ['perl', '-w', '/t/s.sh', '--after']);
  assert.deepEqual(argvFor('tool --file={0}', '/t/s.sh'), ['tool', '--file=/t/s.sh']);
});

test('a template without {0}, starting with {0}, or quoted is refused, not guessed at', () => {
  assert.throws(() => argvFor('bash -e', '/t/s.sh'), /has no \{0\}/);
  assert.throws(() => argvFor('{0} run', '/t/s.sh'), /starts with \{0\}/);
  assert.throws(() => argvFor('pwsh -command ". \'{0}\'"', '/t/s.sh'), /quotes or a backslash/);
});

test('the script file ends .py for python and .sh otherwise', () => {
  assert.equal(extensionFor('python'), '.py');
  assert.equal(extensionFor('bash'), '.sh');
  assert.equal(extensionFor('/opt/guard/bin/guard-shell {0}'), '.sh');
  assert.equal(extensionFor(undefined), '.sh');
});

test("the command is found in the step's PATH, or taken as given with a slash", () => {
  const there = new Set(['/first/tool', '/second/tool', '/abs/prog']);
  const isExec = (p) => there.has(p);
  assert.equal(findCommand('tool', '/none:/first:/second', isExec), '/first/tool');
  assert.equal(findCommand('tool', '/second:/first', isExec), '/second/tool');
  assert.equal(findCommand('missing', '/first', isExec), null);
  assert.equal(findCommand('/abs/prog', '', isExec), '/abs/prog');
  assert.equal(findCommand('/abs/none', '/first', isExec), null);
});
