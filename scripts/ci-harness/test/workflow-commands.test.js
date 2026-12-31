'use strict';

// The workflow commands a step prints.

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseCommand, readCommands } = require('../lib/workflow-commands');
const { command } = require('../../../action/lib/commands');

test('a command line: its name in any case, its parameters and its message', () => {
  assert.deepEqual(parseCommand('::error file=app.js,line=1::Missing semicolon'), { name: 'error', properties: { file: 'app.js', line: '1' }, message: 'Missing semicolon' });
  assert.deepEqual(parseCommand('::WARNING title=T::m'), { name: 'warning', properties: { title: 'T' }, message: 'm' });
  assert.deepEqual(parseCommand('::notice::'), { name: 'notice', properties: {}, message: '' });
  assert.equal(parseCommand('plain text'), null);
  assert.equal(parseCommand(' ::error::indented'), null);
});

test("Guard's own escaping comes back whole", () => {
  const line = command('error', { title: 'a: b, c%' }, 'line one\nline two 100%');
  const c = parseCommand(line);
  assert.equal(c.properties.title, 'a: b, c%');
  assert.equal(c.message, 'line one\nline two 100%');
});

test('error, warning and notice make annotations; add-mask is kept; the rest are text', () => {
  const r = readCommands(['::error title=E::bad', '::warning::careful', '::notice file=f::fyi', '::debug::hidden', '::group::g', '::add-mask::hide-me', 'text']);
  assert.deepEqual(
    r.annotations.map((a) => [a.level, a.title, a.message]),
    [
      ['error', 'E', 'bad'],
      ['warning', '', 'careful'],
      ['notice', '', 'fyi'],
    ],
  );
  assert.equal(r.annotations[2].file, 'f');
  assert.deepEqual(r.masks, ['hide-me']);
});

test('stop-commands stops every command until its own token comes back', () => {
  const r = readCommands(['::stop-commands::tok123', '::error::not one', '::other-token::', '::warning::still not', '::tok123::', '::error::one again']);
  assert.deepEqual(
    r.annotations.map((a) => a.message),
    ['one again'],
  );
});
