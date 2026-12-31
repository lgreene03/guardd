'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { visible, cut, escapeData, escapeProperty, command, plain, teller, md, ANNOTATION_LIMIT } = require('../lib/commands');

test('a message escapes %, carriage return and line feed', () => {
  assert.equal(escapeData('100% done\r\nnext'), '100%25 done%0D%0Anext');
  assert.equal(escapeData('%0A'), '%250A', 'an escape already in a value is not read as one');
});

test('a property also escapes : and ,', () => {
  assert.equal(escapeProperty('R-001: a, b%\n'), 'R-001%3A a%2C b%25%0A');
});

test('a value cannot end the command line or start another', () => {
  const line = command('error', { title: 'x::warning::y' }, 'first\n::warning title=forged::second');
  assert.equal(line, '::error title=x%3A%3Awarning%3A%3Ay::first%0A::warning title=forged::second');
  assert.equal(line.split('\n').length, 1);
  assert.ok(line.startsWith('::error '), 'one command, the one meant');
});

test(':: inside a message stays text, after the command\'s own ::', () => {
  assert.equal(command('warning', {}, 'a::b'), '::warning::a::b');
  assert.equal(command('error', { title: '' }, 'no title'), '::error::no title');
});

test('names and property keys are Guard\'s own, so a wrong one is refused', () => {
  assert.throws(() => command('error\n', {}, 'm'));
  assert.throws(() => command('Error', {}, 'm'));
  assert.throws(() => command('error', { 'title,file': 'x' }, 'm'));
});

test('visible shows every control, format and separator character', () => {
  assert.equal(visible('a\nb'), 'a\\u{A}b');
  assert.equal(visible('tab\there'), 'tab\\u{9}here');
  assert.equal(visible('\u001b[31mred'), '\\u{1B}[31mred');
  assert.equal(visible('evil‮txt.sh'), 'evil\\u{202E}txt.sh', 'a right-to-left override cannot reorder the line');
  assert.equal(visible('a b c'), 'a\\u{2028}b\\u{2029}c');
  assert.equal(visible('nul\u0000'), 'nul\\u{0}');
  assert.equal(visible('lone\uD800'), 'lone\\u{D800}');
  assert.equal(visible('back\\slash'), 'back\\\\slash', 'a backslash is doubled, so \\u{A} in a name cannot pass for a line break');
  assert.equal(visible('/home/runner/.aws/credentials'), '/home/runner/.aws/credentials');
  assert.equal(visible('naïve/日本'), 'naïve/日本', 'printable text other than ASCII is kept');
});

test('the teller makes every message and title visible, then escapes it', () => {
  const lines = [];
  const t = teller((l) => lines.push(l));
  t.error('refused /tmp/a\nb 100%', 'R-001: refused');
  t.warning('would refuse');
  t.info('::stop-commands::x\nsecond');
  assert.deepEqual(lines, [
    '::error title=R-001%3A refused::refused /tmp/a\\u{A}b 100%25',
    '::warning::would refuse',
    'Guard: ::stop-commands::x\\u{A}second',
  ]);
  for (const l of lines) assert.equal(l.includes('\n'), false);
});

test('a plain line never starts as a command', () => {
  assert.equal(plain('::error::forged'), 'Guard: ::error::forged');
});

test('Markdown text holds no markup a value could add', () => {
  const hostile = 'x|y <img src=a> ![p](http://example.invalid/b.png) **b** `c` [d](e)\n## forged';
  const cell = md(hostile);
  // Outside its own character references, no character that is markup.
  assert.equal(/[|<>!\[\]()*`#\n\\]/.test(cell.replace(/&#\d+;/g, '')), false, cell);
  // Read back as CommonMark reads character references, it is the visible text.
  const read = cell.replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)));
  assert.equal(read, visible(hostile));
  assert.equal(md('R-001'), 'R&#45;001');
  assert.equal(md('/usr/bin/cat'), '&#47;usr&#47;bin&#47;cat');
});

test("a value cannot hold the runner's older command form, which it reads anywhere in a line", () => {
  assert.equal(plain('/tmp/##[error]forged'), 'Guard: /tmp/#\\u{23}[error]forged');
  assert.equal(plain('####[group]x').includes('##['), false);
  const lines = [];
  teller((l) => lines.push(l)).warning('/tmp/##[endgroup]', '##[debug]');
  assert.equal(lines[0].includes('##['), false);
});

test('a long name is cut, saying by how much, and never inside a character', () => {
  assert.equal(cut('/usr/bin/cat', 20), '/usr/bin/cat');
  assert.equal(cut('a'.repeat(30), 20), `${'a'.repeat(20)}… (10 more characters)`);
  assert.equal(cut(`${'a'.repeat(18)}😀😀`, 20), `${'a'.repeat(18)}😀… (1 more character)`);
  assert.equal(cut('a\u0001b', 5), 'a… (2 more characters)', 'by the length it is shown at');
});

test('past the annotations GitHub keeps for a step, an error is a plain line that says it is one', () => {
  const lines = [];
  const t = teller((l) => lines.push(l));
  for (let i = 0; i < ANNOTATION_LIMIT + 2; i += 1) t.error(`n${i}`, 'T');
  t.warning('w');
  assert.equal(lines.filter((l) => l.startsWith('::error')).length, ANNOTATION_LIMIT);
  assert.equal(lines[ANNOTATION_LIMIT], `Guard: error: T: n${ANNOTATION_LIMIT}`);
  assert.equal(lines.at(-1), '::warning::w', 'each level has its own');
});
