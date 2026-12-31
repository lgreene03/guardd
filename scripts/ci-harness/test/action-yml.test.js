'use strict';

// The action metadata reader, on this repository's own action.yml files and
// on YAML it must refuse.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { parseYaml, actionMetadata } = require('../lib/action-yml');

const ROOT = path.resolve(__dirname, '..', '..', '..');

test("Guard's action.yml: a JavaScript action with pre, main and post, and its inputs' defaults", () => {
  const m = actionMetadata(fs.readFileSync(path.join(ROOT, 'action', 'action.yml'), 'utf8'));
  assert.deepEqual(m.runs, { using: 'node24', main: 'main.js', pre: 'pre.js', post: 'post.js' });
  assert.deepEqual(m.inputs, {
    mode: { default: 'enforce' },
    'on-block': { default: 'fail' },
    'secret-variables': { default: '' },
    'credential-files': { default: '' },
    'allow-agents': { default: 'false' },
    'lock-runner': { default: 'false' },
  });
});

test("the stand-in actions' metadata: main only, and checkout's token default is the job token's expression", () => {
  const c = actionMetadata(fs.readFileSync(path.join(__dirname, '..', 'actions', 'checkout', 'action.yml'), 'utf8'));
  assert.deepEqual(c.runs, { using: 'node20', main: 'main.js', pre: null, post: null });
  assert.equal(c.inputs.token.default, '${{ github.token }}');
  assert.equal(c.inputs['persist-credentials'].default, 'true');
  const s = actionMetadata(fs.readFileSync(path.join(__dirname, '..', 'actions', 'setup-node', 'action.yml'), 'utf8'));
  assert.deepEqual(s.inputs, { 'registry-url': { default: '' } });
});

test('quoted scalars, comments and nesting', () => {
  assert.deepEqual(parseYaml("# top\na: 'it''s' # note\nb: \"q\\\"x\"\nc:\n  d: e#not a comment\n  f:\n    g: h\ni: j\n"), {
    a: "it's",
    b: 'q"x',
    c: { d: 'e#not a comment', f: { g: 'h' } },
    i: 'j',
  });
});

test('YAML outside the subset is refused, not guessed at', () => {
  for (const [text, want] of [
    ['a:\n  - x\n', /a sequence/],
    ['a: |\n  x\n', /starts YAML this reader does not take/],
    ['a: [1, 2]\n', /starts YAML this reader does not take/],
    ['a: &anchor x\n', /starts YAML this reader does not take/],
    ['a:\n\tb: c\n', /a tab/],
    ['a: x: y\n', /a plain value holding ": "/],
    ['a: 1\na: 2\n', /a given twice/],
    ['a:\n    b: 1\n  c: 2\n', /indented unlike/],
    ["a: 'open\n", /single-quoted value/],
  ]) {
    assert.throws(() => parseYaml(text), want, text);
  }
});

test('only a JavaScript action on node20 or node24 runs, and pre-if and post-if only as always()', () => {
  const runs = (body) => `name: x\nruns:\n${body}`;
  assert.throws(() => actionMetadata(runs("  using: composite\n  main: m.js\n")), /only a JavaScript action/);
  assert.throws(() => actionMetadata(runs("  using: node16\n  main: m.js\n")), /only a JavaScript action/);
  assert.throws(() => actionMetadata(runs('  using: node24\n')), /no runs.main/);
  assert.throws(() => actionMetadata(runs("  using: node24\n  main: m.js\n  post: p.js\n  post-if: runner.os == 'linux'\n")), /post-if other than always/);
  assert.deepEqual(actionMetadata(runs('  using: node24\n  main: m.js\n  pre-if: always()\n')).runs, { using: 'node24', main: 'm.js', pre: null, post: null });
});
