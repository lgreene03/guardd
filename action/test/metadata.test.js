'use strict';

// action.yml, as GitHub reads it.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { readInputs, DEFAULTS } = require('../lib/inputs');

const ROOT = path.join(__dirname, '..');
const text = fs.readFileSync(path.join(ROOT, 'action.yml'), 'utf8');

test('the runtime is one GitHub runs, and each script it names is there', () => {
  // GitHub took Node 20 off its runners on 23 September 2026, and names
  // node24 alone for a JavaScript action.
  assert.match(text, /^ {2}using: node24$/m);
  for (const stage of ['pre', 'main', 'post']) {
    const m = new RegExp(`^ {2}${stage}: (\\S+)$`, 'm').exec(text);
    assert.ok(m, stage);
    assert.ok(fs.existsSync(path.join(ROOT, m[1])), m[1]);
  }
});

test("each input's default in action.yml is the one the code takes when none is given", () => {
  const env = {};
  for (const m of text.matchAll(/^ {2}([a-z-]+):\n {4}description: .*\n {4}required: false\n {4}default: (.*)$/gm)) {
    env[`INPUT_${m[1].toUpperCase()}`] = m[2].replace(/^'(.*)'$/, '$1');
  }
  assert.deepEqual(Object.keys(env).sort(), ['INPUT_ALLOW-AGENTS', 'INPUT_CREDENTIAL-FILES', 'INPUT_LOCK-RUNNER', 'INPUT_MODE', 'INPUT_ON-BLOCK', 'INPUT_SECRET-VARIABLES']);
  assert.deepEqual(readInputs(env), { inputs: { ...DEFAULTS }, errors: [] });
});

test("the action's own package.json says how its scripts are read, so none in a folder above it does", (t) => {
  const { spawnSync } = require('node:child_process');
  const os = require('node:os');
  const above = fs.mkdtempSync(path.join(os.tmpdir(), 'action-type-'));
  t.after(() => fs.rmSync(above, { recursive: true, force: true }));
  fs.writeFileSync(path.join(above, 'package.json'), '{"type":"module"}\n');
  const copy = path.join(above, 'action');
  fs.mkdirSync(copy);
  for (const f of ['package.json', 'post.js']) if (fs.existsSync(path.join(ROOT, f))) fs.copyFileSync(path.join(ROOT, f), path.join(copy, f));
  fs.cpSync(path.join(ROOT, 'lib'), path.join(copy, 'lib'), { recursive: true });
  // With no Guard on this machine it says so, and runs nothing.
  if (fs.existsSync('/opt/guard')) return;
  const r = spawnSync(process.execPath, [path.join(copy, 'post.js')], { env: {}, encoding: 'utf8' });
  assert.match(r.stdout, /Guard was not started in this job/, r.stderr);
});
