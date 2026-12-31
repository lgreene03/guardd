'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readInputs } = require('../lib/inputs');

test('with no inputs, the defaults are the strict ones', () => {
  assert.deepEqual(readInputs({}), {
    inputs: { mode: 'enforce', onBlock: 'fail', secretVariables: [], credentialFiles: [], lockRunner: false, allowAgents: false },
    errors: [],
  });
  // As the runner may pass an unset input: empty.
  assert.deepEqual(readInputs({ INPUT_MODE: '', 'INPUT_ON-BLOCK': '  ' }).inputs.mode, 'enforce');
});

test('observe and tell, with the hyphen kept or as an underscore', () => {
  assert.deepEqual(readInputs({ INPUT_MODE: 'observe', 'INPUT_ON-BLOCK': 'tell' }).inputs.onBlock, 'tell');
  assert.equal(readInputs({ INPUT_ON_BLOCK: 'tell' }).inputs.onBlock, 'tell');
  assert.equal(readInputs({ INPUT_MODE: ' observe\n' }).inputs.mode, 'observe');
  const both = readInputs({ 'INPUT_ON-BLOCK': 'tell', INPUT_ON_BLOCK: 'fail' });
  assert.match(both.errors[0], /twice, with different values/);
  assert.deepEqual(readInputs({ 'INPUT_ON-BLOCK': 'tell', INPUT_ON_BLOCK: 'tell' }).errors, []);
});

test('a value outside the choices is refused, not taken for the default', () => {
  for (const [env, why] of [
    [{ INPUT_MODE: 'Enforce' }, /mode is enforce or observe/],
    [{ INPUT_MODE: 'audit' }, /mode is enforce or observe/],
    [{ 'INPUT_ON-BLOCK': 'warn' }, /on-block is fail or tell/],
    [{ 'INPUT_LOCK-RUNNER': 'yes' }, /lock-runner is true or false/],
    [{ 'INPUT_ALLOW-AGENTS': 'yes' }, /allow-agents is true or false/],
  ]) {
    const r = readInputs(env);
    assert.equal(r.errors.length, 1, JSON.stringify(env));
    assert.match(r.errors[0], why);
  }
});

test('secret variables are names only, split by spaces, lines or commas, once each', () => {
  const r = readInputs({ 'INPUT_SECRET-VARIABLES': 'DEPLOY_TOKEN SERVICE_CONN\nDATABASE_URL,DEPLOY_TOKEN  _X1' });
  assert.deepEqual(r.inputs.secretVariables, ['DEPLOY_TOKEN', 'SERVICE_CONN', 'DATABASE_URL', '_X1']);
  assert.deepEqual(r.errors, []);
  for (const bad of ['A=B', '1ST', '$(id)', "x'y", 'a-b']) {
    const e = readInputs({ 'INPUT_SECRET-VARIABLES': `OK ${bad}` });
    assert.equal(e.errors.length, 1, bad);
    assert.match(e.errors[0], /is not a variable's name/);
  }
});

test('credential files are absolute paths, one a line', () => {
  const r = readInputs({ 'INPUT_CREDENTIAL-FILES': '/home/runner/work/app/gha-creds-1.json\n\n  /home/runner/.config/x y.json  \n' });
  assert.deepEqual(r.inputs.credentialFiles, ['/home/runner/work/app/gha-creds-1.json', '/home/runner/.config/x y.json']);
  assert.match(readInputs({ 'INPUT_CREDENTIAL-FILES': 'relative/creds.json' }).errors[0], /not an absolute path/);
});

test('lock-runner takes true or false in any case', () => {
  assert.equal(readInputs({ 'INPUT_LOCK-RUNNER': 'TRUE' }).inputs.lockRunner, true);
  assert.equal(readInputs({ INPUT_LOCK_RUNNER: 'false' }).inputs.lockRunner, false);
});

// Agents are refused to a step unless the
// workflow allows them, so allow-agents is false unless given as true.
test('allow-agents takes true or false in any case, false by default', () => {
  assert.equal(readInputs({}).inputs.allowAgents, false);
  assert.equal(readInputs({ 'INPUT_ALLOW-AGENTS': 'True' }).inputs.allowAgents, true);
  assert.equal(readInputs({ INPUT_ALLOW_AGENTS: 'false' }).inputs.allowAgents, false);
  assert.match(readInputs({ 'INPUT_ALLOW-AGENTS': 'true', INPUT_ALLOW_AGENTS: 'false' }).errors[0], /twice, with different values/);
});

test('an input that is wrong is told by its place, never by what it holds, which may be the secret itself', () => {
  const secret = 'gh_made+up/value==';
  const { errors } = readInputs({
    'INPUT_SECRET-VARIABLES': `DEPLOY_TOKEN ${secret}`,
    'INPUT_CREDENTIAL-FILES': `/ok\n${secret}`,
    'INPUT_LOCK-RUNNER': secret,
    INPUT_MODE: secret,
  });
  assert.equal(errors.length, 4);
  assert.equal(errors.join('\n').includes('made'), false, errors.join('\n'));
  assert.ok(errors.some((e) => e.startsWith('secret-variables: the 2nd entry ')));
  assert.ok(errors.some((e) => e.startsWith('credential-files: the 2nd line ')));
});
