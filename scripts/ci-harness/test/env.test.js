'use strict';

// A step's environment: the order the harness applies, and the defaults.

const test = require('node:test');
const assert = require('node:assert/strict');
const { buildEnv, defaultVariables } = require('../lib/env');
const { makeLayout } = require('../lib/layout');

const layout = makeLayout('/home/runner/work', 'stand-in/app', '/opt/ci-harness/server');

test('the runner\'s layout follows the variables page\'s examples', () => {
  assert.equal(layout.temp, '/home/runner/work/_temp');
  assert.equal(layout.commands, '/home/runner/work/_temp/_runner_file_commands');
  // The harness's own choice: no page opened gives the list's path.
  assert.equal(layout.artifactsList, '/home/runner/work/_temp/_runner_file_commands/artifacts_list.json');
  assert.equal(layout.workspace, '/home/runner/work/app/app');
  assert.equal(layout.serverUrl, 'file:///opt/ci-harness/server');
});

test('a step overrides the job, the workflow overrides GITHUB_ENV, and the defaults win over all', () => {
  const env = buildEnv({
    base: { PATH: '/usr/bin', HOME: '/home/runner', FROM_BASE: 'b' },
    fromFiles: { SHARED: 'file', ONLY_FILE: 'f', CI: 'from-file' },
    prepends: ['/later', '/earlier'],
    jobEnv: { SHARED: 'job', JOB_ONLY: 'j', GITHUB_WORKSPACE: '/elsewhere' },
    stepEnv: { SHARED: 'step' },
    defaults: { GITHUB_WORKSPACE: '/home/runner/work/app/app', RUNNER_TEMP: '/home/runner/work/_temp' },
    inputs: { 'INPUT_ON-BLOCK': 'tell' },
    state: { processID: '12345' },
  });
  assert.equal(env.SHARED, 'step');
  assert.equal(env.JOB_ONLY, 'j');
  assert.equal(env.ONLY_FILE, 'f');
  assert.equal(env.CI, 'true');
  assert.equal(env.FROM_BASE, 'b');
  assert.equal(env.GITHUB_WORKSPACE, '/home/runner/work/app/app');
  assert.equal(env.PATH, '/later:/earlier:/usr/bin');
  assert.equal(env['INPUT_ON-BLOCK'], 'tell');
  assert.equal(env.STATE_processID, '12345');
  // The workflow may still set CI.
  assert.equal(buildEnv({ base: {}, fromFiles: {}, prepends: [], jobEnv: { CI: 'no' }, stepEnv: {}, defaults: {} }).CI, 'no');
});

test('the default variables for a step, GITHUB_STATE only where an action gets it', () => {
  const d = defaultVariables({
    layout,
    job: { id: 'build', repository: 'stand-in/app' },
    run: { id: '1234567890' },
    action: { name: '__run', repository: null },
    files: { GITHUB_ENV: '/e', GITHUB_PATH: '/p', GITHUB_OUTPUT: '/o', GITHUB_STEP_SUMMARY: '/s' },
    arch: 'arm64',
    platform: 'linux',
  });
  assert.equal(d.GITHUB_ACTIONS, 'true');
  assert.equal(d.GITHUB_ACTION, '__run');
  assert.equal(d.GITHUB_JOB, 'build');
  assert.equal(d.RUNNER_ARCH, 'ARM64');
  assert.equal(d.RUNNER_OS, 'Linux');
  assert.equal(d.RUNNER_TEMP, '/home/runner/work/_temp');
  // The runner's name, which the hooks key the job's record by.
  assert.equal(d.RUNNER_NAME, 'ci-harness');
  assert.equal(d.GITHUB_ENV, '/e');
  assert.equal(d.GITHUB_ARTIFACTS_LIST, '/home/runner/work/_temp/_runner_file_commands/artifacts_list.json');
  assert.equal(d.GITHUB_STATE, undefined);
  assert.equal(d.GITHUB_ACTION_REPOSITORY, undefined);
});
