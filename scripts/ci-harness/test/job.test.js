'use strict';

// Job descriptions: the repository's own, what is refused, the two
// expressions and the status checks.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadJob, secretsOf, evaluate, statusCheck, shouldRun, inputVariable, actionName } = require('../lib/job');

const JOBS = path.join(__dirname, '..', 'jobs');
const minimal = (job, harness) => JSON.stringify({ ...(harness ? { harness } : {}), jobs: { build: job } });

test("the repository's six jobs load, each hosted one with Guard first, and each with Guard's shell as the job's default", () => {
  const names = fs.readdirSync(JOBS).filter((n) => n.endsWith('.json')).sort();
  assert.deepEqual(names, ['ordinary.json', 'reach-enforce.json', 'reach-observe.json', 'reach-own-shell.json', 'self-hosted.json', 'step-own-observe.json']);
  for (const n of names) {
    const { job, errors } = loadJob(fs.readFileSync(path.join(JOBS, n), 'utf8'));
    assert.deepEqual(errors, [], n);
    if (n === 'self-hosted.json') {
      // A self-hosted runner without sudo: Guard is the runner's service,
      // and no step is Guard's action.
      assert.equal(job.runner, 'self-hosted', n);
      assert.ok(job.steps.every((s) => s.uses !== 'guard'), n);
    } else {
      assert.equal(job.runner, 'hosted', n);
      assert.equal(job.steps[0].uses, 'guard', n);
    }
    assert.equal(job.repository, 'stand-in/app', n);
    // Guard's shell, or bash; on a self-hosted runner a step may name
    // guard-shell --allow-agents, which the workflow's own line gives.
    const shells = ['/opt/guard/bin/guard-shell {0}', 'bash', ...(n === 'self-hosted.json' ? ['/opt/guard/bin/guard-shell --allow-agents {0}'] : [])];
    for (const s of job.steps.filter((x) => x.run !== undefined)) {
      assert.ok(shells.includes(s.shell), `${n} ${s.id}`);
    }
    const secrets = n === 'self-hosted.json' ? ['DEPLOY_TOKEN', 'SERVICE_CONN'] : ['DEPLOY_TOKEN', 'NODE_AUTH_TOKEN', 'SERVICE_CONN'];
    assert.deepEqual([...secretsOf(job)].sort(), secrets, n);
    for (const key of Object.keys(job.expect.phases)) {
      if (/^hook:(started|completed)$/.test(key)) continue;
      const id = key.replace(/^(pre|post):/, '');
      assert.ok(job.steps.some((s) => s.id === id), `${n}: ${key} names a step`);
    }
  }
});

test('the runner a job runs on is hosted, by default, or self-hosted', () => {
  assert.equal(loadJob(minimal({ steps: [{ run: 'x' }] })).job.runner, 'hosted');
  assert.equal(loadJob(minimal({ steps: [{ run: 'x' }] }, { runner: 'self-hosted' })).job.runner, 'self-hosted');
  assert.match(loadJob(minimal({ steps: [{ run: 'x' }] }, { runner: 'cloud' })).errors.join('\n'), /hosted or self-hosted/);
});

test('a hosted job may have its work folder inside the runner\'s own', () => {
  assert.equal(loadJob(minimal({ steps: [{ run: 'x' }] })).job.work, 'beside-runner');
  assert.equal(loadJob(minimal({ steps: [{ run: 'x' }] }, { work: 'inside-runner' })).job.work, 'inside-runner');
  assert.match(loadJob(minimal({ steps: [{ run: 'x' }] }, { work: 'elsewhere' })).errors.join('\n'), /beside-runner or inside-runner/);
  // A self-hosted one always is, so its description says nothing of it.
  assert.match(loadJob(minimal({ steps: [{ run: 'x' }] }, { work: 'inside-runner', runner: 'self-hosted' })).errors.join('\n'), /beside-runner or inside-runner, of a hosted runner/);
});

test('a step takes run or uses, and keys the harness does not model are refused', () => {
  const bad = [
    [{ steps: [{ run: 'x', uses: 'y' }] }, /exactly one of run and uses/],
    [{ steps: [{}] }, /exactly one of run and uses/],
    [{ steps: [{ run: 'x', 'timeout-minutes': 5 }] }, /timeout-minutes is not taken/],
    [{ steps: [{ run: 'x', background: true }] }, /background is not taken/],
    [{ container: 'ubuntu', steps: [{ run: 'x' }] }, /container is not taken/],
    [{ permissions: { contents: 'read' }, steps: [{ run: 'x' }] }, /permissions is not taken/],
    [{ steps: [{ uses: './local' }] }, /not local or Docker actions/],
    [{ steps: [{ uses: 'docker://alpine' }] }, /not local or Docker actions/],
    [{ steps: [{ uses: 'a', shell: 'bash' }] }, /belong to a run step/],
    [{ steps: [{ run: 'x', with: { a: 1 } }] }, /with belongs to a uses step/],
    [{ steps: [{ id: 'a', run: 'x' }, { id: 'a', run: 'y' }] }, /a given twice/],
    [{ steps: [] }, /a list of steps/],
    [{ steps: [{ run: 'x', 'continue-on-error': 'yes' }] }, /true or false/],
  ];
  for (const [job, want] of bad) {
    const { job: j, errors } = loadJob(minimal(job));
    assert.equal(j, null, JSON.stringify(job));
    assert.match(errors.join('\n'), want, JSON.stringify(job));
  }
  assert.match(loadJob(JSON.stringify({ jobs: { a: { steps: [{ run: 'x' }] }, b: { steps: [{ run: 'x' }] } } })).errors[0], /one job/);
  assert.match(loadJob('not json').errors[0], /^not JSON/);
});

test('only ${{ secrets.NAME }} and ${{ github.token }}, as whole values, are evaluated', () => {
  const standIns = { DEPLOY_TOKEN: 'stand-in-1', GITHUB_TOKEN: 'stand-in-2' };
  assert.equal(evaluate('${{ secrets.DEPLOY_TOKEN }}', standIns), 'stand-in-1');
  assert.equal(evaluate('${{secrets.deploy_token}}', standIns), 'stand-in-1');
  assert.equal(evaluate('${{ github.token }}', standIns), 'stand-in-2');
  assert.equal(evaluate('${{ secrets.GITHUB_TOKEN }}', standIns), 'stand-in-2');
  assert.equal(evaluate('plain', standIns), 'plain');
  assert.throws(() => evaluate('x ${{ secrets.DEPLOY_TOKEN }}', standIns), /as a whole value/);
  assert.throws(() => evaluate('${{ github.sha }}', standIns), /as a whole value/);
  for (const job of [
    { env: { A: '${{ env.B }}' }, steps: [{ run: 'x' }] },
    { steps: [{ run: 'echo ${{ secrets.A }}' }] },
    { steps: [{ uses: 'a', with: { t: '${{ steps.x.outputs.y }}' } }] },
    { defaults: { run: { shell: '${{ x }}' } }, steps: [{ run: 'x' }] },
  ]) {
    assert.equal(loadJob(minimal(job)).job, null, JSON.stringify(job));
  }
  const { job } = loadJob(minimal({ env: { A: '${{ secrets.ONE }}' }, steps: [{ uses: 'x', with: { t: '${{ github.token }}' }, env: { B: '${{ secrets.TWO }}' } }] }));
  assert.deepEqual([...secretsOf(job)].sort(), ['GITHUB_TOKEN', 'ONE', 'TWO']);
});

test('if takes the status check functions alone; success() when absent', () => {
  assert.equal(statusCheck(undefined), 'success()');
  assert.equal(statusCheck('always()'), 'always()');
  assert.equal(statusCheck('${{ failure() }}'), 'failure()');
  assert.equal(statusCheck('${{ ! cancelled() }}'), '!cancelled()');
  assert.throws(() => statusCheck("github.event_name == 'push'"), /only success\(\)/);
  assert.equal(shouldRun('success()', false), true);
  assert.equal(shouldRun('success()', true), false);
  assert.equal(shouldRun('failure()', true), true);
  assert.equal(shouldRun('failure()', false), false);
  assert.equal(shouldRun('always()', true), true);
  assert.equal(shouldRun('!cancelled()', true), true);
  assert.equal(shouldRun('cancelled()', true), false);
});

test('an input reaches the action as INPUT_ in capitals, a hyphen kept and a space made _', () => {
  assert.equal(inputVariable('on-block'), 'INPUT_ON-BLOCK');
  assert.equal(inputVariable('num-octocats'), 'INPUT_NUM-OCTOCATS');
  assert.equal(inputVariable('first name'), 'INPUT_FIRST_NAME');
  assert.equal(actionName('owner/repo/path@0123abc'), 'owner/repo/path');
  assert.equal(actionName('guard'), 'guard');
});

test("defaults.run gives a run step its shell and folder unless the step names its own", () => {
  const { job } = loadJob(minimal({ defaults: { run: { shell: 'sh -e {0}', 'working-directory': 'sub' } }, steps: [{ run: 'a' }, { run: 'b', shell: 'bash', 'working-directory': 'other' }] }));
  assert.deepEqual(
    job.steps.map((s) => [s.shell, s.workingDirectory]),
    [
      ['sh -e {0}', 'sub'],
      ['bash', 'other'],
    ],
  );
});

test('expectations are checked for their form', () => {
  for (const [expect, want] of [
    [{ conclusion: 'maybe' }, /success or failure/],
    [{ phases: { a: { outcome: 'ok' } } }, /outcome/],
    [{ phases: { a: { 'log-includes': 'x' } } }, /a list of strings/],
    [{ phases: { a: { 'log-when': [{ when: 'x', includes: ['y'] }] } } }, /phases\.a\.log-when\[0\]: .*"when", "else" and "includes"/],
    [{ annotations: [{ level: 'info', includes: 'x' }] }, /error, warning or notice/],
    [{ phases: { a: { annotations: [{ level: 'info', includes: 'x' }] } } }, /phases\.a\.annotations\[0\]: .*error, warning or notice/],
    [{ phases: { a: { 'no-annotations': 'error' } } }, /phases\.a\.no-annotations: a list of strings/],
    [{ whatever: 1 }, /whatever is not taken/],
  ]) {
    const r = loadJob(minimal({ steps: [{ run: 'x' }] }, { expect }));
    assert.match(r.errors.join('\n'), want, JSON.stringify(expect));
  }
});
