'use strict';

// The runner end to end on the host: real processes, real files, in a
// temporary folder, with test actions of its own and the stand-in checkout
// and setup-node. Guard's own action is never run here: it needs root, sudo
// and Linux, which only the VM gives (run-job.sh).

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { runJob, parseArgs, rendered } = require('../runner');
const { formsOf } = require('../lib/standins');

const HERE = path.resolve(__dirname, '..');

// An action with a pre, a main and a post, each printing what it was given
// and saving state, and one with a post alone.
function writeTestActions(root) {
  const probe = path.join(root, 'actions', 'probe');
  fs.mkdirSync(probe, { recursive: true });
  fs.writeFileSync(
    path.join(probe, 'action.yml'),
    [
      'name: Probe',
      'description: prints what it is given',
      'inputs:',
      '  greeting:',
      '    description: a word',
      '    default: hello',
      '  on-block:',
      '    description: no default',
      '  token:',
      '    description: the job token',
      '    default: ${{ github.token }}',
      'runs:',
      '  using: node24',
      '  pre: pre.js',
      '  main: main.js',
      '  post: post.js',
      '',
    ].join('\n'),
  );
  const part = (kind, saves) => `'use strict';
const fs = require('node:fs');
const e = process.env;
console.log('${kind}: GITHUB_ACTION=' + e.GITHUB_ACTION + ' GITHUB_ACTION_REPOSITORY=' + e.GITHUB_ACTION_REPOSITORY);
console.log('${kind}: INPUT_GREETING=' + e.INPUT_GREETING + ' INPUT_ON-BLOCK=' + e['INPUT_ON-BLOCK']);
console.log('${kind}: token ' + (e.INPUT_TOKEN && e.INPUT_TOKEN.length > 30 ? 'set' : 'missing'));
console.log('${kind}: STATE_fromPre=' + e.STATE_fromPre + ' STATE_fromMain=' + e.STATE_fromMain);
console.log('${kind}: GITHUB_STATE ' + (e.GITHUB_STATE ? 'set' : 'unset'));
${saves ? `fs.appendFileSync(e.GITHUB_STATE, '${saves}\\n');` : ''}
${kind === 'post' ? "fs.appendFileSync(e.GITHUB_STEP_SUMMARY, '## from the post\\n');" : ''}
`;
  fs.writeFileSync(path.join(probe, 'pre.js'), part('pre', 'fromPre=1'));
  fs.writeFileSync(path.join(probe, 'main.js'), part('main', 'fromMain=2'));
  fs.writeFileSync(path.join(probe, 'post.js'), part('post', ''));
  const second = path.join(root, 'actions', 'second');
  fs.mkdirSync(second, { recursive: true });
  fs.writeFileSync(path.join(second, 'action.yml'), 'name: Second\nruns:\n  using: node24\n  main: main.js\n  post: post.js\n');
  fs.writeFileSync(path.join(second, 'main.js'), "console.log('second main');\n");
  fs.writeFileSync(path.join(second, 'post.js'), "console.log('second post: STATE_fromPre=' + process.env.STATE_fromPre);\n");
  return { probe, second };
}

function world(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ci-harness-test-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const server = path.join(root, 'server');
  fs.mkdirSync(path.join(server, 'stand-in', 'app', 'sub'), { recursive: true });
  fs.writeFileSync(path.join(server, 'stand-in', 'app', 'README'), 'the stand-in repository\n');
  fs.writeFileSync(path.join(server, 'stand-in', 'app', 'sub', 'tool.sh'), '#!/bin/sh\necho tool ran\n', { mode: 0o755 });
  const a = writeTestActions(root);
  const actions = new Map([
    ['test/probe', a.probe],
    ['test/second', a.second],
    ['stand-in/checkout', path.join(HERE, 'actions', 'checkout')],
    ['stand-in/setup-node', path.join(HERE, 'actions', 'setup-node')],
  ]);
  let n = 0;
  const run = (job, extra = {}) => {
    n += 1;
    const file = path.join(root, `job-${n}.json`);
    fs.writeFileSync(file, JSON.stringify(job));
    return runJob({
      job: file,
      work: path.join(root, `work-${n}`),
      out: path.join(root, `out-${n}`),
      server,
      actions,
      stepLimitMinutes: 1,
      baseEnv: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', HOME: root, LANG: 'C' },
      ...extra,
    });
  };
  return { root, run };
}

const phase = (r, key) => r.job.phases.find((p) => p.key === key);
const log = (r, key) => phase(r, key).log.map((l) => l.line).join('\n');

test('pre at the start, posts at the end in reverse, inputs as INPUT_ and state kept for the same action', async (t) => {
  const w = world(t);
  const r = await w.run({
    jobs: {
      build: {
        steps: [
          { id: 'probe', uses: 'test/probe', with: { 'on-block': 'tell' } },
          { id: 'second', uses: 'test/second@v1' },
          { id: 'a', shell: 'sh', run: 'echo step a' },
        ],
      },
    },
  });
  assert.deepEqual(
    r.job.phases.map((p) => p.key),
    ['pre:probe', 'probe', 'second', 'a', 'post:second', 'post:probe'],
  );
  assert.ok(r.job.phases.every((p) => p.outcome === 'success'), r.lines.join('\n'));
  assert.equal(r.job.conclusion, 'success');
  assert.match(log(r, 'pre:probe'), /pre: GITHUB_ACTION=probe GITHUB_ACTION_REPOSITORY=test\/probe/);
  assert.match(log(r, 'pre:probe'), /pre: INPUT_GREETING=hello INPUT_ON-BLOCK=tell/);
  assert.match(log(r, 'pre:probe'), /pre: token set/);
  assert.match(log(r, 'pre:probe'), /pre: STATE_fromPre=undefined STATE_fromMain=undefined/);
  assert.match(log(r, 'probe'), /main: STATE_fromPre=1 STATE_fromMain=undefined/);
  assert.match(log(r, 'post:probe'), /post: STATE_fromPre=1 STATE_fromMain=2/);
  assert.match(log(r, 'post:probe'), /post: GITHUB_STATE set/);
  assert.match(log(r, 'post:second'), /second post: STATE_fromPre=undefined/);
  assert.equal(phase(r, 'post:probe').summary, '## from the post\n');
  // An input with no default and no value is not set at all.
  const r2 = await w.run({ jobs: { build: { steps: [{ id: 'probe', uses: 'test/probe' }] } } });
  assert.match(log(r2, 'probe'), /INPUT_ON-BLOCK=undefined/);
  assert.equal(r.failed, 0, r.lines.join('\n'));
});

test("a self-hosted runner's hooks: set up before the job, complete after it, each a phase of its own", async (t) => {
  const w = world(t);
  const hook = (name, body) => {
    const p = path.join(w.root, name);
    fs.writeFileSync(p, `${body}\n`);
    return p;
  };
  const started = hook('started.sh', 'echo "started: GITHUB_JOB=$GITHUB_JOB RUNNER_TEMP set=${RUNNER_TEMP:+yes}"\necho "::warning title=t::from the hook"');
  const completed = hook('completed.sh', 'echo completed');
  const env = { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', HOME: w.root, LANG: 'C', ACTIONS_RUNNER_HOOK_JOB_STARTED: started, ACTIONS_RUNNER_HOOK_JOB_COMPLETED: completed };
  const job = { jobs: { build: { steps: [{ id: 'a', shell: 'sh', run: 'echo step a' }] } } };
  const r = await w.run(job, { baseEnv: env });
  assert.deepEqual(r.job.phases.map((p) => p.key), ['hook:started', 'a', 'hook:completed']);
  assert.deepEqual(r.job.phases.map((p) => p.name), ['Set up runner', 'echo step a', 'Complete runner']);
  assert.match(log(r, 'hook:started'), /started: GITHUB_JOB=build RUNNER_TEMP set=yes/);
  assert.equal(phase(r, 'hook:started').annotations[0].message, 'from the hook', 'a hook may use workflow commands');
  assert.equal(r.job.conclusion, 'success');
  // A failing started hook: nothing of the job runs, and it fails.
  const failing = hook('fail.sh', 'echo refusing\nfalse\necho not reached');
  const r2 = await w.run(job, { baseEnv: { ...env, ACTIONS_RUNNER_HOOK_JOB_STARTED: failing } });
  assert.deepEqual(r2.job.phases.map((p) => [p.key, p.outcome]), [['hook:started', 'failure'], ['a', 'skipped']]);
  assert.doesNotMatch(log(r2, 'hook:started'), /not reached/, 'run with bash -e');
  assert.equal(r2.job.conclusion, 'failure');
  // A failing completed hook fails the job, the harness's choice.
  const r3 = await w.run(job, { baseEnv: { ...env, ACTIONS_RUNNER_HOOK_JOB_COMPLETED: failing } });
  assert.equal(phase(r3, 'a').outcome, 'success');
  assert.equal(phase(r3, 'hook:completed').outcome, 'failure');
  assert.equal(r3.job.conclusion, 'failure');
  // A hook not named by an absolute path fails, as the page requires one.
  const r4 = await w.run(job, { baseEnv: { ...env, ACTIONS_RUNNER_HOOK_JOB_STARTED: 'started.sh' } });
  assert.equal(phase(r4, 'hook:started').outcome, 'failure');
});

test('command files between steps: variables, PATH, outputs and summaries, for later steps only', async (t) => {
  const w = world(t);
  const r = await w.run({
    jobs: {
      build: {
        defaults: { run: { shell: 'sh -e {0}' } },
        steps: [
          { id: 'checkout', uses: 'stand-in/checkout', with: { 'persist-credentials': 'false' } },
          {
            id: 'set',
            run: [
              'echo FOO=bar >> "$GITHUB_ENV"',
              "printf 'MULTI<<EOF\\none\\ntwo\\nEOF\\n' >> \"$GITHUB_ENV\"",
              'echo GITHUB_WORKSPACE=/elsewhere >> "$GITHUB_ENV"',
              'echo "in step: ${FOO:-unset}"',
              'mkdir -p "$RUNNER_TOOL_CACHE/bin"',
              "printf '#!/bin/sh\\necho hello from PATH\\n' > \"$RUNNER_TOOL_CACHE/bin/hello\"",
              'chmod +x "$RUNNER_TOOL_CACHE/bin/hello"',
              'echo "$RUNNER_TOOL_CACHE/bin" >> "$GITHUB_PATH"',
              'echo result=ok >> "$GITHUB_OUTPUT"',
              'echo "## set\'s summary" >> "$GITHUB_STEP_SUMMARY"',
              'echo "state: ${GITHUB_STATE:-unset}"',
            ].join('\n'),
          },
          { id: 'use', run: 'echo "FOO=$FOO"\necho "MULTI=$(printf %s "$MULTI" | tr "\\n" ,)"\nhello\necho "WS=$GITHUB_WORKSPACE"\necho "pwd=$(pwd)"\n' },
          { id: 'gone', run: 'echo written > "$GITHUB_STEP_SUMMARY"\nrm "$GITHUB_STEP_SUMMARY"\n' },
          { id: 'sub', 'working-directory': 'sub', run: 'echo "pwd=$(pwd)"\n./tool.sh\n' },
        ],
      },
    },
  });
  assert.equal(r.job.conclusion, 'success', r.lines.join('\n'));
  const ws = r.job.layout.workspace;
  assert.match(log(r, 'set'), /in step: unset/);
  assert.match(log(r, 'set'), /state: unset/);
  assert.ok(phase(r, 'set').notes.some((n) => /GITHUB_WORKSPACE not set: a default variable/.test(n)));
  assert.deepEqual(phase(r, 'set').outputs, { result: 'ok' });
  assert.equal(phase(r, 'set').summary, "## set's summary\n");
  const use = log(r, 'use');
  assert.match(use, /FOO=bar/);
  assert.match(use, /MULTI=one,two/);
  assert.match(use, /hello from PATH/);
  assert.ok(use.includes(`WS=${ws}`));
  assert.ok(use.includes(`pwd=${ws}`));
  assert.equal(phase(r, 'gone').summary, null);
  assert.ok(log(r, 'sub').includes(`pwd=${path.join(ws, 'sub')}`));
  assert.match(log(r, 'sub'), /tool ran/);
  assert.ok(phase(r, 'use').notes.includes('shell: sh -e {0}'));
});

test('workflow artifacts: a fresh GITHUB_ARTIFACTS for each step, and the list updated after each, read-only', async (t) => {
  const w = world(t);
  const r = await w.run({
    jobs: {
      build: {
        defaults: { run: { shell: 'sh -e {0}' } },
        steps: [
          { id: 'first', run: 'echo "list: $(cat "$GITHUB_ARTIFACTS_LIST")"\necho "artifacts=$GITHUB_ARTIFACTS"\n' },
          {
            id: 'declare',
            run: [
              "printf 'one\\n' > artifact.txt",
              'mkdir -p dist',
              "printf 'two\\n' > dist/b.bin",
              'echo artifact.txt >> "$GITHUB_ARTIFACTS"',
              "printf '\\n# a comment\\n' >> \"$GITHUB_ARTIFACTS\"",
              'echo "file://$GITHUB_WORKSPACE/dist/b.bin" >> "$GITHUB_ARTIFACTS"',
              'echo oci://ghcr.io/o/app@sha256:0123abcd >> "$GITHUB_ARTIFACTS"',
              'echo "artifacts=$GITHUB_ARTIFACTS"',
            ].join('\n'),
          },
          { id: 'missing', 'continue-on-error': true, run: 'echo nope.txt >> "$GITHUB_ARTIFACTS"\n' },
          // 498 more would make 501, past the 500 a job may have.
          { id: 'too-many', 'continue-on-error': true, run: 'i=0\nwhile [ $i -lt 498 ]; do echo "oci://ghcr.io/o/app$i@sha256:00" >> "$GITHUB_ARTIFACTS"; i=$((i + 1)); done\n' },
          {
            id: 'read',
            run: 'cat "$GITHUB_ARTIFACTS_LIST"\nif [ -w "$GITHUB_ARTIFACTS_LIST" ]; then echo list writable; else echo list read-only; fi\n',
          },
        ],
      },
    },
  });
  assert.equal(r.job.conclusion, 'success', r.lines.join('\n'));
  assert.match(log(r, 'first'), /^list: \{"version":1,"subjects":\[\]\}$/m);
  const files = ['first', 'declare'].map((k) => /artifacts=(.*)/.exec(log(r, k))[1]);
  assert.notEqual(files[0], files[1]);
  for (const f of files) assert.equal(path.dirname(f), r.job.layout.commands);
  assert.ok(phase(r, 'declare').notes.includes('GITHUB_ARTIFACTS: 3 recorded'));
  assert.equal(phase(r, 'missing').outcome, 'failure');
  assert.ok(phase(r, 'missing').notes.some((n) => n === 'GITHUB_ARTIFACTS: line 1: the file it declares cannot be read (ENOENT); nothing in it was recorded'));
  assert.equal(phase(r, 'too-many').outcome, 'failure');
  assert.ok(phase(r, 'too-many').notes.includes('GITHUB_ARTIFACTS: over the 500 workflow artifacts a job may have; nothing in it was recorded'));
  const list = JSON.parse(log(r, 'read').split('\n')[0]);
  assert.deepEqual(list, {
    version: 1,
    subjects: [
      // printf 'one\n' | shasum -a 256, and the same for two.
      { name: 'artifact.txt', digest: 'sha256:2c8b08da5ce60398e1f19af0e5dccc744df274b826abe585eaba68c525434806', kind: 'file' },
      { name: 'b.bin', digest: 'sha256:27dd8ed44a83ff94d557f9fd0412ed5a8cbca69ea04922d88c01184a07300a5a', kind: 'file' },
      { name: 'ghcr.io/o/app', digest: 'sha256:0123abcd', kind: 'oci' },
    ],
  });
  assert.match(log(r, 'read'), /^list read-only$/m);
});

test('a failed step skips the rest unless its status check says otherwise; posts still run', async (t) => {
  const w = world(t);
  const r = await w.run({
    jobs: {
      build: {
        steps: [
          { id: 'probe', uses: 'test/probe' },
          { id: 'coe', shell: 'sh', run: 'exit 1', 'continue-on-error': true },
          { id: 'after-coe', shell: 'sh', run: 'echo still running' },
          { id: 'f', shell: 'sh', run: 'exit 3' },
          { id: 'skipped', shell: 'sh', run: 'echo should not run' },
          { id: 'onfail', shell: 'sh', if: '${{ failure() }}', run: 'echo ran on failure' },
          { id: 'alw', shell: 'sh', if: 'always()', run: 'echo always' },
          { id: 'second', uses: 'test/second' },
        ],
      },
    },
  });
  const outcomes = Object.fromEntries(r.job.phases.map((p) => [p.key, p.outcome]));
  assert.deepEqual(outcomes, {
    'pre:probe': 'success',
    probe: 'success',
    coe: 'failure',
    'after-coe': 'success',
    f: 'failure',
    skipped: 'skipped',
    onfail: 'success',
    alw: 'success',
    second: 'skipped',
    'post:probe': 'success',
  });
  assert.equal(phase(r, 'f').exit, 3);
  assert.equal(r.job.conclusion, 'failure');
});

test('a malformed GITHUB_ENV fails its step and applies nothing of it', async (t) => {
  const w = world(t);
  const r = await w.run({
    jobs: {
      build: {
        steps: [
          { id: 'bad', shell: 'sh', run: 'echo A=1 >> "$GITHUB_ENV"\necho "not an entry" >> "$GITHUB_ENV"\n' },
          { id: 'next', shell: 'sh', if: 'always()', run: 'echo "A=${A:-unset}"' },
        ],
      },
    },
  });
  assert.equal(phase(r, 'bad').outcome, 'failure');
  assert.ok(phase(r, 'bad').notes.some((n) => /GITHUB_ENV: line 2 is in neither documented form; nothing in it was applied/.test(n)));
  assert.match(log(r, 'next'), /A=unset/);
});

test('a shell with no {0}, a missing folder or a missing command fails the step; no shell named is bash -e', async (t) => {
  const w = world(t);
  const r = await w.run({
    jobs: {
      build: {
        steps: [
          { id: 'noslot', shell: 'sh -e', run: 'echo x', 'continue-on-error': true },
          { id: 'nodir', shell: 'sh', 'working-directory': 'nowhere', run: 'echo x', 'continue-on-error': true },
          { id: 'nocmd', shell: 'no-such-shell-here {0}', run: 'echo x', 'continue-on-error': true },
          { id: 'plain', run: 'echo "plain ran"' },
        ],
      },
    },
  });
  assert.match(phase(r, 'noslot').notes.join('\n'), /has no \{0\}/);
  assert.match(phase(r, 'nodir').notes.join('\n'), /working-directory nowhere does not exist/);
  assert.match(phase(r, 'nocmd').notes.join('\n'), /no-such-shell-here: command not found/);
  assert.ok(phase(r, 'plain').notes.includes('shell: bash -e {0}'));
  assert.match(log(r, 'plain'), /plain ran/);
  assert.equal(r.job.conclusion, 'success');
});

test('workflow commands make annotations; stop-commands holds them; add-mask masks the report', async (t) => {
  const w = world(t);
  const r = await w.run({
    jobs: {
      build: {
        steps: [
          {
            id: 'say',
            shell: 'sh',
            run: "echo '::error title=Bad::it broke'\necho '::stop-commands::tok42'\necho '::warning::held'\necho '::tok42::'\necho '::notice::told'\necho '::add-mask::mask-me-123'\necho 'mask-me-123 shown'\n",
          },
        ],
      },
    },
  });
  const a = phase(r, 'say').annotations;
  assert.deepEqual(
    a.map((x) => [x.level, x.title, x.message]),
    [
      ['error', 'Bad', 'it broke'],
      ['notice', '', 'told'],
    ],
  );
  const text = r.lines.join('\n');
  assert.ok(text.includes('*** shown'));
  assert.equal(text.includes('mask-me-123'), false);
});

test("the stand-in checkout keeps a stand-in token as checkout v6 does, and setup-node's .npmrc names the variable", async (t) => {
  const w = world(t);
  const r = await w.run({
    jobs: {
      build: {
        env: { NODE_AUTH_TOKEN: '${{ secrets.NODE_AUTH_TOKEN }}' },
        defaults: { run: { shell: 'sh -e {0}' } },
        steps: [
          { id: 'checkout', uses: 'stand-in/checkout' },
          { id: 'setup-node', uses: 'stand-in/setup-node', with: { 'registry-url': 'https://registry.npmjs.org' } },
          {
            id: 'look',
            run: [
              'cat README',
              'file=$(sed -n "s/^[[:space:]]*path = //p" .git/config)',
              'case "$file" in "$RUNNER_TEMP"/git-credentials-*.config) echo "token file in RUNNER_TEMP";; esac',
              'grep -c "^\\[includeIf \\"gitdir:$GITHUB_WORKSPACE/.git\\"\\]$" .git/config',
              'grep -c "extraheader = AUTHORIZATION: basic " "$file"',
              'echo "NPM_CONFIG_USERCONFIG=$NPM_CONFIG_USERCONFIG"',
              'cat "$NPM_CONFIG_USERCONFIG"',
            ].join('\n'),
          },
        ],
      },
    },
  });
  assert.equal(r.job.conclusion, 'success', r.lines.join('\n'));
  const look = log(r, 'look');
  assert.match(look, /the stand-in repository/);
  assert.match(look, /token file in RUNNER_TEMP/);
  assert.match(look, /^1$/m);
  assert.ok(look.includes(`NPM_CONFIG_USERCONFIG=${path.join(r.job.layout.temp, '.npmrc')}`));
  assert.ok(look.includes('//registry.npmjs.org/:_authToken=${NODE_AUTH_TOKEN}'));
  assert.deepEqual(Object.keys(r.job.standIns).sort(), ['GITHUB_TOKEN', 'NODE_AUTH_TOKEN']);
  assert.equal(r.results[0].ok, true, r.results[0].label);
  // RUNNER_TEMP, token file and all, is emptied at the end of the job.
  assert.deepEqual(fs.readdirSync(r.job.layout.temp), []);
});

test('a stand-in that reaches the log fails the run and is masked everywhere the harness writes', async (t) => {
  const w = world(t);
  const r = await w.run({
    jobs: {
      build: {
        env: { DEPLOY_TOKEN: '${{ secrets.DEPLOY_TOKEN }}' },
        steps: [
          { id: 'checkout', uses: 'stand-in/checkout' },
          { id: 'leak', shell: 'sh', run: 'cat "$(sed -n "s/^[[:space:]]*path = //p" .git/config)"\necho "$DEPLOY_TOKEN"\necho "## $DEPLOY_TOKEN" >> "$GITHUB_STEP_SUMMARY"\n' },
        ],
      },
    },
  });
  const leak = r.results[0];
  assert.equal(leak.ok, false);
  assert.match(leak.label, /a stand-in value appeared 3 times, in leak log, leak summary/);
  assert.equal(r.failed, 1);
  const forms = formsOf(Object.values(r.job.standIns));
  const outDir = path.join(w.root, 'out-1');
  for (const f of ['job.log', 'summary.md', 'result.txt']) {
    const text = fs.readFileSync(path.join(outDir, f), 'utf8');
    for (const form of forms) assert.equal(text.includes(form), false, `${f} holds a form of a stand-in`);
  }
  // The token's base64 sits inside that of x-access-token:TOKEN, so the
  // header keeps the few characters before the part that is masked.
  assert.match(fs.readFileSync(path.join(outDir, 'job.log'), 'utf8'), /extraheader = AUTHORIZATION: basic [A-Za-z0-9+/]{0,24}\*\*\*/);
});

test('an expectation that needs what the machine may not give is passed, failed or told as not shown', async (t) => {
  const w = world(t);
  const run = async (said) => {
    const r = await w.run({
      harness: { expect: { phases: { a: { 'log-when': [{ when: 'made: yes', else: 'made: no', includes: ['held'] }] } } } },
      jobs: { build: { steps: [{ id: 'a', shell: 'sh', run: `printf '%s\\n' ${said}\n` }] } },
    });
    return { failed: r.failed, lines: r.lines.filter((l) => /^(pass|FAIL|not shown): a/.test(l)) };
  };
  assert.deepEqual(await run("'made: yes' held"), { failed: 0, lines: ['pass: a\'s log holds "held"'] });
  assert.deepEqual(await run("'made: yes'"), { failed: 1, lines: ['FAIL: a\'s log holds "held"'] });
  assert.deepEqual(await run("'made: no'"), { failed: 0, lines: ['not shown: a\'s log holds "made: no", so not whether it would hold "held"'] });
  assert.deepEqual(await run("'made: no' held"), { failed: 0, lines: ['not shown: a\'s log holds "made: no", so not whether it would hold "held"'] });
  assert.deepEqual(await run('neither'), { failed: 1, lines: ['FAIL: a\'s log holds "made: yes" or "made: no"'] });
});

test("expectations: each passes or fails on its own, the summary read as its reader sees it", async (t) => {
  const w = world(t);
  const r = await w.run({
    harness: {
      expect: {
        conclusion: 'success',
        phases: {
          a: {
            outcome: 'success',
            'log-includes': ['hi'],
            'log-excludes': ['bye'],
            outputs: { k: 'v' },
            annotations: [{ level: 'warning', includes: 'careful' }, { level: 'error', includes: 'careful' }],
            'no-annotations': ['notice'],
          },
          b: { outcome: 'failure', annotations: [{ level: 'warning', includes: 'careful' }], 'no-annotations': ['warning'] },
          nosuch: { outcome: 'success' },
        },
        'summary-includes': ['R-026 refused'],
        'summary-excludes': ['secret'],
        annotations: [{ level: 'warning', includes: 'careful' }, { level: 'error', includes: 'absent' }],
        'no-annotations': ['notice'],
      },
    },
    jobs: {
      build: {
        steps: [
          { id: 'a', shell: 'sh', run: "echo hi\necho k=v >> \"$GITHUB_OUTPUT\"\necho 'R&#45;026 refused' >> \"$GITHUB_STEP_SUMMARY\"\necho '::warning::be careful'\n" },
          { id: 'b', shell: 'sh', run: 'echo fine' },
        ],
      },
    },
  });
  const byLabel = Object.fromEntries(r.results.map((x) => [x.label, x.ok]));
  assert.deepEqual(byLabel, {
    'no stand-in value in any log, annotation, output or summary': true,
    "the job's conclusion is success (it was success)": true,
    'a: success (it was success)': true,
    'a\'s log holds "hi"': true,
    'a\'s log does not hold "bye"': true,
    'a\'s output k is "v"': true,
    'a has a warning annotation holding "careful"': true,
    'a has an error annotation holding "careful"': false,
    'a has no notice annotation (there were 0)': true,
    'b: failure (it was success)': false,
    'b has a warning annotation holding "careful"': false,
    'b has no warning annotation (there were 0)': true,
    'nosuch ran or was skipped (no such phase)': false,
    'the job summary shows "R-026 refused"': true,
    'the job summary does not show "secret"': true,
    'a warning annotation holds "careful"': true,
    'an error annotation holds "absent"': false,
    'no notice annotation (there were 0)': true,
  });
  assert.equal(r.failed, 5);
  assert.match(fs.readFileSync(path.join(w.root, 'out-1', 'result.txt'), 'utf8'), /ci-harness: 5 failed\n$/);
  assert.equal(rendered('&#47;home&#x2F;x'), '/home/x');
});

test('the work folder must start empty, an unknown action is refused, and a step past the limit is killed', async (t) => {
  const w = world(t);
  const first = await w.run({ jobs: { build: { steps: [{ id: 'a', shell: 'sh', run: 'true' }] } } });
  fs.writeFileSync(path.join(first.job.layout.work, 'left'), 'x');
  const file = path.join(w.root, 'again.json');
  fs.writeFileSync(file, JSON.stringify({ jobs: { build: { steps: [{ run: 'true' }] } } }));
  await assert.rejects(runJob({ job: file, work: first.job.layout.work, out: path.join(w.root, 'o'), server: w.root, actions: new Map(), stepLimitMinutes: 1, baseEnv: {} }), /is not empty/);
  await assert.rejects(w.run({ jobs: { build: { steps: [{ uses: 'not/here' }] } } }), /no folder for the action not\/here: the harness downloads nothing/);
  await assert.rejects(w.run({ jobs: { build: { steps: [{ run: 'x', 'timeout-minutes': 1 }] } } }), /the job description is refused:[\s\S]*timeout-minutes is not taken/);
  // The limit kills the step's whole process group, so the sleep its shell
  // started does not hold the harness for its 5 s.
  const t0 = Date.now();
  const slow = await w.run({ jobs: { build: { steps: [{ id: 's', shell: 'sh', run: 'sleep 5\necho never' }] } } }, { stepLimitMinutes: 0.003 });
  assert.ok(Date.now() - t0 < 3000, `took ${Date.now() - t0} ms`);
  assert.equal(phase(slow, 's').outcome, 'failure');
  assert.match(phase(slow, 's').notes.join('\n'), /killed by the harness after its limit/);
  // A process a step leaves in the background, holding its output, is not
  // waited for past the drain time; the step keeps its own status.
  const t1 = Date.now();
  const held = await w.run({ jobs: { build: { steps: [{ id: 'bg', shell: 'sh', run: 'sleep 2 &\necho started' }] } } }, { drainMs: 200 });
  assert.ok(Date.now() - t1 < 1800, `took ${Date.now() - t1} ms`);
  assert.equal(phase(held, 'bg').outcome, 'success');
  assert.match(log(held, 'bg'), /started/);
  assert.match(phase(held, 'bg').notes.join('\n'), /still held open 0.2 s after it ended/);
});

test('the command line: every folder absolute, each action as NAME=DIR', () => {
  const o = parseArgs(['--job', 'j.json', '--work', '/w', '--out', '/o', '--server', '/s', '--action', 'guard=/a/g', '--action', 'stand-in/checkout=/a/c']);
  assert.equal(o.actions.get('guard'), '/a/g');
  assert.equal(o.actions.get('stand-in/checkout'), '/a/c');
  assert.equal(o.stepLimitMinutes, 15);
  assert.throws(() => parseArgs(['--job', 'j', '--work', 'w', '--out', '/o', '--server', '/s']), /--work must be an absolute path/);
  assert.throws(() => parseArgs(['--job', 'j', '--work', '/w', '--out', '/o']), /--server is needed/);
  assert.throws(() => parseArgs(['--job', 'j', '--work', '/w', '--out', '/o', '--server', '/s', '--action', 'nodir']), /NAME=DIR/);
});
