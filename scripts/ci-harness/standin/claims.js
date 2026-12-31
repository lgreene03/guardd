'use strict';

// The CI harness's check that one job at a time has Guard's action on a
// machine, run by run-job.sh as the runner's account once a job has ended and
// left nothing. Each stand-in runner is a shell that starts the action's pre
// and, when told, its post, so that both have it as their parent. Two start at
// once; then the one that has Guard is killed, as a runner may be, and a third
// starts. Real sudo, systemd and guardd-linux; observe mode.
//
// Usage: node claims.js ACTION FOLDER, where ACTION is the action's folder and
// FOLDER a new one of this check's own. Each case is a line, pass or FAIL, and
// the status is 0 when none failed.

const fs = require('node:fs');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

const [action, folder] = process.argv.slice(2);
const { UNIT, CLAIM, CLAIM_LOCK } = require(path.join(action, 'lib', 'layout.js'));
const LIMIT_MS = 120_000;
const RUNNER = '"$0" "$1/pre.js"; echo "pre ended $?"; read -r _; "$0" "$1/post.js"; echo "post ended $?"';

function runner(name) {
  const temp = path.join(folder, name, '_temp');
  fs.mkdirSync(temp, { recursive: true });
  const env = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    RUNNER_NAME: name,
    RUNNER_TEMP: temp,
    GITHUB_ENV: path.join(temp, 'set_env'),
    GITHUB_WORKSPACE: folder,
    GITHUB_RUN_ID: '1',
    GITHUB_JOB: 'claims',
    INPUT_MODE: 'observe',
  };
  const shell = spawn('/bin/sh', ['-c', RUNNER, process.execPath, action], { env, stdio: ['pipe', 'pipe', 'inherit'] });
  const r = { name, shell, out: '', ended: new Promise((done) => shell.on('close', done)) };
  shell.stdout.setEncoding('utf8').on('data', (d) => (r.out += d));
  r.until = async (text) => {
    const from = Date.now();
    while (!r.out.includes(text)) {
      if (Date.now() - from > LIMIT_MS) throw new Error(`${name} did not say "${text}" within ${LIMIT_MS / 1000} s: ${r.out}`);
      await new Promise((go) => setTimeout(go, 50));
    }
  };
  r.finish = async () => {
    shell.stdin.end('\n');
    await r.until('post ended');
    await r.ended;
  };
  return r;
}

const running = (r) => r.out.includes(`guardd-linux is running as ${UNIT}`);
const active = () => spawnSync('systemctl', ['is-active', UNIT], { encoding: 'utf8' }).stdout.trim() === 'active';

let failed = 0;
function check(ok, what) {
  if (!ok) failed += 1;
  console.log(`${ok ? 'pass' : 'FAIL'}: ${what}`);
}

async function main() {
  const all = ['one', 'two'].map(runner);
  try {
    await Promise.all(all.map((r) => r.until('pre ended')));
    const [has, refused] = running(all[0]) ? all : [all[1], all[0]];
    check(running(has) && !running(refused), 'of two runners that start at once, one has Guard');
    check(/Guard did not start: .*another job on this machine/.test(refused.out), 'and the other is told that another job has it');
    check((fs.statSync(CLAIM_LOCK).mode & 0o777) === 0o600, "the claim's lock is root's alone to open");
    await refused.finish();
    check(active() && fs.existsSync(CLAIM), "the refused one's post leaves the other's Guard running");

    has.shell.kill('SIGKILL');
    await has.ended;
    check(active(), 'a runner that is killed leaves its Guard running');
    const next = runner('three');
    all.push(next);
    await next.until('pre ended');
    check(next.out.includes('stopped the Guard a job that has ended left running') && running(next), 'the next runner stops that one and has its own');
    await next.finish();
    check(!active() && !fs.existsSync(CLAIM), 'its post stops it and gives the claim up');
  } catch (e) {
    check(false, `the runners did as they were told: ${e.message}`);
  }
  for (const r of all) r.shell.kill('SIGKILL');
  if (failed) for (const r of all) console.log(`== ${r.name}\n${r.out}`);
  process.exitCode = failed ? 1 : 0;
}

main();
