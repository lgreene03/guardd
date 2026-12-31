'use strict';

// The action's main step, where the workflow lists it: the first step of the
// job. The pre has done the work; this checks that guardd-linux is still the
// process the pre started, and says what the job's sessions get and what
// Guard does not refuse.

const { teller } = require('./lib/commands');
const { readInputs } = require('./lib/inputs');
const { readState } = require('./lib/state');
const { unitStatus } = require('./lib/unit');
const { upProblems } = require('./lib/decide');
const { step } = require('./lib/step');
const { SHELL } = require('./lib/layout');

const LIMITS =
  "in a step that takes its shell, Guard refuses the step's commands, and the scripts and agents inside it, the credential files it knows (~/.ssh, ~/.aws, ~/.npmrc, ~/.docker/config.json and the rest), a file that a credential variable of the step names (R-032), and every open in the runner's temporary folder, the command files' folder and this action's own (R-026); in enforce mode it hides those folders too, but for the step's own script. So a file an earlier step left in the runner's temporary folder for later ones, such as setup-node's .npmrc, cannot be read there. In a step that names its own shell, only the install and build scripts and the agents guardd-linux recognises are refused these, and a rename, removal or hard link in those folders opens nothing, so it is not refused. It does not refuse files the workflow names in credential-files, or take sudo from the runner's account";

const TRUST =
  "Guard's post can be trusted only if nothing a session could write is run outside Guard's shell before it: a program or a script in the workspace, an action the workflow names as ./, a program in a folder a session put on PATH or in one that everyone may write in, as GitHub's image leaves the tool cache, /opt/hostedtoolcache, the rest of what is in /opt, and /usr/share, or anything else it left in the home folder. The post of every other action runs before Guard's, as the runner's account and with its sudo";

function check(sys) {
  const t = teller(sys.out);
  const { state, why } = readState(sys);
  const mode = state ? state.mode : readInputs(sys.env).inputs.mode;
  const enforce = mode === 'enforce';
  const tell = enforce ? t.error : t.warning;
  const problems = state ? upProblems({ state, status: unitStatus(sys) }) : [`Guard was not started: ${why}`];
  if (problems.length) {
    for (const p of problems) tell(p, 'Guard is not running');
    return enforce ? 1 : 0;
  }
  t.info(`guardd-linux is running, process ${state.main_pid}, in ${state.mode} mode; on a refusal, ${state.on_block}`);
  t.info(
    `each run step that takes the job's default shell, ${SHELL} {0}, runs as a session, without the ${state.secret_variables} variables the workflow named or any whose name guard-launch's patterns match; a step that names its own shell runs outside every session`,
  );
  t.info(LIMITS);
  t.info(TRUST);
  return 0;
}

const main = step('main step', check);

module.exports = { main, LIMITS, TRUST };

if (require.main === module) process.exitCode = main(require('./lib/system').system());
