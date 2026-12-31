'use strict';

// A step's environment, after GitHub's pages on variables, workflow syntax,
// workflow commands and action metadata.
//
// - The default variables are set for every step; those named GITHUB_*
//   and RUNNER_* cannot be overwritten, while CI currently can.
// - A variable in a step's env overrides one of the same name in the job's.
// - What earlier steps wrote to GITHUB_ENV reaches every later step, and
//   each folder written to GITHUB_PATH is put in front of PATH.
// - An action gets each input as INPUT_<NAME>, and, in its pre, main and
//   post, what it saved to GITHUB_STATE as STATE_<NAME>.
//
// Not stated (unverified), so the harness's own order: the runner's own
// environment first, then GITHUB_ENV's variables, then CI, then the job's
// env and the step's, then the folders from GITHUB_PATH in front of
// whatever PATH that leaves, then the default variables, then the inputs
// and saved state. So a workflow's env wins over GITHUB_ENV for the same
// name.

const RUNNER_ARCH = Object.freeze({ x64: 'X64', arm64: 'ARM64', ia32: 'X86', arm: 'ARM' });

function buildEnv({ base, fromFiles, prepends, jobEnv, stepEnv, defaults, inputs, state }) {
  const env = { ...base, ...fromFiles, CI: 'true', ...jobEnv, ...stepEnv };
  if (prepends.length) env.PATH = [...prepends, ...(env.PATH ? [env.PATH] : [])].join(':');
  Object.assign(env, defaults);
  if (inputs) Object.assign(env, inputs);
  if (state) for (const [k, v] of Object.entries(state)) env[`STATE_${k}`] = v;
  return env;
}

// The default variables the harness sets, for one step. `files` maps
// GITHUB_ENV and the rest to this step's files; GITHUB_STATE is only in an
// action's. GITHUB_ARTIFACTS_LIST names the job's one list in every
// step, which is the harness's own choice (unverified).
function defaultVariables({ layout, job, run, action, files, arch, platform }) {
  const d = {
    GITHUB_ACTIONS: 'true',
    GITHUB_ACTION: action.name,
    GITHUB_JOB: job.id,
    GITHUB_REPOSITORY: job.repository,
    GITHUB_REPOSITORY_OWNER: job.repository.split('/')[0],
    GITHUB_RUN_ID: run.id,
    GITHUB_RUN_ATTEMPT: '1',
    GITHUB_RUN_NUMBER: '1',
    GITHUB_EVENT_NAME: 'workflow_dispatch',
    GITHUB_EVENT_PATH: layout.eventPath,
    GITHUB_SERVER_URL: layout.serverUrl,
    GITHUB_WORKSPACE: layout.workspace,
    RUNNER_OS: platform === 'darwin' ? 'macOS' : 'Linux',
    RUNNER_ARCH: RUNNER_ARCH[arch] || arch,
    RUNNER_TEMP: layout.temp,
    // The page's "name of the runner executing the job"; the harness
    // names its one runner so (unverified for any real runner's name).
    RUNNER_NAME: 'ci-harness',
    RUNNER_TOOL_CACHE: layout.toolCache,
    GITHUB_ARTIFACTS_LIST: layout.artifactsList,
  };
  if (action.repository) d.GITHUB_ACTION_REPOSITORY = action.repository;
  for (const [name, file] of Object.entries(files)) d[name] = file;
  return d;
}

module.exports = { buildEnv, defaultVariables, RUNNER_ARCH };
