'use strict';

// Where the harness puts a job's folders, below one work folder, after the
// examples on GitHub's variables page:
// RUNNER_TEMP at work/_temp, the command files in its _runner_file_commands,
// GITHUB_WORKSPACE at work/NAME/NAME for the repository NAME, and actions in
// work/_actions/OWNER/NAME/REF. GitHub says these paths are not static and
// asks actions to build paths from the variables, so the layout
// is an example, not a contract. The event file's place and the tool cache's
// are the harness's own (unverified): work/_temp/_github_workflow/event.json
// and work/_tool. So is the folder of GITHUB_ARTIFACTS's files and of the
// list GITHUB_ARTIFACTS_LIST names, for which GitHub's pages give no example
// path: the harness keeps them with the other command files, in
// _runner_file_commands, the list as artifacts_list.json (unverified).
// GITHUB_SERVER_URL names a local folder holding the stand-in repository,
// as a file: URL, so that checkout's stand-in fetches nothing over the
// network.

const path = require('node:path');

function makeLayout(work, repository, serverDir) {
  const name = repository.split('/')[1];
  const temp = path.join(work, '_temp');
  const commands = path.join(temp, '_runner_file_commands');
  return {
    work,
    temp,
    commands,
    artifactsList: path.join(commands, 'artifacts_list.json'),
    eventPath: path.join(temp, '_github_workflow', 'event.json'),
    actions: path.join(work, '_actions'),
    toolCache: path.join(work, '_tool'),
    workspace: path.join(work, name, name),
    serverUrl: `file://${serverDir}`,
  };
}

// Where an action named by `uses` (OWNER/NAME[/PATH]) is put for the job.
function actionFolder(layout, name) {
  const parts = name.split('/').filter((p) => p !== '' && p !== '.' && p !== '..');
  return path.join(layout.actions, ...parts, 'harness');
}

module.exports = { makeLayout, actionFolder };
