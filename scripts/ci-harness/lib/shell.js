'use strict';

// A run step's shell, as GitHub's workflow syntax page gives it.
// The runner writes the step's `run` text to a
// temporary file and runs the shell's command with that file at {0}.
//
// - Built-in names on Linux: `bash` runs `bash --noprofile --norc -eo
//   pipefail {0}`, `sh` runs `sh -e {0}`, `python` runs `python {0}`. With no
//   shell named, `bash -e {0}`, or `sh -e {0}` if bash is not found in the
//   path.
// - Anything else is a custom template, `command [options] {0}
//   [more_options]`: the first word, split at white space, is the command,
//   and the temporary file's name goes in at {0}.
// - The PowerShell and cmd shells are for runners this harness is not.
//
// Not stated on the page, so the harness's own choice (unverified): how the
// options after the command are split (here at white space, and a template
// holding a quote or a backslash is refused rather than guessed at); where
// the temporary file is kept (here RUNNER_TEMP, where a GitHub-hosted
// runner was measured to keep every step's script); its
// name (a random UUID) and extension (.sh, or .py for python); and that the
// command is looked for in the step's own PATH.

const path = require('node:path');

const BUILT_IN = Object.freeze({
  bash: 'bash --noprofile --norc -eo pipefail {0}',
  sh: 'sh -e {0}',
  python: 'python {0}',
});
const UNNAMED_BASH = 'bash -e {0}';
const UNNAMED_SH = 'sh -e {0}';
const NOT_HERE = ['pwsh', 'powershell', 'cmd'];

// The template for a step's shell: its own, else the job's default, else
// the platform's. `hasBash` says whether bash is in the step's PATH.
function templateFor(shell, hasBash) {
  if (shell === undefined || shell === null || shell === '') return hasBash ? UNNAMED_BASH : UNNAMED_SH;
  const s = String(shell).trim();
  if (NOT_HERE.includes(s)) throw new Error(`shell ${s} is not on this harness's Linux runner`);
  return BUILT_IN[s] || s;
}

function extensionFor(shell) {
  return String(shell || '').trim() === 'python' ? '.py' : '.sh';
}

// The template's words, with the script's path at {0}: the command first.
function argvFor(template, scriptPath) {
  if (/["'\\]/.test(template)) throw new Error(`a shell template with quotes or a backslash is not taken: how the runner splits one is not stated`);
  const words = template.trim().split(/\s+/);
  if (!words.some((w) => w.includes('{0}'))) throw new Error(`the shell template ${JSON.stringify(template)} has no {0} for the script`);
  if (words[0].includes('{0}')) throw new Error(`the shell template ${JSON.stringify(template)} starts with {0}, not a command`);
  return words.map((w) => w.split('{0}').join(scriptPath));
}

// A command's file: as given if it holds a slash, else the first match in
// PATH that `isExecutable` accepts.
function findCommand(command, pathValue, isExecutable) {
  if (command.includes('/')) return isExecutable(command) ? command : null;
  for (const dir of String(pathValue || '').split(':')) {
    if (!dir) continue;
    const candidate = path.join(dir, command);
    if (isExecutable(candidate)) return candidate;
  }
  return null;
}

module.exports = { BUILT_IN, UNNAMED_BASH, UNNAMED_SH, templateFor, extensionFor, argvFor, findCommand };
