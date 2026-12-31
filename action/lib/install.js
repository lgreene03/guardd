'use strict';

// The install: Guard's Linux programs, carried in the action's own folder at
// the commit the workflow pins, checked
// against bin/SHA256SUMS and copied into /opt/guard, root's alone; then the
// shell the job's run steps take, and the job's settings, names only.
//
// The bytes checked are the bytes written: each program is read once, its
// digest taken from that copy, and that copy is what root writes.

const crypto = require('node:crypto');
const { NAME } = require('./inputs');
const { ROOT, BIN, ETC, VAR, FOLDERS, PROGRAMS, SHELL, SETTINGS, TOOLS, checkChain, notRootOnly, sudo, failure, writeAsRoot } = require('./layout');
const { safePath } = require('./unit');

function sha256(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

// sha256sum's format: a digest, a space, a space or `*`, then a path below
// bin/. Paths that climb out, absolute ones and repeated ones are refused.
function parseSums(text) {
  const sums = new Map();
  const errors = [];
  String(text)
    .split('\n')
    .forEach((line, i) => {
      if (line.trim() === '') return;
      const m = /^([0-9a-f]{64}) [ *]([A-Za-z0-9._/-]+)$/.exec(line);
      if (!m) {
        errors.push(`SHA256SUMS line ${i + 1} is not "DIGEST  PATH"`);
        return;
      }
      const path = m[2];
      if (path.startsWith('/') || path.split('/').some((p) => p === '..' || p === '.' || p === '')) {
        errors.push(`SHA256SUMS line ${i + 1} names a path outside bin/`);
      } else if (sums.has(path)) {
        errors.push(`SHA256SUMS names ${path} twice`);
      } else {
        sums.set(path, m[1]);
      }
    });
  return { sums, errors };
}

// Guard's programs for this processor, each read once and checked. Any one
// missing, not a plain file, or not matching SHA256SUMS refuses them all.
function verifyBinaries(sys, arch) {
  const errors = [];
  const where = `${sys.actionDir}/bin`;
  const text = sys.readFile(`${where}/SHA256SUMS`);
  if (!text) {
    return { files: [], errors: [`${where}/SHA256SUMS is missing: this copy of the action carries no Guard programs (action/README.md says how a release adds them)`] };
  }
  const { sums, errors: bad } = parseSums(text.toString('utf8'));
  if (bad.length) return { files: [], errors: bad };
  const files = [];
  for (const name of PROGRAMS) {
    const rel = `${arch}/${name}`;
    const expected = sums.get(rel);
    if (!expected) {
      errors.push(`SHA256SUMS has no line for ${rel}`);
      continue;
    }
    const st = sys.lstat(`${where}/${rel}`);
    if (!st) {
      errors.push(`${where}/${rel} is missing`);
      continue;
    }
    if (st.link || !st.file) {
      errors.push(`${where}/${rel} is not a plain file`);
      continue;
    }
    const bytes = sys.readFile(`${where}/${rel}`);
    if (!bytes) {
      errors.push(`${where}/${rel} could not be read`);
      continue;
    }
    const digest = sha256(bytes);
    if (digest !== expected) {
      errors.push(`${where}/${rel} does not match SHA256SUMS: its SHA-256 is ${digest}, not ${expected}`);
      continue;
    }
    files.push({ name, bytes, sha256: digest });
  }
  return { files: errors.length ? [] : files, errors };
}

// The shell the job's run steps take, as the job's default:
// `/opt/guard/bin/guard-shell {0}`. It starts guard-session as the job's
// account, never through sudo: guard-session starts itself again as root, and
// trusts the sudo caller's account only when it made that sudo run itself.
//
// The names go as --secret, and the folders closed to sessions as --closed,
// which guard-session hides from the step but for each file given as
// --readable: the artifacts list, and, where any folder is closed, the step's
// script, "$1", which the runner keeps in its temporary folder. guardd-linux
// refuses the step's own commands every other open there, so those files are
// named in observe mode too (`keepScript`), where nothing is hidden and the
// folders go as --observed, so that an artifact declaration of a file in one
// is told. The runner's own programs and the job's actions go as --read-only,
// and a work folder inside the runner's as --writable. Then bash, with the
// options GitHub uses for `shell: bash`.
function shellScript({ secretVariables, closed = [], observed = [], readable = [], readOnly = [], writable = [], keepScript = closed.length > 0, onBlock, allowAgents = false }) {
  if (onBlock !== undefined && !['fail', 'tell'].includes(onBlock)) throw new Error(`not an on-block: ${JSON.stringify(onBlock)}`);
  if (typeof allowAgents !== 'boolean') throw new Error(`allow-agents is not true or false: ${JSON.stringify(allowAgents)}`);
  for (const n of secretVariables) {
    if (!NAME.test(n)) throw new Error(`not a variable's name: ${JSON.stringify(n)}`);
  }
  for (const p of closed) {
    if (!safePath(p)) throw new Error(`not a closed path: ${JSON.stringify(p)}`);
  }
  for (const p of observed) {
    if (!safePath(p)) throw new Error(`not an observed path: ${JSON.stringify(p)}`);
  }
  for (const p of readable) {
    if (!safePath(p)) throw new Error(`not a readable path: ${JSON.stringify(p)}`);
  }
  for (const p of readOnly) {
    if (!safePath(p)) throw new Error(`not a read-only path: ${JSON.stringify(p)}`);
  }
  for (const p of writable) {
    if (!safePath(p)) throw new Error(`not a writable path: ${JSON.stringify(p)}`);
  }
  const secrets = [
    ...(onBlock ? [` --on-block '${onBlock}'`] : []),
    ...(allowAgents ? [' --allow-agents'] : []),
    ...secretVariables.map((n) => ` --secret '${n}'`),
    ...closed.map((p) => ` --closed '${p}'`),
    ...observed.map((p) => ` --observed '${p}'`),
    ...readable.map((p) => ` --readable '${p}'`),
    // The runner's path, at run time, one word whatever it holds.
    ...(keepScript ? [' --readable "$1"'] : []),
    ...readOnly.map((p) => ` --read-only '${p}'`),
    ...writable.map((p) => ` --writable '${p}'`),
  ].join('');
  return [
    '#!/bin/sh',
    "# Guard's shell for this CI job's run steps, written by Guard's action",
    "# Each run step that takes it runs as a session: guard-session starts itself",
    "# as root through sudo, then runs bash as the job's account, confined",
    '# from its start.',
    "# The job's default shell names it: /opt/guard/bin/guard-shell {0}",
    '# One step may start a coding agent if the workflow names it, for that step:',
    '# /opt/guard/bin/guard-shell --allow-agents {0}',
    "agents=''",
    'if [ "$#" -eq 2 ] && [ "$1" = --allow-agents ]; then',
    "\tagents=' --allow-agents'",
    '\tshift',
    'fi',
    'if [ "$#" -ne 1 ] || [ "$1" = --allow-agents ]; then',
    `\techo "guard-shell: give the step's script, as the shell template's {0}, after --allow-agents if the workflow allows agents" >&2`,
    '\texit 125',
    'fi',
    `exec ${BIN}/guard-session$agents${secrets} -- bash --noprofile --norc -eo pipefail "$1"`,
    '',
  ].join('\n');
}

// The job's settings, and never a value. The secret variables' names and
// the credential files' paths are counted alone, here and wherever else they are told, but for guard-shell,
// which needs the names: one may be a secret given where its name was wanted.
function settingsJson(inputs, run) {
  return `${JSON.stringify(
    {
      version: 1,
      run,
      mode: inputs.mode,
      on_block: inputs.onBlock,
      secret_variables: inputs.secretVariables.length,
      credential_files: inputs.credentialFiles.length,
      lock_runner: inputs.lockRunner,
    },
    null,
    2,
  )}\n`;
}

// GitHub's hosted image is built with /opt, and all in it, mode 777, so any
// process of the job could rename Guard's folder away and put its own there.
// On such a machine, which ends with its job, the pre takes others' write
// from /opt itself, before anything is trusted there; what is in it keeps its
// modes. Anywhere else /opt is its owner's to change, and checkExisting
// refuses it. Returns what was done, or what failed.
const HOLDER = '/opt';
function takeHolder(sys) {
  const st = sys.lstat(HOLDER);
  if (sys.env.RUNNER_ENVIRONMENT !== 'github-hosted' || !st || st.link || !st.dir || st.uid !== 0 || (st.mode & 0o022) === 0) return {};
  const mode = (st.mode & 0o7777 & ~0o022).toString(8).padStart(4, '0');
  const why = failure(sudo(sys, [TOOLS.chmod, mode, '--', HOLDER]));
  if (why) return { error: `could not take others' write from ${HOLDER}: ${why}` };
  return { said: `took others' write from ${HOLDER}, which GitHub's image leaves writable by everyone (mode ${(st.mode & 0o7777).toString(8)}, now ${mode}): a step that makes a new entry straight in ${HOLDER} needs sudo` };
}

// What is there already must be root's alone: on a fresh hosted runner
// nothing is, and on a reused machine a folder another user could write is
// refused rather than trusted.
function checkExisting(sys) {
  const problems = [];
  for (const p of FOLDERS) problems.push(...checkChain(sys.lstat, p, { missingOk: true }));
  const open = sys.lstat(HOLDER);
  if (open && open.dir && open.uid === 0 && (open.mode & 0o022) !== 0) problems.push(`as root, chmod go-w ${HOLDER} mends ${HOLDER}`);
  return [...new Set(problems)];
}

// Make the folders, then write each program, the shell and the settings.
// Returns what failed, or nothing.
function install(sys, { files, shell, settings }) {
  const made = failure(sudo(sys, [TOOLS.install, '-d', '-o', 'root', '-g', 'root', '-m', '0755', '--', ROOT, BIN, ETC, VAR]));
  if (made) return [`could not make ${ROOT}: ${made}`];
  const writes = [
    ...files.map((f) => [`${BIN}/${f.name}`, f.bytes, '0755']),
    [SHELL, Buffer.from(shell), '0755'],
    [SETTINGS, Buffer.from(settings), '0644'],
  ];
  for (const [path, bytes, mode] of writes) {
    const why = writeAsRoot(sys, path, bytes, mode);
    if (why) return [why];
  }
  return [];
}

// Read back what was installed: every folder and file root's alone, and
// every file holding exactly the bytes meant.
function verifyInstalled(sys, { files, shell, settings }) {
  const problems = [];
  for (const p of FOLDERS) problems.push(...checkChain(sys.lstat, p));
  const expected = [
    ...files.map((f) => [`${BIN}/${f.name}`, f.sha256]),
    [SHELL, sha256(Buffer.from(shell))],
    [SETTINGS, sha256(Buffer.from(settings))],
  ];
  for (const [path, digest] of expected) {
    const st = sys.lstat(path);
    const why = notRootOnly(st);
    if (why) {
      problems.push(`${path} ${why}`);
      continue;
    }
    if (!st.file) {
      problems.push(`${path} is not a file`);
      continue;
    }
    const bytes = sys.readFile(path);
    if (!bytes || sha256(bytes) !== digest) problems.push(`${path} does not hold what was written`);
  }
  return [...new Set(problems)];
}

module.exports = { sha256, parseSums, verifyBinaries, shellScript, settingsJson, takeHolder, checkExisting, install, verifyInstalled };
