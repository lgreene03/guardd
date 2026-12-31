'use strict';

// The job's command files, read between steps as GitHub documents them
// on its pages on workflow commands and variables.
//
// - The runner makes a file for each step and names it in GITHUB_ENV,
//   GITHUB_PATH, GITHUB_OUTPUT and GITHUB_STEP_SUMMARY; each path is unique
//   to the step and changes for each step in a job. Its examples put
//   them in RUNNER_TEMP's _runner_file_commands as set_env_<uuid>,
//   add_path_<uuid>, set_output_<uuid> and step_summary_<uuid>.
// - GITHUB_STATE exists only within an action, and what an action saves
//   there reaches its later parts as STATE_<NAME>. Its file's name is on
//   no page opened, so save_state_<uuid> is the harness's own (unverified).
// - GITHUB_ENV, GITHUB_OUTPUT and GITHUB_STATE take `{name}={value}` and, for
//   a value of several lines, `{name}<<{delimiter}` up to a line holding the
//   delimiter alone; several commands are separated by newlines, in UTF-8.
//   How the runner reads anything else is not stated (unverified): the
//   harness fails the step and applies nothing from that file.
// - GITHUB_ENV sets a variable for every later step, not the step that
//   wrote it; the default variables GITHUB_* and RUNNER_* cannot be
//   overwritten, and NODE_OPTIONS cannot be set there. Whether the
//   runner then ignores the entry or fails the step is not stated
//   (unverified): the harness ignores it and says so.
// - GITHUB_PATH puts a folder in front of PATH for every later step.
//   Its form, one folder a line, is the page's example; in what order several
//   folders from one step end up is not stated (unverified): the harness puts
//   each in front in turn, so the last written comes first.
// - GITHUB_STEP_SUMMARY is unique to each step. A step may empty it or
//   remove it. Over 1 MiB, its upload fails with an error annotation and the
//   step's status is unchanged. At most 20 steps' summaries are shown for a
//   job. Which 20 is not stated (unverified): the harness marks the first.
// - GITHUB_ARTIFACTS names a fresh file for each step, unique to it, where
//   the step declares workflow artifacts, one a line: a file's path,
//   relative to GITHUB_WORKSPACE or absolute, with or without file://, or an
//   OCI reference REFERENCE@ALGORITHM:HEX, with or without oci://. Blank
//   lines and lines starting with # are ignored. The file is capped at
//   1 MiB, a job may have up to 500 workflow artifacts across its steps, and
//   the runner records each file's base name and SHA-256 digest.
//   Its file's name is the harness's own: artifacts_<uuid> (unverified).
// - GITHUB_ARTIFACTS_LIST names a read-only file, a UTF-8 JSON object with
//   "version" and "subjects", each subject a name, a digest and a kind,
//   which the runner updates after each step completes. Not stated
//   (unverified), so the harness's own: one list for the job, made at its
//   start with no subject; version 1; a file's digest as sha256:<hex> and
//   its kind as file, a reference's as ALGORITHM:HEX and oci; a line with
//   no prefix in the reference's form read as a reference; and a step that
//   declares over 1 MiB, a file that cannot be read, a malformed oci://
//   line or more than the job's 500 failing, with nothing of its file
//   recorded.

const crypto = require('node:crypto');
const path = require('node:path');

const SUMMARY_LIMIT = 1024 * 1024;
const SUMMARIES_SHOWN = 20;
const ARTIFACTS_LIMIT = 1024 * 1024;
const ARTIFACTS_PER_JOB = 500;

// The files a step gets, by variable, with the stem of each one's name.
const FILES = Object.freeze({
  GITHUB_ENV: 'set_env',
  GITHUB_PATH: 'add_path',
  GITHUB_OUTPUT: 'set_output',
  GITHUB_STEP_SUMMARY: 'step_summary',
  GITHUB_STATE: 'save_state',
  GITHUB_ARTIFACTS: 'artifacts',
});

// Split into lines on "\n", dropping the empty piece after a last newline.
// One carriage return before a newline is dropped too, which the page does
// not state (unverified).
function lines(text) {
  const all = String(text).split('\n');
  if (all.length && all[all.length - 1] === '') all.pop();
  return all.map((l) => (l.endsWith('\r') ? l.slice(0, -1) : l));
}

// The entries of a GITHUB_ENV, GITHUB_OUTPUT or GITHUB_STATE file, in order,
// or the first line that is in neither form.
function parseEntries(text) {
  const entries = [];
  const all = lines(text);
  for (let i = 0; i < all.length; i += 1) {
    const line = all[i];
    if (line === '') continue;
    const eq = line.indexOf('=');
    const hd = line.indexOf('<<');
    if (eq > 0 && (hd < 0 || eq < hd)) {
      entries.push({ name: line.slice(0, eq), value: line.slice(eq + 1), line: i + 1 });
      continue;
    }
    if (hd > 0 && (eq < 0 || hd < eq)) {
      const name = line.slice(0, hd);
      const delimiter = line.slice(hd + 2);
      if (delimiter === '') return { entries: [], error: `line ${i + 1}: a delimiter is missing after <<` };
      const end = all.indexOf(delimiter, i + 1);
      if (end < 0) return { entries: [], error: `line ${i + 1}: no line closes ${name}'s value with its delimiter` };
      entries.push({ name, value: all.slice(i + 1, end).join('\n'), line: i + 1 });
      i = end;
      continue;
    }
    return { entries: [], error: `line ${i + 1} is in neither documented form` };
  }
  return { entries, error: null };
}

// Whether a name is one GITHUB_ENV may not set; with the reason.
function refusedName(name) {
  if (name.startsWith('GITHUB_') || name.startsWith('RUNNER_')) return 'a default variable, which cannot be overwritten';
  if (name === 'NODE_OPTIONS') return 'NODE_OPTIONS, which GITHUB_ENV cannot set';
  return null;
}

// The variables a step's GITHUB_ENV sets for later steps, added to `env`,
// and a note for each entry left out.
function applyEnv(env, entries) {
  const next = { ...env };
  const notes = [];
  for (const e of entries) {
    const why = refusedName(e.name);
    if (why) notes.push(`GITHUB_ENV line ${e.line}: ${e.name} not set: ${why}`);
    else next[e.name] = e.value;
  }
  return { env: next, notes };
}

// The folders of a GITHUB_PATH file, one a line, empty lines skipped.
function parsePaths(text) {
  return lines(text).filter((l) => l !== '');
}

// Each folder put in front of the ones before it.
function applyPaths(prepends, folders) {
  let next = [...prepends];
  for (const f of folders) next = [f, ...next];
  return next;
}

// What a step's summary file gives the job: nothing if it was removed or
// left empty, an error annotation instead if it is over 1 MiB.
function readSummary(bytes) {
  if (bytes === null || bytes === undefined) return { text: null, annotation: null };
  if (bytes.length > SUMMARY_LIMIT) {
    return { text: null, annotation: { level: 'error', title: 'harness: step summary not added', message: `the step's summary is ${bytes.length} bytes, over 1 MiB, so it was not added` } };
  }
  const text = bytes.toString('utf8');
  return { text: text === '' ? null : text, annotation: null };
}

// An OCI reference: REFERENCE@ALGORITHM:HEX.
const OCI = /^([^@\s]+)@([A-Za-z0-9][A-Za-z0-9+._-]*):([0-9A-Fa-f]+)$/;

// The declarations of a GITHUB_ARTIFACTS file, in order, or why none counts.
function parseDeclarations(bytes) {
  if (bytes.length > ARTIFACTS_LIMIT) return { declarations: [], error: `it is ${bytes.length} bytes, over 1 MiB` };
  const declarations = [];
  const all = lines(bytes.toString('utf8'));
  for (let i = 0; i < all.length; i += 1) {
    const line = all[i];
    if (line === '' || line.startsWith('#')) continue;
    const reference = line.startsWith('oci://') ? line.slice('oci://'.length) : line.startsWith('file://') ? null : line;
    const m = reference === null ? null : OCI.exec(reference);
    if (m) declarations.push({ kind: 'oci', reference: m[1], digest: `${m[2]}:${m[3]}`, line: i + 1 });
    else if (line.startsWith('oci://')) return { declarations: [], error: `line ${i + 1}: an oci:// reference is not REFERENCE@ALGORITHM:HEX` };
    else declarations.push({ kind: 'file', path: line.startsWith('file://') ? line.slice('file://'.length) : line, line: i + 1 });
  }
  return { declarations, error: null };
}

// The subjects the declarations give: a file's base name and SHA-256 digest,
// a relative path read from `workspace`, or a reference and its digest.
// `readFile` reads a file's bytes or throws.
function subjectsOf(declarations, workspace, readFile) {
  const subjects = [];
  for (const d of declarations) {
    if (d.kind === 'oci') {
      subjects.push({ name: d.reference, digest: d.digest, kind: 'oci' });
      continue;
    }
    const file = path.resolve(workspace, d.path);
    let bytes;
    try {
      bytes = readFile(file);
    } catch (e) {
      return { subjects: [], error: `line ${d.line}: the file it declares cannot be read (${e.code || e.message})` };
    }
    subjects.push({ name: path.basename(file), digest: `sha256:${crypto.createHash('sha256').update(bytes).digest('hex')}`, kind: 'file' });
  }
  return { subjects, error: null };
}

// The list GITHUB_ARTIFACTS_LIST names, as JSON.
function listText(subjects) {
  return `${JSON.stringify({ version: 1, subjects })}\n`;
}

module.exports = {
  SUMMARY_LIMIT,
  SUMMARIES_SHOWN,
  ARTIFACTS_LIMIT,
  ARTIFACTS_PER_JOB,
  FILES,
  lines,
  parseEntries,
  refusedName,
  applyEnv,
  parsePaths,
  applyPaths,
  readSummary,
  parseDeclarations,
  subjectsOf,
  listText,
};
