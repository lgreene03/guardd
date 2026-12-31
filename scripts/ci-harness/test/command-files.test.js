'use strict';

// The command files, read as the workflow commands page gives them.

const test = require('node:test');
const assert = require('node:assert/strict');
const { FILES, parseEntries, applyEnv, parsePaths, applyPaths, readSummary, SUMMARY_LIMIT, ARTIFACTS_LIMIT, parseDeclarations, subjectsOf, listText } = require('../lib/command-files');

test('NAME=VALUE entries, the value keeping every = after the first', () => {
  const r = parseEntries('A=1\nB=x=y\n\nC=\n');
  assert.equal(r.error, null);
  assert.deepEqual(
    r.entries.map((e) => [e.name, e.value, e.line]),
    [
      ['A', '1', 1],
      ['B', 'x=y', 2],
      ['C', '', 4],
    ],
  );
});

test('NAME<<DELIMITER takes every line up to the delimiter alone', () => {
  const r = parseEntries('NOTES<<EOF\nline one\nline two\nEOF\nAFTER=2\n');
  assert.equal(r.error, null);
  assert.deepEqual(
    r.entries.map((e) => [e.name, e.value]),
    [
      ['NOTES', 'line one\nline two'],
      ['AFTER', '2'],
    ],
  );
  // A line merely holding the delimiter does not end the value.
  assert.equal(parseEntries('V<<END\nnot END here\nEND\n').entries[0].value, 'not END here');
  // = before << is the first form, with << in its value.
  assert.deepEqual(parseEntries('A=b<<c\n').entries[0], { name: 'A', value: 'b<<c', line: 1 });
});

test('a line in neither form, an open value or a missing delimiter applies nothing', () => {
  for (const [text, want] of [
    ['A=1\nnot an entry\nB=2\n', /line 2 is in neither documented form/],
    ['A<<EOF\nnever closed\n', /line 1: no line closes A's value/],
    ['A<<\n', /line 1: a delimiter is missing/],
    ['=no name\n', /line 1 is in neither documented form/],
  ]) {
    const r = parseEntries(text);
    assert.match(r.error, want, text);
    assert.deepEqual(r.entries, [], text);
  }
});

test('a carriage return before a newline is dropped', () => {
  assert.deepEqual(
    parseEntries('A=1\r\nB<<E\r\nx\r\nE\r\n').entries.map((e) => [e.name, e.value]),
    [
      ['A', '1'],
      ['B', 'x'],
    ],
  );
});

test('GITHUB_ENV cannot set a default variable or NODE_OPTIONS, and says so', () => {
  const { entries } = parseEntries('KEEP=1\nGITHUB_WORKSPACE=/elsewhere\nRUNNER_TEMP=/elsewhere\nNODE_OPTIONS=--require x\nCI=false\n');
  const r = applyEnv({ OLD: 'o' }, entries);
  assert.deepEqual(r.env, { OLD: 'o', KEEP: '1', CI: 'false' });
  assert.equal(r.notes.length, 3);
  assert.match(r.notes[0], /^GITHUB_ENV line 2: GITHUB_WORKSPACE not set: a default variable/);
  assert.match(r.notes[2], /NODE_OPTIONS not set: NODE_OPTIONS, which GITHUB_ENV cannot set/);
});

test('GITHUB_PATH: one folder a line, each put in front of the ones before it', () => {
  assert.deepEqual(parsePaths('/a\n\n/b\r\n'), ['/a', '/b']);
  assert.deepEqual(applyPaths(['/old'], ['/a', '/b']), ['/b', '/a', '/old']);
});

test('a step summary: none when removed or empty, an error annotation over 1 MiB', () => {
  assert.deepEqual(readSummary(null), { text: null, annotation: null });
  assert.deepEqual(readSummary(Buffer.from('')), { text: null, annotation: null });
  assert.equal(readSummary(Buffer.from('## hi\n')).text, '## hi\n');
  assert.equal(readSummary(Buffer.alloc(SUMMARY_LIMIT, 'x')).text.length, SUMMARY_LIMIT);
  const big = readSummary(Buffer.alloc(SUMMARY_LIMIT + 1, 'x'));
  assert.equal(big.text, null);
  assert.equal(big.annotation.level, 'error');
});

test("each step's files are named as the variables page's examples name them, GITHUB_ARTIFACTS's as the harness's own", () => {
  assert.deepEqual(FILES, {
    GITHUB_ENV: 'set_env',
    GITHUB_PATH: 'add_path',
    GITHUB_OUTPUT: 'set_output',
    GITHUB_STEP_SUMMARY: 'step_summary',
    GITHUB_STATE: 'save_state',
    GITHUB_ARTIFACTS: 'artifacts',
  });
});

test('artifact declarations: paths and OCI references, prefixed or not; blank lines and comments ignored', () => {
  const text = [
    'dist/app.tgz',
    '',
    '# a comment',
    '/home/runner/work/app/app/sbom.json',
    'file://out/report.txt',
    'oci://ghcr.io/o/app@sha256:0123abcd',
    'ghcr.io/o/app:1.0@sha512:ABCDEF',
    'not@an:oci-reference',
  ].join('\n');
  const r = parseDeclarations(Buffer.from(text));
  assert.equal(r.error, null);
  assert.deepEqual(r.declarations, [
    { kind: 'file', path: 'dist/app.tgz', line: 1 },
    { kind: 'file', path: '/home/runner/work/app/app/sbom.json', line: 4 },
    { kind: 'file', path: 'out/report.txt', line: 5 },
    { kind: 'oci', reference: 'ghcr.io/o/app', digest: 'sha256:0123abcd', line: 6 },
    { kind: 'oci', reference: 'ghcr.io/o/app:1.0', digest: 'sha512:ABCDEF', line: 7 },
    { kind: 'file', path: 'not@an:oci-reference', line: 8 },
  ]);
  assert.match(parseDeclarations(Buffer.from('a.txt\noci://ghcr.io/o/app\n')).error, /^line 2: an oci:\/\/ reference is not REFERENCE@ALGORITHM:HEX$/);
  assert.equal(parseDeclarations(Buffer.alloc(ARTIFACTS_LIMIT, 'a')).error, null);
  assert.match(parseDeclarations(Buffer.alloc(ARTIFACTS_LIMIT + 1, 'a')).error, /over 1 MiB/);
});

test("a declared file is recorded by its base name and SHA-256, a relative one read from the workspace", () => {
  const read = [];
  const files = { '/ws/dist/app.tgz': 'app', '/elsewhere/sbom.json': 'sbom' };
  const readFile = (f) => {
    read.push(f);
    if (!(f in files)) throw Object.assign(new Error('no such file'), { code: 'ENOENT' });
    return Buffer.from(files[f]);
  };
  const { declarations } = parseDeclarations(Buffer.from('dist/app.tgz\nfile:///elsewhere/sbom.json\noci://ghcr.io/o/app@sha256:0123\n'));
  const r = subjectsOf(declarations, '/ws', readFile);
  assert.equal(r.error, null);
  assert.deepEqual(r.subjects, [
    // printf app | shasum -a 256, and the same for sbom.
    { name: 'app.tgz', digest: 'sha256:a172cedcae47474b615c54d510a5d84a8dea3032e958587430b413538be3f333', kind: 'file' },
    { name: 'sbom.json', digest: 'sha256:98f3ae1ef67113d8140d4f6cb8d2830070e21ea48f091be519659846c771a374', kind: 'file' },
    { name: 'ghcr.io/o/app', digest: 'sha256:0123', kind: 'oci' },
  ]);
  assert.deepEqual(read, ['/ws/dist/app.tgz', '/elsewhere/sbom.json']);
  const missing = subjectsOf(parseDeclarations(Buffer.from('dist/app.tgz\nmissing.txt\n')).declarations, '/ws', readFile);
  assert.deepEqual(missing, { subjects: [], error: 'line 2: the file it declares cannot be read (ENOENT)' });
  assert.equal(listText([]), '{"version":1,"subjects":[]}\n');
  assert.deepEqual(JSON.parse(listText(r.subjects)), { version: 1, subjects: r.subjects });
});
