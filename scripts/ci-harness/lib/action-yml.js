'use strict';

// An action's metadata file, read as far as the harness needs it, from
// GitHub's page on metadata syntax: each input's id and default, and for
// a JavaScript action `runs.using`, `runs.main`, `runs.pre`, `runs.post`,
// `runs.pre-if` and `runs.post-if`.
// `pre` runs at the start of the job, before the action's main step;
// `post` at the end of the job; each runs by default, since `pre-if` and
// `post-if` default to `always()`. `runs.using` is node20 or node24.
//
// Node has no YAML reader of its own, and the harness takes no dependency.
// So this reads a small subset of YAML, enough for this repository's
// action.yml files, and refuses anything else rather than guess: mappings
// by indentation with spaces, `key: value` on one line, plain, single-quoted
// and double-quoted scalars, and comments. No sequences, block scalars,
// flow collections, anchors, tags or documents.

function stripComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i += 1) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = null;
    } else if (c === "'" || c === '"') {
      quote = c;
    } else if (c === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function scalar(raw, where) {
  const s = raw.trim();
  if (s === '') return '';
  if (s.startsWith("'")) {
    if (!/^'(?:[^']|'')*'$/.test(s)) throw new Error(`${where}: a single-quoted value that does not end on its line`);
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.startsWith('"')) {
    if (!/^"(?:[^"\\]|\\["\\])*"$/.test(s)) throw new Error(`${where}: a double-quoted value with an escape this reader does not take`);
    return s.slice(1, -1).replace(/\\(["\\])/g, '$1');
  }
  if (/^[|>&*!\[{@`%]/.test(s) || s === '---' || s === '...') throw new Error(`${where}: ${JSON.stringify(s[0])} starts YAML this reader does not take`);
  if (/: |:$/.test(s)) throw new Error(`${where}: a plain value holding ": "`);
  return s;
}

// The subset's mapping tree: every leaf a string.
function parseYaml(text) {
  const root = {};
  const stack = [{ indent: -1, node: root }];
  let pending = null;
  String(text)
    .split('\n')
    .forEach((rawLine, i) => {
      const where = `line ${i + 1}`;
      if (rawLine.includes('\t')) throw new Error(`${where}: a tab`);
      const line = stripComment(rawLine.replace(/\r$/, '')).replace(/\s+$/, '');
      if (line.trim() === '') return;
      const indent = line.length - line.trimStart().length;
      const body = line.trimStart();
      if (body.startsWith('- ') || body === '-') throw new Error(`${where}: a sequence, which this reader does not take`);
      if (pending) {
        if (indent <= pending.indent) throw new Error(`${where}: ${pending.key} has neither a value nor anything below it`);
        const child = {};
        pending.parent[pending.key] = child;
        stack.push({ indent: pending.indent, node: child, childIndent: indent });
        pending = null;
      }
      while (stack.length > 1 && indent <= stack[stack.length - 1].indent) stack.pop();
      const top = stack[stack.length - 1];
      if (top.childIndent !== undefined && indent !== top.childIndent) throw new Error(`${where}: indented unlike the lines beside it`);
      if (top.childIndent === undefined) top.childIndent = indent;
      const m = /^([A-Za-z_][A-Za-z0-9_-]*):(?: (.*))?$/.exec(body);
      if (!m) throw new Error(`${where}: not "key: value"`);
      const key = m[1];
      if (Object.prototype.hasOwnProperty.call(top.node, key)) throw new Error(`${where}: ${key} given twice`);
      if (m[2] === undefined || m[2].trim() === '') {
        pending = { key, parent: top.node, indent };
        top.node[key] = '';
      } else {
        top.node[key] = scalar(m[2], where);
      }
    });
  return root;
}

const RUNTIMES = ['node20', 'node24'];

// What the harness needs of a JavaScript action's metadata.
function actionMetadata(text) {
  const y = parseYaml(text);
  const runs = y.runs;
  if (!runs || typeof runs !== 'object') throw new Error('no runs mapping');
  if (!RUNTIMES.includes(runs.using)) throw new Error(`runs.using is ${JSON.stringify(runs.using)}: only a JavaScript action, ${RUNTIMES.join(' or ')}, runs here`);
  if (!runs.main) throw new Error('no runs.main');
  for (const k of ['pre-if', 'post-if']) {
    if (runs[k] !== undefined && runs[k] !== 'always()') throw new Error(`runs.${k} other than always() is not taken: the harness evaluates no other expression`);
  }
  for (const k of Object.keys(runs)) {
    if (!['using', 'main', 'pre', 'post', 'pre-if', 'post-if'].includes(k)) throw new Error(`runs.${k} is not taken`);
  }
  const inputs = {};
  if (y.inputs !== undefined) {
    if (typeof y.inputs !== 'object') throw new Error('inputs is not a mapping');
    for (const [id, spec] of Object.entries(y.inputs)) {
      if (typeof spec !== 'object') throw new Error(`inputs.${id} is not a mapping`);
      inputs[id] = Object.prototype.hasOwnProperty.call(spec, 'default') ? { default: spec.default } : {};
    }
  }
  return { name: y.name || '', inputs, runs: { using: runs.using, main: runs.main, pre: runs.pre || null, post: runs.post || null } };
}

module.exports = { parseYaml, actionMetadata, RUNTIMES };
