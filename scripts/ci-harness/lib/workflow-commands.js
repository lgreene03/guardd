'use strict';

// The workflow commands a step prints, as GitHub's workflow commands page
// gives them: one line,
// `::command parameter1={data},parameter2={data}::{command value}`, sent to
// the runner over standard output; command and parameter names are case
// insensitive. `error`, `warning` and `notice` print a message and make an
// annotation, with an optional title, file and position. `add-mask` masks a
// value in the log. `stop-commands` stops all processing until a line
// `::{endtoken}::` with the same token.
//
// The harness's own reading, not GitHub's (unverified): only lines that
// start with `::` are commands; standard error is not read for them; a
// step's `stop-commands` ends with the step; and values are unescaped by the
// rules of GitHub's toolkit (`@actions/core`, `command.ts`, as
// action/lib/commands.js applies them: `%25`, `%0D` and `%0A` in a message,
// and also `%3A` and `%2C` in a parameter), which no page opened states. An
// annotation here is a line in the harness's report; how GitHub draws one is
// not shown.

const LEVELS = ['error', 'warning', 'notice'];

function unescapeData(s) {
  return String(s).replace(/%0D/gi, '\r').replace(/%0A/gi, '\n').replace(/%25/g, '%');
}

function unescapeProperty(s) {
  return String(s).replace(/%0D/gi, '\r').replace(/%0A/gi, '\n').replace(/%3A/gi, ':').replace(/%2C/gi, ',').replace(/%25/g, '%');
}

// One line as a command, or null: { name, properties, message }.
function parseCommand(line) {
  const m = /^::([A-Za-z][A-Za-z0-9_-]*)(?: ([^:]*))?::(.*)$/s.exec(line);
  if (!m) return null;
  const properties = {};
  if (m[2]) {
    for (const pair of m[2].split(',')) {
      const i = pair.indexOf('=');
      if (i <= 0) continue;
      properties[pair.slice(0, i).trim().toLowerCase()] = unescapeProperty(pair.slice(i + 1));
    }
  }
  return { name: m[1].toLowerCase(), properties, message: unescapeData(m[3]) };
}

// The annotations and masks in a step's standard output, line by line,
// honouring stop-commands.
function readCommands(outLines) {
  const annotations = [];
  const masks = [];
  let stoppedBy = null;
  for (const line of outLines) {
    if (stoppedBy !== null) {
      if (line === `::${stoppedBy}::`) stoppedBy = null;
      continue;
    }
    const c = parseCommand(line);
    if (!c) continue;
    if (c.name === 'stop-commands') {
      if (c.message !== '') stoppedBy = c.message;
    } else if (LEVELS.includes(c.name)) {
      annotations.push({ level: c.name, title: c.properties.title || '', file: c.properties.file || '', line: c.properties.line || '', message: c.message });
    } else if (c.name === 'add-mask') {
      if (c.message !== '') masks.push(c.message);
    }
  }
  return { annotations, masks };
}

module.exports = { LEVELS, unescapeData, unescapeProperty, parseCommand, readCommands };
