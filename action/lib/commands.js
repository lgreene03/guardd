'use strict';

// Telling: workflow commands in the step's log, and text for the job
// summary, with every value escaped.
//
// A workflow command is one line on standard output, `::NAME
// PROPERTIES::MESSAGE`; `error` and `warning` print the message and make an
// annotation, which may carry a title. The escaping here is the one GitHub's
// own toolkit applies (`@actions/core`, `command.ts`) and its runner undoes:
// in a message, `%`, a carriage return and a line feed become `%25`, `%0D`
// and `%0A`; in a property, `:` and `,` also become `%3A` and `%2C`.
//
// A value from guardd-linux's record (a path, a program) is first made
// visible: a backslash is doubled, and every control, format or separator
// character is written as `\u{HEX}`, so no value can end a line, start a
// command of its own or reorder the text around it. The runner also reads an
// older form, `##[NAME]`, wherever it is in a line, so its second `#` is
// written so too.

const UNSEEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/gu;

function visible(value) {
  return String(value)
    .replace(/\\/g, '\\\\')
    .replace(UNSEEN, (c) => `\\u{${c.codePointAt(0).toString(16).toUpperCase()}}`)
    .replace(/##(?=\[)/g, '#\\u{23}');
}

// A name cut to `most` characters as they are shown, saying by how much, so
// that one as long as a path may be cannot crowd out what is told beside it.
function cut(value, most) {
  const chars = Array.from(String(value));
  let shown = 0;
  let kept = 0;
  while (kept < chars.length && (shown += visible(chars[kept]).length) <= most) kept += 1;
  const over = chars.length - kept;
  return over > 0 ? `${chars.slice(0, kept).join('')}… (${over} more character${over === 1 ? '' : 's'})` : chars.join('');
}

function escapeData(value) {
  return String(value).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function escapeProperty(value) {
  return escapeData(value).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

// One workflow command line. Names and property keys are Guard's own, so a
// wrong one is a bug, not a value to escape.
function command(name, properties, message) {
  if (!/^[a-z][a-z-]*$/.test(name)) {
    throw new Error(`not a workflow command's name: ${JSON.stringify(name)}`);
  }
  const props = Object.entries(properties || {})
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(([k, v]) => {
      if (!/^[a-z]+$/.test(k)) {
        throw new Error(`not a workflow command's property: ${JSON.stringify(k)}`);
      }
      return `${k}=${escapeProperty(v)}`;
    })
    .join(',');
  return `::${name}${props ? ` ${props}` : ''}::${escapeData(message)}`;
}

// A plain line for the log. It starts with "Guard: ", so it is never read as
// a command, and it is made visible, so no line break is kept.
function plain(message) {
  return `Guard: ${visible(message)}`;
}

// How many errors, and how many warnings, GitHub makes annotations of in one
// step; it drops the rest without a word.
const ANNOTATION_LIMIT = 10;

// What the action's steps tell, written through `out`, one line a call.
// Every message and title is made visible here, once, whatever it holds. Past
// the limit a line is a plain one; `room` says how many are left of a level.
function teller(out) {
  const made = { error: 0, warning: 0 };
  const titled = (name) => (message, title) => {
    if (made[name] >= ANNOTATION_LIMIT) return out(plain(`${name}: ${title === undefined ? '' : `${title}: `}${message}`));
    made[name] += 1;
    return out(command(name, { title: title === undefined ? undefined : visible(title) }, visible(message)));
  };
  return {
    error: titled('error'),
    warning: titled('warning'),
    info: (message) => out(plain(message)),
    room: (name) => ANNOTATION_LIMIT - made[name],
  };
}

// Text for a Markdown table cell or line of the job summary: made visible,
// then every ASCII punctuation character written as a numeric character
// reference. CommonMark reads such a reference as the literal character and
// never as markup, so a value cannot add a row, a link, an image or HTML.
function md(value) {
  return visible(value).replace(/[\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E]/g, (c) => `&#${c.charCodeAt(0)};`);
}

module.exports = { ANNOTATION_LIMIT, visible, cut, escapeData, escapeProperty, command, plain, teller, md };
