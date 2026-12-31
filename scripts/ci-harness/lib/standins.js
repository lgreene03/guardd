'use strict';

// The job's stand-in secrets: values made at run time, never written into
// the repository whole and never printed. Every stand-in starts with the
// prefix scripts/linux/standin-probe.py looks for, built here from
// parts for the same reason as there: no file in the repository holds it.
//
// The harness looks for each value in everything the job shows (step logs,
// annotations, outputs and the job summary) as it is and in base64, the way
// checkout keeps its token in a header,
// and replaces each form with *** before anything is printed. That masking
// is the harness's own; how GitHub masks secrets in its logs is not shown.

const crypto = require('node:crypto');

const PREFIX = `${['gsx', 'standin'].join('-')}-`;

// A new stand-in for a secret's name, such as DEPLOY_TOKEN.
function makeValue(label, random = crypto.randomBytes) {
  const tag = String(label).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'secret';
  return `${PREFIX}${tag}-${random(12).toString('hex')}`;
}

// The parts of raw's base64 encoding that do not depend on what comes
// before or after it, at each of the three alignments, as that probe
// takes them (base64_forms in scripts/linux/standin-probe.py).
function base64Forms(raw) {
  const forms = [];
  for (let pad = 0; pad < 3; pad += 1) {
    const data = Buffer.concat([Buffer.alloc(pad), Buffer.from(raw)]);
    const whole = Math.floor(data.length / 3) * 4;
    const form = data.toString('base64').slice(pad ? 4 : 0, whole);
    if (form.length >= 8) forms.push(form);
  }
  return forms;
}

// Every form of each value to look for, longest first, so a shorter form
// inside a longer one is not replaced first.
function formsOf(values) {
  const all = new Set();
  for (const v of values) {
    if (!v) continue;
    all.add(v);
    for (const f of base64Forms(v)) all.add(f);
  }
  return [...all].sort((a, b) => b.length - a.length);
}

// Replace every form with ***, and count how many were found.
function maskText(text, forms) {
  let out = String(text);
  let count = 0;
  for (const f of forms) {
    const parts = out.split(f);
    count += parts.length - 1;
    out = parts.join('***');
  }
  return { text: out, count };
}

module.exports = { PREFIX, makeValue, base64Forms, formsOf, maskText };
