'use strict';

// The action's inputs. An input reaches the action as the variable
// INPUT_<NAME>, in capitals with its hyphens kept, as GitHub documents it;
// the form with an underscore is read too, and the two must agree.
//
// A wrong one is told by its place alone: someone who gives a secret where
// its name was wanted must not find it in the log.

const DEFAULTS = Object.freeze({
  mode: 'enforce',
  onBlock: 'fail',
  secretVariables: [],
  credentialFiles: [],
  lockRunner: false,
  allowAgents: false,
});

// A variable's name as guard-session will be given it: letters, digits and
// underscores, not starting with a digit. Stricter than guard-session's own
// rule (not empty, no `=`), so a name is safe to write into guard-shell.
const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

function nth(i) {
  const n = i + 1;
  const last = n % 100 >= 11 && n % 100 <= 13 ? 0 : n % 10;
  return `${n}${['th', 'st', 'nd', 'rd'][last] || 'th'}`;
}

function raw(env, name) {
  const upper = name.toUpperCase();
  const hyphen = env[`INPUT_${upper}`];
  const underscore = env[`INPUT_${upper.replace(/-/g, '_')}`];
  if (hyphen !== undefined && underscore !== undefined && hyphen.trim() !== underscore.trim()) {
    return { error: `the input ${name} reached the action twice, with different values` };
  }
  const v = hyphen !== undefined ? hyphen : underscore;
  return { value: v === undefined ? '' : v.trim() };
}

function choice(env, name, values, fallback, errors) {
  const r = raw(env, name);
  if (r.error) {
    errors.push(r.error);
    return fallback;
  }
  if (r.value === '') return fallback;
  if (!values.includes(r.value)) {
    errors.push(`${name} is ${values.join(' or ')}, not what the workflow gives`);
    return fallback;
  }
  return r.value;
}

// A true or false input, in any case; empty is the default.
function flag(env, name, fallback, errors) {
  const r = raw(env, name);
  if (r.error) {
    errors.push(r.error);
    return fallback;
  }
  if (r.value === '') return fallback;
  const v = r.value.toLowerCase();
  if (v === 'true') return true;
  if (v === 'false') return false;
  errors.push(`${name} is true or false, not what the workflow gives`);
  return fallback;
}

// Read and check every input. The defaults are the strict ones:
// enforce, and fail on a refusal.
function readInputs(env) {
  const errors = [];
  const mode = choice(env, 'mode', ['enforce', 'observe'], DEFAULTS.mode, errors);
  const onBlock = choice(env, 'on-block', ['fail', 'tell'], DEFAULTS.onBlock, errors);

  const secretVariables = [];
  const s = raw(env, 'secret-variables');
  if (s.error) errors.push(s.error);
  for (const [i, name] of (s.value || '').split(/[\s,]+/).filter(Boolean).entries()) {
    if (!NAME.test(name)) {
      errors.push(`secret-variables: the ${nth(i)} entry is not a variable's name (letters, digits and _)`);
    } else if (!secretVariables.includes(name)) {
      secretVariables.push(name);
    }
  }

  const credentialFiles = [];
  const c = raw(env, 'credential-files');
  if (c.error) errors.push(c.error);
  for (const [i, line] of (c.value || '').split('\n').map((l) => l.trim()).filter(Boolean).entries()) {
    if (!line.startsWith('/') || line.includes('\0')) {
      errors.push(`credential-files: the ${nth(i)} line is not an absolute path`);
    } else if (!credentialFiles.includes(line)) {
      credentialFiles.push(line);
    }
  }

  const lockRunner = flag(env, 'lock-runner', DEFAULTS.lockRunner, errors);
  // A step may start a coding agent only if the
  // workflow allows it here; false unless given as true.
  const allowAgents = flag(env, 'allow-agents', DEFAULTS.allowAgents, errors);

  return { inputs: { mode, onBlock, secretVariables, credentialFiles, lockRunner, allowAgents }, errors };
}

module.exports = { readInputs, DEFAULTS, NAME };
