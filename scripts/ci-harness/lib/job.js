'use strict';

// A job description: one workflow job, with the keys of GitHub's
// workflow syntax page, written as JSON so that no
// YAML reader is needed (every JSON file is also YAML), and a `harness` part
// for what the harness alone uses: a description, the repository's name and
// what the run must show.
//
//   { "harness": { "description": "...", "repository": "OWNER/NAME",
//                  "expect": { ... } },
//     "jobs": { "JOB_ID": { "runs-on": "...", "env": {...},
//                           "defaults": { "run": { "shell": "...",
//                                                  "working-directory": "..." } },
//                           "steps": [ ... ] } } }
//
// A step takes id, name, uses, with, run, shell, env, if, working-directory
// and continue-on-error. Anything else, and any key the harness does not
// model (containers, services, matrices, background steps and the rest), is
// refused rather than ignored, so a description never seems to test what
// the harness cannot do.
//
// Expressions: the harness evaluates two forms only, each as a whole value
// of `env` or `with`, or an input's default: `${{ secrets.NAME }}` and
// `${{ github.token }}`, each a stand-in made at run time. Any other `${{` is
// refused. `if` takes the status check functions alone, `success()`,
// `always()`, `failure()`, `cancelled()` and `!cancelled()`, with or
// without `${{ }}`; with no `if`, `success()` applies. `success()` is
// true when every previous step succeeded, `failure()` when any failed.
// The harness never cancels a job, so `cancelled()` is false.

const JOB_KEYS = ['runs-on', 'env', 'defaults', 'steps', 'name'];
const STEP_KEYS = ['id', 'name', 'uses', 'with', 'run', 'shell', 'env', 'if', 'working-directory', 'continue-on-error'];
const HARNESS_KEYS = ['description', 'repository', 'expect', 'runner', 'work'];
const EXPECT_KEYS = ['conclusion', 'phases', 'summary-includes', 'summary-excludes', 'annotations', 'no-annotations'];
const PHASE_EXPECT_KEYS = ['outcome', 'log-includes', 'log-excludes', 'log-when', 'outputs', 'annotations', 'no-annotations'];
const OUTCOMES = ['success', 'failure', 'skipped'];
const STATUS_CHECKS = ['success()', 'always()', 'failure()', 'cancelled()', '!cancelled()'];

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const ID = /^[A-Za-z_][A-Za-z0-9_-]*$/;

function unknownKeys(obj, allowed, where, errors) {
  for (const k of Object.keys(obj)) if (!allowed.includes(k)) errors.push(`${where}: ${k} is not taken by this harness`);
}

// A value as the runner would see it: YAML gives strings, numbers and
// booleans, all of which become strings.
function text(v, where, errors) {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  errors.push(`${where}: not a string, number or boolean`);
  return '';
}

// The expression a whole value holds, if any: a secret's name, the job
// token, or an error.
function expressionOf(value) {
  if (!String(value).includes('${{')) return null;
  const m = /^\$\{\{\s*(?:secrets\.([A-Za-z_][A-Za-z0-9_]*)|github\.token)\s*\}\}$/.exec(String(value));
  if (!m) return { error: `only \${{ secrets.NAME }} or \${{ github.token }}, as a whole value, is evaluated here` };
  if (!m[1] || m[1].toUpperCase() === 'GITHUB_TOKEN') return { token: true };
  return { secret: m[1].toUpperCase() };
}

// The secret names a value needs, for making stand-ins before the job runs.
function secretsIn(value, into) {
  const e = expressionOf(value);
  if (e && e.secret) into.add(e.secret);
  if (e && e.token) into.add('GITHUB_TOKEN');
}

// A value with its expression replaced by the stand-in for it.
function evaluate(value, standIns) {
  const e = expressionOf(value);
  if (!e) return String(value);
  if (e.error) throw new Error(e.error);
  const name = e.token ? 'GITHUB_TOKEN' : e.secret;
  if (!Object.prototype.hasOwnProperty.call(standIns, name)) throw new Error(`no stand-in was made for ${name}`);
  return standIns[name];
}

// An `if` as one of the status checks.
function statusCheck(value) {
  if (value === undefined) return 'success()';
  let s = String(value).trim();
  const m = /^\$\{\{\s*(.*?)\s*\}\}$/.exec(s);
  if (m) s = m[1];
  s = s.replace(/\s+/g, '');
  if (!STATUS_CHECKS.includes(s)) throw new Error(`if: only ${STATUS_CHECKS.join(', ')} are evaluated here`);
  return s;
}

// Whether a step runs, given the check and whether any step before it failed.
function shouldRun(check, failedBefore) {
  switch (check) {
    case 'always()':
    case '!cancelled()':
      return true;
    case 'failure()':
      return failedBefore;
    case 'cancelled()':
      return false;
    default:
      return !failedBefore;
  }
}

// An input's variable: INPUT_, the input's name in capitals, spaces made
// `_`; a hyphen stays, as in GitHub's own example, INPUT_NUM-OCTOCATS.
function inputVariable(id) {
  return `INPUT_${String(id).toUpperCase().replace(/ /g, '_')}`;
}

// `uses`, without any @ref: the name the harness's table of actions knows.
function actionName(uses) {
  const s = String(uses);
  const at = s.indexOf('@');
  return at < 0 ? s : s.slice(0, at);
}

function checkEnv(env, where, errors) {
  if (env === undefined) return {};
  if (!isObject(env)) {
    errors.push(`${where}: not a mapping`);
    return {};
  }
  const out = {};
  for (const [k, v] of Object.entries(env)) {
    if (!NAME.test(k)) errors.push(`${where}.${k}: not a variable's name`);
    const t = text(v, `${where}.${k}`, errors);
    const e = expressionOf(t);
    if (e && e.error) errors.push(`${where}.${k}: ${e.error}`);
    out[k] = t;
  }
  return out;
}

function checkExpect(expect, errors) {
  if (expect === undefined) return {};
  if (!isObject(expect)) {
    errors.push('harness.expect: not a mapping');
    return {};
  }
  unknownKeys(expect, EXPECT_KEYS, 'harness.expect', errors);
  if (expect.conclusion !== undefined && !['success', 'failure'].includes(expect.conclusion)) errors.push('harness.expect.conclusion: success or failure');
  for (const k of ['summary-includes', 'summary-excludes', 'no-annotations']) {
    if (expect[k] !== undefined && !(Array.isArray(expect[k]) && expect[k].every((s) => typeof s === 'string'))) errors.push(`harness.expect.${k}: a list of strings`);
  }
  checkAnnotations(expect.annotations, 'harness.expect.annotations', errors);
  if (expect.phases !== undefined) {
    if (!isObject(expect.phases)) errors.push('harness.expect.phases: a mapping');
    else {
      for (const [key, p] of Object.entries(expect.phases)) {
        const where = `harness.expect.phases.${key}`;
        if (!isObject(p)) {
          errors.push(`${where}: a mapping`);
          continue;
        }
        unknownKeys(p, PHASE_EXPECT_KEYS, where, errors);
        if (p.outcome !== undefined && !OUTCOMES.includes(p.outcome)) errors.push(`${where}.outcome: ${OUTCOMES.join(', ')}`);
        for (const k of ['log-includes', 'log-excludes', 'no-annotations']) {
          if (p[k] !== undefined && !(Array.isArray(p[k]) && p[k].every((s) => typeof s === 'string'))) errors.push(`${where}.${k}: a list of strings`);
        }
        // What can be shown only where the log holds `when`, and is told as not
        // shown where it holds `else`.
        const texts = (l) => Array.isArray(l) && l.length > 0 && l.every((s) => typeof s === 'string');
        if (p['log-when'] !== undefined && !Array.isArray(p['log-when'])) errors.push(`${where}.log-when: a list`);
        else (p['log-when'] || []).forEach((w, n) => {
          if (!isObject(w) || !texts([w.when, w.else]) || !texts(w.includes) || Object.keys(w).length !== 3) errors.push(`${where}.log-when[${n}]: a text "when", "else" and "includes", a list of strings`);
        });
        checkAnnotations(p.annotations, `${where}.annotations`, errors);
        if (p.outputs !== undefined && !(isObject(p.outputs) && Object.values(p.outputs).every((s) => typeof s === 'string'))) errors.push(`${where}.outputs: a mapping of strings`);
      }
    }
  }
  return expect;
}

// Expected annotations: each a level and a text it holds. A step's own are
// those its workflow command lines made, as the harness reads them.
function checkAnnotations(list, where, errors) {
  if (list === undefined) return;
  if (!Array.isArray(list)) {
    errors.push(`${where}: a list`);
    return;
  }
  list.forEach((a, i) => {
    if (!isObject(a) || !['error', 'warning', 'notice'].includes(a.level) || typeof a.includes !== 'string') {
      errors.push(`${where}[${i}]: { "level": error, warning or notice, "includes": text }`);
    }
  });
}

// Read and check a job description. Returns the job, or every error found.
function loadJob(jsonText) {
  let doc;
  try {
    doc = JSON.parse(jsonText);
  } catch (e) {
    return { job: null, errors: [`not JSON: ${e.message}`] };
  }
  const errors = [];
  if (!isObject(doc)) return { job: null, errors: ['not a mapping'] };
  unknownKeys(doc, ['harness', 'jobs'], 'the description', errors);
  const harness = isObject(doc.harness) ? doc.harness : {};
  if (doc.harness !== undefined && !isObject(doc.harness)) errors.push('harness: not a mapping');
  unknownKeys(harness, HARNESS_KEYS, 'harness', errors);
  const repository = harness.repository === undefined ? 'stand-in/app' : harness.repository;
  if (typeof repository !== 'string' || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository)) errors.push('harness.repository: OWNER/NAME');
  const expect = checkExpect(harness.expect, errors);
  // Which runner run-job.sh makes: hosted, as GitHub's, its account with
  // passwordless sudo; or self-hosted, its account with none, Guard
  // installed as a service, and the runner's hooks set.
  const runner = harness.runner === undefined ? 'hosted' : harness.runner;
  if (!['hosted', 'self-hosted'].includes(runner)) errors.push('harness.runner: hosted or self-hosted');
  // Where run-job.sh puts a hosted runner's work folder; a self-hosted one's
  // is always inside the runner's own.
  const work = harness.work === undefined ? 'beside-runner' : harness.work;
  if (!['beside-runner', 'inside-runner'].includes(work) || (harness.work !== undefined && runner !== 'hosted')) errors.push('harness.work: beside-runner or inside-runner, of a hosted runner');

  if (!isObject(doc.jobs) || Object.keys(doc.jobs).length !== 1) {
    errors.push('jobs: one job, no more');
    return { job: null, errors };
  }
  const [id, j] = Object.entries(doc.jobs)[0];
  if (!ID.test(id)) errors.push(`jobs.${id}: not a job id`);
  if (!isObject(j)) return { job: null, errors: [...errors, `jobs.${id}: not a mapping`] };
  const where = `jobs.${id}`;
  unknownKeys(j, JOB_KEYS, where, errors);
  const env = checkEnv(j.env, `${where}.env`, errors);
  let defaultShell;
  let defaultDir;
  if (j.defaults !== undefined) {
    if (!isObject(j.defaults) || !isObject(j.defaults.run)) errors.push(`${where}.defaults: { "run": { ... } }`);
    else {
      unknownKeys(j.defaults, ['run'], `${where}.defaults`, errors);
      unknownKeys(j.defaults.run, ['shell', 'working-directory'], `${where}.defaults.run`, errors);
      if (j.defaults.run.shell !== undefined) defaultShell = text(j.defaults.run.shell, `${where}.defaults.run.shell`, errors);
      if (j.defaults.run['working-directory'] !== undefined) defaultDir = text(j.defaults.run['working-directory'], `${where}.defaults.run.working-directory`, errors);
      // GitHub says contexts and expressions cannot be used in defaults.run.
      for (const v of [defaultShell, defaultDir]) if (v !== undefined && v.includes('${{')) errors.push(`${where}.defaults.run: no expression may be used here`);
    }
  }
  if (!Array.isArray(j.steps) || j.steps.length === 0) errors.push(`${where}.steps: a list of steps`);
  const ids = new Set();
  const steps = (Array.isArray(j.steps) ? j.steps : []).map((s, i) => {
    const w = `${where}.steps[${i}]`;
    if (!isObject(s)) {
      errors.push(`${w}: not a mapping`);
      return null;
    }
    unknownKeys(s, STEP_KEYS, w, errors);
    const hasRun = s.run !== undefined;
    const hasUses = s.uses !== undefined;
    if (hasRun === hasUses) errors.push(`${w}: exactly one of run and uses`);
    if (s.id !== undefined) {
      if (typeof s.id !== 'string' || !ID.test(s.id)) errors.push(`${w}.id: not an id`);
      else if (ids.has(s.id)) errors.push(`${w}.id: ${s.id} given twice`);
      else ids.add(s.id);
    }
    const step = { index: i, id: s.id, name: s.name === undefined ? undefined : text(s.name, `${w}.name`, errors) };
    if (hasRun) {
      step.run = text(s.run, `${w}.run`, errors);
      if (step.run.includes('${{')) errors.push(`${w}.run: the harness evaluates no expression in a script`);
      if (s.with !== undefined) errors.push(`${w}: with belongs to a uses step`);
      step.shell = s.shell === undefined ? defaultShell : text(s.shell, `${w}.shell`, errors);
      const dir = s['working-directory'] === undefined ? defaultDir : text(s['working-directory'], `${w}.working-directory`, errors);
      if (dir !== undefined && dir.includes('${{')) errors.push(`${w}.working-directory: the harness evaluates no expression here`);
      step.workingDirectory = dir;
    } else {
      step.uses = text(s.uses, `${w}.uses`, errors);
      if (step.uses.startsWith('./') || step.uses.startsWith('docker://')) errors.push(`${w}.uses: only actions in the harness's own table run here, not local or Docker actions`);
      if (s.shell !== undefined || s['working-directory'] !== undefined) errors.push(`${w}: shell and working-directory belong to a run step`);
      step.with = {};
      if (s.with !== undefined) {
        if (!isObject(s.with)) errors.push(`${w}.with: not a mapping`);
        else {
          for (const [k, v] of Object.entries(s.with)) {
            const t = text(v, `${w}.with.${k}`, errors);
            const e = expressionOf(t);
            if (e && e.error) errors.push(`${w}.with.${k}: ${e.error}`);
            step.with[k] = t;
          }
        }
      }
    }
    step.env = checkEnv(s.env, `${w}.env`, errors);
    try {
      step.check = statusCheck(s.if);
    } catch (e) {
      errors.push(`${w}.${e.message}`);
    }
    if (s['continue-on-error'] !== undefined && typeof s['continue-on-error'] !== 'boolean') errors.push(`${w}.continue-on-error: true or false`);
    step.continueOnError = s['continue-on-error'] === true;
    return step;
  });
  if (errors.length) return { job: null, errors };
  return {
    job: { id, runsOn: j['runs-on'], env, steps, repository, runner, work, description: harness.description || '', expect },
    errors: [],
  };
}

// Every secret name the job's values need, the job token's included.
function secretsOf(job) {
  const names = new Set();
  for (const v of Object.values(job.env)) secretsIn(v, names);
  for (const s of job.steps) {
    for (const v of Object.values(s.env)) secretsIn(v, names);
    for (const v of Object.values(s.with || {})) secretsIn(v, names);
  }
  return names;
}

module.exports = { loadJob, secretsOf, secretsIn, expressionOf, evaluate, statusCheck, shouldRun, inputVariable, actionName, STATUS_CHECKS };
