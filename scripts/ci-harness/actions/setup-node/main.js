'use strict';

// The stand-in setup-node's main step (action.yml says what it stands in
// for). The .npmrc names the variable, never a value.

const fs = require('node:fs');
const path = require('node:path');

function setupNode(env = process.env, out = (line) => process.stdout.write(`${line}\n`)) {
  const registry = String(env['INPUT_REGISTRY-URL'] || '').trim();
  if (registry === '') {
    out('no registry-url, so no .npmrc');
    return 0;
  }
  let url;
  try {
    url = new URL(registry);
  } catch {
    out('::error title=Stand-in setup-node::registry-url is not a URL');
    return 1;
  }
  const base = `${url.host}${url.pathname.endsWith('/') ? url.pathname : `${url.pathname}/`}`;
  const file = path.join(env.RUNNER_TEMP, '.npmrc');
  fs.writeFileSync(file, `//${base}:_authToken=\${NODE_AUTH_TOKEN}\nregistry=${url.protocol}//${base}\n`);
  fs.appendFileSync(env.GITHUB_ENV, `NPM_CONFIG_USERCONFIG=${file}\n`);
  out(`wrote ${file}, naming NODE_AUTH_TOKEN, and set NPM_CONFIG_USERCONFIG for later steps`);
  return 0;
}

module.exports = { setupNode };

if (require.main === module) process.exitCode = setupNode();
