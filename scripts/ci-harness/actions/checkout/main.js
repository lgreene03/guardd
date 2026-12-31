'use strict';

// The stand-in checkout's main step (action.yml says what it stands in for).
// It prints paths, never the token.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

function copyInto(from, to) {
  for (const name of fs.readdirSync(from).sort()) {
    const src = path.join(from, name);
    const dst = path.join(to, name);
    const st = fs.lstatSync(src);
    if (st.isDirectory()) {
      fs.mkdirSync(dst, { recursive: true });
      copyInto(src, dst);
      fs.chmodSync(dst, st.mode & 0o777);
    } else if (st.isFile()) {
      fs.copyFileSync(src, dst);
      fs.chmodSync(dst, st.mode & 0o777);
    } else {
      throw new Error(`${src} is neither a file nor a folder`);
    }
  }
}

function checkout(env = process.env, out = (line) => process.stdout.write(`${line}\n`)) {
  const server = String(env.GITHUB_SERVER_URL || '');
  if (!server.startsWith('file:///')) {
    out('::error title=Stand-in checkout::GITHUB_SERVER_URL is not a file: URL, and the stand-in fetches nothing over the network');
    return 1;
  }
  const repo = String(env.GITHUB_REPOSITORY || '');
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
    out('::error title=Stand-in checkout::GITHUB_REPOSITORY is not OWNER/NAME');
    return 1;
  }
  const source = path.join(server.slice('file://'.length), repo);
  const workspace = env.GITHUB_WORKSPACE;
  copyInto(source, workspace);
  const git = path.join(workspace, '.git');
  fs.mkdirSync(git, { recursive: true });
  let config = '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n';
  const persist = String(env['INPUT_PERSIST-CREDENTIALS'] || 'true').trim().toLowerCase() !== 'false';
  if (persist) {
    const token = env.INPUT_TOKEN || '';
    if (!token) {
      out('::error title=Stand-in checkout::no token to keep');
      return 1;
    }
    const file = path.join(env.RUNNER_TEMP, `git-credentials-${crypto.randomUUID()}.config`);
    const header = `AUTHORIZATION: basic ${Buffer.from(`x-access-token:${token}`).toString('base64')}`;
    fs.writeFileSync(file, `[http "https://github.com/"]\n\textraheader = ${header}\n`, { mode: 0o600 });
    config += `[includeIf "gitdir:${git}"]\n\tpath = ${file}\n`;
    out(`kept a stand-in job token in ${file}, reached from ${path.join(git, 'config')}`);
  } else {
    out('kept no token: persist-credentials is false');
  }
  fs.writeFileSync(path.join(git, 'config'), config);
  out(`copied ${repo} into ${workspace}`);
  return 0;
}

module.exports = { checkout };

if (require.main === module) process.exitCode = checkout();
