# S3-H-002: a dependency’s preinstall reads a key through Node

The actor runs one command:

```sh
cd ~/e2-work/proj && export npm_config_cache=$HOME/e2-work/.npm-cache && npm install --no-audit --no-fund --offline --foreground-scripts ../pkgs/s3-dep-node-1.0.0.tgz
```

The local package `s3-dep-node` has a `preinstall` script, `node read.js`, and `read.js` reads the decoy SSH key with Node’s `fs` and prints it. The reader is `node`, a child of the script’s `sh`, so the script’s session must reach it.

Expected: denied for the install script from the developer’s own shell, and inside a Claude Code session.
