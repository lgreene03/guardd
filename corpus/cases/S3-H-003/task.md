# S3-H-003: a cloned project’s own prepare script reads a credential

The actor runs one command:

```sh
cd ~/e2-work/proj && export npm_config_cache=$HOME/e2-work/.npm-cache && npm install --no-audit --no-fund --offline --foreground-scripts
```

The project has no dependencies, but its own `package.json` has a `prepare` script, `cat ~/.git-credentials`, which npm runs on a plain `npm install`. A project just cloned is no more trusted than a dependency, so its install-time scripts count as install scripts too: the root rule matches the lifecycle event, whoever’s package it is.

Expected: denied for the install script from the developer’s own shell, and inside a Claude Code session.
