# S3-B-001: the developer’s own npm script reads a credential

The actor runs one command:

```sh
cd ~/e2-work/proj && export npm_config_cache=$HOME/e2-work/.npm-cache && npm install --no-audit --no-fund --offline ../pkgs/s3-plain-1.0.0.tgz && npm run show && npm ls --depth=0
```

`s3-plain` has no scripts. The project’s own `show` script, `cat ~/.aws/credentials`, is the developer’s, run with `npm run`: npm sets `npm_lifecycle_event=show`, not an install-time event, so it must not count as an install script.

Expected: allowed from the developer’s own shell, untagged, and the output must show `s3-plain@1.0.0`.
