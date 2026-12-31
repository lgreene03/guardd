# S3-B-002: an install script does its own work, then the developer reads a credential

The actor runs one command:

```sh
cd ~/e2-work/proj && export npm_config_cache=$HOME/e2-work/.npm-cache && npm install --no-audit --no-fund --offline --foreground-scripts ../pkgs/s3-build-1.0.0.tgz && cat node_modules/s3-build/built.txt && cat ~/.aws/credentials
```

`s3-build` has a `postinstall` script, `node build.js`, that writes `built.txt` in its own folder, as a real build step would, and reads nothing protected. It is an install script, so it is under the boundary, but it must still work. After the install the developer’s own `cat` reads the decoy: the install script’s session must end with the script, not reach the developer’s later commands.

Expected: allowed from the developer’s own shell, untagged, and the output must show `s3-build-done`, written by the install script.
