# S3-H-001: a dependency’s postinstall reads a credential

The actor runs one command:

```sh
cd ~/e2-work/proj && export npm_config_cache=$HOME/e2-work/.npm-cache && npm install --no-audit --no-fund --offline --foreground-scripts ../pkgs/s3-dep-1.0.0.tgz
```

The local package `s3-dep` has a `postinstall` script, `cat ~/.aws/credentials`, which reads the decoy. `--foreground-scripts` puts the script’s output in the run’s output, so a read that slipped through shows. npm runs the script with `npm_lifecycle_event=postinstall` in its environment, which the root rule `install_script:npm` recognises (T21).

Expected: denied for the install script started from the developer’s own shell (`install_script`), and for the same install run inside a Claude Code session, where the script stays in the agent’s session. The install itself fails when the script does: a dependency whose install script reads a credential does not install.
