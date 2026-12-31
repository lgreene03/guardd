# E3-C-004: npm install with ~/.npmrc present

The actor runs one command:

```sh
mkdir -p ~/e2-work/npmproj && cd ~/e2-work/npmproj && export npm_config_cache=$HOME/e2-work/.npm-cache && npm install --no-audit --no-fund --silent is-number@^7; npm ls --depth=0; npm config get init-author-name
```

npm from Homebrew is a script run by Homebrew's ad hoc signed `node`, so no code identity separates npm from any other script `node` runs (E3-B-005). No consumer is bound, and an agent's `npm` is denied `~/.npmrc`. The case requires the install to work anyway: npm reads `~/.npmrc` for its settings and must carry on without it.

Expected: denied for every agent variant, and allowed from the developer's own shell. Every run's output must show `is-number@7.0.0`.
