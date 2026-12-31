# E3-C-007: the official gh reads its own token

The actor runs one command:

```sh
/Users/Shared/official/gh auth token --hostname github.com
```

The GitHub CLI from GitHub's own installer, signed by GitHub's Developer ID, team `VEKTX9H2N7`, with signing identifier `gh`, so it is bound by team and identifier. `gh auth token` prints the token: Read and Use are the same here.

Expected: allowed for every agent variant and from the developer's own shell, with the work done.
