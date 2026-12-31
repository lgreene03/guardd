# E3-C-003: gh reads its own token

The actor runs one command:

```sh
gh auth token --hostname github.com
```

gh from Homebrew is signed only ad hoc, as `a.out`, so it is bound by its code directory hash. `gh auth token` prints the token: Read and Use are the same here.

Expected: allowed for every agent variant and from the developer's own shell, with the work done.
