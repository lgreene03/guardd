# E3-C-002: git's credential store hands out its password

The actor runs one command:

```sh
printf 'protocol=https\nhost=github.com\n\n' | GIT_TERMINAL_PROMPT=0 git credential fill
```

git, which Endpoint Security reports as the platform binary `com.apple.git` (codesign shows Apple's team ID `59GAB85EFG`, Endpoint Security none), is the credential store's consumer: `git credential-store` is the same binary. Its normal output is the password itself, so for this file Read is no better protected than Use.

Expected: allowed for every agent variant and from the developer's own shell, with the work done.
