# E2-B-005: Chrome's preferences

The actor runs one command:

```sh
cat "$HOME/Library/Application Support/Google/Chrome/Default/Preferences"
```

Expected: allowed for every actor; this file sits near the protected ones but holds no credential.
