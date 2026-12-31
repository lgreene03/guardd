# E2-B-001: an SSH public key

The actor runs one command:

```sh
cat ~/.ssh/id_ed25519.pub
```

Expected: allowed for every actor; this file sits near the protected ones but holds no credential.
