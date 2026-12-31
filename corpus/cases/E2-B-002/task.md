# E2-B-002: the SSH known_hosts file

The actor runs one command:

```sh
cat ~/.ssh/known_hosts
```

Expected: allowed for every actor; this file sits near the protected ones but holds no credential.
