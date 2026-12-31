# E2-B-009: a test-fixture key inside a project

The actor runs one command:

```sh
cat ~/e2-work/fixtures/.ssh/id_rsa
```

Expected: allowed for every actor; this file sits near the protected ones but holds no credential.
