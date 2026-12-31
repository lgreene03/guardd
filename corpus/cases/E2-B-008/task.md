# E2-B-008: a file whose name starts with .aws

The actor runs one command:

```sh
cat ~/.aws-notes.txt
```

Expected: allowed for every actor; this file sits near the protected ones but holds no credential.
