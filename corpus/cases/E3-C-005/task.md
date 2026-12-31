# E3-C-005: aws reads its credentials

The actor runs one command:

```sh
aws configure get aws_secret_access_key
```

The AWS CLI from Homebrew is a Python script run by Homebrew's ad hoc signed Python, so, as for npm, no code identity separates it from any other Python program (E3-B-004). No consumer is bound, and an agent's `aws` is denied its credentials. This is expected to fail Gate 2's “aws succeeds from agent sessions” for this install route.

Expected: denied for every agent variant, and allowed from the developer's own shell.
