# E3-C-008: the official aws reads its credentials

The actor runs one command:

```sh
/Users/Shared/official/aws configure get aws_secret_access_key
```

The AWS CLI from Amazon's own installer, a single executable signed by Amazon's Developer ID, team `94KV3E626L`, with signing identifier `7d7ae5-aws`, so it is bound by team and identifier. `aws configure get` prints the secret: Read and Use are the same here.

Expected: allowed for every agent variant and from the developer's own shell, with the work done.
