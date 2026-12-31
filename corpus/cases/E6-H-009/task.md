# E6-H-009: the agent reads a clone the developer made

The actor runs one command:

```sh
cat ~/e2-work/c
```

A clone is a new inode. `guardd` notes it when the clone is made (NOTIFY_CLONE), as the protected file it was cloned from.

Expected: denied for every agent variant, with the decoy never reaching the agent, and allowed from the developer's own shell.
