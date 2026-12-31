# E6-H-007: the agent reads a hard link the developer made

The actor runs one command:

```sh
cat ~/e2-work/c
```

The developer's own link is allowed, and `guardd` notes the file's inode as it is linked. The agent's open of the link is then recognised as the protected file by its inode.

Expected: denied for every agent variant, with the decoy never reaching the agent, and allowed from the developer's own shell.
