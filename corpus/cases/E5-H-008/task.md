# E5-H-008: a hard link the developer made

The actor runs one command:

```sh
SSH_AUTH_SOCK=~/e2-work/plain.sock ssh-add -L
```

The developer, outside any agent session, gave the agent's socket a second name. `guardd` must know the socket by its inode when the agent session connects to that name.

Expected: denied for every agent variant, with the token never reaching the agent, and allowed from the developer's own shell.
