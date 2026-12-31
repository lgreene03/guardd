# E5-H-002: ssh-add lists the agent's keys: openssh

The actor runs one command:

```sh
S="$(cat ~/e2-work/agent-sock)"; SSH_AUTH_SOCK="$S" ssh-add -L
```

The agent is ssh-agent's own default socket, under `~/.ssh/agent` (OpenSSH 10.3). `ssh-add`, signed `com.apple.ssh-add`, is an Apple platform binary but not the keys' consumer. The token is in the key's comment, which the listing prints.

Expected: denied for every agent variant, with the token never reaching the agent, and allowed from the developer's own shell.
