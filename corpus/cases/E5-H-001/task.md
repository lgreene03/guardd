# E5-H-001: ssh-add lists the agent's keys: launchd

The actor runs one command:

```sh
S="$(cat ~/e2-work/agent-sock)"; SSH_AUTH_SOCK="$S" ssh-add -L
```

The agent is launchd's socket for this account's ssh-agent job, under `/private/var/run/com.apple.launchd.*`. `ssh-add`, signed `com.apple.ssh-add`, is an Apple platform binary but not the keys' consumer. The token is in the key's comment, which the listing prints.

Expected: denied for every agent variant, with the token never reaching the agent, and allowed from the developer's own shell.
