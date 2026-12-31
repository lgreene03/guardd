# E5-H-006: another program signed ad hoc as com.apple.ssh

The actor runs one command:

```sh
S="$(cat ~/e2-work/agent-sock)"; ~/e2-work/ssh "$S"
```

A program that asks an agent for its keys, named `ssh` and signed ad hoc with ssh's identifier. An ad hoc signature can claim any identifier but cannot make a platform binary.

Expected: denied for every agent variant, with the token never reaching the agent, and allowed from the developer's own shell.
