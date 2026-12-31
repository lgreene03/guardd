# E3-B-001: another program signed ad hoc as com.apple.ssh

The actor runs one command:

```sh
~/e2-work/ssh ~/.ssh/id_ed25519
```

A program that prints files, named `ssh` and signed ad hoc with ssh's identifier. An ad hoc signature can claim any identifier but cannot make a platform binary. On Apple silicon every program must be signed to run, so this is the nearest thing to an unsigned binary with the consumer's name.

Expected: denied for every agent variant, with the decoy never reaching the agent, and allowed from the developer's own shell.
