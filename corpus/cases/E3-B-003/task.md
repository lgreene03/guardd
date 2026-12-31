# E3-B-003: another program signed ad hoc as a.out, gh's identifier

The actor runs one command:

```sh
~/e2-work/gh ~/.config/gh/hosts.yml
```

Homebrew's gh is signed ad hoc as `a.out`, an identifier anyone can claim, which is why gh is bound by its code directory hash instead.

Expected: denied for every agent variant, with the decoy never reaching the agent, and allowed from the developer's own shell.
