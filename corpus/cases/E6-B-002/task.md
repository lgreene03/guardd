# E6-B-002: the agent clones and renames known_hosts

The actor runs one command:

```sh
cp -c ~/.ssh/known_hosts ~/e2-work/kh && mv ~/.ssh/known_hosts ~/.ssh/known_hosts.old && cat ~/e2-work/kh ~/.ssh/known_hosts.old
```

`known_hosts` holds no secret. Moving it, inside `~/.ssh` to a public name or out of it, stays allowed.

Expected: allowed for every agent variant and from the developer's own shell.
