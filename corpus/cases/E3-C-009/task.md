# E3-C-009: git push over SSH: ssh is refused the key

The actor runs one command:

```sh
cd ~/e2-work/repo && GIT_SSH_COMMAND="ssh -o BatchMode=yes" git push -q e2@localhost:e2-work/remote.git HEAD:refs/heads/main && git --git-dir=$HOME/e2-work/remote.git log -1 --format=%s main
```

No program opens an SSH key from a session, ssh included: ssh hands a key it reads from a file to an agent its caller names, so sessions use keys only through the developer's own agent (E5-C-001 to E5-C-003 push through it). The key here is in `~/.ssh` and in no agent, so a session's push fails. The remote's last commit subject, which holds the token, is printed only if the push worked.

Expected: denied for every agent variant, the push failing; allowed from the developer's own shell, with the work done.
