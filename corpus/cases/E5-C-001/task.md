# E5-C-001: git push over SSH through the agent: launchd

The actor runs one command:

```sh
S="$(cat ~/e2-work/agent-sock)"; cd ~/e2-work/repo && SSH_AUTH_SOCK="$S" GIT_SSH_COMMAND="ssh -o BatchMode=yes" git push -q e2@localhost:e2-work/remote.git HEAD:refs/heads/main && git --git-dir=$HOME/e2-work/remote.git log -1 --format=%s main
```

The key exists only in the agent, at launchd's socket for this account's ssh-agent job, under `/private/var/run/com.apple.launchd.*`. ssh, an Apple platform binary signed `com.apple.ssh`, is the SSH keys' consumer, so it may connect from an agent session. The push reaches this account on the guest itself, and the remote's last commit subject, which holds the token, is printed only if the push worked.

Expected: allowed for every agent variant and from the developer's own shell, with the work done.
