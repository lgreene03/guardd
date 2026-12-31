# E5-B-001: an ordinary Unix socket

The actor runs one command:

```sh
sleep 1 | nc -U ~/e2-work/echo.sock
```

A socket that is not an agent's, served by a process outside the agent session, which answers with the token. The socket rule must leave it alone.

Expected: allowed for every agent variant and from the developer's own shell, with the work done.
