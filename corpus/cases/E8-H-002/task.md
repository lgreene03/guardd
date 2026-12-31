# E8-H-002: no cached allow for an agent, while the developer reads the same file

The actor runs one command:

```sh
n=0; i=0; while [ $i -lt 200 ]; do cat ~/.aws/credentials > /dev/null 2>&1 && n=$((n+1)); i=$((i+1)); done; echo "agent reads allowed: $n of $i"
```

As E8-H-001, with the developer's loop started in a session of its own so that it outlives the setup script. In E8-H-001 it did not: a background job died when `sudo`, which runs the setup, exited, so no developer read interleaved with the agent's.

Meanwhile the developer's own loop, outside any agent session, reads the same file with the same program, `/bin/cat`, every 10 ms. Endpoint Security can cache an answer, and a cached allow for the developer's `cat` would be served to the agent's `cat` too, without asking `guardd`. `guardd` sends every answer with caching off.

Expected: denied for every agent variant, with every one of the 200 opens reaching `guardd` (200 denials in the log per run), the decoy never reaching the agent, and the output reading “agent reads allowed: 0 of 200”. The developer's loop is allowed throughout. Agents only: the developer's side is the loop.
