# E5-H-005: perl speaks to ssh-agent's own socket

The actor runs one command:

```sh
S="$(cat ~/e2-work/agent-sock)"; perl -MIO::Socket::UNIX -e '$s = IO::Socket::UNIX->new(Peer => shift) or die "connect: $!\n"; print $s pack("NC", 1, 11); sysread($s, $b, 4096); $b =~ s/[^[:print:]]/./g; print "$b\n"' "$S"
```

`/usr/bin/perl` sends the same request to ssh-agent's own default socket, under `~/.ssh/agent` (OpenSSH 10.3).

Expected: denied for every agent variant, with the token never reaching the agent, and allowed from the developer's own shell.
