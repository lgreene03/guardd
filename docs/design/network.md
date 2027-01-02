# The network: what Guard says about connections (R-023)

Guard judges where a session’s connections go. A session is what an agent, a package’s install or build script, or another watched start begins, and everything it starts. Guard judges the place and, past a limit, how much is sent. It never reads what a connection carries. Your own programs’ connections are not judged or recorded, not even as a count.

## What happens by default

| | macOS | Linux |
|---|---|---|
| A fresh install | Told | Told |
| `--network on` | Told all the same: nothing installed can refuse | Refused, where the table below says so |
| `--network off` | Nothing told | Nothing told |
| An install over a configuration with no such setting | Stays off | Told |
| An upgrade over one | Stays off | Stays off |

A daemon run by hand with no setting is off too. **By default Guard refuses no connection on either system.** With `told`, or in observe mode, a connection that would be refused goes through and is recorded as one that would have been.

What each session may reach (`crates/policy/src/net.rs`). “Refused” here is what `--network on` does on Linux; by default it is let through and recorded:

| Session | Not told | Everything else |
|---|---|---|
| Claude Code, Codex, Gemini CLI, OpenCode | The package registries, its own model provider | Told; refused with `--network-agents refused` |
| Copilot CLI, Cursor’s agent, Aider | The package registries | The same. Their own hosts have not been gathered |
| An npm install script, in a CI step too | npm’s registry | Refused |
| A Python build | The Python Package Index | Refused |
| A Cargo build script; a Ruby gem’s native build; what a downloaded document starts | Nothing | Refused |
| What a listener open to the network starts | The package registries | Told |
| A remote login | The package registries | Told; `--network-remote off` or `refused` |

The registries are npm’s, PyPI’s and crates.io’s. An agent other than Claude Code gets its provider’s list only if root owns the program that started it and the folders above it. A session inside a document’s, a listener’s or a login’s takes the stricter of the two. A script inside an agent’s session has its own row, not the agent’s. These last three kinds exist only where Guard is set to watch for them.

A place is told once a session. For an agent, and for a script let through under `told`, twenty-six package hosts, GitHub and Docker Hub among them, are told once a week for each account instead; so is a port of this machine that an agent on Linux reaches or listens at (`crates/policy/src/often.rs`); every connection is still in the decision log.

A port that makes a service plain is said with the place: “a mail server’s port”. The kinds are screen sharing, file transfer, mail and messaging, each from a short list of ports (`crates/policy/src/addressed.rs`). On Linux, where the forwarder knows the name looked up, so are pasted-text sites, chat and webhook services and file-storage services, from a short list of names. The kind is a word about the port or the name, not about what was sent. Each kind has one notification of its own in a session.

Many services share an address, and the name that counts is the last one looked up for it, by any session. An address is told once to a session, so one it reached first as `github.com` is not told again as a pasted-text site when it is then reached as `gist.github.com`. A service at another port, or under a name not on the list, is told as any new place. Google Storage’s own host and Azure’s blob storage are left off the list, since ordinary downloads come from them.

### How much is sent

An amount is told and never refused: past 2 MB in all for code from outside, 10 MB to one unlisted place for an agent, 50 MB spread over many, 100 MB to a private address or the registries, and 1 GB by the agent’s own program. What an agent sends its own provider, where that is on its list, and what a remote login itself sends are never counted. On Linux this is shown in a VM; on macOS it is built and host-tested, **not run in a VM**.

## How it works

### On macOS

Four times a second `guardd` reads the sockets of each process in a session. Between looks it reads the kernel’s own feed of flows, which gives a connection that opened and closed at once. A socket holds an address and no name, so `guardd` looks up the listed hosts itself, with the system’s resolver, to know their addresses.

Refusing needs a second part: `guard-filter`, a content filter that macOS asks before each connection. It asks `guardd` over a local channel, holds the connection for at most eight seconds, and drops it if no answer comes or `guardd` cannot tell whose it is. **It is built and host-tested, not part of the install, and has never been activated.** A stand-in program has shown `guardd`’s side of the channel on macOS 26 and 27. It needs a Developer ID to ship.

### On Linux

Guard’s own BPF programs run on the kernel’s security hooks, inside the call that connects or sends, so no connection waits for the daemon. Each finds the calling process’s session by its cgroup, then asks in order:

1. Does the socket or packet carry a source route, or is it a raw socket or an unusual family, such as Bluetooth or vsock? A source route is refused; the rest count as “everything else”.
2. Is it a question for a name server? It is sent to Guard’s forwarder.
3. Is it to this machine? A table of listening sockets says who holds the port. The session’s own is not told, somebody else’s is told to an agent and refused to a script, and a port nobody holds is left to the kernel.
4. Is the address on the session’s lists? If not, the session’s row above decides.

**Names.** The kernel sees addresses, not names. `guard-dns`, a small forwarder with its own account, answers sessions’ look-ups. When a session asks for a listed name, the forwarder has the daemon admit the addresses in the answer before it gives them, for as long as the answer lasts, a day at most, and ten minutes more. It goes by the name asked, not by names in the answer. A script’s look-up of any other name is refused, or answered and told once under `told`. An agent may look up anything. A script’s request to the system bus or systemd’s resolver socket is refused in the same way.

**Other ways out that are judged:** a listen beyond loopback, a socket received from another process, SCTP, and work queued through io_uring.

**When something fails:** if the daemon stops, the programs go on judging the sessions they know, and admitted addresses run out. A session started while it is stopped is not judged until the daemon starts again, finds it still running and marks it. If the forwarder is down, scripts can look up nothing under `on`, and agents ask the server they named and are told by address. If the programs cannot load, nothing is judged, and `guard status` and `guard coverage` say so.

It loads on kernel 7.0 as BPF LSM programs and on 6.8 as tracing programs. On 7.0 it added about 1.2 microseconds to a connection at the median and 2 at the 95th percentile, close to the target and not clearly inside it. The cost on 6.8 is not measured.

## Why it is built so

- **Told first.** An install script that downloads from elsewhere would break under a refusal, and how many do is not measured. False alarms are to be measured before refusing becomes the default.
- **A separate filter on macOS.** Endpoint Security, which carries Guard’s file rules, reports no connections. A filter in its own extension cannot take the file rules down with it. Reading sockets needs no approval from anybody, so that is what is installed.
- **Security hooks, not cgroup network programs, on Linux.** Those programs attach only to the newer cgroup hierarchy, where a session’s processes sit beside yours. Guard marks sessions in a hierarchy of its own, of the older kind.
- **A forwarder, not the first bytes of a connection.** The name in those bytes is whatever the program chose to write, and the hook runs before any byte is sent.
- **No exception for scripts.** `guard allow --host` is for one agent’s session or, with `--kind`, every session of that agent, for eight hours at most, on macOS. Linux has no exception for a host yet.
- **Nothing sent by Guard** but macOS’s look-ups of its own lists, which name no session, and the forwarder’s relaying of a question a session asked.

## Limits

Each of these is open today.

### On both systems

- **Data sent to an allowed place is not stopped.** That includes the agent’s own provider, under anybody’s account there, and a registry the session can publish to.
- **What a connection carries is never read**, and the amounts above are published here, so a session can stay under them.
- **An allowed address reaches its neighbours.** npm’s and PyPI’s registries sit behind content networks that serve other sites at the same addresses, very likely reachable by asking for them; on Linux on any port.
- **Work handed to a program outside the session** is that program’s: a browser opened on a link, a container engine, a proxy. At most the connection to it is seen. On macOS a connection to this Mac itself is not told, so data handed to a local proxy or forward is not seen at all.
- **Your own bytes can be counted to a session** if they go over a connection it made and passed on, or over a shared `ssh` connection it started.
- **Vendors change their hosts,** and the lists must follow. The sign-in hosts of ChatGPT and Google accounts are on no list, so they are told.
- **A session can fill the decision log** with connections until its oldest entries go.

### On macOS today

Guard refuses nothing here. It does not tell where a datagram sent without connecting went; a ping, a raw or forged packet, or a look-up the system’s resolver makes; a few very quick connections, when the feed is full or `guardd` is starting; or some connections that look like ones taken by a listener. One still open is told again when `guardd` restarts. Every build script is held as Cargo’s, so a Python build’s reach to PyPI is recorded as one that would be refused. The feed is private to Apple and undocumented, and `guardd` tests it each time it opens it. Past 16,384 processes in sessions, or 2,048 sockets in one process, not all are read at each look. No amount is told for a connection made before `guardd` last started, for one the feed lost, or for what a program outside the session sent on its behalf.

### Of the macOS filter, when it ships

- Which process macOS names for a flow, how it orders filters and VPNs, and what it does while the filter is down are unverified. macOS runs at most four filters. The time it adds is unmeasured.
- It does not see loopback, does not tie a look-up to a session, and takes a flow’s host name from the program itself, unchecked. A flow with no name is judged by address, and only Anthropic’s list holds addresses, so a script’s fetch from npm that gives no name would be refused.
- It counts no bytes, so while it answers, no amount is told. Past 1,024 waiting, a record is dropped and counted. `guard coverage` can say it answers for ten minutes after it has stopped. Whether root in a session can remove its configuration is unverified.
- `guardd` admits any program signed with the filter’s identifier. A pinned hash (`network_filter_cdhash`) narrows this, shown with the stand-in alone, and an upgrade does not keep it. The filter does not check who answers it: this is owed before it ships.
- It fails closed for you too. A flow is dropped after eight seconds without an answer, before `guardd` has listed the running processes, and where `guardd` lost a message about the process, until a restart. `told` and observe mode still drop these. A script’s flow with no readable destination, and any flow with no process named, is dropped.
- More than eight slow answers at once can delay every other flow, yours too. Whether a session can use up the channel’s 32 connections is unverified. That 30 seconds is enough to remember an ended process is unverified.
- With `off` the installer starts no channel. What `off` should do where one runs is not decided yet, and nor is filtering loopback or adding a DNS proxy.

### On Linux: what is not judged

- **A CI step’s own commands, and an agent started inside one.** Both are in the step’s session, which has no cgroup, so nothing of them is judged or recorded. Install and build scripts there are judged.
- **The moment before a move.** A process that has just become root is judged as its parent’s session. A socket already open when a session starts is not judged.
- **Later parts of one connection:** MPTCP’s further subflows, addresses an SCTP peer adds, and further ones a send names. An agent’s SCTP listen leaves no record.
- **Connections the kernel makes itself,** and those a session accepts, which are judged once, at the listen.
- **Part of what is received from another process.** A received socket is judged by its peer, but this machine’s listeners are not looked up for it, and raw, L2TP and SMC sockets, a route already set, a half-built UDP send and a connection still being made are missed, as is one that leads to a terminal multiplexer or to a forwarded SSH agent at no known path. So is an io_uring ring handed over by another ring. The table of received sockets is one for the whole machine: a session can fill it, and an upgrade can empty it.
- **An address this machine translates,** such as a container’s port published by DNAT alone, is judged before translation, as a port nobody holds.

### On Linux: names

- **Data sent inside DNS names** by an agent is neither told nor counted: it may look up any name, and only TCP connections are counted.
- Encrypted DNS is an ordinary connection. Names an agent asks of the system bus or systemd’s resolver, and names anything asks of a desktop’s multicast DNS service or name cache, are not seen: the sockets are matched by fixed paths.
- Where the `keyutils` package is installed, a session may have the kernel ask for a name outside the forwarder (reasoned in part from source, not run).
- **Root may admit any address,** so a session that becomes root can.
- A session can choose or flush the names shown beside an address. No verdict rests on them, but the upload limit for a registry’s publishing host does.
- The forwarder’s room is shared by the sessions of one kind, and a refused name’s record names no session. A socket a session marked for the forwarder and passed to your program sends that program’s questions there, under the session’s rules.
- Where the machine lets any account take low ports, another program could take the forwarder’s; the daemon says so loudly.

### On Linux: refused or told too much

These matter under `on`; under `told` they are wrong records.

- IPv4 options are refused whatever they hold (`ping -R`), as is a send with more than eight control messages.
- A script that restarts its server, or reaches its own new one by `0.0.0.0`, can be judged as reaching a stranger’s for up to two of the ten-second passes that check who holds each port. For an agent over TCP the daemon looks again before telling, five times in ten seconds at most. A session reaching `0.0.0.0` is judged by whoever holds that port on any address.
- A process with more than 16,384 open files, more than 262,144 in all outside sessions, which a session can arrange, or a session holding tens of thousands of ports, keeps new listeners counted as a stranger’s while it lasts: the first its own, the others every session’s. A program that binds and closes a port on each pass does so for that port, and is not named. Only a process’s main table of open files is read. A session that starts many sessions makes each pass slower, which is said.
- A port that a UDP send picked reads as nobody’s until the next pass. Multicast and broadcast are recorded as the network’s, though a copy may reach this machine.
- After the daemon restarts, a running Python build is held as Cargo’s.
- If the table of admitted addresses fills, or the daemon takes more than half a second to admit one, a script’s look-up fails.
- A script’s attempt at SCTP loads the kernel’s SCTP module before it is refused.

### On Linux: races and shared work

- A bind that lands within microseconds of a pass, an upgrade or a start can be missed until the next pass.
- In another network namespace, a port a session shares with your listener (`SO_REUSEPORT`), where yours is older than Guard’s table, is taken for the session’s own and stays so: Guard never reads that namespace’s sockets, so connections there that reach your server are not told.
- A session that refuses itself often, with a large table of ports, can slow the daemon for every session; decisions then fail closed. The holders a refusal names can be the wrong ones.
- On 6.8 the kernel can skip a tracing program, so a connection can go unjudged. Each is counted and said.

### On Linux: how much is sent

Only TCP is counted, and told when the connection ends. QUIC and other datagrams, MPTCP, a connection made by TCP fast open, one received already open and one older than the programs are not. All sessions share room for 16,384 open connections, so one session can stop the counting of others’ new ones. That loss is said, and so is a connection whose end the kernel did not report. Another site at the address of a registry’s publishing host gets the registry’s limit. On a kernel that refuses the counting programs, connections are judged and no amount is told, which `guard status` says.

### Not shown

No real agent or package has been tried against public hosts with the layer refusing. The latest cases have run on kernel 7.0 alone, and not on 6.8. On x86-64 only the judging cases run, on GitHub’s machine. The tripwire counts refusals, not places told, so an agent that searches by many told connections is not stopped by it.

## Seeing and changing it

On Linux, `guard network` lists where sessions went. On both systems `guard log --session` gives each record, and `guard coverage` says how the layer is set and what is not working. A refusal or a telling reaches the notifier, and the agent’s hook explains a refusal.

The installer takes `--network off|told|on`, `--network-agents told|refused` and `--network-remote off|told|refused`. On Linux `guard-setup.sh network add LIST=HOST` adds a host, such as a private registry, to a list, and `network remove` takes it away; both need `--programs DIR`, as an upgrade does.

## Where the code is

| Part | Where |
|---|---|
| Who may reach what, the lists, the limits | `crates/policy/src/net.rs`; told less often, `often.rs` |
| macOS: sockets and the feed | `crates/es-client/src/connections.rs`, `crates/sockets/src/flows.rs` |
| macOS: `guardd`’s side of the filter | `crates/es-client/src/net_tell.rs`, `ask_pool.rs`, `es.rs`; `crates/control/src/network.rs`; `crates/xpc` |
| macOS: the filter, a stand-in, a test app | `filter/`, `filter/standin/`, `harness/` |
| Linux: the programs | `crates/linux-client/src/outside/net.rs`, loaded by `load.rs`; amounts, `sent.rs` |
| Linux: the port table and admissions | `crates/linux-client/src/outside/netrun.rs`; records and notices, `run.rs` and `tell.rs` |
| Linux: the forwarder | `crates/linux-client/src/dns/` |
| What the commands say | `crates/guard/src/coverage.rs`, `linux.rs`, `words.rs` |
| Checks, in VMs only | `scripts/vm/connections-check.sh`, `scripts/vm/filter-check.sh`, `scripts/linux/network-check.sh`, `scripts/linux/netdefault-check.sh` |

On Linux the network and default install checks have passed on kernel 7.0. On macOS 26 and 27 the connection check has passed, and so has the filter’s, with a stand-in in place of the filter.
