# The credential broker

**Built, on macOS only and off by default:** its core: the policy, the wire formats, `guardd`’s answer about who is asking, the sealed store, and the daemon `guard-broker` with its helper `guard-cred` and a stand-in provider. `guard-setup install --broker` puts them in.

**Run:** in macOS 26 and 27 VMs, with decoys: `guardd`’s answer, the store and the daemon. Keeping the developer’s connection places apart from sessions’, reading `broker.json` again, the limit on the log, the time limit on an answer and wiping secrets are shown by host tests alone.

**Not useful yet:** no real provider is reached. The stand-in makes up a token, contacts nobody and is never given the stored secret. No grant can be written, so every session is refused.

**Only designed:** grants and their approval, what is told, the real providers (AWS, GitHub, SSH certificates, `gh`), and everything on Linux. Linux’s `guard broker` answers that it has no design for Linux yet.

## What it is for

Guard refuses a session a credential’s file, but a tool may read its own: `git` can read git’s. So a session can use a credential through its own tool, as long as that credential lives. A broker would hold the long-lived secret where no session can read it, and hand a tool a short-lived credential of narrow scope. A stolen one would then end within the hour.

It is not meant to stop an agent misusing a grant the developer gave it, to hold a person’s passwords, or to contain root outside every session.

## The parts

| Part | What it does |
|---|---|
| `guard-cred` | The helper a tool runs: git’s credential helper, or the AWS CLI’s `credential_process`. It holds nothing |
| `guard-broker` | A daemon of root’s, `local.guard.broker`. It listens at `/var/run/guard/cred.sock`, asks who is calling, decides, and answers |
| `guardd` | Answers `guard-broker` alone, at `/var/run/guard/broker.sock`, two things: which session and which code a caller is, and that a session’s refusal was recorded |
| The store | `/Library/Application Support/Guard/broker-store.json`, sealed with a key in `/var/db/guard/broker-key` |
| `guard broker add LABEL --scope JSON`, `remove LABEL`, `uninstall` | Move a credential in or out, from the developer’s own terminal, with their password. The secret is read from standard input |

`guard-cred` answers git for `https://github.com` alone, with `quit=true` when refused, so that git does not go on to ask its next helper. For AWS it ends with a failure and prints nothing.

## Who gets an answer

Each request is judged by `decide_request` in `crates/broker/src/lib.rs`, which asks `decide` in `crates/policy/src/broker.rs`:

1. The caller must be Guard’s own `guard-cred`, with a valid signature, not debugged and not able to be. If its hash is not known, or `guardd` cannot be asked, nobody gets an answer, the developer included.
2. The caller’s real, effective and audit users must be one, and the owner recorded when the credential was moved in, by user ID and by the account’s GeneratedUID. An entry with no owner or no scope is served to nobody.
3. In a session, a grant is needed. There is none, so the answer is a refusal under R-031, and `guardd` records it. A grants file that cannot be understood is not taken for an empty one: the answer is then that the broker is unavailable.
4. Outside every session, the developer gets a credential of the scope recorded when it was moved in: an hour for GitHub, a quarter of an hour for AWS.
5. SSH is answered as unavailable.

The caller is read three times, so that a process that changes in between is not answered.

## How it fails

- **For a session, closed.** No answer is a refusal.
- **For the developer, closed as well.** The helper never falls back to a file. While the broker is down, their own `git push` or `aws` that uses it stops. They can always take the credential back out with `guard broker remove`, which writes it to a new folder in their home.
- **Bounded.** 32 connections are open at once, 8 for one account, 4 for one session and 16 for all sessions. Six questions are put to `guardd` at a time. A request has 2 seconds to arrive, and `guard-cred` gives up after 5.
- **Uninstall** hands each credential back to its owner first. A store whose key is missing or does not open it is kept in a folder of root’s under `/var/db`, and the uninstall says where.

`guard-broker` writes no core file, and wipes each secret it holds in memory of its own.

## Limits

**The store**

1. Root outside every session is not contained. It can stop `guardd`, change the hashes that name Guard’s programs, delete the key, or mount a snapshot and read the store with its key.
2. A snapshot or a Time Machine backup holds the store and its key together, and the key is never changed. `guardd` refuses a session’s mount of a snapshot, but no VM run of that against the store is recorded. That Time Machine leaves out the places Guard marks is unverified.
3. No session can read the store, root’s included: only `guard-broker` and `guard` may, by their code identity, as root and outside every session. A removal is not judged, so that uninstall can remove both files. Root inside a session can still have `guard` make a hand-back folder of its own choosing.
4. The JSON reader’s and the kernel’s own copies of a secret are not wiped.
5. The folder a credential is handed back in is refused to sessions only while Guard is installed, and only for files directly in it. An owner whose home cannot be found stops `remove` and the uninstall until it can.
6. The store keeps one credential for each provider. One kept from before the GeneratedUID was recorded is matched by user ID alone, which macOS may give to a new account.

**Who is asking**

7. A request that is laundered out of its session, or made by a session that was already running when `guardd` started and that it did not recognise, is answered as the developer’s, at the full scope recorded.
8. A set-user-ID program of the developer’s own that runs `guard-cred`, run from their own login, is answered as they are.
9. A process started outside every login has no audit user ID and gets no answer. Whether a helper launchd starts for an app has the developer’s was not verified.
10. The broker is told which session asks, not which tool: `guardd` does not keep the code identity of a helper’s parent.
11. A repository’s own `.git/config` may name another credential helper, which the developer’s git later runs outside every session. Guard does not watch that file, and whether it should is not decided yet. A session’s change to `~/.aws/config` is refused in code, not yet shown in a VM.

**Being in the way**

12. Sessions and other accounts compete for the same places, which can deny an answer but never give one.
13. A slow `guardd` can take longer than the 5 seconds `guard-cred` waits. The tool then fails.
14. A `guard-broker` that root starts by hand takes the socket from the one launchd runs. A `broker.json` that becomes malformed leaves the last good one in use, so the helper it named is still served; removing the file stops it.
15. The installer changes no tool’s configuration. Until the developer names `guard-cred` in it, nothing asks the broker.

**What is told**

16. A session’s refusal is recorded under R-031 and told in the notifier, History and the agent’s hook. A credential issued, and a request of the developer’s refused, is only a line in `guard-broker`’s own log. `guard status` has no row for the broker.
17. That log grows by a bounded amount in ten minutes, but nothing bounds its size.

**The rest of the design**

18. An approval can be imitated on screen, and asked for so often that it becomes a reflex.
19. An AWS credential or SSH certificate already issued cannot be called back; it ends when it expires.
20. `gh` cannot renew a token while it runs. It takes only one given at its start.
21. Homebrew’s git was not tried with the helper.
22. With real providers, Guard would speak to an outside service holding a secret, which `docs/privacy.md` says it does not do now. That page changes first.
23. Two questions about the official AWS CLI are open, since it has not been tried.

## What comes next

Grants: a refused session becomes a block whose Allow writes a grant that ends. Then the records and `guard status`’s row, then the first real provider. Whether a session’s request should wait for an approval or be refused at once is not decided yet.
