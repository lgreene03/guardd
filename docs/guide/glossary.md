# Glossary

The words Guard uses in its messages, and a few it borrows.

**Agent**, or **coding agent.** A program that writes code and runs commands for you, such as Claude Code or Codex.

**Analyser.** A second program of Guard’s that reads the log for suspicious patterns. It can tell you of something and, on its usual settings, refuses nothing.

**Canary.** A decoy credential that no honest program has a reason to open. Guard tells you if one is touched. Off unless you ask for it.

**Code from outside.** What other machines may have caused to run here, such as a shell opened through a development server that your whole network can reach.

**Credential.** Anything that proves who you are to a service: an SSH key, a cloud key, a login token, a saved password.

**Endpoint Security.** The part of macOS that lets a security tool see what programs do and refuse some of it. A tool needs Apple’s permission, an entitlement, to use it.

**Exception.** Your permission, given with `guard allow`, for one file to be read for a limited time. It is held to one program, or to the one session that asked.

**Guard phrase.** Four words chosen at random for your account. Every password prompt that Guard itself raises begins with them, and agents cannot see them. A command you start with `sudo` yourself shows `sudo`’s own prompt, without them.

**`guardd`**, and **`guardd-linux`.** The service that does the work, in the background.

**Hook.** A command another program runs at a certain moment. A git hook runs when you commit, for example. Guard’s own hook tells Claude Code and Codex why something was refused, where the agent runs it.

**Install script.** A command that a package runs on your machine when you install it. A **build script** is the same for a package that is compiled.

**Outcome.** What became of an act: refused, told, allowed by an exception, or allowed while paused.

**Pause.** A short time in which agents may read most of your credentials.

**Rule.** One line of what Guard protects. Each has a number, such as R-001, which appears in `guard log` and in what an agent is told, so that a report can say exactly which one it was.

**Self-test.** A check you can run at any time, which shows Guard refusing to open harmless files.

**Session.** An agent, or an install script, and everything it starts. Guard judges sessions, and nothing outside them.

**SSH agent.** A small program that holds your SSH keys and signs with them, so that others can use a key without reading it. It is not a coding agent.

**System Integrity Protection.** The part of macOS that stops even an administrator changing the system. Leave it on.

**Told.** Let through, with a note to you.

**Tripwire.** A count of how many different things a session has been refused. Five within ten minutes suggests a search for a gap, and you are told.
