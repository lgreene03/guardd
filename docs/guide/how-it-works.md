# How Guard works

Your computer decides who may open a file by asking which account is asking. A coding agent runs under your account, so to the computer it is you. Guard asks a second question: where did this program come from?

## Sessions

Guard is a service that runs in the background as the system’s administrator. The operating system tells it when a program starts, and which program started it. When a coding agent starts, Guard opens a **session** and puts the agent in it. Everything the agent starts goes in the same session: the shell, the script the shell runs, the `curl` the script calls. A program does not leave its session by being renamed, or because the agent that started it has ended. There is one gap, on macOS: if Guard’s service restarts, a program whose agent had already ended is no longer recognised.

```mermaid
flowchart TD
    T["Your terminal: no session"] --> V["cat, your editor, git: not judged"]
    T --> A["A coding agent starts: a session opens"]
    A --> S["shell"]
    S --> C["cat ~/.aws/credentials: refused"]
    S --> N["npm install"]
    N --> I["A package’s install script: a stricter session"]
    I --> P["Reads .env: refused"]
```

What opens a session:

- **A coding agent Guard recognises.** On macOS: Claude Code, Codex, Gemini CLI, Cursor’s command-line agent, GitHub Copilot CLI, OpenCode and Aider. On Linux, unless it is told of more: Claude Code, Codex and Gemini CLI, however each was installed.
- **An install or build script** that npm, Cargo or a Python installer runs, and, when `gem` or Bundler installs a Ruby gem with native code, that gem’s own build. These get a stricter session than an agent does, even when you ran the install yourself, because nobody chose what the script does.
- **Code from outside.** This is what a program that other machines can connect to starts, for example a shell opened through a development server that listens on your whole network. On macOS it is also what runs in a login over SSH. On a new install most of what these do is only told, not refused. Linux leaves SSH logins alone unless you ask otherwise.

An agent Guard does not recognise opens no session, and is not held at all. `guard coverage` lists the ones it knows.

## Refused, or only told

For each thing a session tries, Guard does one of three things.

**Refused** means it did not happen. The program gets the same error as for a file it has no permission to open. Reading your credentials is refused, and so is writing to a place whose contents run later, such as your shell’s start-up files. So are `sudo`, and stopping or changing Guard.

**Told** means it happened, and Guard let you know. This is for things an agent often has good reason to do, but which you might want to see: changing your editor’s settings in the project, adding a git hook, connecting to a server for the first time in its session.

**Neither** is by far the most common. Reading and editing your code, building, testing and committing are not remarked on.

A credential’s own tool can be an exception. On a Mac, Amazon’s own `aws` command may read your AWS credentials inside a session, so the agent can use the tool, while `cat` may not read the same file. This stops the file being copied. It does not stop the agent asking the tool to do something with it.

## When Guard itself is not running

If the service stops, nothing keeps your files from an agent until it starts again. The system starts it again by itself, and if it stays away for 15 seconds a notification says so. `guard status` always says how things are.

The limits of all this are in [What Guard does not protect against](limits.md).
