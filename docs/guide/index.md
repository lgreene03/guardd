# Guard: start here

Guard is a security tool for developers who let other people’s code run with their own access. A coding agent, or the install script of a package, runs as you. It can open every file you can open, your cloud and SSH credentials among them, and nothing in the system asks whether it should. Guard puts a boundary round such programs. It watches which program started which, so it knows that a command came from an agent or an install script and not from you, and it refuses that command the things such a program has no reason to touch.

What you type in your own terminal is not judged, with one exception: the install and build scripts that packages bring are judged there too. Guard is not an antivirus: a harmful program you start yourself is outside what it does.

## Whom it is for

It is for a developer who uses a coding agent, or installs packages from npm, PyPI or crates.io, on a machine that also holds real credentials.

## The state it is in

Guard is in development. There is no release and nothing to download, so today you can only build it yourself from this repository.

- **macOS.** Guard needs a permission from Apple, the Endpoint Security entitlement, that it does not have. Without it, Guard starts only where System Integrity Protection, a protection of macOS itself, is switched off. That means a throwaway virtual machine. Never switch it off on a Mac you use. It has been tested on macOS 26 and 27 and no other version.
- **Linux.** There is a preview for Ubuntu 24.04. It has been run in virtual machines, and not on anyone’s everyday machine.
- **Windows and Kubernetes.** Nothing that works.

How often Guard gets in the way of ordinary work has not been measured on real machines. What has been tested, and where, is in [Where each system stands](../where-each-os-stands.md).

## Where to go next

If you want to understand it before trying it, read [How Guard works](how-it-works.md), then [What Guard does not protect against](limits.md). Both take a few minutes.

To try it, use [Installing on Linux](install-linux.md) or [Installing on macOS](install-macos.md), and keep [Removing Guard](remove.md) at hand. Do it in a virtual machine or on a machine you can spare.

Once it is running, [Everyday use](everyday-use.md) says what you will notice, and [When Guard stops something](when-guard-stops-something.md) says how to read an alert, allow one thing, pause Guard, or get out of trouble. If you read that a package was harmful, [Was I hit?](was-i-hit.md) says how to ask what Guard recorded of it. If a Linux machine is slow, or you cannot log in, see [When Guard is in the way on Linux](recovery-linux.md). [What Guard sees](what-guard-sees.md) is about your privacy.

[Commands](commands.md) lists what you can type, and the [glossary](glossary.md) explains the words Guard uses in its messages.
