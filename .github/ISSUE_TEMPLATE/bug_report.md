---
name: Bug report
about: Guard blocked something it should not have, or failed in another way
labels: bug
---

<!--
Please do not describe a suspected security vulnerability here: SECURITY.md
says how to report one in private. If a session got past Guard, report it
that way too. Never paste a
credential, a token or a protected file's contents. Paths are fine.
-->

## What happened

What was blocked that should not have been, or what else went wrong. Name the program and the file by path.

## What you expected


## How to reproduce

The steps, from a fresh install where possible. Hostile steps belong only in a contained VM (`scripts/vm/README.md`).

## System and version

The output of `sw_vers` on macOS or `cat /etc/os-release` on Linux, and whether this was a virtual machine.

## Guard’s diagnostic bundle

Run `sudo guard diagnose` and attach the folder it prints, zipped. Without `sudo` it leaves out the decision log’s counts and `guardd`’s errors, which only root can read. It holds versions, status, coverage, the configuration, the service’s state and recent log lines, never a credential or a file’s content. Read it before attaching it.
