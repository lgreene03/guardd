# Roadmap

Guard is a prototype. [Where each system stands](where-each-os-stands.md) says what it does today. This page says what comes next, what comes later and what is not planned. It gives no dates.

## Next

- **A measure of false alarms.** How often Guard stops real work, or tells of something harmless, has not been measured. That comes before any rule is made stricter.
- **macOS on an ordinary Mac.** Guard needs Apple’s Endpoint Security entitlement, a Developer ID signature and notarisation. It has none of them, and the entitlement has not been requested. Whether `guardd` ships as a daemon in an app’s bundle or as a system extension is not decided yet.
- **Linux beyond a preview.** The eight checks that have not run on x86_64, use on real machines, and a handover from one daemon to the next at an upgrade. No distribution but Ubuntu 24.04 is planned for now.
- **CI pipelines.** A first run of the [GitHub Action](design/ci.md) on GitHub’s own runners, and a release that carries Guard’s programs.
- **An outside audit.** Nobody outside the project has audited Guard.

## Later

- **Refusing connections on macOS.** The [content filter](design/network.md) is built and host-tested. It has never been activated, and the installer does not install it.
- **The credential broker.** It would hand a session a short-lived, narrow credential in place of a long-lived one. [Its first steps](design/broker.md) work with a stand-in provider. Grants, real providers and Linux are left.
- **Refusing, not telling, for code from outside.** What a remote login or an exposed listener starts is only told on a new install. That changes once false refusals are measured.
- **The analyser stopping a session.** It only tells today. It can ask for a pause of one session, which is off by default.
- **Updates.** `guard update verify` checks a signed release, with test keys alone so far. There are no real keys, and nowhere to fetch a release from.
- **Kubernetes nodes.** [A design](design/kubernetes.md), with nothing built.
- **Windows.** [Decision tables and an observer’s core](design/windows.md), never run on Windows. Refusing for every session needs a kernel driver that Microsoft signs.

## Not planned

Guard draws a boundary by where a program came from. A feature that does not serve that boundary is not added.

| Not planned | Why |
|---|---|
| Recognising malware by signature, reputation or a model | It judges what code looks like, not where it came from, and needs data from many machines |
| Watching the whole machine for suspicious behaviour | Guard judges sessions |
| Telemetry, or threat feeds | Guard collects nothing and makes no such calls |
| Letting a model refuse or allow | A decision has to be quick, repeatable and out of reach of the text an attacker writes |
| Reading what files or network traffic contain | A boundary by origin does not need it |
| Preventing exploits inside a process | That is the operating system’s work |
| Device control, firewall management and web filtering | They have nothing to do with origin |
| Scanning for vulnerable versions, or holding back new packages | It needs look-ups off the machine |
| A remote shell, or isolating a machine from afar | It would itself be a way in |
| Judging programs the person starts | They are outside the boundary by choice |

A kernel exploit, physical access, root that began outside every session, and an exploit that acts only inside the process it took are beyond any boundary Guard can draw.
