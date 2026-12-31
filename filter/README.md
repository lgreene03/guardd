# guard-filter

`guard-filter` is a content filter system extension for macOS, the part of
Guard's network layer that can refuse a connection
([docs/design/network.md](../docs/design/network.md)). It holds no policy of
its own, keeps no log and makes no network call. It pauses each new flow,
sends the flow's tokens and destination to `guardd`, and resumes it with
`guardd`'s verdict. With no answer within eight seconds, or an answer it
cannot read, the flow is dropped.

## Status

Built and tested on the host, and **never loaded or activated**. It is not
part of the install. Tested on the host: the bundle, its entitlement and its
ad hoc signature, the channel to `guardd`, the judgement by session, the hold
and the telling. `guardd`'s side of the channel passes its check on macOS 26
and 27 with the stand-in filter below.

Activating the real filter needs a virtual machine with Apple's signature
enforcement (AMFI) off, or a Developer ID.

## Requirements

The Command Line Tools' `swiftc` and `codesign`. No Xcode project and no
dependencies.

## Building and signing

`filter/build.sh [--probe] [BUILD_DIR]` builds `GuardFilter.systemextension` for this
Mac's architecture and signs it ad hoc, into `filter/build` by default:

```sh
filter/build.sh
codesign -d --entitlements :- --verbose=4 filter/build/GuardFilter.systemextension
```

The ad hoc signature carries `com.apple.developer.networking.networkextension`
with `content-filter-provider-systemextension`, and no team identifier. macOS
takes a content filter only as a system extension from the App Store or signed
with Developer ID, so an ad hoc signature serves only a virtual machine with
AMFI off.

With `--probe` it builds a probe instead, into `filter/build/probe` by
default: the same bundle with the identifier `local.guard.filter.probe`, which
also logs the facts of each new flow (each token's process identifier and
version, whether the flow carries a name, its address and port). A probe is
for a virtual machine alone and never packaged: `harness/build.sh` refuses it.

[harness/](../harness/README.md), a small app, embeds and activates the
bundle, since macOS looks for a system extension inside an app. `Guard.app`
does not hold it.

## Source files

- `Sources/FilterDataProvider.swift`: `FilterDataProvider`, the
  `NEFilterDataProvider` subclass.
- `Sources/Channel.swift`: `NetworkChannel`, the XPC channel to `guardd`, the
  scheduler, `tokenWords`, and `askLine`, the one function that builds a flow's
  ask line from plain values, apart from NetworkExtension so that the
  provider, the host tests and the stand-in build the same line.
- `Sources/Hold.swift`: how a flow is held for `guardd`'s answer and how a
  reply is read, apart from NetworkExtension so it can be tested on the host.
- `Sources/main.swift`: the provider's entry point,
  `NEProvider.startSystemExtensionMode()`.
- `Info.plist`: the bundle's identity and `NEProviderClasses`, naming
  `GuardFilter.FilterDataProvider` for `com.apple.networkextension.filter-data`.
- `GuardFilter.entitlements`: the Network Extension entitlement.
- `standin/`: the stand-in filter's command line (`Arguments.swift`) and entry
  point (`main.swift`).

## The stand-in filter

`filter/build.sh` also builds `guard-filter-standin` into the build folder,
beside the bundle and never inside it, signed ad hoc with the identifier
`local.guard.filter`. It is a plain program for a virtual machine that cannot
approve the real filter. It sends one ask to `guardd` and holds for the answer
with the filter's own code, then prints `allow` or `drop` (exit status 0 or 1;
2 for a bad command line).

| Option | What it does |
|---|---|
| `--token`, `--process-token` | the tokens to send; its own audit token for both unless given |
| `--address`, `--hostname`, `--port` | the flow's remote endpoint; with no `--address` the ask is by tokens alone |
| `--print-token` | prints its own token's eight words and sends nothing, so that a later run can send the token of a process that has gone |

**What it shows:** what `guardd` does with an ask from a stand-in agent's
session, from a script's and from outside every session: which session the
tokens place it in, the verdict, the record, the notice and the tripwire's
charge.

**What it does not show:** anything macOS does for a real filter, such as
which token a flow carries, whether a name is present, whether a flow is held,
activation and the two approvals.

`guardd` knows its caller by this identifier alone unless a hash is pinned,
which `docs/design/network.md` lists among the limits. Never run the stand-in
on a Mac you use: it would ask whatever `guardd` is there.

## Testing

`filter/test.sh [BUILD_DIR]` builds and runs `Tests/main.swift` against
`Sources/Hold.swift`, `Sources/Channel.swift` and the stand-in's
`Arguments.swift` on virtual time. It never runs the filter or the stand-in.
It covers:

- the hold and the reading of a reply;
- the ask line of each shape of flow, byte for byte against
  `Tests/ask-lines.txt`, which the tests of `crates/control/src/network.rs`
  also read, so that the builder and the parser cannot drift;
- the stand-in's command line;
- the sources: the provider and the stand-in both call `askLine` and build no
  JSON of their own, only a probe logs a flow's facts, and `build.sh` signs the
  stand-in with the control crate's `FILTER_IDENTIFIER` and builds it outside
  the bundle.

NetworkExtension's own pause and resume are not covered.

## What is unverified

- Whether the extension activates and is approved, and whether a flow reaches
  it, is paused and let through.
- The shape of `Info.plist` (`NetworkExtension`, `NEProviderClasses`,
  `com.apple.networkextension.filter-data`) and the entry point are taken from
  the macOS SDK's header, `NEProvider.h` in `NetworkExtension.framework`.
- The bundle's `CFBundlePackageType`, `SYSX`, is by analogy with other kinds of
  system extension, not from Apple's documentation.
