# guard-filter-harness

`GuardFilterHarness.app` is meant to embed and activate
[guard-filter](../filter/README.md), Guard's content filter for macOS
([docs/design/network.md](../docs/design/network.md)). macOS looks for a system
extension in `Contents/Library/SystemExtensions` of an app, so the filter's
bundle cannot be activated on its own. The harness holds no policy. It submits
the activation request, then, once approved, saves an `NEFilterManager`
configuration naming `guard-filter`; the developer approves each in a dialog of
macOS's. It is not `Guard.app`, and it is not part of the install.

## Status

`harness/build.sh` builds, embeds and signs the app on the host, and the nested
signature verifies deep and strict. **No command of the app has been run.**
That needs a virtual machine with Apple's signature enforcement (AMFI) off.

## Requirements

The Command Line Tools' `swiftc` and `codesign`. No Xcode project and no
dependencies.

## Building and signing

`harness/build.sh [BUILD_DIR]` first runs `filter/build.sh` to get a
current `GuardFilter.systemextension`, then builds `GuardFilterHarness.app`
for this Mac's architecture, into `harness/build` by default:

```sh
harness/build.sh
codesign --verify --deep --strict harness/build/GuardFilterHarness.app
codesign -d --entitlements :- --verbose=4 harness/build/GuardFilterHarness.app
```

Each bundle is signed once, inside out: `filter/build.sh` signs the
extension, then this script embeds it unchanged at
`Contents/Library/SystemExtensions/GuardFilter.systemextension` and signs the
outer app, which seals the nested bundle as a resource. Check the finished
bundle with `--deep --strict`, not the outer layer alone.

The app carries `com.apple.developer.networking.networkextension` with
`content-filter-provider-systemextension`, the same value as the extension's
own: the documentation of `NEFilterManager` asks for the Network Extensions
capability with Content Filter selected, which on macOS is this entitlement.

## Source files

- `Sources/main.swift`: the five commands, each against the filter's
  identifier, `local.guard.filter`:

  | Command | What it does |
  |---|---|
  | `activate` | submits `OSSystemExtensionRequest.activationRequest`, and logs `requestNeedsUserApproval` while the first dialog is pending |
  | `enable` | saves an `NEFilterManager` configuration naming the extension, the second dialog |
  | `status` | prints whether the configuration is enabled and, from `propertiesRequest`, the extension's version and whether it is enabled, awaiting approval or uninstalling |
  | `disable` | saves the configuration as off |
  | `deactivate` | submits `OSSystemExtensionRequest.deactivationRequest`, so that a virtual machine can be left as it was found |

- `refuse-probe.sh`: the check `build.sh` makes of the bundle it embeds. It
  must carry the control crate's `FILTER_IDENTIFIER` and none of a probe's log
  line, so that a probe build (`filter/build.sh --probe`) is never embedded.
- `test.sh`: the host checks below.
- `Info.plist`: the app's identity, and `NSSystemExtensionUsageDescription`,
  shown in the first dialog.
- `GuardFilterHarness.entitlements`: the Network Extension entitlement.

## Testing

`harness/test.sh [BUILD_DIR]` runs nothing of the harness. It:

- typechecks `Sources/main.swift` against the macOS SDK's `NetworkExtension`
  and `SystemExtensions` frameworks;
- reads each command's function: `deactivate` makes a deactivation request and
  never an activation one, `disable` saves the configuration with `isEnabled`
  false and never true, `status` asks for the properties and prints the
  configuration's state, and the usage line names all five;
- builds the filter both ways to show that `refuse-probe.sh` takes the real
  bundle and refuses a probe and a probe's binary under the real identifier.

## What is unverified

- Whether the extension activates, and what either dialog shows.
- What each command does to a system. `activate` names the main queue, which
  may leave its replies undelivered while the main thread waits.
- Whether the app's own entitlement is enough, without a provisioning profile,
  for an ad hoc build with AMFI off. A properly signed build needs a Developer
  ID and a provisioning profile.
