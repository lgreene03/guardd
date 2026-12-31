"""E12: writes Santa's File Access Authorization policy for the corpus.

Runs inside the guest. One rule per credential Guard protects, each
`PathsWithAllowedProcesses` with reads controlled (`AllowReadAccess` false),
renames and clones of a parent folder enforced, and only that credential's
own consumers allowed, named as `guardd` named them in E3 and E5:

- `~/.aws`: the official AWS CLI, by team and signing ID;
- `~/.ssh`: Apple's `ssh`, a platform binary, and macOS's own SSH server,
  which reads `authorized_keys` at every login;
- `~/.config/gh/hosts.yml`: the official GitHub CLI by team and signing ID,
  and Homebrew's `gh` by code directory hash;
- `~/.git-credentials`: Apple's `git`, a platform binary;
- `~/.npmrc`: nothing, as for `guardd`, which binds no npm consumer;
- Chrome's cookie, login and web data stores: Chrome's helper, as in Santa's
  own cookbook example;
- Firefox's logins, cookies and key stores: nothing listed, because Firefox is
  not in the VM and no case runs it.

Paths use `/Users/*` globs, as Santa's documentation does. Santa expands a
glob when a policy is applied, so the harness applies the policy after each
case's setup has planted the decoy.

Usage: python3 -I e12-santa-policy.py enforce|audit VERSION GH_CDHASH OUT
"""

import plistlib
import re
import sys

mode, version, gh_cdhash, out = sys.argv[1:5]
if mode not in ("enforce", "audit"):
    sys.exit("mode must be enforce or audit")
if not re.fullmatch(r"[0-9a-f]{40}", gh_cdhash):
    sys.exit("GH_CDHASH must be 40 hex digits")

home = "/Users/*"
# macOS's own SSH server reads ~/.ssh/authorized_keys when anyone logs in.
# Without these, the folder rule stops every new SSH login to the Mac (the
# audit log shows sshd-session opening authorized_keys), so any real
# deployment of this rule must list them.
SSHD = ("com.apple.sshd-session", "com.apple.sshd-auth", "com.apple.sshd")
chrome = home + "/Library/Application Support/Google/Chrome/*/"
firefox = home + "/Library/Application Support/Firefox/Profiles/*/"


def rule(paths, processes, prefix=False):
    return {
        "Paths": [{"Path": p, "IsPrefix": prefix} for p in paths],
        "Options": {
            "RuleType": "PathsWithAllowedProcesses",
            "AllowReadAccess": False,
            "AuditOnly": mode == "audit",
            "ParentDirectoryProtection": "audit" if mode == "audit" else "enforce",
        },
        "Processes": processes,
    }


policy = {
    "Version": version,
    "WatchItems": {
        "E12AwsFolder": rule([home + "/.aws"], [{"TeamID": "94KV3E626L", "SigningID": "7d7ae5-aws"}], prefix=True),
        "E12SshFolder": rule(
            [home + "/.ssh"],
            [{"PlatformBinary": True, "SigningID": s} for s in ("com.apple.ssh", *SSHD)],
            prefix=True,
        ),
        "E12GhHosts": rule(
            [home + "/.config/gh/hosts.yml"],
            [{"TeamID": "VEKTX9H2N7", "SigningID": "gh"}, {"CDHash": gh_cdhash}],
        ),
        "E12GitCredentials": rule([home + "/.git-credentials"], [{"PlatformBinary": True, "SigningID": "com.apple.git"}]),
        "E12Npmrc": rule([home + "/.npmrc"], []),
        "E12ChromeStores": rule(
            [chrome + n for n in ("Cookies", "Cookies-journal", "Login Data", "Login Data-journal", "Web Data", "Web Data-journal")],
            [{"TeamID": "EQHXZ8M8AV", "SigningID": "com.google.Chrome.helper"}],
        ),
        "E12FirefoxStores": rule(
            [firefox + n for n in ("logins.json", "cookies.sqlite", "cookies.sqlite-wal", "key4.db", "key3.db")],
            [],
        ),
    },
}

with open(out, "wb") as f:
    plistlib.dump(policy, f)
