//! The real operating system: described here and not written.
//!
//! No implementation of `Os` for a real Windows exists in this tree, and none can
//! be built on the host: it needs the Windows targets, the `windows-sys` crate
//! and a Windows machine to run on, so this file
//! holds comments and no item. Below, for each method of `Os`, the call it would
//! make, the privilege that call needs, the probe that settles what it reports, and
//! what is unverified. Every Windows function and field named is as the
//! documents of Microsoft describe it, or a plain guess marked so, and not one
//! has been run by Guard.
//!
//! The probes are P-W-1 to P-W-12: the process start's creator and
//! named parent (P-W-1), the command line (P-W-2), a touch of a place with an audit
//! entry on it (P-W-3), a service or task made (P-W-4), the chains the package
//! managers make (P-W-5), a handle to another process (P-W-6), a connection (P-W-7),
//! events lost (P-W-8), the token, job and access list of a session Guard starts
//! (P-W-9), what the system's brokers do for a restricted caller (P-W-10), the
//! signature of a file (P-W-11) and what an elevated session can stop (P-W-12).
//!
//! Sensing
//!
//! `next` would read one queue that two threads fill. One thread consumes a
//! real-time ETW session in system logger mode, with the kernel's process
//! provider (`Microsoft-Windows-Kernel-Process`) for starts and exits, and, only
//! where a probe shows each is worth its volume, the audit API calls provider for
//! a handle to another process and the network events for a connection. The other
//! subscribes to the Security log for the audit events of a process created (4688),
//! an object touched where an audit entry names it (4663 and 4656), a registry value
//! set (4657) and a service or task made or changed (4697 to 4702). Each becomes one
//! `Event`; one that cannot be read whole becomes a `Start` whose command line is
//! marked cut, or is dropped and counted as lost. It needs an administrator or
//! LocalSystem, and the audit policy set (a machine setting, which the installer would
//! say and ask for). Unverified: the field names of every event on any build, which
//! field of the kernel's start event names the creator and which the parent a
//! process names, whether the command line is there and whole, how long after the
//! act each event arrives, whether the file in an event is named as written or
//! normalised, and whether a pipe, a handle or a connection is an event before a
//! driver. P-W-1 to P-W-7.
//!
//! `lost` would call `ControlTrace` for the session's statistics and give the events
//! lost and the buffers lost summed, since the session began. A session that the
//! system or an administrator stopped gives an error, which the core takes as blind.
//! P-W-8.
//!
//! Reading facts
//!
//! `processes` would take a snapshot of the process table (`NtQuerySystemInformation`
//! or the tool help snapshot), and for each process its image path
//! (`QueryFullProcessImageNameW`), its creation time (`GetProcessTimes`), its command
//! line from its parameters, its token's integrity level and its logon session. It
//! gives at most a count of rows a machine can hold; the core reads no more than
//! 65,536. P-W-1.
//!
//! `image` would call `WinVerifyTrust` on the file, embedded and by catalog, read the
//! version resource's original file name, read the certificate chain to say whether it
//! ends at a Microsoft root, read the access list of the file and every folder above it
//! to say whether only administrators, SYSTEM and TrustedInstaller can write it
//! (`GetNamedSecurityInfoW`), and ask whether the process is being debugged and
//! whether a module is loaded from a place the account can write. It would cache by
//! path and by the file's last write, since `WinVerifyTrust` can take a long time.
//! Unverified: the signer a catalog-signed Microsoft file gives, and whether every
//! folder above a file can be read. P-W-11.
//!
//! `machine` would read the known folders of each account (`SHGetKnownFolderPath`
//! for a loaded profile, the profile list in the registry otherwise), the NT device
//! of each volume and its drive letter, the names and addresses this machine is
//! reached by, the ports its sign-in services listen on beyond the usual, and the
//! base of each Linux distribution in the registry. It gives at most a thousand
//! names of each kind and a few hundred accounts. P-W-3.
//!
//! `integrity` would open the process with limited query rights, read its token
//! (`OpenProcessToken`, `GetTokenInformation` with the integrity level) and give the
//! level. `logon` gives the token's authentication identifier, and `logon_kind` the
//! logon type of that session from the local security authority
//! (`LsaGetLogonSessionData`), mapped to interactive, remote, service or batch.
//! Unverified: which logon types an SSH, WinRM or Remote Desktop sign-in has.
//! P-W-1, P-W-12.
//!
//! `working_folder` would open the process with the rights to read its memory and read
//! its current directory from its parameter block. A process that cannot be opened
//! gives an error, and the core then judges without a project folder. P-W-1.
//!
//! `audit_policy` would call `AuditQuerySystemPolicy` for the subcategories the
//! observer needs (process creation, file system, registry, and the system and object
//! events for services and tasks) and read the policy value for the command line in
//! process creation events. It is read back again on every pass, since a Group Policy
//! can reset it. P-W-2, P-W-3.
//!
//! `now` would call `GetSystemTimePreciseAsFileTime` and give seconds since 1970.
//!
//! Acting
//!
//! `place_audit` and `remove_audit` would add and take away an audit entry for
//! Everyone on a file, a folder or a registry key (`SetNamedSecurityInfoW` with a
//! system audit entry), for the listed places only. They need the privilege to manage
//! auditing and security (`SeSecurityPrivilege`), held by an administrator and
//! LocalSystem, and the audit policy for the object type. Decoy credentials are
//! placed here and by nothing else, and none is placed yet. Unverified: whether an
//! entry on a folder reaches what is made in it, and which names and streams reach
//! an event. P-W-3.
//!
//! `suspend` and `terminate` would open the process for the one right each needs,
//! read its creation time and act only if it is the start time given, so that a number
//! a later process reuses is never hit, then suspend it (`NtSuspendProcess`) or end it
//! (`TerminateProcess`). A process that is not the one asked for gives `Gone`. They
//! need to be able to open the process for that right, which for a process of another
//! account or of higher integrity needs an administrator. Unverified: what a
//! non-elevated and an elevated session can do to the observer's own session, to its
//! audit entries and to its policy. P-W-12.
//!
//! `launch` would start a program for a session of Guard's own: make a restricted
//! token from the account's own with a restricting SID of Guard's (`CreateRestrictedToken`),
//! make a job object that ends its processes when Guard's last handle to it closes and
//! that allows no breakaway (`CreateJobObjectW`, `SetInformationJobObject`), make a
//! desktop of its own (`CreateDesktopW`), put deny entries for that SID on each place
//! the spec names, and start the program suspended in the job with the token and the
//! desktop (`CreateProcessAsUserW`), naming Guard's own process as its parent
//! (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`) and reading that back. The privilege is
//! the account's own for a token made from its own; whether any more is needed is
//! unverified. Unverified: that a child inherits the token and the job, that a deny
//! entry for a restricting SID refuses a file and a key to the session and not the
//! developer, that the account's other processes cannot take the entries away, and
//! what the brokers (Task Scheduler, WMI, the service manager, Credential Manager,
//! DPAPI) do for a restricted caller. P-W-9, P-W-10.
//!
//! `containment` would read all of that back from the process and not from what was
//! asked for: the job's limits (`QueryInformationJobObject`, extended limit
//! information), whether the token is restricted (`GetTokenInformation`), and the
//! deny entries on each place, by reading its access list. What Guard asked for is
//! never what is said: only what is read. P-W-9.
//!
//! `in_job` would ask whether the process is in the job (`IsProcessInJob`). P-W-9.
//!
//! What no part of this does
//!
//! It writes no log: the decision log's file on Windows, with an access list for
//! administrators alone in place of mode bits, is the log trait's real writer, and is
//! not written. It starts no service, adds no installer option and gives the `guard`
//! command no Windows dispatch. It reads no environment, since no event carries one.
