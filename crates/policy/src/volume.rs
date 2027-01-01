//! Other volumes, rule R-036. A session that writes to a volume that can be
//! carried away or is somebody else's, a removable disk or a shared folder,
//! outside its own project, or reads from one, is told once per session and
//! volume. Nothing is refused unless the setting is `refused`, and then only
//! a write there by code from outside is, which the session's profile says
//! (`volume_refused`: an install or build script, a CI step, a content
//! handler's child, a listener's child, and a script nested in one): every
//! other class's stays told. A volume is judged by what the mount table and
//! the mount event say of it ([`kind`]); a disk image, the folders an
//! automounter or the system lays over a path, and the volumes that hold the
//! system are never judged. A session's project, the volume that holds it,
//! and a volume the developer has named as their own, are not judged either.
//! Outside any session nothing here applies, and no exception or pause
//! uncovers a refusal.

use model::{AgentTag, Verdict};

use crate::footholds::Setting;
use crate::{Credential, Decision, Protected, Tier};

pub const RULE: &str = "R-036";

/// What the setting is unless the configuration names another: told.
pub const DEFAULT: Setting = Setting::Told;

/// Another volume, as a protected thing.
pub const VOLUME: Protected = Protected {
    rule: RULE,
    what: "removable or shared volume",
    credential: Credential::Volume,
    tier: Tier::Zero,
};

/// A folder a service copies off the machine ([`synced`]), as a protected
/// thing.
pub const SYNCED: Protected = Protected { what: "synced folder", ..VOLUME };

/// `MNT_REMOVABLE` and `MNT_LOCAL`, from macOS's `sys/mount.h`. The first is
/// set on an external disk, not only on removable media: the development
/// host's external SSD has it, and its internal volumes do not.
const MNT_REMOVABLE: u32 = 0x0000_0200;
const MNT_LOCAL: u32 = 0x0000_1000;

/// What kind of volume a mount is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A volume of the Mac itself, or one no rule here judges.
    Internal,
    /// A disk that can be carried away: external, removable.
    Removable,
    /// Somebody else's folder: a network share, or any file system not
    /// stored locally.
    Shared,
    /// A folder on the Mac's own disk that a service copies elsewhere
    /// ([`synced`]).
    Synced,
    /// A mounted disk image, which packaging builds attach.
    Image,
    /// What holds no one's files: devices, the folders an automounter lays
    /// over a path, and a translocated application's.
    Pseudo,
}

impl Kind {
    /// Whether a session's access to a volume of this kind is judged.
    pub fn judged(self) -> bool {
        matches!(self, Kind::Removable | Kind::Shared | Kind::Synced)
    }
}

/// What a mount event says of a mount, from `es_mount_disposition_t`, where
/// the message gives one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    External,
    Internal,
    Network,
    /// A disk image.
    Virtual,
    /// An application's translocation.
    Nullfs,
    Unknown,
}

/// File systems that hold no one's files, as `crates/es-client/src/copies.rs`
/// keeps devices and automounter folders out, and translocation's.
const PSEUDO: [&str; 4] = ["devfs", "autofs", "fdesc", "nullfs"];

/// File systems that are a share: a server's folder. Unverified for a running
/// kernel on macOS 26 and 27; a mount that is not stored locally is one too.
const SHARES: [&str; 4] = ["smbfs", "nfs", "afpfs", "webdav"];

/// The kind of a volume from its mount flags (`f_flags`) and file system
/// type (`f_fstypename`), and the disposition its mount event gave, which
/// decides where it is known. A mount seen at start has none, so the flags
/// and the type decide.
pub fn kind(flags: u32, fstype: &str, disposition: Option<Disposition>) -> Kind {
    let fstype = fstype.to_ascii_lowercase();
    if PSEUDO.contains(&fstype.as_str()) {
        return Kind::Pseudo;
    }
    match disposition {
        Some(Disposition::Virtual) => Kind::Image,
        Some(Disposition::Nullfs) => Kind::Pseudo,
        Some(Disposition::Network) => Kind::Shared,
        Some(Disposition::External) => Kind::Removable,
        Some(Disposition::Internal) => Kind::Internal,
        Some(Disposition::Unknown) | None => {
            if SHARES.contains(&fstype.as_str()) || flags & MNT_LOCAL == 0 {
                Kind::Shared
            } else if flags & MNT_REMOVABLE != 0 {
                Kind::Removable
            } else {
                Kind::Internal
            }
        }
    }
}

/// The folder that holds `path` and that a service copies off the machine as
/// it changes: iCloud Drive's, one of those macOS keeps for other providers,
/// or one in a home by the name its own client gives it. Case folded, so that
/// one folder is one key. A folder synced under any other name is not known,
/// the Desktop and Documents that iCloud can be set to keep among them.
pub fn synced(path: &str) -> Option<String> {
    let parts = crate::normalise(path)?;
    let home = parts.len() - crate::below_home(crate::Platform::MacOs, &parts)?.len();
    let below: Vec<&str> = parts[home..].iter().map(String::as_str).collect();
    let depth = match below.as_slice() {
        ["library", "mobile documents", _, ..] => 2,
        ["library", "cloudstorage", _, _, ..] => 3,
        [first, _, ..] if CLIENTS.iter().any(|c| first.strip_prefix(c).is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))) => 1,
        _ => return None,
    };
    Some(format!("/{}", parts[..home + depth].join("/")))
}

/// What sync clients name their folder in a home, by the names their own
/// documentation gives, folded: alone, or with an account's name after it.
const CLIENTS: [&str; 14] = [
    "dropbox", "onedrive", "google drive", "googledrive", "box", "box sync", "nextcloud", "owncloud", "mega", "pcloud drive", "syncthing", "sync", "proton drive", "resilio sync",
];

/// What a session did to a volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    /// A file created, written, truncated, copied, renamed or linked into it.
    Write,
}

/// The decision for a session's access to a volume of `kind`: told for a
/// removable or shared volume outside its project, or refused, with the
/// setting `refused`, for a write there by code from outside, which the
/// session's profile says (`volume_refused`), nesting and all. `in_project`
/// says the file is inside the session's project, and `own` that the
/// developer named the volume as their own. Nothing is judged with the
/// setting `off`, for a volume that is not judged, for a project's own files,
/// for an own volume, or outside any session.
pub fn decide(kind: Kind, access: Access, in_project: bool, own: bool, setting: Setting, agent: Option<&AgentTag>) -> Decision {
    let Some(tag) = agent else {
        return Decision::ALLOW;
    };
    if !kind.judged() || !setting.on() || in_project || own {
        return Decision::ALLOW;
    }
    let refused = access == Access::Write && setting == Setting::Refused && tag.profile().volume_refused;
    Decision {
        would: if refused { Verdict::Deny } else { Verdict::Log },
        rule: Some(RULE),
        reason: match (kind, access, refused) {
            (Kind::Synced, _, true) => "a file written to a folder a service copies off the machine, outside its project, from a session of code from outside",
            (Kind::Synced, _, _) => "a file written to a folder a service copies off the machine, outside its project, from a session",
            (_, _, true) => "a file written to a removable or shared volume, outside its project, from a session of code from outside",
            (Kind::Removable, Access::Write, _) => "a file written to a removable volume, outside its project, from a session",
            (Kind::Removable, Access::Read, _) => "a file read from a removable volume, from a session",
            (_, Access::Write, _) => "a file written to a shared folder, outside its project, from a session",
            (_, Access::Read, _) => "a file read from a shared folder, from a session",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    const EVERY_KIND: [AgentKind; 17] = [
        AgentKind::ClaudeCode,
        AgentKind::Codex,
        AgentKind::GeminiCli,
        AgentKind::CopilotCli,
        AgentKind::OpenCode,
        AgentKind::CursorAgent,
        AgentKind::Aider,
        AgentKind::KiroCli,
        AgentKind::Cline,
        AgentKind::OpenClaw,
        AgentKind::InstallScript,
        AgentKind::BuildScript,
        AgentKind::SelfTest,
        AgentKind::CiStep,
        AgentKind::Remote,
        AgentKind::Content,
        AgentKind::Exposed,
    ];

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None }
    }

    /// How strict a verdict is: let through, told, refused.
    fn rank(v: Verdict) -> u8 {
        match v {
            Verdict::Allow => 0,
            Verdict::Log => 1,
            Verdict::Deny => 2,
        }
    }

    #[test]
    fn a_synced_folder_is_known_by_its_place() {
        for (path, point) in [
            ("/Users/e2/Library/Mobile Documents/com~apple~CloudDocs/a/b.txt", "/users/e2/library/mobile documents"),
            ("/Users/e2/Library/CloudStorage/Dropbox/x", "/users/e2/library/cloudstorage/dropbox"),
            ("/users/e2/library/CLOUDSTORAGE/GoogleDrive-a@example.com/My Drive/x", "/users/e2/library/cloudstorage/googledrive-a@example.com"),
            ("/Users/e2/Dropbox/x", "/users/e2/dropbox"),
            ("/Users/e2/Dropbox (Team)/deep/x", "/users/e2/dropbox (team)"),
            ("/Users/e2/OneDrive - Example/x", "/users/e2/onedrive - example"),
            ("/Users/e2/work/../Nextcloud/x", "/users/e2/nextcloud"),
        ] {
            assert_eq!(synced(path).as_deref(), Some(point), "{path}");
            for access in [Access::Read, Access::Write] {
                assert!(!decide(Kind::Synced, access, false, false, Setting::Told, Some(&tag(AgentKind::ClaudeCode))).reason.contains("volume"));
            }
        }
        for path in [
            "/Users/e2/Dropbox",
            "/Users/e2/Dropboxes/x",
            "/Users/e2/synced/x",
            "/Users/e2/boxes/x",
            "/Users/e2/sync-engine/x",
            "/Users/e2/work/Dropbox/x",
            "/Users/e2/Library/CloudStorage/Dropbox",
            "/Users/e2/Library/CloudStorage/.DS_Store",
            "/Users/e2/Library/Caches/x",
            "/Users/e2/Documents/x",
            "/Dropbox/x",
            "/tmp/x",
            "relative/Dropbox/x",
            "",
        ] {
            assert_eq!(synced(path), None, "{path}");
        }
    }

    /// The flags are the mount table's own on the development host, read with
    /// `getfsstat` on macOS 26.5.2: the external SSD has `MNT_REMOVABLE` and
    /// `MNT_LOCAL`, an internal Data volume only the second. A mount event's
    /// disposition decides where it gives one.
    #[test]
    fn a_volume_is_classed_by_its_flags_type_and_disposition() {
        for (flags, fstype, disposition, want) in [
            // The host's external SSD, and its Data volume.
            (0x04a0_9218, "apfs", None, Kind::Removable),
            (0x0490_9080, "apfs", None, Kind::Internal),
            // A network share has no `MNT_LOCAL`, by type or by flag alone.
            (0, "smbfs", None, Kind::Shared),
            (MNT_LOCAL, "nfs", None, Kind::Shared),
            (MNT_LOCAL, "AFPFS", None, Kind::Shared),
            (MNT_LOCAL, "webdav", None, Kind::Shared),
            (0, "fuse", None, Kind::Shared),
            // Disks that are removable by the flag.
            (MNT_LOCAL | MNT_REMOVABLE, "exfat", None, Kind::Removable),
            (MNT_LOCAL | MNT_REMOVABLE, "msdos", Some(Disposition::Unknown), Kind::Removable),
            // What holds no one's files, whatever its flags.
            (0, "autofs", None, Kind::Pseudo),
            (MNT_REMOVABLE, "AUTOFS", None, Kind::Pseudo),
            (0, "devfs", None, Kind::Pseudo),
            (0, "fdesc", None, Kind::Pseudo),
            (MNT_LOCAL | MNT_REMOVABLE, "nullfs", None, Kind::Pseudo),
            (MNT_LOCAL, "apfs", Some(Disposition::Nullfs), Kind::Pseudo),
            // A disk image, though its flags look removable.
            (0x04a0_9218, "apfs", Some(Disposition::Virtual), Kind::Image),
            (MNT_LOCAL | MNT_REMOVABLE, "hfs", Some(Disposition::Virtual), Kind::Image),
            // The disposition decides where it is given.
            (MNT_LOCAL, "apfs", Some(Disposition::External), Kind::Removable),
            (MNT_LOCAL | MNT_REMOVABLE, "apfs", Some(Disposition::Internal), Kind::Internal),
            (MNT_LOCAL, "apfs", Some(Disposition::Network), Kind::Shared),
        ] {
            assert_eq!(kind(flags, fstype, disposition), want, "{flags:#x} {fstype} {disposition:?}");
        }
        assert!(Kind::Removable.judged() && Kind::Shared.judged());
        assert!(!Kind::Internal.judged() && !Kind::Image.judged() && !Kind::Pseudo.judged());
    }

    /// A write outside the project, to a removable or shared volume, is told
    /// to every class, and a read is; the project's own files, an own volume,
    /// a volume that is not judged, and the setting off are not.
    #[test]
    fn another_volume_is_told_outside_the_project_and_nothing_else_is() {
        for kind_of_session in EVERY_KIND {
            let s = tag(kind_of_session);
            for kind in [Kind::Removable, Kind::Shared] {
                for access in [Access::Write, Access::Read] {
                    let d = decide(kind, access, false, false, Setting::Told, Some(&s));
                    assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "{kind_of_session:?} {kind:?} {access:?}");
                    assert_eq!(decide(kind, access, true, false, Setting::Told, Some(&s)), Decision::ALLOW, "the project's own");
                    assert_eq!(decide(kind, access, false, true, Setting::Told, Some(&s)), Decision::ALLOW, "an own volume");
                    assert_eq!(decide(kind, access, false, false, Setting::Off, Some(&s)), Decision::ALLOW, "the setting off");
                    assert_eq!(decide(kind, access, true, true, Setting::Refused, Some(&s)), Decision::ALLOW, "own and in the project");
                }
            }
            for kind in [Kind::Internal, Kind::Image, Kind::Pseudo] {
                for access in [Access::Write, Access::Read] {
                    for setting in [Setting::Off, Setting::Told, Setting::Refused] {
                        assert_eq!(decide(kind, access, false, false, setting, Some(&s)), Decision::ALLOW, "{kind:?} is not judged");
                    }
                }
            }
        }
    }

    /// With the setting `refused`, a write by code from outside is refused,
    /// by the session's profile: an install or build script's, a CI step's, a
    /// content handler's and a listener's, and no agent's, probe's or login's,
    /// nor any read: they stay told.
    #[test]
    fn refused_refuses_the_writes_of_code_from_outside_only() {
        for kind_of_session in EVERY_KIND {
            let s = tag(kind_of_session);
            for kind in [Kind::Removable, Kind::Shared] {
                let write = decide(kind, Access::Write, false, false, Setting::Refused, Some(&s));
                let read = decide(kind, Access::Read, false, false, Setting::Refused, Some(&s));
                let script = matches!(
                    kind_of_session,
                    AgentKind::InstallScript | AgentKind::BuildScript | AgentKind::CiStep | AgentKind::Content | AgentKind::Exposed
                );
                assert_eq!(write.would, if script { Verdict::Deny } else { Verdict::Log }, "{kind_of_session:?} {kind:?} write");
                assert_eq!(read.would, Verdict::Log, "{kind_of_session:?} {kind:?} read: never refused");
                assert_eq!((write.rule, read.rule), (Some(RULE), Some(RULE)));
            }
        }
        let told = decide(Kind::Removable, Access::Write, false, false, Setting::Told, Some(&tag(AgentKind::InstallScript)));
        assert_eq!(told.would, Verdict::Log, "told by default, a script's write too");
        assert_eq!(DEFAULT, Setting::Told);
    }

    /// The developer, with no session, is exactly "not ours" for every
    /// access, and no decision is less strict than that or refused unless the
    /// setting and the class say so.
    #[test]
    fn no_decision_is_less_strict_than_not_ours_and_the_developer_is_exactly_not_ours() {
        for kind in [Kind::Internal, Kind::Removable, Kind::Shared, Kind::Image, Kind::Pseudo] {
            for access in [Access::Read, Access::Write] {
                for (in_project, own) in [(false, false), (true, false), (false, true), (true, true)] {
                    for setting in [Setting::Off, Setting::Told, Setting::Refused] {
                        assert_eq!(decide(kind, access, in_project, own, setting, None), Decision::ALLOW);
                        for session in EVERY_KIND {
                            let d = decide(kind, access, in_project, own, setting, Some(&tag(session)));
                            assert!(rank(d.would) >= rank(Decision::ALLOW.would));
                            assert!(d == Decision::ALLOW || d.rule == Some(RULE), "{d:?}");
                            if d.would == Verdict::Deny {
                                assert!(setting == Setting::Refused && access == Access::Write && tag(session).profile().volume_refused, "{kind:?} {access:?} {setting:?} {session:?}");
                            }
                        }
                    }
                }
            }
        }
        assert_eq!((VOLUME.rule, VOLUME.tier, VOLUME.credential.name()), ("R-036", Tier::Zero, "volume"));
    }
}
