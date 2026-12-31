//! Where each slot's daemon is, and which slot is the active one.
//!
//! A slot has a program in a bundle, a launchd job and a control service of its
//! own. The one `active-slot` names is the one whose daemon enforces and tells;
//! every other program asks that slot's service, and the control socket when
//! the service does not answer. A Guard installed before slots has no
//! `active-slot`, and its one daemon is at the base names.

use std::path::{Path, PathBuf};

pub use model::Slot;

use crate::{paths, trust};

/// The most `active-slot` may hold: a name and a newline.
const MAX_BYTES: u64 = 2;

/// `guardd` in a slot's folder: the program of a bundle, since only a bundle
/// can hold the provisioning profile Endpoint Security's entitlement needs.
const PROGRAM: &str = "guardd.app/Contents/MacOS/guardd";

/// The slot's program.
pub fn program(slot: Slot) -> String {
    format!("{}/{}/{PROGRAM}", paths::SLOTS, slot)
}

/// Guard's own folder, where `exe` is a slot's program below it, wherever
/// that folder is. None for any other path.
pub fn home_of(exe: &Path) -> Option<PathBuf> {
    let slot = exe.ancestors().nth(Path::new(PROGRAM).components().count())?;
    let slots = slot.parent().filter(|s| s.file_name().is_some_and(|n| n == "slots"))?;
    let named = slot.file_name().and_then(|n| n.to_str()).and_then(Slot::parse).is_some();
    (named && exe.ends_with(PROGRAM)).then(|| slots.parent().map(Path::to_path_buf)).flatten()
}

/// The label of the slot's launchd job.
pub fn label(slot: Slot) -> String {
    format!("{}.{}", paths::LEGACY_LABEL, slot)
}

/// The slot's launchd job, as the installer places it.
pub fn plist(slot: Slot) -> String {
    format!("/Library/LaunchDaemons/{}.plist", label(slot))
}

/// The slot's control service, a launchd Mach service the slot's job names.
pub fn service(slot: Slot) -> String {
    format!("{}.{}", paths::SERVICE, slot)
}

/// The control service to ask when `active` is the slot `active-slot` names,
/// or none: the active slot's, else the one a Guard installed before slots
/// has.
pub fn control_service(active: Option<Slot>) -> String {
    match active {
        Some(slot) => service(slot),
        None => paths::SERVICE.to_owned(),
    }
}

/// The slot `active_slot`'s read gave: the slot it names, or none for a file
/// that is not there, is not root's alone or names no slot.
pub fn named(read: Result<String, String>) -> Option<Slot> {
    read.ok().and_then(|text| Slot::from_file(&text))
}

/// The code directory hash the installer recorded for a slot's program, in
/// `slots/SLOT/cdhash`: forty hex digits and a newline at most, from a file
/// only root can have written. None if there is none, or it is not that, or
/// it is all zero, which no code has.
pub fn recorded_cdhash(slot: Slot) -> Option<[u8; 20]> {
    cdhash_named(trust::read_trusted(Path::new(&format!("{}/{}/cdhash", paths::SLOTS, slot)), 41))
}

/// The hash a read of the recorded file gave.
pub fn cdhash_named(read: Result<String, String>) -> Option<[u8; 20]> {
    let text = read.ok()?;
    let hex = text.strip_suffix('\n').unwrap_or(&text);
    let hash = policy::parse_cdhash(hex)?;
    (hex.len() == 40 && hash != [0; 20]).then_some(hash)
}

/// The slot the file at `path` names, if only root can have written it.
pub fn active_at(path: &Path) -> Option<Slot> {
    named(trust::read_trusted(path, MAX_BYTES))
}

/// What [`paths::ACTIVE_SLOT`] holds, read only if root alone can have
/// written it.
pub fn read_active() -> Result<String, String> {
    trust::read_trusted(Path::new(paths::ACTIVE_SLOT), MAX_BYTES)
}

/// The active slot, read from [`paths::ACTIVE_SLOT`].
pub fn active() -> Option<Slot> {
    named(read_active())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_slot_has_a_program_a_job_and_a_service_of_its_own() {
        assert_eq!(program(Slot::A), "/Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd");
        assert_eq!(program(Slot::B), "/Library/Application Support/Guard/slots/b/guardd.app/Contents/MacOS/guardd");
        assert_eq!(label(Slot::A), "local.guard.guardd.a");
        assert_eq!(label(Slot::B), "local.guard.guardd.b");
        assert_eq!(plist(Slot::A), "/Library/LaunchDaemons/local.guard.guardd.a.plist");
        assert_eq!(plist(Slot::B), "/Library/LaunchDaemons/local.guard.guardd.b.plist");
        assert_eq!(service(Slot::A), "local.guard.control.a");
        assert_eq!(service(Slot::B), "local.guard.control.b");
    }

    /// Guard's folder is told from a slot's program and from nothing that only
    /// looks like one, the program of a Guard installed before the bundle
    /// among them.
    #[test]
    fn guards_folder_is_told_from_a_slots_program_alone() {
        for slot in Slot::ALL {
            assert_eq!(home_of(Path::new(&program(slot))).as_deref(), Path::new(paths::SLOTS).parent(), "{slot}");
        }
        for other in [
            "/G/slots/c/guardd.app/Contents/MacOS/guardd",
            "/G/slots/a/guardd",
            "/G/slots/a/guardd.app/Contents/MacOS/guard",
            "/G/slots/a/other.app/Contents/MacOS/guardd",
            "/G/slots/a/guardd.app.new/Contents/MacOS/guardd",
            "/G/other/a/guardd.app/Contents/MacOS/guardd",
            "/G/slots/a/b/guardd.app/Contents/MacOS/guardd",
            "/a/guardd.app/Contents/MacOS/guardd",
            "guardd",
        ] {
            assert_eq!(home_of(Path::new(other)), None, "{other}");
        }
    }

    #[test]
    fn the_active_slots_service_is_asked_and_the_base_one_where_none_is_active() {
        assert_eq!(control_service(Some(Slot::A)), "local.guard.control.a");
        assert_eq!(control_service(Some(Slot::B)), "local.guard.control.b");
        assert_eq!(control_service(None), paths::SERVICE);
    }

    /// The identity recorded for a slot's program is forty hex digits and a
    /// newline at most, from a file only root wrote, and not all zero.
    #[test]
    fn a_recorded_identity_is_forty_hex_digits_and_not_zero() {
        let hex = "0123456789abcdef0123456789abcdef01234567";
        let want = policy::parse_cdhash(hex).unwrap();
        assert_eq!(cdhash_named(Ok(format!("{hex}\n"))), Some(want));
        assert_eq!(cdhash_named(Ok(hex.to_owned())), Some(want));
        assert_eq!(cdhash_named(Ok(hex.to_uppercase())), Some(want), "either case is read");
        for bad in ["", "\n", &hex[..39], &format!("{hex}0"), &format!("{hex}\n\n"), &format!(" {hex}"), &"0".repeat(40), &format!("{}g", &hex[..39]), "not a hash"] {
            assert_eq!(cdhash_named(Ok(bad.to_owned())), None, "{bad:?}");
        }
        assert_eq!(cdhash_named(Err("owned by uid 501".into())), None);
        assert_eq!(recorded_cdhash(Slot::A), None, "no Guard here, so none recorded");
    }

    #[test]
    fn a_file_that_cannot_be_trusted_or_names_no_slot_names_none() {
        assert_eq!(named(Ok("a\n".into())), Some(Slot::A));
        assert_eq!(named(Ok("b".into())), Some(Slot::B));
        assert_eq!(named(Ok("c\n".into())), None);
        assert_eq!(named(Ok(String::new())), None);
        assert_eq!(named(Err("the file is owned by uid 501".into())), None);
    }

    /// A file this user wrote is not root's, so no slot is read from it, and
    /// neither from one that is not there.
    #[test]
    fn a_file_written_by_a_user_names_no_slot() {
        let dir = std::env::temp_dir().join(format!("slot-active-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("active-slot"), "a\n").unwrap();
        let written_by_root = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(dir.join("active-slot")).unwrap()) == 0;
        let by_user = active_at(&dir.join("active-slot"));
        let missing = active_at(&dir.join("none"));
        let _ = std::fs::remove_dir_all(&dir);
        if !written_by_root {
            assert_eq!(by_user, None);
        }
        assert_eq!(missing, None);
    }

    /// Every file of a slot's is Guard's own to R-008, whichever slot, each of
    /// its bundle's and one yet to be added included.
    #[test]
    fn what_a_slot_has_is_guards_own_to_the_self_protection() {
        for slot in Slot::ALL {
            assert!(policy::tamper::is_guard(&program(slot)), "{slot}'s program");
            assert!(policy::tamper::is_guard(&plist(slot)), "{slot}'s job");
            let bundle = program(slot).strip_suffix("/Contents/MacOS/guardd").unwrap().to_owned();
            for file in ["", "/Contents", "/Contents/Info.plist", "/Contents/_CodeSignature/CodeResources", "/Contents/embedded.provisionprofile", "/Contents/Frameworks/x.dylib", ".new/Contents/MacOS/guardd"] {
                assert!(policy::tamper::is_guard(&format!("{bundle}{file}")), "{bundle}{file}");
            }
        }
        assert!(policy::tamper::is_guard(paths::ACTIVE_SLOT));
        assert!(policy::tamper::is_guard(paths::HANDOVER_SOCKET));
    }
}
