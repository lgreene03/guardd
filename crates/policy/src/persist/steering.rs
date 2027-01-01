//! The files a coding agent reads as its instructions, a project's and a
//! home's. A script that writes one says what the next agent does, so they are
//! refused to an install or build script (R-013); agents and developers write
//! them as ordinary work, which is let through and not told. Copilot's own
//! file in a project and Cursor's rules, which are told, are
//! [`super::project_relative`]'s. Names are in lower case, as the paths are
//! folded.

use super::*;

/// What agents read in any folder, by its name: Claude Code's, the one Codex
/// and others share, Gemini CLI's, Cursor's, Windsurf's and Cline's.
const NAMES: [&str; 8] = ["claude.md", "claude.local.md", "agents.md", "agents.override.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules"];

/// Folders whose every file is one.
const FOLDERS: [(&str, &str); 5] = [(".claude", "rules"), (".kiro", "steering"), (".github", "instructions"), (".cline", "rules"), (".amazonq", "rules")];

/// Folders package managers and builds fill, which hold the files packages
/// bring and no one's own.
const UNPACKED: [&str; 4] = ["target", "_deps", "site-packages", "dist-packages"];

/// The place that the file at `all` is.
pub(super) fn file(platform: Platform, all: &[&str]) -> Option<Planted> {
    let (name, folders) = all.split_last()?;
    let one = NAMES.contains(name)
        // Cline's may be a folder.
        || folders.contains(&".clinerules")
        || folders.windows(3).any(|w| w == ["documents", "cline", "rules"])
        || matches!(all, [.., ".copilot", "copilot-instructions.md"])
        || folders.windows(2).any(|w| FOLDERS.contains(&(w[0], w[1])));
    (one && !unpacked(platform, all, folders)).then_some(late_session(Planted { scripts_only: true, ..local(INSTRUCTIONS) }))
}

fn unpacked(platform: Platform, all: &[&str], folders: &[&str]) -> bool {
    folders.iter().any(|f| UNPACKED.contains(f) || crate::bulk::GENERATED.contains(f))
        // Where cargo has a build script write, whatever its target folder is named.
        || folders.windows(3).any(|w| w[0] == "build" && w[2] == "out")
        || trees::in_a_cache(platform, all)
        || model::name::gem_folder(&folders.join("/")).is_some()
}
