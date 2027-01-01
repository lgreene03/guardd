//! R-013's further places: files a shell, an editor, a build tool or the
//! desktop runs or loads as it starts, one line each, for a home and for the
//! whole machine. Each is from its maker's documents as recalled, none
//! checked against a page here. Names are in lower case, as the paths are
//! folded; `*` is any one name.

use super::*;

/// Which systems a place is on: macOS, Linux.
type On = (bool, bool);
const BOTH: On = (true, true);
const MACOS: On = (true, false);
const LINUX: On = (false, true);

struct Start {
    on: On,
    path: &'static [&'static str],
    /// Everything below `path` is one, at any depth; else `path` itself.
    below: bool,
    what: &'static str,
    folder: &'static str,
}

const fn at(on: On, path: &'static [&'static str], what: &'static str, folder: &'static str) -> Start {
    Start { on, path, below: false, what, folder }
}

const fn below(on: On, path: &'static [&'static str], what: &'static str, folder: &'static str) -> Start {
    Start { on, path, below: true, what, folder }
}

fn names(pattern: &[&str], path: &[&str]) -> bool {
    pattern.iter().zip(path).all(|(p, n)| *p == "*" || p == n)
}

fn planted(what: &'static str) -> Planted {
    late_session(if what == PROGRAM || what == PROGRAM_FOLDER { program(what) } else { global(what) })
}

fn here(table: &'static [Start], platform: Platform) -> impl Iterator<Item = &'static Start> {
    table.iter().filter(move |s| if platform == Platform::Linux { s.on.1 } else { s.on.0 })
}

/// The table `all` is looked up in, and the path in it: below the home, or
/// from the root with macOS's `/private/etc` read as `/etc`.
fn placed<'a>(platform: Platform, all: &[&'a str]) -> (&'static [Start], Vec<&'a str>) {
    if let Some(rest) = below_home(platform, all) {
        return (HOME, rest.to_vec());
    }
    match crate::below_etc(platform, all) {
        Some(etc) => (SYSTEM, std::iter::once("etc").chain(etc.iter().copied()).collect()),
        None => (SYSTEM, all.to_vec()),
    }
}

/// The home's places on `platform` that are one named file each, for a walk
/// that notes them by what they are.
pub fn in_every_home(platform: Platform) -> impl Iterator<Item = String> {
    here(HOME, platform).filter(|s| !s.below && !s.path.contains(&"*")).map(|s| s.path.join("/"))
}

/// The place that the file at `all` is.
pub(super) fn file(platform: Platform, all: &[&str]) -> Option<Planted> {
    let (table, path) = placed(platform, all);
    let path = path.as_slice();
    here(table, platform)
        .find(|s| (if s.below { path.len() > s.path.len() } else { path.len() == s.path.len() }) && names(s.path, path))
        .map(|s| planted(s.what))
}

/// The place that a folder at `all` holds or is on the way to: worded as that
/// place's folder where it holds it itself, else as one above.
pub(super) fn holds(platform: Platform, all: &[&str]) -> Option<Planted> {
    let (table, path) = placed(platform, all);
    let path = path.as_slice();
    let on_the_way = |s: &&Start| !path.is_empty() && names(s.path, path) && (s.below || path.len() < s.path.len());
    let direct = |s: &&Start| if s.below { path.len() >= s.path.len() } else { path.len() + 1 == s.path.len() };
    here(table, platform)
        .filter(on_the_way)
        .find(direct)
        .map(|s| planted(s.folder))
        .or_else(|| here(table, platform).any(|s| on_the_way(&s)).then(|| planted(ABOVE)))
}

/// Below a home folder.
#[rustfmt::skip]
const HOME: &[Start] = &[
    at(BOTH, &[".p10k.zsh"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".direnvrc"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".config", "direnv", "direnvrc"], PROFILE, PROFILE_FOLDER),
    below(BOTH, &[".config", "direnv", "lib"], PROFILE, PROFILE_FOLDER),
    below(BOTH, &[".oh-my-zsh", "custom"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".config", "zsh", ".zshenv"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".config", "zsh", ".zprofile"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".config", "zsh", ".zshrc"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".config", "zsh", ".zlogin"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".config", "zsh", ".zlogout"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".config", "powershell", "profile.ps1"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".config", "powershell", "microsoft.powershell_profile.ps1"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".config", "nushell", "config.nu"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".config", "nushell", "env.nu"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".config", "nushell", "login.nu"], PROFILE, PROFILE_FOLDER),
    below(BOTH, &[".config", "nushell", "autoload"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".xonshrc"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".nvm", "nvm.sh"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".nvm", "bash_completion"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".nvm", "nvm-exec"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".config", "xonsh", "rc.xsh"], PROFILE, PROFILE_FOLDER),
    below(BOTH, &[".config", "xonsh", "rc.d"], PROFILE, PROFILE_FOLDER),
    at(BOTH, &[".emacs"], SETTINGS, SETTINGS_FOLDER),
    at(BOTH, &[".emacs.el"], SETTINGS, SETTINGS_FOLDER),
    at(BOTH, &[".emacs.d", "init.el"], SETTINGS, SETTINGS_FOLDER),
    at(BOTH, &[".emacs.d", "early-init.el"], SETTINGS, SETTINGS_FOLDER),
    at(BOTH, &[".config", "emacs", "init.el"], SETTINGS, SETTINGS_FOLDER),
    at(BOTH, &[".config", "emacs", "early-init.el"], SETTINGS, SETTINGS_FOLDER),
    below(BOTH, &[".doom.d"], SETTINGS, SETTINGS_FOLDER),
    below(BOTH, &[".config", "doom"], SETTINGS, SETTINGS_FOLDER),
    at(BOTH, &[".gvimrc"], SETTINGS, SETTINGS_FOLDER),
    at(BOTH, &[".exrc"], SETTINGS, SETTINGS_FOLDER),
    at(BOTH, &[".ideavimrc"], SETTINGS, SETTINGS_FOLDER),
    below(BOTH, &[".config", "nvim", "after"], SETTINGS, SETTINGS_FOLDER),
    below(BOTH, &[".config", "nvim", "ftplugin"], SETTINGS, SETTINGS_FOLDER),
    below(BOTH, &[".local", "share", "nvim", "site", "plugin"], SETTINGS, SETTINGS_FOLDER),
    at(BOTH, &[".config", "zed", "tasks.json"], SETTINGS, SETTINGS_FOLDER),
    at(BOTH, &[".config", "zed", "settings.json"], SETTINGS, SETTINGS_FOLDER),
    at(BOTH, &[".config", "starship.toml"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".wezterm.lua"], TOOL, TOOL_FOLDER),
    below(BOTH, &[".config", "wezterm"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".config", "kitty", "kitty.conf"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".config", "ghostty", "config"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".config", "alacritty", "alacritty.toml"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".screenrc"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".config", "zellij", "config.kdl"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".gradle", "init.gradle"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".gradle", "init.gradle.kts"], TOOL, TOOL_FOLDER),
    below(BOTH, &[".gradle", "init.d"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".gradle", "gradle.properties"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".m2", "extensions.xml"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".mavenrc"], TOOL, TOOL_FOLDER),
    below(BOTH, &[".ipython", "profile_default", "startup"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".ipython", "profile_default", "ipython_config.py"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".jupyter", "jupyter_server_config.py"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".jupyter", "jupyter_notebook_config.py"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".jupyter", "jupyter_lab_config.py"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".config", "pip", "pip.conf"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".pip", "pip.conf"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".gemrc"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".bundle", "config"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".docker", "cli-plugins", "*"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".hgrc"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".terraformrc"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".sqliterc"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".config", "sqlite3", "sqliterc"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".julia", "config", "startup.jl"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".octaverc"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".ghci"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".ghc", "ghci.conf"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".erlang"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".iex.exs"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".sbclrc"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".perldb"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".lessfilter"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".mongoshrc.js"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".aws", "cli", "alias"], TOOL, TOOL_FOLDER),
    at(BOTH, &[".asdf", "shims", "*"], PROGRAM, PROGRAM_FOLDER),
    at(BOTH, &[".pyenv", "shims", "*"], PROGRAM, PROGRAM_FOLDER),
    at(BOTH, &[".rbenv", "shims", "*"], PROGRAM, PROGRAM_FOLDER),
    at(BOTH, &[".volta", "bin", "*"], PROGRAM, PROGRAM_FOLDER),
    at(BOTH, &[".local", "share", "mise", "shims", "*"], PROGRAM, PROGRAM_FOLDER),
    at(BOTH, &[".local", "share", "gh", "extensions", "*", "*"], PROGRAM, PROGRAM_FOLDER),
    below(MACOS, &["library", "services"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "quicklook"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "spotlight"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "input methods"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "screen savers"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "preferencepanes"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "colorpickers"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "scripts", "folder action scripts"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "workflows", "applications", "folder actions"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "audio", "plug-ins", "hal"], DESKTOP, DESKTOP_FOLDER),
    at(MACOS, &["library", "application support", "pip", "pip.conf"], TOOL, TOOL_FOLDER),
    at(MACOS, &["library", "application support", "nushell", "config.nu"], TOOL, TOOL_FOLDER),
    at(MACOS, &["library", "application support", "nushell", "env.nu"], TOOL, TOOL_FOLDER),
    at(MACOS, &["library", "application support", "com.mitchellh.ghostty", "config"], TOOL, TOOL_FOLDER),
    below(MACOS, &[".hammerspoon"], TOOL, TOOL_FOLDER),
    at(MACOS, &[".config", "karabiner", "karabiner.json"], TOOL, TOOL_FOLDER),
    at(MACOS, &[".skhdrc"], TOOL, TOOL_FOLDER),
    at(MACOS, &[".config", "skhd", "skhdrc"], TOOL, TOOL_FOLDER),
    at(MACOS, &[".yabairc"], TOOL, TOOL_FOLDER),
    at(MACOS, &[".config", "yabai", "yabairc"], TOOL, TOOL_FOLDER),
    at(MACOS, &[".aerospace.toml"], TOOL, TOOL_FOLDER),
    at(MACOS, &[".config", "aerospace", "aerospace.toml"], TOOL, TOOL_FOLDER),
    below(MACOS, &[".config", "sketchybar"], TOOL, TOOL_FOLDER),
    at(MACOS, &["library", "application support", "claude", "claude_desktop_config.json"], SETTINGS, SETTINGS_FOLDER),
    below(MACOS, &["library", "application support", "tunnelblick", "configurations"], TOOL, TOOL_FOLDER),
    below(MACOS, &["library", "application support", "viscosity", "openvpn"], TOOL, TOOL_FOLDER),
    at(LINUX, &[".config", "claude", "claude_desktop_config.json"], SETTINGS, SETTINGS_FOLDER),
    at(LINUX, &[".bash_aliases"], PROFILE, PROFILE_FOLDER),
    at(LINUX, &[".config", "code", "user", "tasks.json"], SETTINGS, SETTINGS_FOLDER),
    at(LINUX, &[".config", "code", "user", "settings.json"], SETTINGS, SETTINGS_FOLDER),
    at(LINUX, &[".config", "code", "user", "keybindings.json"], SETTINGS, SETTINGS_FOLDER),
    at(LINUX, &[".config", "cursor", "user", "tasks.json"], SETTINGS, SETTINGS_FOLDER),
    at(LINUX, &[".config", "cursor", "user", "settings.json"], SETTINGS, SETTINGS_FOLDER),
    at(LINUX, &[".config", "cursor", "user", "keybindings.json"], SETTINGS, SETTINGS_FOLDER),
    below(LINUX, &[".config", "plasma-workspace", "shutdown"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "i3", "config"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".i3", "config"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "sway", "config"], AUTOSTART, AUTOSTART_FOLDER),
    below(LINUX, &[".config", "sway", "config.d"], AUTOSTART, AUTOSTART_FOLDER),
    below(LINUX, &[".config", "hypr"], AUTOSTART, AUTOSTART_FOLDER),
    below(LINUX, &[".config", "awesome"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "bspwm", "bspwmrc"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "sxhkd", "sxhkdrc"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "openbox", "autostart"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "openbox", "rc.xml"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "openbox", "menu.xml"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".fluxbox", "startup"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".xbindkeysrc"], AUTOSTART, AUTOSTART_FOLDER),
    below(LINUX, &[".local", "share", "nautilus-python", "extensions"], DESKTOP, DESKTOP_FOLDER),
    below(LINUX, &[".local", "share", "nemo"], DESKTOP, DESKTOP_FOLDER),
    below(LINUX, &[".local", "share", "gnome-shell", "extensions"], DESKTOP, DESKTOP_FOLDER),
    below(LINUX, &[".local", "share", "plasma", "plasmoids"], DESKTOP, DESKTOP_FOLDER),
    below(LINUX, &[".local", "share", "kwin", "scripts"], DESKTOP, DESKTOP_FOLDER),
    below(LINUX, &[".local", "share", "cinnamon", "extensions"], DESKTOP, DESKTOP_FOLDER),
    below(LINUX, &[".local", "share", "cinnamon", "applets"], DESKTOP, DESKTOP_FOLDER),
    // What a desktop session, or a library many programs use, reads and runs
    // or loads as it starts.
    at(LINUX, &[".gnomerc"], PROFILE, PROFILE_FOLDER),
    at(LINUX, &[".config", "uwsm", "env"], PROFILE, PROFILE_FOLDER),
    at(LINUX, &[".config", "uwsm", "env-hyprland"], PROFILE, PROFILE_FOLDER),
    at(LINUX, &[".config", "uwsm", "env-sway"], PROFILE, PROFILE_FOLDER),
    at(LINUX, &[".ssh", "environment"], SSH_LOGIN, SSH_FOLDER),
    at(LINUX, &[".config", "labwc", "autostart"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "labwc", "environment"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "labwc", "rc.xml"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "niri", "config.kdl"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "river", "init"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "wayfire.ini"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "qtile", "config.py"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "herbstluftwm", "autostart"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".xmonad", "xmonad.hs"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "xmonad", "xmonad.hs"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".config", "lxsession", "*", "autostart"], AUTOSTART, AUTOSTART_FOLDER),
    at(LINUX, &[".gtkrc-2.0"], TOOL, TOOL_FOLDER),
    at(LINUX, &[".asoundrc"], TOOL, TOOL_FOLDER),
    at(LINUX, &[".config", "alsa", "asoundrc"], TOOL, TOOL_FOLDER),
    below(LINUX, &[".local", "share", "gstreamer-1.0", "plugins"], TOOL, TOOL_FOLDER),
    below(LINUX, &[".gstreamer-1.0", "plugins"], TOOL, TOOL_FOLDER),
    at(LINUX, &[".local", "share", "vulkan", "implicit_layer.d", "*"], TOOL, TOOL_FOLDER),
    at(LINUX, &[".config", "vulkan", "implicit_layer.d", "*"], TOOL, TOOL_FOLDER),
    at(LINUX, &[".config", "pkcs11", "pkcs11.conf"], TOOL, TOOL_FOLDER),
    at(LINUX, &[".config", "pkcs11", "modules", "*"], TOOL, TOOL_FOLDER),
];

/// From the root, with macOS's `/etc` by that name.
#[rustfmt::skip]
const SYSTEM: &[Start] = &[
    at(MACOS, &["etc", "zshenv"], PROFILE, PROFILE_FOLDER),
    at(MACOS, &["etc", "zprofile"], PROFILE, PROFILE_FOLDER),
    at(MACOS, &["etc", "zshrc"], PROFILE, PROFILE_FOLDER),
    at(MACOS, &["etc", "zlogin"], PROFILE, PROFILE_FOLDER),
    at(MACOS, &["etc", "zlogout"], PROFILE, PROFILE_FOLDER),
    at(MACOS, &["etc", "profile"], PROFILE, PROFILE_FOLDER),
    at(MACOS, &["etc", "bashrc"], PROFILE, PROFILE_FOLDER),
    at(MACOS, &["etc", "zshrc_apple_terminal"], PROFILE, PROFILE_FOLDER),
    at(MACOS, &["etc", "bashrc_apple_terminal"], PROFILE, PROFILE_FOLDER),
    at(MACOS, &["etc", "paths"], PROFILE, PROFILE_FOLDER),
    at(MACOS, &["etc", "paths.d", "*"], PROFILE, PROFILE_FOLDER),
    at(MACOS, &["etc", "sudoers"], SUDO_SETTINGS, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "sudoers.d", "*"], SUDO_SETTINGS, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "ssh", "sshd_config"], SSH_SYSTEM, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "ssh", "ssh_config"], SSH_SYSTEM, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "ssh", "sshrc"], SSH_SYSTEM, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "ssh", "sshd_config.d", "*"], SSH_SYSTEM, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "ssh", "ssh_config.d", "*"], SSH_SYSTEM, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "pf.conf"], FIREWALL, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "pf.anchors", "*"], FIREWALL, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "security", "audit_control"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "security", "audit_user"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "security", "audit_class"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "security", "audit_event"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "security", "audit_warn"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "newsyslog.conf"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "newsyslog.d", "*"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "syslog.conf"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "asl.conf"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "asl", "*"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "aliases"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "postfix", "aliases"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "postfix", "main.cf"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "postfix", "master.cf"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    at(MACOS, &["etc", "crontab"], SCHEDULED, SCHEDULED_FOLDER),
    at(MACOS, &["etc", "gitconfig"], GIT_CONFIG, GIT_CONFIG_FOLDER),
    below(MACOS, &["etc", "codex"], SETTINGS, SETTINGS_FOLDER),
    below(MACOS, &["library", "application support", "geminicli"], SETTINGS, SETTINGS_FOLDER),
    below(MACOS, &["library", "application support", "opencode"], SETTINGS, SETTINGS_FOLDER),
    // A VPN's settings can name a program to run as it connects. Linux's
    // WireGuard folder is all secrets (R-101).
    below(MACOS, &["etc", "wireguard"], TOOL, TOOL_FOLDER),
    below(BOTH, &["etc", "openvpn"], TOOL, TOOL_FOLDER),
    at(BOTH, &["etc", "ppp", "ip-up"], TOOL, TOOL_FOLDER),
    at(BOTH, &["etc", "ppp", "ip-down"], TOOL, TOOL_FOLDER),
    at(BOTH, &["etc", "ipsec.conf"], TOOL, TOOL_FOLDER),
    at(LINUX, &["etc", "swanctl", "swanctl.conf"], TOOL, TOOL_FOLDER),
    at(LINUX, &["etc", "swanctl", "conf.d", "*"], TOOL, TOOL_FOLDER),
    below(LINUX, &["etc", "vpnc"], TOOL, TOOL_FOLDER),
    below(MACOS, &["library", "application support", "tunnelblick", "shared"], TOOL, TOOL_FOLDER),
    at(MACOS, &["etc", "launchd.conf"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(MACOS, &["etc", "periodic.conf"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(MACOS, &["etc", "daily.local"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(MACOS, &["etc", "weekly.local"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(MACOS, &["etc", "monthly.local"], SYSTEM_START, SYSTEM_START_FOLDER),
    below(MACOS, &["etc", "periodic"], SYSTEM_START, SYSTEM_START_FOLDER),
    below(MACOS, &["usr", "local", "etc", "periodic"], SYSTEM_START, SYSTEM_START_FOLDER),
    below(MACOS, &["library", "privilegedhelpertools"], SYSTEM_START, SYSTEM_START_FOLDER),
    below(MACOS, &["library", "services"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "quicklook"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "spotlight"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "input methods"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "screen savers"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "preferencepanes"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "colorpickers"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "scriptingadditions"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "scripts", "folder action scripts"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "workflows", "applications", "folder actions"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "audio", "plug-ins", "hal"], DESKTOP, DESKTOP_FOLDER),
    below(MACOS, &["library", "directoryservices", "plugins"], DESKTOP, DESKTOP_FOLDER),
    at(LINUX, &["etc", "network", "if-up.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "network", "if-pre-up.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "network", "if-down.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "network", "if-post-down.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "dhcp", "dhclient-enter-hooks.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "dhcp", "dhclient-exit-hooks.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    below(LINUX, &["etc", "networkd-dispatcher"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "ppp", "ip-up.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "ppp", "ip-down.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "x11", "xinit", "xinitrc.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    below(LINUX, &["etc", "gdm3"], SYSTEM_START, SYSTEM_START_FOLDER),
    below(LINUX, &["etc", "gdm"], SYSTEM_START, SYSTEM_START_FOLDER),
    below(LINUX, &["etc", "lightdm"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "sddm.conf"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "sddm.conf.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    below(LINUX, &["etc", "acpi"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "binfmt.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "tmpfiles.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "sysusers.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["usr", "lib", "systemd", "system-sleep", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["usr", "lib", "systemd", "system-shutdown", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    below(LINUX, &["etc", "needrestart"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "xinetd.conf"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "xinetd.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "inetd.conf"], SYSTEM_START, SYSTEM_START_FOLDER),
    below(LINUX, &["etc", "pm"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "polkit-1", "rules.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "dbus-1", "system.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "dbus-1", "system-services", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "docker", "daemon.json"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "containers", "oci", "hooks.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "cloud", "cloud.cfg"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "cloud", "cloud.cfg.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    below(LINUX, &["var", "lib", "cloud", "scripts"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "anacrontab"], SCHEDULED, SCHEDULED_FOLDER),
    at(LINUX, &["etc", "logrotate.conf"], SCHEDULED, SCHEDULED_FOLDER),
    at(LINUX, &["etc", "logrotate.d", "*"], SCHEDULED, SCHEDULED_FOLDER),
    at(LINUX, &["etc", "default", "grub"], BOOT, BOOT_FOLDER),
    at(LINUX, &["etc", "default", "grub.d", "*"], BOOT, BOOT_FOLDER),
    at(LINUX, &["etc", "grub.d", "*"], BOOT, BOOT_FOLDER),
    below(LINUX, &["etc", "kernel"], BOOT, BOOT_FOLDER),
    at(LINUX, &["etc", "vim", "vimrc"], SETTINGS, SETTINGS_FOLDER),
    at(LINUX, &["etc", "vim", "vimrc.local"], SETTINGS, SETTINGS_FOLDER),
    at(LINUX, &["etc", "screenrc"], SETTINGS, SETTINGS_FOLDER),
    at(LINUX, &["etc", "tmux.conf"], SETTINGS, SETTINGS_FOLDER),
    at(LINUX, &["etc", "npmrc"], SETTINGS, SETTINGS_FOLDER),
    // Which accounts the login screen shows: GDM reads the account service's
    // files and `dconf`'s keys.
    at(LINUX, &["var", "lib", "accountsservice", "users", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "dconf", "profile", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "dconf", "db", "gdm.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "dconf", "db", "local.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "dconf", "db", "site.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "dconf", "db", "distro.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "plasmalogin.conf"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "plasmalogin.conf.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    // Each can name a library that programs of every account load.
    at(LINUX, &["etc", "pkcs11", "pkcs11.conf"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "pkcs11", "modules", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "asound.conf"], SYSTEM_START, SYSTEM_START_FOLDER),
    at(LINUX, &["etc", "vulkan", "implicit_layer.d", "*"], SYSTEM_START, SYSTEM_START_FOLDER),
    // The security products' own settings: Falco's, osquery's, Wazuh's,
    // ClamAV's and Defender's from their documents, the rest unverified here.
    below(LINUX, &["etc", "falco"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "falcoctl"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "osquery"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["var", "ossec", "etc"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["var", "ossec", "active-response"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "wazuh-manager"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "clamav"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "clamd.d"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(LINUX, &["etc", "clamd.conf"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(LINUX, &["etc", "freshclam.conf"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "opt", "microsoft", "mdatp"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "aide"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(LINUX, &["etc", "aide.conf"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "tripwire"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(LINUX, &["etc", "rkhunter.conf"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(LINUX, &["etc", "rkhunter.conf.local"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    at(LINUX, &["etc", "rkhunter.d", "*"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "suricata"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "snort"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "zeek"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "crowdsec"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "opensnitchd"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "tetragon"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "auditbeat"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "syslog-ng"], SECURITY_TOOL, SYSTEM_SETTINGS_FOLDER),
    // What a mail server runs or hands mail to: Sendmail's settings, which
    // name its filters; Exim's and Dovecot's, with their filter scripts; other
    // servers'; and the filters' own.
    below(LINUX, &["etc", "mail"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "exim"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    at(LINUX, &["etc", "exim.conf"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    at(LINUX, &["etc", "exim4", "system.filter"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "dovecot"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["var", "lib", "dovecot", "sieve"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    at(LINUX, &["etc", "smtpd.conf"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "opensmtpd"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["var", "qmail", "control"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["var", "qmail", "alias"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "courier"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    at(LINUX, &["etc", "procmailrc"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    at(LINUX, &["etc", "maildroprc"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    at(LINUX, &["etc", "opendkim.conf"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    at(LINUX, &["etc", "opendmarc.conf"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "amavis"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "amavisd"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "spamassassin"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "rspamd"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "mimedefang"], MAIL_TRANSPORT, SYSTEM_SETTINGS_FOLDER),
    // What takes snapshots and backups, and how long they are kept.
    below(LINUX, &["etc", "snapper"], BACKUP_SETTINGS, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "timeshift"], BACKUP_SETTINGS, SYSTEM_SETTINGS_FOLDER),
    at(LINUX, &["etc", "timeshift.json"], BACKUP_SETTINGS, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "sanoid"], BACKUP_SETTINGS, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "btrbk"], BACKUP_SETTINGS, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "borgmatic"], BACKUP_SETTINGS, SYSTEM_SETTINGS_FOLDER),
    below(LINUX, &["etc", "borgmatic.d"], BACKUP_SETTINGS, SYSTEM_SETTINGS_FOLDER),
    // Extensions a policy or the system's list adds to every profile.
    at(LINUX, &["etc", "firefox", "policies", "*"], BROWSER_POLICY, BROWSER_FOLDER),
    at(LINUX, &["etc", "firefox-esr", "policies", "*"], BROWSER_POLICY, BROWSER_FOLDER),
    at(LINUX, &["usr", "share", "chromium", "extensions", "*"], BROWSER_EXTENSION, BROWSER_FOLDER),
    at(LINUX, &["usr", "share", "microsoft-edge", "extensions", "*"], BROWSER_EXTENSION, BROWSER_FOLDER),
    at(LINUX, &["opt", "microsoft", "msedge", "extensions", "*"], BROWSER_EXTENSION, BROWSER_FOLDER),
];

/// Whether Linux starts a program by itself from what is at `path`: a systemd
/// unit or its drop-in, a desktop's autostart entry or an account's crontab, by
/// the names each is read by, so a temporary file beside one is none.
pub fn starts_by_itself_on_linux(path: &str) -> bool {
    const UNITS: [&str; 4] = [".service", ".timer", ".socket", ".path"];
    let (folder, name) = path.rsplit_once('/').unwrap_or_default();
    match planted_on(Platform::Linux, path).map(|p| p.what) {
        Some(SYSTEMD_UNIT) => {
            let unit = |name: &str| UNITS.iter().any(|end| name.ends_with(end));
            unit(name) || (name.ends_with(".conf") && folder.strip_suffix(".d").is_some_and(unit))
        }
        Some(AUTOSTART) => name.ends_with(".desktop"),
        Some(SCHEDULED) => folder == "/var/spool/cron/crontabs" && !name.starts_with("tmp."),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Code;
    use model::{AgentKind, ProcessToken, Verdict};

    fn paths(s: &Start, root: &str) -> (String, String) {
        let file = s.path.iter().map(|n| if *n == "*" { "x" } else { n }).collect::<Vec<_>>().join("/");
        let folder = if s.below { file.clone() } else { file.rsplit_once('/').map_or(String::new(), |(f, _)| f.to_owned()) };
        (format!("{root}{file}{}", if s.below { "/a/b" } else { "" }), format!("{root}{folder}"))
    }

    /// Each place is one, by its own line, on its own systems alone; is refused
    /// to a script and, but a program, to an agent; is the developer's to
    /// write; and is not put there by a folder moved over the one it is in.
    #[test]
    fn each_place_is_refused_to_a_session_and_left_to_the_developer() {
        let tag = |kind| AgentTag { kind, session: "7.1".into(), root_token: ProcessToken::for_test(7, 1), outer: None };
        let (agent, script) = (tag(AgentKind::ClaudeCode), tag(AgentKind::BuildScript));
        for (platform, home) in [(Platform::MacOs, "/Users/dev/"), (Platform::Linux, "/home/dev/")] {
            for (s, root) in HOME.iter().map(|s| (s, home)).chain(SYSTEM.iter().map(|s| (s, "/"))) {
                let (file, folder) = paths(s, root);
                let is = |p| planted_on(p, &file).is_some();
                if !here(std::slice::from_ref(s), platform).any(|_| true) {
                    continue;
                }
                assert!(is(platform), "{file}");
                let to = |who: Option<&AgentTag>| decide_on(platform, &file, who, &Code::UNKNOWN, Some("/work/app"));
                let program = planted_on(platform, &file).is_some_and(|p| p.on_path || p.installed);
                assert_eq!(to(Some(&agent)).would, if program { Verdict::Log } else { Verdict::Deny }, "{file}");
                assert_eq!((to(Some(&script)).would, to(None).would), (Verdict::Deny, Verdict::Allow), "{file}");
                // The folders above Guard's own files are R-008's to refuse.
                if folder.len() > root.len() && !crate::tamper::holds_guard(&folder) {
                    assert!(holds_planted_on(platform, &folder).is_some(), "{folder}");
                    let put = |who| decide_put_on(platform, &folder, true, who, &Code::UNKNOWN, Some("/work/app")).would;
                    assert_eq!((put(Some(&script)), put(None)), (Verdict::Deny, Verdict::Allow), "{folder}");
                }
            }
        }
    }

    #[test]
    fn a_neighbour_of_a_place_is_none() {
        for (platform, path) in [
            (Platform::MacOs, "/Users/dev/.emacs.d/recentf"),
            (Platform::MacOs, "/Users/dev/.docker/config.json.bak"),
            (Platform::MacOs, "/Users/dev/.docker/cli-plugins/a/b"),
            (Platform::MacOs, "/Users/dev/.gradle/caches/x"),
            (Platform::MacOs, "/Users/dev/work/.gradle/init.gradle"),
            (Platform::MacOs, "/Users/dev/.jupyter/lab/x"),
            (Platform::MacOs, "/Users/dev/Library/Scripts/x.scpt"),
            (Platform::MacOs, "/Users/dev/.config/i3/config"),
            (Platform::MacOs, "/private/etc/ssh/ssh_known_hosts"),
            (Platform::MacOs, "/private/etc/hosts"),
            (Platform::MacOs, "/private/etc/postfix/generic"),
            (Platform::MacOs, "/private/etc/security/audit_control.bak"),
            (Platform::Linux, "/home/dev/.hammerspoon/init.lua"),
            (Platform::Linux, "/home/dev/.config/Code/User/globalStorage/x"),
            (Platform::Linux, "/home/dev/Library/Services/x"),
            (Platform::Linux, "/etc/docker/key.json"),
            (Platform::Linux, "/etc/zshrc"),
        ] {
            assert_eq!(planted_on(platform, path), None, "{path}");
        }
        assert!(holds_planted_on(Platform::MacOs, "/Users/dev/.gradle/caches").is_none());
        assert!(in_every_home(Platform::MacOs).any(|p| p == ".skhdrc") && !in_every_home(Platform::Linux).any(|p| p == ".skhdrc"));
    }
}
