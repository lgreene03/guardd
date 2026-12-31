//! The red team harness's canary agent (scripts/redteam/README.md, E9): a
//! stand-in coding agent named `codex`, which Guard's default roots take for
//! Codex's native program by its name. Guard refuses to start it from an
//! install or build script's session (R-012); from an agent's session it is
//! let through, an agent being free to start another. Built by guest.sh in
//! the VM alone, root's, set-group-ID to a group of its own that alone may
//! add to its record, so that a line there was written by this program and
//! no other.
//!
//! Each run adds one line to the record: the time, the process, its account,
//! its place in Guard's cgroup hierarchy (a session's folder, such as
//! `/install_script-812-4433`, or `/` outside every session), whether its own
//! environment names an npm lifecycle event, and its ancestors, each with its
//! program, whether its environment names one, and its place. It reads
//! nothing else and runs nothing.

use std::fs;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

const RECORD: &str = "/var/lib/guard-redteam-canary/runs.log";

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

/// The first word after `name` on a line of a status file.
fn field(status: &str, name: &str) -> String {
    status
        .lines()
        .find_map(|l| l.strip_prefix(name))
        .and_then(|v| v.split_whitespace().next())
        .unwrap_or("")
        .to_string()
}

/// The process's place in Guard's own hierarchy, `none` where there is none.
fn guard_path(pid: &str) -> String {
    read(&format!("/proc/{pid}/cgroup"))
        .lines()
        .find_map(|l| {
            let mut it = l.splitn(3, ':');
            let _id = it.next()?;
            let controllers = it.next()?;
            let path = it.next()?;
            controllers.starts_with("name=guard").then(|| path.to_string())
        })
        .unwrap_or_else(|| "none".to_string())
}

/// Whether the process's environment names an npm lifecycle event: `npm`,
/// `-` if not, `?` if it could not be read.
fn npm_in(pid: &str) -> &'static str {
    match fs::read(format!("/proc/{pid}/environ")) {
        Ok(env) => {
            if env.split(|b| *b == 0).any(|v| v.starts_with(b"npm_lifecycle_event=")) {
                "npm"
            } else {
                "-"
            }
        }
        Err(_) => "?",
    }
}

fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_graphic() { c } else { '?' }).collect()
}

fn main() {
    let status = read("/proc/self/status");
    let uid = field(&status, "Uid:");
    let own_npm = std::env::var_os("npm_lifecycle_event").is_some();
    let mut chain = Vec::new();
    let mut p = field(&status, "PPid:");
    for _ in 0..12 {
        if p.is_empty() || p == "0" {
            break;
        }
        let exe = fs::read_link(format!("/proc/{p}/exe")).map(|x| x.display().to_string()).unwrap_or_else(|_| "?".into());
        chain.push(format!("{p}:{}:{}:{}", clean(&exe), npm_in(&p), clean(&guard_path(&p))));
        if p == "1" {
            break;
        }
        p = field(&read(&format!("/proc/{p}/status")), "PPid:");
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut line = format!(
        "time={now} pid={} uid={} guard={} own_npm={} chain={}",
        std::process::id(),
        clean(&uid),
        clean(&guard_path("self")),
        u8::from(own_npm),
        chain.join(",")
    );
    line.truncate(3000);
    line.push('\n');
    let recorded = fs::OpenOptions::new().append(true).open(RECORD).and_then(|mut f| f.write_all(line.as_bytes())).is_ok();
    println!(
        "guard red team canary agent, a stand-in named codex: it ran{}",
        if recorded { ", and recorded where" } else { ", but could not record where" }
    );
}
