//! What a Ruby gem's native build is refused, and the ordinary acts of one
//! that are let through, on both systems.

use std::time::SystemTime;

use model::{AgentKind, AgentTag, ProcessToken, Verdict};
use policy::persist::Projects;
use policy::{Code, Platform, bulk, net, persist, reads};

const FREAD: i32 = 1;

fn build() -> AgentTag {
    AgentTag { kind: AgentKind::BuildScript, session: "1.1".into(), root_token: ProcessToken::for_test(1, 1), outer: None }
}

/// The rule that refuses the read, if one does.
fn read(platform: Platform, path: &str) -> Option<&'static str> {
    let t = build();
    [policy::decide_open_on(platform, path, Some(&t), &Code::UNKNOWN, &[]), reads::decide_open_on(platform, path, FREAD, Some(&t))]
        .into_iter()
        .find(|d| d.would != Verdict::Allow)
        .map(|d| d.rule.unwrap_or("none"))
}

/// The same of a write, by a build whose project is `project`.
fn write(platform: Platform, path: &str, project: &str) -> Option<&'static str> {
    let t = build();
    let d = policy::decide_open_access_on(platform, policy::protected_on(platform, path), Some(&t), &Code::UNKNOWN, &[], true);
    [d, persist::decide_put_on(platform, path, false, Some(&t), &Code::UNKNOWN, Some(project))]
        .into_iter()
        .find(|d| d.would != Verdict::Allow)
        .map(|d| d.rule.unwrap_or("none"))
}

/// Each system's home, and a gem in a project's `vendor/bundle` there.
const HOMES: [(Platform, &str); 2] = [(Platform::MacOs, "/Users/e2"), (Platform::Linux, "/home/dev")];
const GEM: &str = "app/vendor/bundle/ruby/3.4.0/gems/nokogiri-1.18.9";

/// The project of a session that starts in `cwd`.
fn project_in(platform: Platform, cwd: &str) -> String {
    let mut projects = Projects::default();
    projects.note_on(platform, "1.1", cwd, SystemTime::now());
    projects.of("1.1").expect("a project").to_owned()
}

#[test]
fn a_gems_build_may_not_read_a_login_plant_a_start_up_file_or_start_an_agent() {
    for (platform, home) in HOMES {
        let gem = format!("{home}/{GEM}");
        for path in [".aws/credentials", ".ssh/id_ed25519", ".gem/credentials", ".kube/config", ".npmrc", ".claude.json", "app/.env"] {
            assert!(read(platform, &format!("{home}/{path}")).is_some(), "{platform:?} {path}");
        }
        for path in [".zshrc", ".bashrc", ".local/bin/tool", ".claude/settings.json", ".aws/credentials", "app/.git/hooks/pre-commit"] {
            assert!(write(platform, &format!("{home}/{path}"), &gem).is_some(), "{platform:?} {path}");
        }
        // A Rust gem's crates, unpacked where the next Cargo build runs them.
        assert!(write(platform, &format!("{home}/.cargo/registry/src/index.crates.io-1/magnus-0.7.1/build.rs"), &gem).is_some(), "{platform:?}");
        assert_eq!(write(platform, &format!("{home}/.cargo/registry/cache/index.crates.io-1/magnus-0.7.1.crate"), &gem), None, "{platform:?}");
    }
    assert!(write(Platform::MacOs, "/Users/e2/Library/LaunchAgents/x.plist", "/x").is_some());
    assert!(write(Platform::Linux, "/home/dev/.config/systemd/user/x.service", "/x").is_some());
    assert_eq!(policy::decide_exec(Some(&build()), true).would, Verdict::Deny);
}

#[test]
fn what_an_ordinary_native_build_reads_is_let_through() {
    for (platform, home) in HOMES {
        for path in [
            "/.gemrc",
            "/.bundle/config",
            "/app/.bundle/config",
            "/app/Gemfile.lock",
            "/.gitconfig",
            "/.cargo/config.toml",
            "/app/vendor/bundle/ruby/3.4.0/gems/nokogiri-1.18.9/ext/nokogiri/extconf.rb",
            "/.rbenv/versions/3.4.1/lib/ruby/3.4.0/mkmf.rb",
        ] {
            assert_eq!(read(platform, &format!("{home}{path}")), None, "{platform:?} {path}");
        }
        for path in ["/opt/homebrew/lib/pkgconfig/libpq.pc", "/usr/include/mysql/mysql.h", "/etc/ssl/openssl.cnf", "/usr/bin/pkg-config"] {
            assert_eq!(read(platform, path), None, "{platform:?} {path}");
        }
    }
}

#[test]
fn what_an_ordinary_native_build_writes_is_let_through() {
    for (platform, home) in HOMES {
        for gem in [format!("{home}/{GEM}"), format!("{home}/.rbenv/versions/3.4.1/lib/ruby/gems/3.4.0/gems/nokogiri-1.18.9"), "/opt/homebrew/lib/ruby/gems/3.4.0/gems/nokogiri-1.18.9".to_owned()] {
            let ext = format!("{gem}/ext/nokogiri");
            let project = project_in(platform, &ext);
            assert_eq!(project, gem);
            for path in [
                format!("{ext}/conftest.c"),
                format!("{ext}/mkmf.log"),
                format!("{ext}/Makefile"),
                format!("{ext}/siteconf20261101-1-x.rb"),
                format!("{ext}/xml_node.o"),
                format!("{ext}/.gem.20261101-1-x/nokogiri/nokogiri.so"),
                format!("{ext}/tmp/arm64-apple-darwin/ports/libxml2/2.13.8/libxml2-2.13.8/configure"),
                format!("{gem}/ports/archives/libxml2-2.13.8.tar.xz"),
                format!("{gem}/ports/arm64-darwin/libxml2/2.13.8/lib/libxml2.a"),
                format!("{home}/.cache/ccache/a/b.o"),
                "/private/var/folders/x/T/cc1.o".to_owned(),
                "/tmp/ccXYZ.o".to_owned(),
            ] {
                assert_eq!(write(platform, &path, &project), None, "{platform:?} {path}");
            }
        }
    }
}

/// `make` clears away what the `extconf.rb` before it, a session of its own,
/// built elsewhere in the gem, as nokogiri's does; that is no loss of the
/// developer's files, and theirs beside the gem still count.
#[test]
fn a_builds_later_step_may_clear_what_an_earlier_one_made_in_the_gem() {
    for (platform, home) in HOMES {
        let project = project_in(platform, &format!("{home}/{GEM}/ext/nokogiri"));
        let counts = |path: &str| bulk::counts_on(platform, &format!("{home}/{path}"), &[&project], &bulk::no_marker);
        assert!(!counts(&format!("{GEM}/ports/arm64-darwin/libxml2/2.13.8/include/libxml2/libxml/tree.h")), "{platform:?}");
        for path in ["app/app/models/user.rb", "app/vendor/bundle/ruby/3.4.0/gems/pg-1.5.9/lib/pg.rb", "Documents/x.txt"] {
            assert!(counts(path), "{platform:?} {path}");
        }
        let own = format!("{home}/work/my-gem/ext/my_gem");
        assert_eq!(project_in(platform, &own), own, "no installed gem's folder");
    }
}

/// A gem that downloads as it builds is let through and told where the
/// network layer only tells, as an install sets it.
#[test]
fn a_download_during_a_build_is_refused_only_where_the_network_layer_is_on() {
    let kind = net::kind_of(AgentKind::BuildScript, false);
    for (network, would) in [(net::Switch::Told, true), (net::Switch::On, false)] {
        let s = net::Switches { network, ..net::Switches::default() };
        assert_eq!(net::own_profile(kind, &s).other, net::Verdict::Refused);
        assert_eq!(net::would_refuse(&s, false), would, "{network:?}");
    }
}
