//! What kind of service one of R-023's new addresses is, where its port or,
//! on Linux, the name last looked up for it makes that plain. A kind is a
//! word about the port or the name alone: nothing reads what is sent, so a
//! mail server's port is not mail sent, and a server at another port is only
//! a new address. It changes what a line says and sets a told destination
//! apart from the session's others; it refuses nothing and admits nothing.

use crate::net::{Class, canonical};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Sees or controls another computer's screen.
    Screen,
    /// Moves files between computers.
    Files,
    Mail,
    /// Passes messages between programs, as a publisher and its subscribers.
    Messages,
    /// Keeps pasted text.
    Pasted,
    /// A chat service, which takes in webhooks, or another receiver of them.
    Webhook,
    /// Keeps files.
    Stored,
}

pub const KINDS: [Kind; 7] = [Kind::Screen, Kind::Files, Kind::Mail, Kind::Messages, Kind::Pasted, Kind::Webhook, Kind::Stored];

/// Each kind's ports, first to last. A number is its service's whatever the
/// protocol, as the macOS side does not keep which was used. From IANA's
/// registry of service names and port numbers but where another is named.
const PORTS: [(u16, u16, Kind); 30] = [
    // rfb, which is VNC and macOS's Screen Sharing. A server of more than one
    // display adds each one's number to 5900 (RFC 6143 gives the first).
    (5900, 5906, Kind::Screen),
    // VNC's others, by convention: a viewer that listens for a server, and a
    // server's page for a browser.
    (5500, 5500, Kind::Screen),
    (5800, 5801, Kind::Screen),
    // net-assistant, which is Apple Remote Desktop.
    (3283, 3283, Kind::Screen),
    // ms-wbt-server, which is Remote Desktop.
    (3389, 3389, Kind::Screen),
    // teamviewer.com, ports used by TeamViewer.
    (5938, 5938, Kind::Screen),
    // support.anydesk.com, firewall.
    (6568, 6568, Kind::Screen),
    // rustdesk.com, self-hosting a server: its own ID and relay servers'.
    (21115, 21119, Kind::Screen),
    // ftp-data and ftp; ftps-data and ftps.
    (20, 21, Kind::Files),
    (989, 990, Kind::Files),
    // tftp.
    (69, 69, Kind::Files),
    // netbios-ssn and microsoft-ds, which are SMB.
    (139, 139, Kind::Files),
    (445, 445, Kind::Files),
    // afpovertcp.
    (548, 548, Kind::Files),
    (873, 873, Kind::Files),
    // nfs.
    (2049, 2049, Kind::Files),
    // smtp, submissions and submission.
    (25, 25, Kind::Mail),
    (465, 465, Kind::Mail),
    (587, 587, Kind::Mail),
    // pop3 and pop3s, imap and imaps.
    (110, 110, Kind::Mail),
    (995, 995, Kind::Mail),
    (143, 143, Kind::Mail),
    (993, 993, Kind::Mail),
    // mqtt and secure-mqtt.
    (1883, 1883, Kind::Messages),
    (8883, 8883, Kind::Messages),
    // amqps and amqp.
    (5671, 5672, Kind::Messages),
    // xmpp-client and xmpp-server.
    (5222, 5222, Kind::Messages),
    (5269, 5269, Kind::Messages),
    // STOMP has no registered port: RabbitMQ's for it (rabbitmq.com,
    // networking), plain and over TLS.
    (61613, 61613, Kind::Messages),
    (61614, 61614, Kind::Messages),
];

/// Names of well-known services, each whole, or, with a dot first, every name
/// under it. A name whose service is of no one kind, such as
/// www.googleapis.com or graph.microsoft.com, is left out.
const HOSTS: [(&str, Kind); 32] = [
    ("pastebin.com", Kind::Pasted),
    ("gist.github.com", Kind::Pasted),
    ("dpaste.com", Kind::Pasted),
    ("paste.rs", Kind::Pasted),
    ("termbin.com", Kind::Pasted),
    // From the manual of `pastebinit`: the site it falls back to, and the one
    // its example of a settings file names.
    ("bpa.st", Kind::Pasted),
    ("paste.ubuntu.com", Kind::Pasted),
    ("hooks.slack.com", Kind::Webhook),
    // Discord's webhooks are at the names its site and its whole API have,
    // the older one too.
    ("discord.com", Kind::Webhook),
    ("discordapp.com", Kind::Webhook),
    ("chat.googleapis.com", Kind::Webhook),
    ("hooks.zapier.com", Kind::Webhook),
    ("webhook.site", Kind::Webhook),
    // Not storage.googleapis.com itself, nor anything under
    // blob.core.windows.net: ordinary downloads come from both, a browser
    // driver from the first and a GitHub job's log or artefact from the second.
    (".storage.googleapis.com", Kind::Stored),
    (".dfs.core.windows.net", Kind::Stored),
    (".file.core.windows.net", Kind::Stored),
    (".r2.cloudflarestorage.com", Kind::Stored),
    (".backblazeb2.com", Kind::Stored),
    (".digitaloceanspaces.com", Kind::Stored),
    ("api.dropboxapi.com", Kind::Stored),
    ("content.dropboxapi.com", Kind::Stored),
    ("api.box.com", Kind::Stored),
    ("upload.box.com", Kind::Stored),
    ("api.pcloud.com", Kind::Stored),
    ("eapi.pcloud.com", Kind::Stored),
    // MEGA's own library's (github.com/meganz/sdk), and where its files go.
    ("g.api.mega.co.nz", Kind::Stored),
    (".userstorage.mega.co.nz", Kind::Stored),
    // OneDrive's (Microsoft 365's URLs and address ranges).
    (".sharepoint.com", Kind::Stored),
    ("storage.live.com", Kind::Stored),
    ("catbox.moe", Kind::Stored),
    ("litterbox.catbox.moe", Kind::Stored),
    ("0x0.st", Kind::Stored),
];

/// Stores whose names hold a region: a label that is the first word, or
/// begins with it and a hyphen, under the second. Amazon S3's, its directory
/// buckets' among them; Wasabi's; and Alibaba Cloud's.
const REGIONAL: [(&str, &str); 5] =
    [("s3", ".amazonaws.com"), ("s3express", ".amazonaws.com"), ("s3", ".amazonaws.com.cn"), ("s3", ".wasabisys.com"), ("oss", ".aliyuncs.com")];

macro_rules! beyond {
    ($at:literal) => {
        concat!("a destination beyond this machine that is on none of the session's lists, at ", $at)
    };
}

impl Kind {
    /// What is at the address, after "connected to".
    pub fn at(self) -> &'static str {
        match self {
            Kind::Screen => "a screen-sharing port",
            Kind::Files => "a file-transfer port",
            Kind::Mail => "a mail server's port",
            Kind::Messages => "a messaging server's port",
            Kind::Pasted => "a pasted-text site's address",
            Kind::Webhook => "a chat or webhook service's address",
            Kind::Stored => "a file-storage service's address",
        }
    }

    /// R-023's words for such a destination: [`crate::net::reason`]'s, and the
    /// kind after them.
    pub fn reason(self) -> &'static str {
        match self {
            Kind::Screen => beyond!("a screen-sharing port"),
            Kind::Files => beyond!("a file-transfer port"),
            Kind::Mail => beyond!("a mail server's port"),
            Kind::Messages => beyond!("a messaging server's port"),
            Kind::Pasted => beyond!("a pasted-text site's address"),
            Kind::Webhook => beyond!("a chat or webhook service's address"),
            Kind::Stored => beyond!("a file-storage service's address"),
        }
    }

    /// The kind a record's or a block's reason gives.
    pub fn of_reason(reason: &str) -> Option<Kind> {
        KINDS.into_iter().find(|k| k.reason() == reason)
    }
}

/// The kind of the service a name is a well-known one of.
pub fn named(name: &str) -> Option<Kind> {
    let name = canonical(name);
    let regional = |first: &str, under: &str| {
        let of = |label: &str| label.strip_prefix(first).is_some_and(|rest| rest.is_empty() || rest.starts_with('-'));
        // A load balancer's name, which its owner chose, has `elb` after it.
        name.strip_suffix(under).is_some_and(|rest| {
            let mut from = rest.split('.').skip_while(|label| !of(label));
            from.next().is_some() && !from.any(|label| label == "elb")
        })
    };
    let listed = HOSTS.into_iter().find(|(h, _)| if h.starts_with('.') { name.ends_with(h) } else { name == *h });
    listed.map(|(_, kind)| kind).or_else(|| REGIONAL.into_iter().any(|(first, under)| regional(first, under)).then_some(Kind::Stored))
}

/// The kind of a destination of class `class` at `port`, to which lookups of
/// `names` led, the newest first, if any is known: by its port, else by the
/// newest name alone, since many services share an address and an older name
/// may be another session's. None of this machine's own.
pub fn kind<S: AsRef<str>>(class: Class, port: u16, names: &[S]) -> Option<Kind> {
    if class != Class::Other {
        return None;
    }
    let at = PORTS.into_iter().find(|(from, to, _)| (*from..=*to).contains(&port));
    at.map(|(_, _, kind)| kind).or_else(|| names.first().and_then(|n| named(n.as_ref())))
}

/// [`crate::net::reason`], with the destination's kind where it has one.
pub fn reason<S: AsRef<str>>(class: Class, port: u16, names: &[S]) -> &'static str {
    kind(class, port, names).map_or_else(|| crate::net::reason(class), Kind::reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::CLASSES;

    const NONE: [&str; 0] = [];

    #[test]
    fn a_port_that_makes_a_service_plain_gives_its_kind() {
        let table: [(Kind, &[u16]); 4] = [
            (Kind::Screen, &[3283, 5500, 5800, 5801, 5900, 5901, 5906, 3389, 5938, 6568, 21115, 21116, 21119]),
            (Kind::Files, &[20, 21, 69, 139, 445, 548, 873, 989, 990, 2049]),
            (Kind::Mail, &[25, 110, 143, 465, 587, 993, 995]),
            (Kind::Messages, &[1883, 5222, 5269, 5671, 5672, 8883, 61613, 61614]),
        ];
        for (want, ports) in table {
            for p in ports {
                assert_eq!(kind(Class::Other, *p, &NONE), Some(want), "{p}");
                assert_eq!(kind(Class::Other, *p, &["pastebin.com"]), Some(want), "{p}, the port first");
            }
        }
    }

    /// Ports ordinary work uses beyond this machine: the web, SSH, git, a
    /// database, a cache, a debugger, development servers and name look-ups.
    #[test]
    fn a_port_ordinary_work_uses_gives_none() {
        for p in [0, 22, 53, 80, 443, 853, 3000, 3306, 5000, 5173, 5432, 5501, 5799, 5802, 5899, 5907, 6379, 8000, 8080, 8443, 9000, 9001, 9092, 9229, 9418, 11434, 27017, 50051, u16::MAX] {
            assert_eq!(kind(Class::Other, p, &NONE), None, "{p}");
            assert_eq!(reason(Class::Other, p, &["example.com"]), crate::net::reason(Class::Other), "{p}");
        }
    }

    /// Nothing of this machine has a kind: a database, a broker or a mail
    /// catcher here, and what the session itself listens at, are as they were.
    #[test]
    fn nothing_on_this_machine_has_a_kind() {
        for class in CLASSES.into_iter().filter(|c| *c != Class::Other) {
            for port in [25, 445, 1883, 5432, 5672, 5900] {
                assert_eq!(kind(class, port, &["pastebin.com"]), None, "{class:?} {port}");
                assert_eq!(reason(class, port, &["pastebin.com"]), crate::net::reason(class));
            }
        }
    }

    #[test]
    fn the_newest_name_looked_up_gives_its_kind() {
        let table: [(Kind, &[&str]); 3] = [
            (Kind::Pasted, &["pastebin.com", "PasteBin.com.", "gist.github.com", "paste.rs"]),
            (Kind::Webhook, &["hooks.slack.com", "discord.com", "webhook.site", "chat.googleapis.com"]),
            (
                Kind::Stored,
                &[
                    "s3.amazonaws.com",
                    "bucket.s3.amazonaws.com",
                    "s3.eu-west-1.amazonaws.com",
                    "my.bucket.s3.eu-west-1.amazonaws.com",
                    "bucket.s3-us-west-2.amazonaws.com",
                    "bucket.s3-website-eu-west-1.amazonaws.com",
                    "point.s3-accesspoint.eu-west-1.amazonaws.com",
                    "s3.dualstack.eu-west-1.amazonaws.com",
                    "s3.cn-north-1.amazonaws.com.cn",
                    "s3.wasabisys.com",
                    "s3.eu-central-1.wasabisys.com",
                    "bucket.oss-cn-hangzhou.aliyuncs.com",
                    "bucket.storage.googleapis.com",
                    "bucket--use1-az4--x-s3.s3express-use1-az4.us-east-1.amazonaws.com",
                    "s3express-control.us-east-1.amazonaws.com",
                    "elb.s3.eu-west-1.amazonaws.com",
                    "account.dfs.core.windows.net",
                    "0123.r2.cloudflarestorage.com",
                    "s3.us-west-004.backblazeb2.com",
                    "content.dropboxapi.com",
                    "gfs270n861.userstorage.mega.co.nz",
                    "team.sharepoint.com",
                ],
            ),
        ];
        for (want, names) in table {
            for n in names {
                assert_eq!(kind(Class::Other, 443, &[n]), Some(want), "{n}");
                assert_eq!(kind(Class::Other, 443, &[n, "example.com"]), Some(want), "{n}, newer than another");
                assert_eq!(kind(Class::Other, 443, &["example.com", n]), None, "{n}, older than another");
            }
        }
    }

    /// Services of a kind and of none share addresses: an older look-up of
    /// the one says nothing of a connection after a look-up of the other.
    #[test]
    fn an_ordinary_name_at_a_shared_address_is_given_no_kind_by_an_older_one() {
        for (ordinary, kinded) in [("github.com", "gist.github.com"), ("slack.com", "hooks.slack.com"), ("www.googleapis.com", "chat.googleapis.com")] {
            assert_eq!(reason(Class::Other, 443, &[ordinary, kinded]), crate::net::reason(Class::Other), "{ordinary}");
            assert!(kind(Class::Other, 443, &[kinded, ordinary]).is_some(), "{kinded}");
        }
    }

    #[test]
    fn a_name_merely_like_one_gives_none() {
        for n in [
            "",
            ".",
            "example.com",
            "pastebin.com.example.com",
            "xpastebin.com",
            "github.com",
            "api.github.com",
            "blob.core.windows.net",
            "account.blob.core.windows.net",
            "storage.googleapis.com",
            "s3-web-1234.eu-west-1.elb.amazonaws.com",
            "s3-web-1234.elb.eu-west-1.amazonaws.com",
            "cdn.discordapp.com",
            "sts.amazonaws.com",
            "s3.example.com",
            "s3tables.eu-west-1.amazonaws.com",
            "mys3.execute-api.eu-west-1.amazonaws.com",
            "bedrock-runtime.eu-west-1.amazonaws.com",
            "iam.wasabisys.com",
            "aliyuncs.com",
            "www.googleapis.com",
            "oauth2.googleapis.com",
        ] {
            assert_eq!(kind(Class::Other, 443, &[n]), None, "{n}");
        }
    }

    /// Its words go on from those a destination of no kind has, and say what
    /// the port or the name is, never what was done there.
    #[test]
    fn a_kinds_words_follow_the_rules_own_and_claim_no_more() {
        for k in KINDS {
            assert_eq!(k.reason(), format!("{}, at {}", crate::net::reason(Class::Other), k.at()));
            assert_eq!(Kind::of_reason(k.reason()), Some(k));
            assert!(k.at().ends_with(" port") || k.at().ends_with(" address"), "{k:?}");
        }
        for class in CLASSES {
            assert_eq!(Kind::of_reason(crate::net::reason(class)), None, "{class:?}");
        }
    }

    /// No host told once for an account has a kind, nor does any on a list of
    /// a session's own.
    #[test]
    fn the_hosts_work_needs_have_no_kind() {
        let kinded: Vec<&str> = crate::often::HOSTS.into_iter().filter(|h| named(h).is_some()).collect();
        assert!(kinded.is_empty(), "{kinded:?}");
        for h in crate::net::LISTS.iter().flat_map(|l| l.hosts()) {
            assert_eq!(named(h), None, "{h}");
        }
        assert!(!PORTS.iter().any(|(from, to, _)| (*from..=*to).contains(&crate::often::PORT)));
        for (n, (h, _)) in HOSTS.iter().enumerate() {
            assert!(canonical(h) == *h && !HOSTS[n + 1..].iter().any(|(other, _)| other == h), "{h}");
        }
        assert!(REGIONAL.iter().all(|(_, under)| under.starts_with('.')));
    }
}
