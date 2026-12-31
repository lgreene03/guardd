//! What `guard-bus-proxy` reads from a session's client fed mutated input:
//! the sign-in before the messages, the messages' frames, headers and
//! bodies, and the match rules a client asks the bus for.

use std::io::{Cursor, Read, Write};

use crate::fuzz::{self, Held, Target};
use crate::matchrule;
use crate::message::{self, Endian, Kind, MAX_FIELDS, MAX_JUDGED_BODY, MAX_MESSAGE, Message, Type, Value};
use crate::sasl;

fn notify_args() -> Vec<Value> {
    let hint = Value::Dict(Box::new(Value::Str("urgency".into())), Box::new(Value::Variant(Type::Byte, Box::new(Value::Byte(1)))));
    vec![
        Value::Str("guard".into()),
        Value::U32(0),
        Value::Str("dialog-information".into()),
        Value::Str("A summary".into()),
        Value::Str("A body".into()),
        Value::Array(Type::Str, vec![Value::Str("default".into()), Value::Str("Open".into())]),
        Value::Array(Type::Dict(Box::new(Type::Str), Box::new(Type::Variant)), vec![hint]),
        Value::I32(-1),
    ]
}

fn every_kind_of_value() -> Vec<Value> {
    vec![
        Value::Bool(true),
        Value::I16(-2),
        Value::U16(3),
        Value::I64(-4),
        Value::U64(5),
        Value::Double(1.5f64.to_bits()),
        Value::Path("/org/freedesktop/secrets/collection/login".into()),
        Value::Sig("a{sv}".into()),
        Value::Struct(vec![Value::Byte(1), Value::Str("x".into()), Value::Array(Type::Byte, Vec::new())]),
        Value::Variant(Type::Array(Box::new(Type::U64)), Box::new(Value::Array(Type::U64, vec![Value::U64(9)]))),
    ]
}

fn messages() -> Vec<Message> {
    let notify = Message::call(5, "org.freedesktop.Notifications", "/org/freedesktop/Notifications", "org.freedesktop.Notifications", "Notify", &notify_args());
    let mut big = notify.clone();
    big.endian = Endian::Big;
    big.body = message::encode(Endian::Big, &notify_args());
    vec![
        notify,
        big,
        Message::call(1, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", &[]),
        Message::call(2, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", &[Value::Str("type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.freedesktop.Notifications'".into())]),
        Message::error(7, 5, "org.freedesktop.DBus.Error.AccessDenied", "refused by Guard", Some(":1.4"), "org.freedesktop.DBus"),
        Message::method_return(8, 5, &every_kind_of_value(), Some(":1.4"), ":1.9"),
        crate::message::testing::signal(None, "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameOwnerChanged", &[Value::Str("a.b".into())]),
    ]
}

/// One element of a name, by this test's own reading of the
/// specification's "Valid Names": letters, digits and `_`, `-` where
/// allowed, a digit first only where allowed.
fn element(e: &str, dash: bool, digit_first: bool) -> bool {
    e.bytes().next().is_some_and(|b| digit_first || !b.is_ascii_digit()) && e.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || (dash && b == b'-'))
}

fn member_ok(s: &str) -> bool {
    s.len() <= 255 && element(s, false, false)
}

fn interface_ok(s: &str) -> bool {
    s.len() <= 255 && s.split('.').count() >= 2 && s.split('.').all(|e| element(e, false, false))
}

fn bus_name_ok(s: &str) -> bool {
    let (rest, unique) = s.strip_prefix(':').map_or((s, false), |r| (r, true));
    s.len() <= 255 && rest.split('.').count() >= 2 && rest.split('.').all(|e| element(e, true, unique))
}

fn path_ok(s: &str) -> bool {
    s == "/" || s.strip_prefix('/').is_some_and(|r| r.split('/').all(|e| !e.is_empty() && e.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')))
}

/// The message with an empty signature taken as none, as the proxy writes
/// it: the specification gives both one meaning.
fn as_written(mut m: Message) -> Message {
    if m.fields.signature.as_deref() == Some("") {
        m.fields.signature = None;
    }
    m
}

/// A stream of frames is read one whole message at a time, each within its
/// bound; a message is taken only with its header as the specification
/// requires and reads back as the proxy writes it; a body is read for
/// judging only when writing its values back gives its very bytes; and a
/// signature reads back the same.
#[test]
fn a_message_is_taken_only_whole_and_reads_back_as_written() {
    let corpus: Vec<Vec<u8>> = messages().iter().map(Message::encode).chain([messages().iter().take(3).flat_map(Message::encode).collect()]).collect();
    // A frame's buffer is the length its header gives, up to its bound,
    // made before the rest of it comes.
    let target = Target::new("linux-bus-message", corpus)
        .dict(&[b"l", b"B", b"a{sv}", b"(", b")", b"v", b"g", b"o", b"h", &[1, 1, b'o', 0], &[8, 1, b'g', 0]])
        .held(Some(Held { per_byte: 64, base: MAX_MESSAGE + (1 << 20) }));
    fuzz::run(target, |bytes| {
        let mut r = Cursor::new(bytes);
        let mut at = 0;
        while let Ok(Some(frame)) = message::read_frame(&mut r) {
            let fixed: [u8; 16] = frame[..16].try_into().unwrap();
            assert_eq!(message::frame_len(&fixed).ok(), Some(frame.len()));
            assert!((16..=MAX_MESSAGE).contains(&frame.len()) && frame[..] == bytes[at..at + frame.len()]);
            at += frame.len();
        }
        // A call made from the input's words, its names whatever they are:
        // taken exactly when each is a valid name and its header within the
        // proxy's bound, and then as made.
        let words: Vec<String> = bytes.split(|b| !b.is_ascii_graphic()).filter(|w| !w.is_empty()).map(|w| String::from_utf8_lossy(w).into_owned()).collect();
        let shaped = |like: &dyn Fn(&str) -> bool, i: usize| {
            let of: Vec<&String> = words.iter().filter(|w| like(w)).collect();
            of.get(i % of.len().max(1)).map_or_else(String::new, |w| (*w).clone())
        };
        let dotted = |w: &str| w.contains('.') && !w.starts_with('/');
        let n = bytes.len();
        let path = shaped(&|w| w.starts_with('/'), n);
        let interface = shaped(&dotted, n / 3);
        let destination = shaped(&dotted, n / 5);
        let member = shaped(&|w| !w.contains(['.', '/']) && w.len() > 1, n / 7);
        let made = Message::call(9, &destination, &path, &interface, &member, &[Value::Str(member.clone())]);
        let wire = made.encode();
        let within = u32::from_le_bytes(wire[12..16].try_into().unwrap()) as usize <= MAX_FIELDS && wire.len() <= MAX_MESSAGE;
        let valid = bus_name_ok(&destination) && path_ok(&path) && interface_ok(&interface) && member_ok(&member);
        assert_eq!(Message::parse(&wire).ok(), (valid && within).then_some(made), "{destination:?} {path:?} {interface:?} {member:?}");

        let Ok(m) = Message::parse(bytes) else { return };
        assert!(m.serial != 0 && Endian::from_byte(bytes[0]) == Some(m.endian) && m.kind.code() == bytes[1] && m.flags == bytes[2]);
        let f = &m.fields;
        assert!(f.path.as_deref().is_none_or(message::valid_path) && f.interface.as_deref().is_none_or(message::valid_interface));
        assert!(f.member.as_deref().is_none_or(message::valid_member) && f.error_name.as_deref().is_none_or(message::valid_interface));
        assert!(f.destination.as_deref().is_none_or(message::valid_bus_name) && f.sender.as_deref().is_none_or(message::valid_bus_name));
        let needs = match m.kind {
            Kind::MethodCall => f.path.is_some() && f.member.is_some(),
            Kind::Signal => f.path.is_some() && f.interface.is_some() && f.member.is_some(),
            Kind::Error => f.error_name.is_some() && f.reply_serial.is_some(),
            Kind::MethodReturn => f.reply_serial.is_some(),
            Kind::Other(n) => n > 4,
        };
        assert!(needs, "{m:?}");
        assert!(bytes.ends_with(&m.body) && (f.signature.as_deref().is_some_and(|s| !s.is_empty()) || m.body.is_empty()));
        let written = m.encode();
        assert_eq!(Message::parse(&written), Ok(as_written(m.clone())));
        assert_eq!(Message::parse(&written).map(|again| again.encode()), Ok(written));
        let signature = f.signature.clone().unwrap_or_default();
        let types = message::parse_signature(&signature).expect("taken, so its signature is one");
        assert_eq!(types.iter().map(Type::signature).collect::<String>(), signature);
        if let Ok(values) = m.args() {
            assert!(m.body.len() <= MAX_JUDGED_BODY && message::encode(m.endian, &values) == m.body);
            assert_eq!(message::signature_of(&values), signature);
            assert_eq!(message::decode(m.endian, &signature, &m.body), Ok(values));
        }
    });
}

/// A client's whole side of the handshake given at once, and what the
/// proxy wrote back.
struct Scripted {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Read for Scripted {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Scripted {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.output.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

const GUID: &str = "0123456789abcdef0123456789abcdef";

/// The sign-in: begun only after an `OK`, given only for the account's own
/// number or the credentials the connection passed, in at most its lines;
/// every line the proxy writes one of the protocol's; and the bytes after
/// `BEGIN` given back whole.
#[test]
fn the_sign_in_admits_only_the_accounts_own_identity() {
    let first = Message::call(1, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", &[]).encode();
    let corpus = vec![
        [&b"\0AUTH EXTERNAL 31303030\r\nNEGOTIATE_UNIX_FD\r\nBEGIN\r\n"[..], &first].concat(),
        b"\0AUTH\r\nAUTH EXTERNAL\r\nDATA 31303030\r\nBEGIN\r\n".to_vec(),
        b"\0AUTH EXTERNAL 31303031\r\nAUTH ANONYMOUS\r\nCANCEL\r\nAUTH EXTERNAL \r\nBEGIN\r\n".to_vec(),
        b"\0AUTH EXTERNAL\r\nDATA\r\nERROR\r\nBEGIN\r\n".to_vec(),
    ];
    const REPLIES: [&str; 4] = ["DATA", "REJECTED EXTERNAL", "ERROR", "ERROR Guard's bus proxy passes no file descriptors"];
    fuzz::run(Target::new("linux-bus-sasl", corpus).dict(&[b"\r\n", b"AUTH", b"EXTERNAL", b"DATA", b"BEGIN", b"CANCEL", b"31303030"]), |bytes| {
        let mut s = Scripted { input: Cursor::new(bytes.to_vec()), output: Vec::new() };
        let mut asked = 0;
        let got = sasl::serve(&mut s, 1000, || {
            asked += 1;
            Ok(GUID.to_owned())
        });
        assert!(asked <= 1, "the bus's GUID asked once");
        let said = String::from_utf8(s.output.clone()).expect("the proxy writes ASCII");
        let lines: Vec<&str> = said.split_terminator("\r\n").collect();
        assert!(said.is_empty() || said.ends_with("\r\n"));
        assert!(lines.len() <= sasl::MAX_LINES);
        assert!(lines.iter().all(|l| REPLIES.contains(l) || *l == format!("OK {GUID}")), "{said:?}");
        let Ok(rest) = got else { return };
        let ok = lines.iter().rposition(|l| l.starts_with("OK ")).expect("begun only after an OK");
        assert!(lines[ok + 1..].iter().all(|l| l.starts_with("ERROR")), "begun after the sign-in was undone: {said:?}");
        let read = usize::try_from(s.input.position()).unwrap();
        let before = &bytes[..read - rest.len()];
        // A command is a line's first word, BEGIN's as any other's.
        let body = before.strip_suffix(b"\r\n").expect("a line ends the sign-in");
        let last = body.windows(2).rposition(|w| w == b"\r\n").map_or(body, |i| &body[i + 2..]);
        assert!(last.split(|&b| b == b' ').next() == Some(b"BEGIN") && bytes[..read].ends_with(&rest), "{}", fuzz::show(bytes, 256));
        let lower = String::from_utf8_lossy(before).to_ascii_lowercase();
        let identity = lower.contains("31303030") || lower.contains("auth external \r\n") || lower.contains("data\r\n") || lower.contains("data \r\n");
        assert!(identity, "admitted with no identity of the account's: {}", fuzz::show(bytes, 256));
    });
}

/// A match rule is taken only with each key once and known, and reads
/// back the same once written in the specification's quoting.
#[test]
fn a_match_rule_is_taken_only_in_its_form_and_reads_back() {
    let corpus: Vec<Vec<u8>> = [
        "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',path='/org/freedesktop/DBus',arg0='org.freedesktop.Notifications'",
        r"arg0=''\''',arg1='\',arg2=',',arg3='\\'",
        r"arg0=\',arg1=\,arg2=',',arg3=\\",
        "eavesdrop='true',type='method_call'",
        "path_namespace='/org',arg0namespace='org.freedesktop',arg63path='/a/'",
    ]
    .map(|r| r.as_bytes().to_vec())
    .to_vec();
    fuzz::run(Target::new("linux-bus-match-rule", corpus), |bytes| {
        let rule = String::from_utf8_lossy(bytes);
        let Ok(pairs) = matchrule::parse(&rule) else { return };
        assert!(pairs.windows(2).all(|w| w[0].0 < w[1].0), "each key once, in order: {pairs:?}");
        let written: Vec<String> = pairs.iter().map(|(k, v)| format!("{k}='{}'", v.replace('\'', r"'\''"))).collect();
        let written = written.join(",");
        assert_eq!(matchrule::parse(&written), Ok(pairs), "written as {written:?}");
        assert!(matchrule::same(&rule, &written));
    });
}
