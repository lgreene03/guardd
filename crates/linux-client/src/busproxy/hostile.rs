//! The bus proxy's readers fed what a hostile session can send it, since a
//! session connects to the proxy in place of its bus: the handshake
//! (`sasl.rs`), frames (`message::read_frame`), headers, signatures and
//! bodies (`message.rs`), match rules (`matchrule.rs`), and what the filter
//! makes of whatever parses (`filter.rs`). Frames cut at every byte and
//! split across reads, lengths at 0, 1, the cap and past it, values nested
//! to the limits and past them, signatures at their length limits, arrays
//! whose length disagrees with their content, padding that is not nul, the
//! byte order changing from one message to the next, header fields repeated
//! or of the wrong type, and tens of thousands of mutated messages from a
//! seeded generator of this file's own. Each case is held to a time bound,
//! on a thread of its own, so a loop fails the test rather than hanging it.

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::sync::mpsc;
use std::time::Duration;

use super::filter::{self, BUS, BUS_PATH, NOTIFICATIONS, NOTIFICATIONS_PATH, Owners, PROPERTIES, SECRET_ITEM, SECRET_SERVICE, SECRETS, SECRETS_PATH, Verdict};
use super::matchrule;
use super::message::{self, Endian, Fields, Kind, MAX_DEPTH, MAX_FIELDS, MAX_JUDGED_BODY, MAX_MESSAGE, Message, Type, Value};
use super::sasl;

// ---- the generator ----

/// SplitMix64: a seeded generator, so every case can be made again from
/// its number.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed ^ 0xb05_9e7a_0000_0001)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }

    fn byte(&mut self) -> u8 {
        self.next() as u8
    }

    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

/// Lengths a hostile writer reaches for: about the bytes left, the caps,
/// and the edges of four bytes.
fn interesting(left: usize) -> [u32; 18] {
    let l = left as u32;
    [
        0,
        1,
        2,
        3,
        4,
        7,
        8,
        l.wrapping_sub(1),
        l,
        l.wrapping_add(1),
        0x7f,
        0xff,
        MAX_FIELDS as u32,
        MAX_FIELDS as u32 + 1,
        message::MAX_ARRAY as u32 + 1,
        MAX_MESSAGE as u32,
        0x8000_0000,
        u32::MAX,
    ]
}

/// One to four changes to `input`: a bit flipped, a byte set, a length
/// written over four aligned bytes in either byte order, bytes put in, taken
/// out or repeated, the end cut, or another message's tail put on.
fn mutate(rng: &mut Rng, input: &[u8], others: &[Vec<u8>]) -> Vec<u8> {
    let mut b = input.to_vec();
    for _ in 0..1 + rng.below(4) {
        let at = rng.below(b.len() + 1);
        match rng.below(10) {
            0 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] ^= 1 << rng.below(8);
            }
            1 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] = *rng.pick(&[0, 1, b'l', b'B', b'v', b'a', b'(', b'{', 0x7f, 0x80, 0xff]);
            }
            2 | 3 if b.len() >= 4 => {
                let i = rng.below(b.len() / 4) * 4;
                let v = interesting(b.len() - i)[rng.below(18)];
                let bytes = if rng.below(2) == 0 { v.to_le_bytes() } else { v.to_be_bytes() };
                b[i..i + 4].copy_from_slice(&bytes);
            }
            4 => {
                let n = 1 + rng.below(8);
                let bytes: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
                b.splice(at..at, bytes);
            }
            5 if at < b.len() => {
                let end = (at + 1 + rng.below(8)).min(b.len());
                b.drain(at..end);
            }
            6 => b.truncate(at),
            7 if at < b.len() => {
                let end = (at + 1 + rng.below(16)).min(b.len());
                let copy = b[at..end].to_vec();
                b.splice(at..at, copy);
            }
            8 if !others.is_empty() => {
                let o = rng.pick(others);
                let from = rng.below(o.len() + 1);
                b.truncate(at);
                b.extend_from_slice(&o[from..]);
            }
            _ => {
                if let Some(x) = b.get_mut(at) {
                    *x = rng.byte();
                }
            }
        }
    }
    b
}

/// Run `cases` cases on a thread of their own, each given its number, and
/// fail, naming the case, if one takes longer than `each` or panics.
fn bounded(name: &str, cases: usize, each: Duration, f: impl Fn(usize) + Send + 'static) {
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            for i in 0..cases {
                f(i);
                if tx.send(i).is_err() {
                    return;
                }
            }
        })
        .unwrap();
    for i in 0..cases {
        match rx.recv_timeout(each) {
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("{name}: case {i} ran past {each:?}"),
            Err(mpsc::RecvTimeoutError::Disconnected) => match worker.join() {
                Err(p) => std::panic::resume_unwind(p),
                Ok(()) => panic!("{name}: the cases stopped at {i}"),
            },
        }
    }
    worker.join().unwrap();
}

/// A reader that hands out what it holds in pieces of the sizes given, in
/// turn, with every third read interrupted where asked.
struct Pieces {
    data: Vec<u8>,
    at: usize,
    sizes: Vec<usize>,
    turn: usize,
    interrupt: bool,
}

impl Pieces {
    fn new(data: Vec<u8>, sizes: Vec<usize>, interrupt: bool) -> Pieces {
        Pieces { data, at: 0, sizes, turn: 0, interrupt }
    }
}

impl Read for Pieces {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.turn += 1;
        if self.interrupt && self.turn % 3 == 1 {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "a signal"));
        }
        let size = self.sizes[self.turn % self.sizes.len()].max(1);
        let n = size.min(buf.len()).min(self.data.len() - self.at);
        buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

// ---- messages, built here byte by byte ----

const PATH: u8 = 1;
const INTERFACE: u8 = 2;
const MEMBER: u8 = 3;
const ERROR_NAME: u8 = 4;
const REPLY_SERIAL: u8 = 5;
const DESTINATION: u8 = 6;
const SENDER: u8 = 7;
const SIGNATURE: u8 = 8;
const UNIX_FDS: u8 = 9;

fn put32(e: Endian, v: u32) -> [u8; 4] {
    match e {
        Endian::Little => v.to_le_bytes(),
        Endian::Big => v.to_be_bytes(),
    }
}

fn get32(e: Endian, b: &[u8]) -> u32 {
    let b: [u8; 4] = b[..4].try_into().unwrap();
    match e {
        Endian::Little => u32::from_le_bytes(b),
        Endian::Big => u32::from_be_bytes(b),
    }
}

/// `v` marshalled where it starts `at` bytes from the message's first byte:
/// the codec counts alignment from its own start, so as many bytes go first
/// as `at` is past a multiple of 8, and are taken off.
fn value_at(e: Endian, at: usize, v: &Value) -> Vec<u8> {
    let k = at % 8;
    let mut vals = vec![Value::Byte(0); k];
    vals.push(v.clone());
    message::encode(e, &vals)[k..].to_vec()
}

/// A message put together with each header field as given, in the order
/// given, each marshalled at its place, then the body as given.
fn raw(e: Endian, kind: u8, flags: u8, serial: u32, fields: &[(u8, Value)], body: &[u8]) -> Vec<u8> {
    let mut b = vec![e.byte(), kind, flags, 1];
    b.extend_from_slice(&put32(e, body.len() as u32));
    b.extend_from_slice(&put32(e, serial));
    b.extend_from_slice(&[0; 4]);
    for (code, v) in fields {
        while !b.len().is_multiple_of(8) {
            b.push(0);
        }
        b.push(*code);
        let sig = v.type_of().signature();
        b.push(sig.len() as u8);
        b.extend_from_slice(sig.as_bytes());
        b.push(0);
        let at = b.len();
        b.extend(value_at(e, at, v));
    }
    let n = (b.len() - 16) as u32;
    b[12..16].copy_from_slice(&put32(e, n));
    while !b.len().is_multiple_of(8) {
        b.push(0);
    }
    b.extend_from_slice(body);
    b
}

fn st(s: &str) -> Value {
    Value::Str(s.to_owned())
}

fn path(s: &str) -> Value {
    Value::Path(s.to_owned())
}

/// A call as this codec writes it, in byte order `e`.
fn call(e: Endian, serial: u32, dest: &str, at: &str, iface: &str, member: &str, args: &[Value]) -> Message {
    let mut m = Message::call(serial, dest, at, iface, member, args);
    m.endian = e;
    m.body = message::encode(e, args);
    m
}

fn hint(k: &str, v: Value) -> Value {
    Value::Dict(Box::new(st(k)), Box::new(Value::Variant(v.type_of(), Box::new(v))))
}

fn notify_args() -> Vec<Value> {
    let image = Value::Struct(vec![
        Value::I32(2),
        Value::I32(2),
        Value::I32(8),
        Value::Bool(true),
        Value::I32(8),
        Value::I32(4),
        Value::Array(Type::Byte, (0..16).map(Value::Byte).collect()),
    ]);
    let nested = Value::Variant(Type::Array(Box::new(Type::U64)), Box::new(Value::Array(Type::U64, vec![Value::U64(1), Value::U64(u64::MAX)])));
    vec![
        st("make"),
        Value::U32(0),
        st("dialog-information"),
        st("Built"),
        st("caf\u{e9} is ready"),
        Value::Array(Type::Str, vec![st("default"), st("Open")]),
        Value::Array(
            Type::Dict(Box::new(Type::Str), Box::new(Type::Variant)),
            vec![hint("urgency", Value::Byte(1)), hint("category", st("transfer")), hint("image-data", image), hint("x-nest", nested), hint("x-time", Value::I64(-5))],
        ),
        Value::I32(-1),
    ]
}

const ITEM: &str = "/org/freedesktop/secrets/collection/login/1";

/// The messages mutated: each kind a session's programs send, and what the
/// bus sends back, as this codec writes them, each in one byte order then
/// the other.
fn messages() -> Vec<Message> {
    let [little, big] = [Endian::Little, Endian::Big].map(messages_in);
    little.into_iter().zip(big).flat_map(|(l, b)| [l, b]).collect()
}

fn messages_in(e: Endian) -> Vec<Message> {
    let mut v = vec![
        call(e, 1, BUS, BUS_PATH, BUS, "Hello", &[]),
        call(e, 2, BUS, BUS_PATH, BUS, "GetNameOwner", &[st(NOTIFICATIONS)]),
        call(e, 3, BUS, BUS_PATH, BUS, "AddMatch", &[st("type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.freedesktop.Notifications'")]),
        call(e, 4, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "Notify", &notify_args()),
        call(e, 5, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "CloseNotification", &[Value::U32(9)]),
        call(e, 6, SECRETS, SECRETS_PATH, SECRET_SERVICE, "GetSecrets", &[Value::Array(Type::Path, vec![path(ITEM), path("/org/freedesktop/secrets/aliases/default/2")]), path("/org/freedesktop/secrets/session/s1")]),
        call(
            e,
            7,
            SECRETS,
            SECRETS_PATH,
            SECRET_SERVICE,
            "SearchItems",
            &[Value::Array(Type::Dict(Box::new(Type::Str), Box::new(Type::Str)), vec![Value::Dict(Box::new(st("service")), Box::new(st("git"))), Value::Dict(Box::new(st("user")), Box::new(st("dev")))])],
        ),
        call(e, 8, SECRETS, ITEM, PROPERTIES, "Get", &[st(SECRET_ITEM), st("Attributes")]),
        call(e, 9, SECRETS, SECRETS_PATH, SECRET_SERVICE, "OpenSession", &[st("plain"), Value::Variant(Type::Str, Box::new(st("")))]),
        call(e, 10, BUS, BUS_PATH, BUS, "StartServiceByName", &[st(NOTIFICATIONS), Value::U32(0)]),
    ];
    let mut signal = call(e, 11, "a.b", BUS_PATH, BUS, "NameOwnerChanged", &[st(NOTIFICATIONS), st(""), st(":1.7")]);
    signal.kind = Kind::Signal;
    signal.fields.destination = None;
    signal.fields.sender = Some(BUS.to_owned());
    v.push(signal);
    let mut error = Message::error(12, 4, "org.freedesktop.DBus.Error.AccessDenied", "refused", Some(":1.4"), BUS);
    error.endian = e;
    error.body = message::encode(e, &[st("refused")]);
    v.push(error);
    let attrs = Value::Array(Type::Dict(Box::new(Type::Str), Box::new(Type::Str)), vec![Value::Dict(Box::new(st("service")), Box::new(st("git")))]);
    let mut reply = Message::method_return(13, 8, &[Value::Variant(attrs.type_of(), Box::new(attrs.clone()))], Some(":1.4"), ":1.8");
    reply.endian = e;
    reply.body = message::encode(e, &[Value::Variant(attrs.type_of(), Box::new(attrs))]);
    v.push(reply);
    v
}

/// Their bytes, and two written otherwise: Hello in libdbus's field order,
/// and a call with a header field the specification does not define.
fn corpus() -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = messages().iter().map(Message::encode).collect();
    let mut fds = call(Endian::Little, 15, BUS, BUS_PATH, BUS, "GetNameOwner", &[st(NOTIFICATIONS)]);
    fds.fields.unix_fds = Some(1);
    v.push(fds.encode());
    v.push(raw(Endian::Little, 1, 0, 1, &[(PATH, path(BUS_PATH)), (DESTINATION, st(BUS)), (INTERFACE, st(BUS)), (MEMBER, st("Hello"))], &[]));
    let future = Value::Array(Type::Struct(vec![Type::Str, Type::Variant]), vec![Value::Struct(vec![st("k"), Value::Variant(Type::U32, Box::new(Value::U32(5)))])]);
    v.push(raw(Endian::Big, 1, 0, 14, &[(PATH, path("/a")), (MEMBER, st("M")), (42, future)], &[]));
    v
}

/// A parsed message's signature, an empty one as none, as it is written.
fn plain(mut m: Message) -> Message {
    if m.fields.signature.as_deref() == Some("") {
        m.fields.signature = None;
    }
    m
}

/// What a message that parsed must be: valid names, a serial, its type's
/// fields, within the cap; and written again, it reads as the same message,
/// and written once more, as the same bytes, so the bus reads what the
/// proxy judged.
fn check_parsed(m: &Message, bytes: &[u8], case: &str) {
    assert!(bytes.len() <= MAX_MESSAGE, "{case}");
    assert_ne!(m.serial, 0, "{case}");
    let f = &m.fields;
    assert!(f.path.as_deref().is_none_or(message::valid_path), "{case}");
    assert!(f.interface.as_deref().is_none_or(message::valid_interface), "{case}");
    assert!(f.member.as_deref().is_none_or(message::valid_member), "{case}");
    assert!(f.error_name.as_deref().is_none_or(message::valid_interface), "{case}");
    assert!(f.destination.as_deref().is_none_or(message::valid_bus_name), "{case}");
    assert!(f.sender.as_deref().is_none_or(message::valid_bus_name), "{case}");
    assert!(f.signature.as_deref().is_none_or(|s| message::parse_signature(s).is_ok()), "{case}");
    assert!(!(f.signature.as_deref().unwrap_or("").is_empty() && !m.body.is_empty()), "{case}: a body with no signature");
    match m.kind {
        Kind::MethodCall => assert!(f.path.is_some() && f.member.is_some(), "{case}"),
        Kind::Signal => assert!(f.path.is_some() && f.interface.is_some() && f.member.is_some(), "{case}"),
        Kind::Error => assert!(f.error_name.is_some() && f.reply_serial.is_some(), "{case}"),
        Kind::MethodReturn => assert!(f.reply_serial.is_some(), "{case}"),
        Kind::Other(n) => assert!(n > 4, "{case}"),
    }
    let written = m.encode();
    let again = Message::parse(&written).unwrap_or_else(|e| panic!("{case}: what the proxy writes does not parse: {e}"));
    assert_eq!(plain(again.clone()), plain(m.clone()), "{case}: written again it reads otherwise");
    assert_eq!(again.encode(), written, "{case}: written twice it differs");
}

/// What the body's values must be when read: written back, the very bytes,
/// of the very signature, and each a value D-Bus allows.
fn check_values(e: Endian, sig: &str, body: &[u8], values: &[Value], case: &str) {
    assert_eq!(message::encode(e, values), body, "{case}: a body read is not the bytes it came in");
    assert_eq!(message::signature_of(values), sig, "{case}: values read are not of the signature");
    for v in values {
        check_value(v, 0, case);
    }
}

/// A value as the specification allows it, read apart from the code: no
/// string holding a nul, every object path and signature valid, each
/// array's items and each variant's value of its type, a dict entry's key
/// basic, and no deeper than 64. (A descriptor cannot be held as a value:
/// `a_descriptor_or_a_nul_in_a_string_is_refused_wherever_it_is`.)
fn check_value(v: &Value, depth: u32, case: &str) {
    match v {
        Value::Str(s) => assert!(!s.contains('\0'), "{case}: a string holding a nul"),
        Value::Path(p) => assert!(message::valid_path(p), "{case}: {p:?} read as an object path"),
        Value::Sig(s) => assert!(s.len() <= 255 && message::parse_signature(s).is_ok(), "{case}: {s:?} read as a signature"),
        Value::Array(t, items) => {
            assert!(depth < MAX_DEPTH, "{case}: deeper than 64");
            for i in items {
                assert_eq!(&i.type_of(), t, "{case}: an array's item of another type");
                check_value(i, depth + 1, case);
            }
        }
        Value::Struct(vs) => {
            assert!(depth < MAX_DEPTH && !vs.is_empty(), "{case}");
            for i in vs {
                check_value(i, depth + 1, case);
            }
        }
        Value::Dict(k, val) => {
            assert!(depth < MAX_DEPTH, "{case}: deeper than 64");
            assert!(!matches!(**k, Value::Array(..) | Value::Struct(_) | Value::Dict(..) | Value::Variant(..)), "{case}: a dict entry's key not basic");
            check_value(k, depth + 1, case);
            check_value(val, depth + 1, case);
        }
        Value::Variant(t, inner) => {
            assert!(depth < MAX_DEPTH, "{case}: deeper than 64");
            assert_eq!(&inner.type_of(), t, "{case}: a variant's value of another type");
            check_value(inner, depth + 1, case);
        }
        _ => {}
    }
}

// ---- frames ----

/// The fixed header's lengths, in either byte order, at 0, 1, the caps and
/// past them: the frame's length is what the specification lays out, within
/// the proxy's cap, or refused.
#[test]
fn a_frames_length_at_its_edges_is_laid_out_or_refused() {
    let fields_at = [0u32, 1, 7, 8, 9, MAX_FIELDS as u32 - 1, MAX_FIELDS as u32, MAX_FIELDS as u32 + 1, 0x7fff_ffff, u32::MAX];
    let header = |f: u32| (16 + f as usize).div_ceil(8) * 8;
    let mut bodies = vec![0u32, 1, 7, 8, (MAX_MESSAGE - 16) as u32, (MAX_MESSAGE - 16) as u32 + 1, MAX_MESSAGE as u32, 0x7fff_ffff, 0x8000_0000, u32::MAX];
    for f in [0, MAX_FIELDS as u32] {
        let room = (MAX_MESSAGE - header(f)) as u32;
        bodies.extend([room - 1, room, room + 1]);
    }
    for e in [Endian::Little, Endian::Big] {
        for &f in &fields_at {
            for &body in &bodies {
                let mut fixed = [0u8; 16];
                fixed[0] = e.byte();
                fixed[1] = 1;
                fixed[3] = 1;
                fixed[4..8].copy_from_slice(&put32(e, body));
                fixed[12..16].copy_from_slice(&put32(e, f));
                let want = (f as usize <= MAX_FIELDS).then(|| header(f) + body as usize).filter(|t| *t <= MAX_MESSAGE);
                assert_eq!(message::frame_len(&fixed).ok(), want, "{e:?}, fields {f}, body {body}");
                // Read from a stream, a frame past the cap takes its first 16
                // bytes and no more.
                let mut c = io::Cursor::new([fixed.as_slice(), &[0u8; 64]].concat());
                let got = message::read_frame(&mut c);
                if want.is_none() {
                    assert_eq!(got.unwrap_err().kind(), io::ErrorKind::InvalidData, "{e:?}, fields {f}, body {body}");
                    assert_eq!(c.position(), 16, "{e:?}, fields {f}, body {body}: read past the fixed header");
                }
            }
        }
    }
    for first in 0..=255u8 {
        let mut fixed = [0u8; 16];
        fixed[0] = first;
        assert_eq!(message::frame_len(&fixed).is_ok(), first == b'l' || first == b'B', "first byte {first}");
    }
}

/// A stream of every message, the byte order changing from one to the
/// next, cut at every byte, gives each message before the cut whole, then
/// an end between two messages or an error inside one; split into pieces of
/// every size up to 64, and some larger, with reads interrupted, it gives
/// them all, each read in its own byte order.
#[test]
fn a_stream_cut_or_split_at_every_byte_gives_whole_messages_or_an_error() {
    let frames = corpus();
    let stream: Vec<u8> = frames.concat();
    let mut ends = vec![0];
    for f in &frames {
        ends.push(ends.last().unwrap() + f.len());
    }
    assert!(frames.windows(2).any(|w| w[0][0] != w[1][0]), "the byte order changes within the stream");
    for cut in 0..=stream.len() {
        let mut r = io::Cursor::new(&stream[..cut]);
        let mut got = Vec::new();
        let last = loop {
            match message::read_frame(&mut r) {
                Ok(Some(f)) => got.push(f),
                other => break other,
            }
        };
        assert_eq!(got, frames[..got.len()], "cut at {cut}");
        if ends.contains(&cut) {
            assert!(matches!(last, Ok(None)), "cut at {cut}, between two messages");
        } else {
            assert_eq!(last.unwrap_err().kind(), io::ErrorKind::UnexpectedEof, "cut at {cut}, inside a message");
        }
    }
    let sizes: Vec<usize> = (1..=64).chain([100, 500, 4096]).collect();
    for size in sizes {
        for interrupt in [false, true] {
            let mut p = Pieces::new(stream.clone(), vec![size, 1, size / 3 + 1], interrupt);
            let mut got = Vec::new();
            while let Some(f) = message::read_frame(&mut p).unwrap() {
                let m = Message::parse(&f).unwrap_or_else(|e| panic!("pieces of {size}: {e}"));
                assert_eq!(m.endian, Endian::from_byte(f[0]).unwrap());
                got.push(f);
            }
            assert_eq!(got, frames, "pieces of {size}, interrupted {interrupt}");
        }
    }
}

// ---- headers ----

/// Every byte of a header the proxy wrote, but its flags, is read: set to
/// another value, the message is refused or reads as another, so no byte
/// of a header, padding included, can carry what the proxy does not see.
#[test]
fn every_header_byte_counts_and_padding_must_be_nul() {
    for m in messages() {
        let bytes = m.encode();
        let fields_end = 16 + get32(m.endian, &bytes[12..16]) as usize;
        let header_end = fields_end.div_ceil(8) * 8;
        let original = Message::parse(&bytes).unwrap();
        for i in (0..header_end).filter(|i| *i != 2) {
            for v in [bytes[i] ^ 1, bytes[i] ^ 0x80, 0, 0xff, b'l', b'B'] {
                if v == bytes[i] {
                    continue;
                }
                let mut b = bytes.clone();
                b[i] = v;
                assert_ne!(Message::parse(&b).ok().as_ref(), Some(&original), "{:?} byte {i} set to {v} read the same", m.fields.member);
            }
        }
    }
}

/// Header fields given at random, of every code and of many types, some
/// repeated, in either byte order: each parsed exactly as an independent
/// reading of the specification's rules says, taken or refused.
#[test]
fn header_fields_repeated_or_of_the_wrong_type_are_judged_as_the_specification_says() {
    bounded("bus-fields", 30_000, Duration::from_secs(5), |i| {
        let mut rng = Rng::new(0x3000_0000 + i as u64);
        let e = if rng.below(2) == 0 { Endian::Little } else { Endian::Big };
        let kind = *rng.pick(&[1u8, 1, 1, 2, 3, 4, 0, 5, 200]);
        let serial = *rng.pick(&[1u32, 7, u32::MAX, 0]);
        let n = rng.below(8);
        let mut fields: Vec<(u8, Value)> = (0..n).map(|_| (*rng.pick(&[PATH, INTERFACE, MEMBER, ERROR_NAME, REPLY_SERIAL, DESTINATION, SENDER, SIGNATURE, UNIX_FDS, 0, 10, 42, 255]), field_value(&mut rng))).collect();
        // Mostly a well-formed message's fields, then the random ones.
        if rng.below(3) != 0 {
            let mut base = vec![(PATH, path("/a/b")), (MEMBER, st("Get_2")), (INTERFACE, st("org.a.B"))];
            if kind == 2 || kind == 3 {
                base.push((REPLY_SERIAL, Value::U32(3)));
            }
            if kind == 3 {
                base.push((ERROR_NAME, st("org.a.Error")));
            }
            base.extend(fields);
            fields = base;
        }
        // Now and then a body, which needs a signature.
        let body: &[u8] = if rng.below(4) == 0 { &[1, 0, 0, 0] } else { &[] };
        let bytes = raw(e, kind, 0, serial, &fields, body);
        let got = Message::parse(&bytes).map(|m| m.fields).map_err(|_| ());
        let want = expected_fields(kind, serial, &fields).and_then(|f| if !body.is_empty() && f.signature.as_deref().unwrap_or("").is_empty() { Err(()) } else { Ok(f) });
        assert_eq!(got, want, "case {i}: {fields:?}, kind {kind}, serial {serial}, body {body:?}");
    });
}

/// A descriptor, wherever it is in a body or a header field, is refused,
/// since the proxy passes none; so is a string holding a nul, in a body or
/// a header field.
#[test]
fn a_descriptor_or_a_nul_in_a_string_is_refused_wherever_it_is() {
    let e = Endian::Little;
    let fd = 0u32.to_le_bytes();
    let cases: [(&str, Vec<u8>); 6] = [
        ("h", fd.to_vec()),
        ("yh", [&[1u8, 0, 0, 0][..], &fd].concat()),
        ("ah", [&4u32.to_le_bytes()[..], &fd].concat()),
        ("(h)", fd.to_vec()),
        ("a{sh}", [&12u32.to_le_bytes()[..], &[0; 4], &1u32.to_le_bytes(), b"k\0\0\0", &fd].concat()),
        ("v", [&[1u8, b'h', 0, 0][..], &fd].concat()),
    ];
    for (sig, body) in &cases {
        assert!(message::decode(e, sig, body).is_err(), "{sig} taken");
    }
    // In a header field the proxy ignores, a variant holding a descriptor.
    let mut bytes = raw(e, 1, 0, 1, &[(PATH, path("/a")), (MEMBER, st("M")), (42, Value::U32(0))], &[]);
    let at = bytes.windows(3).position(|w| w == [1, b'u', 0]).unwrap();
    bytes[at + 1] = b'h';
    assert!(Message::parse(&bytes).is_err(), "a descriptor in a header field");
    // Nuls inside strings, at every place, in a body and in a header field.
    for s in ["ab", "org.freedesktop.Notifications"] {
        for at in 0..s.len() {
            let mut body = message::encode(e, &[st(s)]);
            body[4 + at] = 0;
            assert!(message::decode(e, "s", &body).is_err(), "{s}, a nul at {at}");
            let mut b = raw(e, 1, 0, 2, &[(PATH, path(BUS_PATH)), (MEMBER, st("GetNameOwner")), (DESTINATION, st(s))], &[]);
            let start = b.windows(s.len()).position(|w| w == s.as_bytes()).unwrap();
            b[start + at] = 0;
            assert!(Message::parse(&b).is_err(), "{s} as a destination, a nul at {at}");
        }
    }
}

fn field_value(rng: &mut Rng) -> Value {
    match rng.below(14) {
        0 => path(rng.pick(&["/", "/org/freedesktop/DBus", "/a/b", ITEM])),
        1 => st(rng.pick(&["org.freedesktop.DBus", "org.freedesktop.Notifications", "org.a.Error"])),
        2 => st(rng.pick(&["Hello", "Notify", "GetNameOwner"])),
        3 => st(rng.pick(&[":1.42", "org.freedesktop.secrets", ":1.0"])),
        4 => st(rng.pick(&["", "1abc", "a..b", "/a", "x", "org.", ":1", "a.b\u{e9}"])),
        5 => Value::U32(*rng.pick(&[0, 1, 7, u32::MAX])),
        6 => Value::Sig((*rng.pick(&["", "s", "a{sv}", "susssasa{sv}i", "v"])).to_owned()),
        7 => Value::Byte(3),
        8 => Value::Variant(Type::Str, Box::new(st("x"))),
        9 => Value::Array(Type::Str, vec![st("a")]),
        10 => Value::Struct(vec![Value::U32(1), st("x")]),
        11 => Value::I64(-1),
        12 => Value::Bool(true),
        _ => st("/org/freedesktop/DBus"),
    }
}

/// The specification's rules for a header, read here apart from the code:
/// the type not 0 and the serial not 0; no field code 0; each defined field
/// at most once and of its type, its names valid; an undefined field
/// ignored; and the fields each type needs.
fn expected_fields(kind: u8, serial: u32, fields: &[(u8, Value)]) -> Result<Fields, ()> {
    if kind == 0 || serial == 0 {
        return Err(());
    }
    let mut f = Fields::default();
    let mut seen = HashSet::new();
    for (code, v) in fields {
        if *code == 0 {
            return Err(());
        }
        if *code > 9 {
            continue;
        }
        if !seen.insert(*code) {
            return Err(());
        }
        let text = |ok: fn(&str) -> bool| match v {
            Value::Str(s) if ok(s) => Ok(Some(s.clone())),
            _ => Err(()),
        };
        match *code {
            PATH => match v {
                Value::Path(p) => f.path = Some(p.clone()),
                _ => return Err(()),
            },
            INTERFACE => f.interface = text(message::valid_interface)?,
            MEMBER => f.member = text(message::valid_member)?,
            ERROR_NAME => f.error_name = text(message::valid_interface)?,
            DESTINATION => f.destination = text(message::valid_bus_name)?,
            SENDER => f.sender = text(message::valid_bus_name)?,
            REPLY_SERIAL | UNIX_FDS => match v {
                Value::U32(n) if *code == REPLY_SERIAL => f.reply_serial = Some(*n),
                Value::U32(n) => f.unix_fds = Some(*n),
                _ => return Err(()),
            },
            _ => match v {
                Value::Sig(s) => f.signature = Some(s.clone()),
                _ => return Err(()),
            },
        }
    }
    let needs = match kind {
        1 => f.path.is_some() && f.member.is_some(),
        2 => f.reply_serial.is_some(),
        3 => f.error_name.is_some() && f.reply_serial.is_some(),
        4 => f.path.is_some() && f.interface.is_some() && f.member.is_some(),
        _ => true,
    };
    if needs { Ok(f) } else { Err(()) }
}

/// Tens of thousands of messages mutated, byte by byte or with their
/// lengths kept true, in both byte orders: no panic, and each that parses
/// is what a message must be and reads the same once the proxy writes it.
#[test]
fn mutated_messages_parse_only_as_messages_the_proxy_writes_back_alike() {
    let frames = corpus();
    bounded("bus-parse", 60_000, Duration::from_secs(5), move |i| {
        let mut rng = Rng::new(0x4000_0000 + i as u64);
        let base = &frames[i % frames.len()];
        let bytes = if i % 2 == 0 { mutate(&mut rng, base, &frames) } else { mutate_keeping_lengths(&mut rng, base, &frames) };
        let case = format!("case {i}");
        if let Ok(m) = Message::parse(&bytes) {
            check_parsed(&m, &bytes, &case);
            if let Ok(values) = m.args() {
                check_values(m.endian, m.fields.signature.as_deref().unwrap_or(""), &m.body, &values, &case);
            }
        }
        // And from a stream, in pieces.
        let mut p = Pieces::new(bytes.clone(), vec![1 + rng.below(7), 1 + rng.below(300)], i % 3 == 0);
        if let Ok(Some(f)) = message::read_frame(&mut p) {
            assert!(f.len() <= MAX_MESSAGE && bytes.starts_with(&f), "{case}");
        }
    });
}

/// A message's header fields or body mutated on their own, its lengths
/// then written true, so that the mutation reaches the fields' reader.
fn mutate_keeping_lengths(rng: &mut Rng, bytes: &[u8], others: &[Vec<u8>]) -> Vec<u8> {
    let Ok(m) = Message::parse(bytes) else {
        return mutate(rng, bytes, others);
    };
    let e = m.endian;
    let fields_len = get32(e, &bytes[12..16]) as usize;
    let mut fields = bytes[16..16 + fields_len].to_vec();
    let mut body = m.body.clone();
    if rng.below(2) == 0 || body.is_empty() {
        let other_fields: Vec<Vec<u8>> = others.iter().filter(|o| o.len() > 16).map(|o| o[16..].to_vec()).collect();
        fields = mutate(rng, &fields, &other_fields);
    } else {
        body = mutate(rng, &body, &[]);
    }
    let mut b = bytes[..16].to_vec();
    b[4..8].copy_from_slice(&put32(e, body.len() as u32));
    b[12..16].copy_from_slice(&put32(e, fields.len() as u32));
    b.extend_from_slice(&fields);
    while !b.len().is_multiple_of(8) {
        b.push(0);
    }
    b.extend_from_slice(&body);
    b
}

// ---- signatures and values ----

/// Signatures at their limits: 255 bytes taken, 256 refused; 32 arrays and
/// 32 structs deep taken, 33 refused, alone and mixed; a dict entry only in
/// an array, its key basic, of two types.
#[test]
fn signatures_at_their_limits() {
    let long = "y".repeat(255);
    assert!(message::parse_signature(&long).is_ok());
    assert!(message::parse_signature(&(long.clone() + "y")).is_err());
    let in_struct = format!("({})", "y".repeat(253));
    assert_eq!(in_struct.len(), 255);
    assert!(message::parse_signature(&in_struct).is_ok());
    assert!(message::parse_signature(&format!("({})", "y".repeat(254))).is_err());
    for (arrays, structs) in [(32, 0), (0, 32), (32, 32), (16, 16), (33, 0), (0, 33), (33, 1), (1, 33)] {
        let mut s = String::new();
        for _ in 0..arrays {
            s.push('a');
        }
        s += &"(".repeat(structs);
        s.push('y');
        s += &")".repeat(structs);
        let ok = arrays <= 32 && structs <= 32 && s.len() <= 255;
        assert_eq!(message::parse_signature(&s).is_ok(), ok, "{arrays} arrays, {structs} structs");
    }
    // Arrays and structs taken in turn, `a(a(...y...))`, 32 of each.
    let turns = "a(".repeat(32) + "y" + &")".repeat(32);
    assert!(message::parse_signature(&turns).is_ok());
    let past = "a(".repeat(33) + "y" + &")".repeat(33);
    assert!(message::parse_signature(&past).is_err());
    // Dict entries nested in each other, each in an array.
    let dicts = |n: usize| "a{s".repeat(n) + "y" + &"}".repeat(n);
    assert!(message::parse_signature(&dicts(32)).is_ok());
    assert!(message::parse_signature(&dicts(33)).is_err());
    for bad in ["{sy}", "(y{sy})", "a{ay y}", "a{(y)y}", "a{yyy}", "a{y}", "a{}", "a{", "a{yy", "a{yy}}", "a(", ")", "((y)", "h(", "aa"] {
        assert!(message::parse_signature(bad).is_err(), "{bad}");
    }
}

/// Random signatures from D-Bus's own codes and others: no panic, and each
/// taken reads back as itself.
#[test]
fn random_signatures_read_back_as_themselves_or_are_refused() {
    bounded("bus-signatures", 30_000, Duration::from_secs(5), |i| {
        let mut rng = Rng::new(0x5000_0000 + i as u64);
        let codes = b"ybnqiuxtdsogvhaaa((()){{}}rem*";
        let n = rng.below(if i % 100 == 0 { 300 } else { 24 });
        let s: String = (0..n).map(|_| *rng.pick(codes) as char).collect();
        if let Ok(ts) = message::parse_signature(&s) {
            assert!(s.len() <= 255, "case {i}");
            assert_eq!(ts.iter().map(Type::signature).collect::<String>(), s, "case {i}");
        }
    });
}

/// The total depth of 64, arrays, structs and variants together: values
/// nested exactly 64 deep are read, 65 refused, however they are made up,
/// in a body and in a header field the proxy ignores.
#[test]
fn values_nested_to_the_limit_are_read_and_past_it_refused() {
    let mut rng = Rng::new(7);
    for case in 0..400 {
        let depth = MAX_DEPTH as usize - 2 + case % 4;
        let mut v = Value::Byte(1);
        let mut arrays = 0;
        let mut structs = 0;
        for _ in 0..depth {
            v = match rng.below(3) {
                0 if arrays < 30 => {
                    arrays += 1;
                    Value::Array(v.type_of(), vec![v])
                }
                1 if structs < 30 => {
                    structs += 1;
                    Value::Struct(vec![v])
                }
                _ => Value::Variant(v.type_of(), Box::new(v)),
            };
        }
        // A signature runs only to its variant, so arrays and structs stay
        // within a signature's own limits.
        let sig = v.type_of().signature();
        if message::parse_signature(&sig).is_err() {
            continue;
        }
        for e in [Endian::Little, Endian::Big] {
            let body = message::encode(e, std::slice::from_ref(&v));
            let got = message::decode(e, &sig, &body);
            assert_eq!(got.is_ok(), depth <= MAX_DEPTH as usize, "case {case}: {depth} deep, {sig}");
            if let Ok(values) = &got {
                check_values(e, &sig, &body, values, &format!("case {case}"));
            }
        }
        // In a header field, read one level in.
        let bytes = raw(Endian::Little, 1, 0, 1, &[(PATH, path("/a")), (MEMBER, st("M")), (42, v.clone())], &[]);
        assert_eq!(Message::parse(&bytes).is_ok(), depth < MAX_DEPTH as usize, "case {case}: {depth} deep in a header field");
    }
    // Variants alone, 64 and 65 deep, and far deeper.
    for (n, ok) in [(MAX_DEPTH, true), (MAX_DEPTH + 1, false), (1000, false)] {
        let mut v = Value::Byte(1);
        for _ in 0..n {
            v = Value::Variant(v.type_of(), Box::new(v));
        }
        let body = message::encode(Endian::Little, &[v]);
        assert_eq!(message::decode(Endian::Little, "v", &body).is_ok(), ok, "{n} variants");
    }
}

/// An array whose length disagrees with its content, at 0, one off, cutting
/// an element, the cap and past it, the most four bytes hold: refused; its
/// true length read.
#[test]
fn an_array_whose_length_disagrees_with_its_content_is_refused() {
    let shapes: Vec<(&str, Value)> = vec![
        ("au", Value::Array(Type::U32, vec![Value::U32(1), Value::U32(2), Value::U32(3)])),
        ("ay", Value::Array(Type::Byte, vec![Value::Byte(1), Value::Byte(2)])),
        ("a(yt)", Value::Array(Type::Struct(vec![Type::Byte, Type::U64]), vec![Value::Struct(vec![Value::Byte(1), Value::U64(2)]), Value::Struct(vec![Value::Byte(3), Value::U64(4)])])),
        ("aay", Value::Array(Type::Array(Box::new(Type::Byte)), vec![Value::Array(Type::Byte, vec![Value::Byte(9)]), Value::Array(Type::Byte, vec![])])),
        ("as", Value::Array(Type::Str, vec![st("ab"), st("")])),
        ("a{sv}", Value::Array(Type::Dict(Box::new(Type::Str), Box::new(Type::Variant)), vec![hint("k", Value::Byte(1))])),
    ];
    for e in [Endian::Little, Endian::Big] {
        for (sig, v) in &shapes {
            // Behind a byte, so the length is not at the body's start.
            let values = vec![Value::Byte(7), v.clone()];
            let full = format!("y{sig}");
            let body = message::encode(e, &values);
            assert_eq!(message::decode(e, &full, &body).unwrap(), values, "{sig}");
            let at = 4;
            let real = get32(e, &body[at..]);
            for wrong in (0..real + 16).chain([message::MAX_ARRAY as u32, message::MAX_ARRAY as u32 + 1, 0x8000_0000, u32::MAX]) {
                if wrong == real {
                    continue;
                }
                let mut b = body.clone();
                b[at..at + 4].copy_from_slice(&put32(e, wrong));
                if let Ok(got) = message::decode(e, &full, &b) {
                    panic!("{sig}, {e:?}: length {wrong} for {real} read as {got:?}");
                }
            }
        }
    }
}

/// Every byte of a body read to be judged counts: set to another value,
/// padding included, the body is refused or reads as other values, so two
/// spellings of one body never pass as one.
#[test]
fn every_body_byte_counts_and_padding_must_be_nul() {
    for m in messages() {
        let Ok(values) = m.args() else { continue };
        for i in 0..m.body.len() {
            for v in [m.body[i] ^ 1, m.body[i] ^ 0x80, 0, 0xff] {
                if v == m.body[i] {
                    continue;
                }
                let mut changed = m.clone();
                changed.body[i] = v;
                assert_ne!(changed.args().ok().as_ref(), Some(&values), "{:?} body byte {i} set to {v} read the same", m.fields.member);
            }
        }
    }
    // Padding before a uint64, before an array's length, and between an
    // array's length and its first struct, even with no struct at all, each
    // made other than nul.
    let e = Endian::Little;
    let cases: [(&str, Vec<Value>, std::ops::Range<usize>); 4] = [
        ("yt", vec![Value::Byte(1), Value::U64(2)], 1..8),
        ("ya(y)", vec![Value::Byte(1), Value::Array(Type::Struct(vec![Type::Byte]), vec![Value::Struct(vec![Value::Byte(2)])])], 1..4),
        ("a(y)", vec![Value::Array(Type::Struct(vec![Type::Byte]), vec![Value::Struct(vec![Value::Byte(2)])])], 4..8),
        ("a(t)", vec![Value::Array(Type::Struct(vec![Type::U64]), vec![])], 4..8),
    ];
    for (sig, values, pads) in cases {
        let body = message::encode(e, &values);
        assert_eq!(message::decode(e, sig, &body).unwrap(), values, "{sig}");
        for i in pads {
            let mut b = body.clone();
            b[i] = 1;
            assert!(message::decode(e, sig, &b).is_err(), "{sig}: padding byte {i} not nul");
        }
    }
}

/// Bodies and signatures mutated: no panic, and each body read is the very
/// bytes its values write and of the very signature.
#[test]
fn mutated_bodies_read_only_as_their_values_written() {
    let ms = messages();
    let bodies: Vec<Vec<u8>> = ms.iter().map(|m| m.body.clone()).collect();
    bounded("bus-bodies", 60_000, Duration::from_secs(5), move |i| {
        let mut rng = Rng::new(0x6000_0000 + i as u64);
        let m = &ms[i % ms.len()];
        let mut sig = m.fields.signature.clone().unwrap_or_default();
        if rng.below(4) == 0 {
            let s = mutate(&mut rng, sig.as_bytes(), &[]);
            sig = String::from_utf8_lossy(&s).into_owned();
        }
        let body = mutate(&mut rng, &m.body, &bodies);
        for e in [Endian::Little, Endian::Big] {
            if let Ok(values) = message::decode(e, &sig, &body) {
                check_values(e, &sig, &body, &values, &format!("case {i}, {e:?}, {sig:?}"));
            }
        }
    });
}

/// How many types a type is made of.
fn nodes_of_type(t: &Type) -> usize {
    1 + match t {
        Type::Array(el) => nodes_of_type(el),
        Type::Struct(fs) => fs.iter().map(nodes_of_type).sum(),
        Type::Dict(k, v) => nodes_of_type(k) + nodes_of_type(v),
        _ => 0,
    }
}

/// How many values a value read holds, and how many types: those each
/// array and each variant holds.
fn nodes_held(v: &Value) -> (usize, usize) {
    let add = |a: (usize, usize), b: (usize, usize)| (a.0 + b.0, a.1 + b.1);
    let inner = match v {
        Value::Array(t, items) => items.iter().map(nodes_held).fold((0, nodes_of_type(t)), add),
        Value::Struct(vs) => vs.iter().map(nodes_held).fold((0, 0), add),
        Value::Dict(k, v) => add(nodes_held(k), nodes_held(v)),
        Value::Variant(t, inner) => add((0, nodes_of_type(t)), nodes_held(inner)),
        _ => (0, 0),
    };
    add((1, 0), inner)
}

/// An array of empty arrays whose element is a struct of 251 bytes, its
/// signature the longest there is: each inner array is eight bytes on the
/// wire, but the reader made a copy of the element's type, 252 types, for
/// every one, so 64 KiB of header fields, or of a body read to judge, held
/// some 2 million types, at least 49 MB, some 760 times its size. A
/// session may hold 64 connections. No value read may make more than a few
/// values and types for each byte it came in, beyond a floor of 16 Ki that
/// no small message reaches.
#[test]
fn a_value_read_holds_no_more_than_a_few_values_for_each_byte_it_came_in() {
    bounded("bus-amplify", 1, Duration::from_secs(60), |_| {
        let el = Type::Struct(vec![Type::Byte; 251]);
        let outer = |n: usize| Value::Array(Type::Array(Box::new(el.clone())), vec![Value::Array(el.clone(), Vec::new()); n]);
        let e = Endian::Little;
        let mut faults = Vec::new();
        let n = (MAX_JUDGED_BODY - 64) / 8;
        let sig = outer(n).type_of().signature();
        assert_eq!(sig.len(), 255);
        let body = message::encode(e, &[outer(n)]);
        assert!(body.len() <= MAX_JUDGED_BODY);
        assert!(message::decode(e, &sig, &message::encode(e, &[outer(8)])).is_ok(), "a few, in a body");
        if let Ok(values) = message::decode(e, &sig, &body) {
            let (vals, types) = values.iter().map(nodes_held).fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
            if vals + types > 4 * body.len() + 16 * 1024 {
                let bytes = vals * size_of::<Value>() + types * size_of::<Type>();
                faults.push(format!("a body of {} bytes read as {vals} values and {types} types, at least {} MB", body.len(), bytes / 1_000_000));
            }
        }
        // The same in a header field the proxy reads and ignores, within
        // the fields' cap; with a few inner arrays it is read.
        let in_field = |n: usize| raw(e, 1, 0, 1, &[(PATH, path("/a")), (MEMBER, st("M")), (42, outer(n))], &[]);
        assert!(Message::parse(&in_field(8)).is_ok(), "a few, in a header field");
        let n = (MAX_FIELDS - 1024) / 8;
        let header = in_field(n);
        assert!(message::frame_len(&header[..16].try_into().unwrap()).is_ok(), "within the fields' cap");
        if Message::parse(&header).is_ok() {
            faults.push(format!("a header field of {} bytes read whole, making a copy of a type of 252 for each of its {n} empty arrays", header.len()));
        }
        assert!(faults.is_empty(), "{faults:#?}");
    });
}

/// What the cap must leave: values a client sends near the cap, each
/// making a value or two for each byte, are read.
#[test]
fn bodies_near_the_cap_that_make_a_value_for_each_byte_are_read() {
    let e = Endian::Little;
    let near = MAX_JUDGED_BODY - 64;
    let image = Value::Struct(vec![Value::I32(1), Value::Array(Type::Byte, vec![Value::Byte(5); near - 16])]);
    let empty_arrays = Value::Array(Type::Array(Box::new(Type::Byte)), vec![Value::Array(Type::Byte, Vec::new()); near / 4]);
    let strings = Value::Array(Type::Str, vec![st(""); near / 8]);
    let small_variants = Value::Array(Type::Variant, vec![Value::Variant(Type::Byte, Box::new(Value::Byte(1))); near / 4]);
    for v in [image, empty_arrays, strings, small_variants] {
        let sig = v.type_of().signature();
        let body = message::encode(e, std::slice::from_ref(&v));
        assert!(body.len() <= MAX_JUDGED_BODY, "{sig}: {}", body.len());
        assert_eq!(message::decode(e, &sig, &body).as_deref(), Ok(std::slice::from_ref(&v)), "{sig}");
    }
}

// ---- the handshake ----

/// A client's side given whole, and what the server wrote back.
struct Scripted {
    input: io::Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Read for Scripted {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Scripted {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const GUID: &str = "0123456789abcdef0123456789abcdef";

fn guid() -> Result<String, String> {
    Ok(GUID.to_owned())
}

/// Whether an `EXTERNAL` identity is the account 1000's, read apart from
/// the code: hexadecimal, two digits a byte, of the number in decimal with
/// no leading zero, or nothing at all.
fn is_1000(hexed: &str) -> bool {
    if hexed.is_empty() {
        return true;
    }
    let b = hexed.as_bytes();
    if !b.len().is_multiple_of(2) || !b.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    let bytes: Vec<u8> = b.chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap()).collect();
    bytes == b"1000"
}

/// Identities of every shape, as hexadecimal and not: taken exactly when
/// they name the account, by the reading above.
#[test]
fn an_identity_is_taken_only_when_it_names_the_account() {
    bounded("sasl-identity", 20_000, Duration::from_secs(5), |i| {
        let mut rng = Rng::new(0x7000_0000 + i as u64);
        // The account's number written otherwise: with a sign, a leading
        // zero, a space or a nul, or past 32 bits back to 1000.
        let near: [&[u8]; 9] = [b"1000", b"+1000", b"01000", b"1000 ", b" 1000", b"1000\0", b"4294968296", b"-1000", b"1000.0"];
        let id: String = if i % 5 == 0 {
            near[i / 5 % near.len()].iter().map(|b| format!("{b:02x}")).collect()
        } else {
            let alphabet = b"0123456789abcdefABCDEF+-x 3";
            (0..rng.below(12)).map(|_| *rng.pick(alphabet) as char).collect()
        };
        for script in [format!("\0AUTH EXTERNAL {id}\r\nBEGIN\r\n"), format!("\0AUTH EXTERNAL\r\nDATA {id}\r\nBEGIN\r\n")] {
            let mut s = Scripted { input: io::Cursor::new(script.into_bytes()), output: Vec::new() };
            let got = sasl::serve(&mut s, 1000, guid);
            let want = is_1000(&id) && !id.contains(' ');
            assert_eq!(got.is_ok(), want, "case {i}: identity {id:?}");
        }
    });
}

/// Handshakes mutated: no panic, an end within the line and lines caps,
/// and one taken only with an identity naming the account and a BEGIN, the
/// bytes after which are handed on.
#[test]
fn mutated_handshakes_end_within_their_caps_and_pass_only_the_account() {
    let scripts: Vec<Vec<u8>> = vec![
        b"\0AUTH EXTERNAL 31303030\r\nNEGOTIATE_UNIX_FD\r\nBEGIN\r\nl\x01\x00\x01rest".to_vec(),
        b"\0AUTH EXTERNAL\r\nDATA\r\nNEGOTIATE_UNIX_FD\r\nBEGIN\r\n".to_vec(),
        b"\0AUTH\r\nAUTH EXTERNAL 31303030\r\nBEGIN\r\n".to_vec(),
        b"\0AUTH EXTERNAL 31303031\r\nCANCEL\r\nAUTH EXTERNAL 31303030\r\nBEGIN\r\nmore".to_vec(),
        b"\0FOOBAR\r\nBEGIN\r\nAUTH EXTERNAL\r\nDATA 31303030\r\nBEGIN\r\n".to_vec(),
    ];
    bounded("sasl-mutated", 30_000, Duration::from_secs(5), move |i| {
        let mut rng = Rng::new(0x8000_0000 + i as u64);
        let input = mutate(&mut rng, &scripts[i % scripts.len()], &scripts);
        let mut s = Scripted { input: io::Cursor::new(input.clone()), output: Vec::new() };
        let got = sasl::serve(&mut s, 1000, guid);
        let read = s.input.position() as usize;
        assert!(read <= 64 + sasl::MAX_LINES * (sasl::MAX_LINE + 512), "case {i}: read {read} bytes");
        let said = String::from_utf8(s.output.clone()).expect("the server writes text");
        assert!(said.matches("\r\n").count() <= sasl::MAX_LINES, "case {i}");
        if let Ok(left) = got {
            assert!(said.contains(&format!("OK {GUID}\r\n")), "case {i}: {said:?}");
            // The lines after the nul that begins the exchange.
            let text = String::from_utf8_lossy(&input[1..]);
            let named = text.split("\r\n").any(|l| l.strip_prefix("AUTH EXTERNAL").or_else(|| l.strip_prefix("DATA")).is_some_and(|r| r.is_empty() || r.strip_prefix(' ').is_some_and(is_1000)));
            assert!(named, "case {i}: taken with no identity naming the account: {input:?}");
            let begins: Vec<usize> = input.windows(7).enumerate().filter(|(_, w)| *w == b"BEGIN\r\n").map(|(k, _)| k + 7).collect();
            assert!(begins.iter().any(|k| input[*k..].starts_with(&left)), "case {i}: what is handed on does not follow a BEGIN");
        }
    });
}

/// A client that never ends a line, or sends lines without end, is let go
/// within the caps, having been read a bounded amount.
#[test]
fn a_handshake_without_end_is_let_go_within_its_caps() {
    struct Endless {
        line: &'static [u8],
        served: usize,
        written: Vec<u8>,
    }
    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            for b in buf.iter_mut() {
                *b = if self.served == 0 { 0 } else { self.line[(self.served - 1) % self.line.len()] };
                self.served += 1;
            }
            Ok(buf.len())
        }
    }
    impl Write for Endless {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    for line in [&b"A"[..], b"ERROR\r\n", b"AUTH EXTERNAL 31303031\r\n", b"DATA\r\n", b"\r\n", b"NEGOTIATE_UNIX_FD\r\n", b"CANCEL\r\n"] {
        let mut s = Endless { line, served: 0, written: Vec::new() };
        let shown = String::from_utf8_lossy(line);
        assert!(sasl::serve(&mut s, 1000, guid).is_err(), "{shown:?}");
        assert!(s.served <= 64 + sasl::MAX_LINES * (sasl::MAX_LINE + 512), "{shown:?}: {} bytes read", s.served);
        assert!(s.written.windows(2).filter(|w| *w == b"\r\n").count() <= sasl::MAX_LINES, "{shown:?}: more answers than its lines");
    }
}

// ---- match rules ----

/// A match rule's key as the specification lists them, read apart from the
/// code: the eight words, `argN` and `argNpath` for N from 0 to 63 with no
/// leading zero, and `arg0namespace`.
fn rule_key(k: &str) -> bool {
    let words = ["type", "sender", "interface", "member", "path", "path_namespace", "destination", "eavesdrop"];
    let arg = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && (n == "0" || !n.starts_with('0')) && n.len() <= 2 && n.parse::<u32>().is_ok_and(|n| n < 64);
    words.contains(&k) || k == "arg0namespace" || k.strip_prefix("arg").is_some_and(|r| arg(r) || r.strip_suffix("path").is_some_and(arg))
}

/// A value written one of the specification's ways: in quotes, each
/// apostrophe ended, escaped and begun again; bare, each apostrophe
/// escaped, where it holds no comma; or half in quotes and half bare.
fn quoted(rng: &mut Rng, v: &str) -> String {
    let in_quotes = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    match rng.below(3) {
        0 => in_quotes(v),
        1 if !v.contains(',') && !v.contains('\\') => v.replace('\'', "\\'"),
        _ => {
            let bounds: Vec<usize> = (0..=v.len()).filter(|c| v.is_char_boundary(*c)).collect();
            let cut = *rng.pick(&bounds);
            format!("{}{}", in_quotes(&v[..cut]), in_quotes(&v[cut..]))
        }
    }
}

/// Rules of keys known and not, each value written one of the ways a rule
/// may be: each read exactly as an independent reading says, its keys
/// known and once each; mutated, no panic, and what reads, reads the same
/// written plainly.
#[test]
fn match_rules_read_alike_however_they_are_quoted() {
    bounded("bus-rules", 30_000, Duration::from_secs(5), |i| {
        let mut rng = Rng::new(0x9000_0000 + i as u64);
        let keys = ["type", "sender", "eavesdrop", "member", "arg0", "arg63", "arg64", "arg07", "arg0path", "arg1namespace", "arg0namespace", "path_namespace", "x", "", "type "];
        let values = ["", "true", "false", "a'b", "a,b", "\\", "\u{e9}", "signal", "''", "\\'", "org.freedesktop.Notifications", " "];
        let pairs: Vec<(&str, &str)> = (0..rng.below(5)).map(|_| (*rng.pick(&keys), *rng.pick(&values))).collect();
        let rule = pairs.iter().map(|(k, v)| format!("{k}={}", quoted(&mut rng, v))).collect::<Vec<_>>().join(",");
        let mut want: Vec<(String, String)> = pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        want.sort();
        let unique = want.windows(2).all(|w| w[0].0 != w[1].0);
        let expected = (unique && pairs.iter().all(|(k, _)| rule_key(k))).then_some(want);
        assert_eq!(matchrule::parse(&rule).ok(), expected, "case {i}: {rule:?}");
        let mutated = String::from_utf8_lossy(&mutate(&mut rng, rule.as_bytes(), &[])).into_owned();
        for r in [rule, mutated] {
            match matchrule::parse(&r) {
                Ok(read) => {
                    assert!(read.windows(2).all(|w| w[0].0 != w[1].0) && read.iter().all(|(k, _)| rule_key(k)), "case {i}: {r:?} read as {read:?}");
                    let plain = read.iter().map(|(k, v)| format!("{k}='{}'", v.replace('\'', "'\\''"))).collect::<Vec<_>>().join(",");
                    assert_eq!(matchrule::parse(&plain), Ok(read.clone()), "case {i}: {r:?}");
                    assert!(matchrule::same(&r, &plain), "case {i}");
                }
                Err(_) => assert!(!matchrule::same(&r, &r), "case {i}"),
            }
        }
    });
}

// ---- the filter ----

/// Whatever parses, judged as a client's message before and after Hello,
/// and read as the bus's: no panic; a message with descriptors closes the
/// connection; what passes is a call to the bus, the notifications or the
/// Secret Service; a notification passed is rebuilt of its own signature.
#[test]
fn whatever_parses_is_judged_without_panic_and_passes_only_to_what_is_allowed() {
    let frames = corpus();
    bounded("bus-filter", 40_000, Duration::from_secs(5), move |i| {
        let mut rng = Rng::new(0xa000_0000 + i as u64);
        let base = &frames[i % frames.len()];
        let bytes = if i % 2 == 0 { mutate(&mut rng, base, &frames) } else { mutate_keeping_lengths(&mut rng, base, &frames) };
        let Ok(mut m) = Message::parse(&bytes) else { return };
        // A unique name now and then, as a client may address a service.
        if m.fields.destination.is_some() && rng.below(4) == 0 {
            m.fields.destination = Some((*rng.pick(&[":1.7", ":1.8", ":1.9", ":1.10"])).to_owned());
        }
        let mut owners = Owners::default();
        owners.set(NOTIFICATIONS, Some(":1.7"));
        owners.set(SECRETS, Some(":1.8"));
        owners.set("org.freedesktop.systemd1", Some(":1.9"));
        // One connection owning a name never let through and an allowed one.
        owners.set("org.freedesktop.portal.Desktop", Some(":1.10"));
        owners.set("org.freedesktop.Notifications", Some(if i % 3 == 0 { ":1.10" } else { ":1.7" }));
        let own: HashSet<u32> = [9, 1].into_iter().collect();
        for said_hello in [false, true] {
            let v = filter::judge_call(&m, &owners, said_hello);
            let case = format!("case {i}, after Hello {said_hello}: {:?} gave {v:?}", m.fields);
            if m.fields.unix_fds.is_some() {
                assert!(matches!(v, Verdict::Close(_)), "{case}");
            }
            if matches!(v, Verdict::Forward { .. } | Verdict::Notification | Verdict::Secret(_)) {
                assert_eq!(m.kind, Kind::MethodCall, "{case}");
                let dest = m.fields.destination.as_deref().unwrap_or("");
                assert!([BUS, NOTIFICATIONS, SECRETS, ":1.7", ":1.8"].contains(&dest), "{case}");
            }
            let program = *rng.pick(&["notify-send", "Guard", "guard-notify", "gu\u{430}rd", "", "tool\n\u{202e}x", "\u{fc}n\u{ef}", "firefox", "a-very-long-program-name-that-keeps-going-and-going-and-going-on-and-on-and-on"]);
            if v == Verdict::Notification
                && let Ok(Some(args)) = filter::notification(&m, &own, program)
            {
                assert_eq!(Some(message::signature_of(&args)), m.fields.signature.clone(), "{case}");
                // A notification passed is shown under its program's plain name,
                // never one claiming Guard's, and its summary, if it has one, is
                // marked as a session's, short and in one line.
                if args.len() == 8 {
                    let (Some(Value::Str(app)), Some(Value::Str(summary))) = (args.first(), args.get(3)) else { panic!("{case}: no app or summary") };
                    assert_eq!(*app, filter::app_name(program), "{case}");
                    assert!(!filter::claims_guard(app), "{case}: {app:?}");
                    assert!(summary.starts_with(filter::SESSION_MARK) && summary.len() <= filter::SESSION_MARK.len() + filter::MAX_SUMMARY, "{case}: {} bytes", summary.len());
                    assert!(!summary.chars().any(|c| c.is_control() || matches!(u32::from(c), 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x2069 | 0xfeff)), "{case}: {summary:?}");
                }
                let Some(Value::Array(_, hints)) = args.get(6) else { panic!("{case}: no hints") };
                for h in hints {
                    let Value::Dict(k, val) = h else { panic!("{case}: a hint that is no entry") };
                    let (Value::Str(k), Value::Variant(t, _)) = (&**k, &**val) else { panic!("{case}: a hint not a name and a variant") };
                    assert!(filter::HINTS.iter().any(|(name, sig)| name == k && t.signature() == *sig), "{case}: the hint {k:?} kept");
                }
            }
        }
        filter::observe(&mut owners, &m);
        let _ = filter::passes_to_client(&m, &owners, Some(":1.4"), &own);
    });
}
