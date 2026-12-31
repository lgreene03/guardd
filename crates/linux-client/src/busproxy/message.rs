//! The D-Bus wire format as Guard's bus proxy reads and writes it (the D-Bus
//! Specification, version 0.43, "Message Protocol" and "Marshaling (Wire
//! Format)"): a message's fixed header and its header fields, in either
//! byte order, and the values of a body, read strictly against its
//! signature and written back byte for byte. Built and tested on every
//! system.
//!
//! The proxy forwards a header it writes itself from what it read and
//! judged, never the bytes it was sent, so the bus reads what the proxy
//! judged and no other reading of the same bytes; an unknown header field,
//! which the specification says a relay between peers that do not trust
//! each other should remove, is so left out. A body the proxy judges is
//! taken only if writing back what it read gives the very bytes it was
//! sent, so a body two readers could take two ways is refused.

use std::io::{self, Read};

/// The most one message may hold, header and body. A plan: the
/// specification allows 128 MiB, and a notification's image, the largest
/// thing a session sends through the proxy, is well under this.
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024;
/// The most the header fields' array may hold; a plan, far above any
/// header a client writes, its names at most 255 bytes each.
pub const MAX_FIELDS: usize = 64 * 1024;
/// The most of a body the proxy reads value by value, for the calls it
/// judges by their arguments; a larger one is refused. A plan.
pub const MAX_JUDGED_BODY: usize = 64 * 1024;
/// The specification's longest array, 64 MiB, and longest name.
pub const MAX_ARRAY: usize = 1 << 26;
pub const MAX_NAME: usize = 255;
/// The deepest a value may nest, arrays, structs and variants together:
/// the specification's total of 64.
pub const MAX_DEPTH: u32 = 64;
const MAX_ARRAYS: u32 = 32;
const MAX_STRUCTS: u32 = 32;

/// The flags of the header's third byte the proxy reads or sets.
pub const NO_REPLY_EXPECTED: u8 = 0x1;
/// The bus must not start the destination's service to deliver the call.
pub const NO_AUTO_START: u8 = 0x2;
pub const ALLOW_INTERACTIVE_AUTHORIZATION: u8 = 0x4;

/// The header fields' codes.
const PATH: u8 = 1;
const INTERFACE: u8 = 2;
const MEMBER: u8 = 3;
const ERROR_NAME: u8 = 4;
const REPLY_SERIAL: u8 = 5;
const DESTINATION: u8 = 6;
const SENDER: u8 = 7;
const SIGNATURE: u8 = 8;
const UNIX_FDS: u8 = 9;

/// A message's byte order, its first byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

/// A message's type, its second byte. Any other is kept by its code, for
/// the relay to drop, as the specification says an unknown type is ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    MethodCall,
    MethodReturn,
    Error,
    Signal,
    Other(u8),
}

/// Why bytes are not a message, or a body not its signature's values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Malformed(pub String);

impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The header fields the specification defines, each at most once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fields {
    pub path: Option<String>,
    pub interface: Option<String>,
    pub member: Option<String>,
    pub error_name: Option<String>,
    pub reply_serial: Option<u32>,
    pub destination: Option<String>,
    pub sender: Option<String>,
    pub signature: Option<String>,
    pub unix_fds: Option<u32>,
}

/// One message: its header, read, and its body's bytes as they came.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub endian: Endian,
    pub kind: Kind,
    pub flags: u8,
    pub serial: u32,
    pub fields: Fields,
    pub body: Vec<u8>,
}

/// A single complete type, from a signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Type {
    Byte,
    Bool,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    Double,
    Str,
    Path,
    Sig,
    Fd,
    Array(Box<Type>),
    Struct(Vec<Type>),
    Dict(Box<Type>, Box<Type>),
    Variant,
}

/// A value read from a body. A double is kept as its bits, so that values
/// compare exactly; an array keeps its element's type, which an empty one
/// needs to be written back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Byte(u8),
    Bool(bool),
    I16(i16),
    U16(u16),
    I32(i32),
    U32(u32),
    I64(i64),
    U64(u64),
    Double(u64),
    Str(String),
    Path(String),
    Sig(String),
    Array(Type, Vec<Value>),
    Struct(Vec<Value>),
    Dict(Box<Value>, Box<Value>),
    Variant(Type, Box<Value>),
}

// ---- implementation ----

fn bad<T>(why: impl Into<String>) -> Result<T, Malformed> {
    Err(Malformed(why.into()))
}

/// `n` rounded up to a multiple of 8.
fn align8(n: usize) -> usize {
    n.div_ceil(8) * 8
}

impl Endian {
    /// The byte order a message's first byte names: `l` or `B`.
    pub fn from_byte(b: u8) -> Option<Endian> {
        match b {
            b'l' => Some(Endian::Little),
            b'B' => Some(Endian::Big),
            _ => None,
        }
    }

    pub fn byte(self) -> u8 {
        match self {
            Endian::Little => b'l',
            Endian::Big => b'B',
        }
    }

    fn u16(self, b: [u8; 2]) -> u16 {
        match self {
            Endian::Little => u16::from_le_bytes(b),
            Endian::Big => u16::from_be_bytes(b),
        }
    }

    fn u32(self, b: [u8; 4]) -> u32 {
        match self {
            Endian::Little => u32::from_le_bytes(b),
            Endian::Big => u32::from_be_bytes(b),
        }
    }

    fn u64(self, b: [u8; 8]) -> u64 {
        match self {
            Endian::Little => u64::from_le_bytes(b),
            Endian::Big => u64::from_be_bytes(b),
        }
    }

    fn put16(self, v: u16) -> [u8; 2] {
        match self {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        }
    }

    fn put32(self, v: u32) -> [u8; 4] {
        match self {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        }
    }

    fn put64(self, v: u64) -> [u8; 8] {
        match self {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        }
    }
}

impl Kind {
    pub fn code(self) -> u8 {
        match self {
            Kind::MethodCall => 1,
            Kind::MethodReturn => 2,
            Kind::Error => 3,
            Kind::Signal => 4,
            Kind::Other(n) => n,
        }
    }

    /// The type a header's second byte names; 0 is no type at all.
    fn from_code(n: u8) -> Result<Kind, Malformed> {
        Ok(match n {
            0 => return bad("message type 0, which is invalid"),
            1 => Kind::MethodCall,
            2 => Kind::MethodReturn,
            3 => Kind::Error,
            4 => Kind::Signal,
            n => Kind::Other(n),
        })
    }
}

impl Type {
    /// The type as a signature gives it.
    pub fn signature(&self) -> String {
        let mut s = String::new();
        self.write_sig(&mut s);
        s
    }

    fn write_sig(&self, out: &mut String) {
        match self {
            Type::Byte => out.push('y'),
            Type::Bool => out.push('b'),
            Type::I16 => out.push('n'),
            Type::U16 => out.push('q'),
            Type::I32 => out.push('i'),
            Type::U32 => out.push('u'),
            Type::I64 => out.push('x'),
            Type::U64 => out.push('t'),
            Type::Double => out.push('d'),
            Type::Str => out.push('s'),
            Type::Path => out.push('o'),
            Type::Sig => out.push('g'),
            Type::Fd => out.push('h'),
            Type::Variant => out.push('v'),
            Type::Array(t) => {
                out.push('a');
                t.write_sig(out);
            }
            Type::Struct(fs) => {
                out.push('(');
                for f in fs {
                    f.write_sig(out);
                }
                out.push(')');
            }
            Type::Dict(k, v) => {
                out.push('{');
                k.write_sig(out);
                v.write_sig(out);
                out.push('}');
            }
        }
    }

    /// The boundary its values start on (the specification's "Summary of
    /// D-Bus marshalling").
    fn align(&self) -> usize {
        match self {
            Type::Byte | Type::Sig | Type::Variant => 1,
            Type::I16 | Type::U16 => 2,
            Type::Bool | Type::I32 | Type::U32 | Type::Str | Type::Path | Type::Fd | Type::Array(_) => 4,
            Type::I64 | Type::U64 | Type::Double | Type::Struct(_) | Type::Dict(..) => 8,
        }
    }

    /// A basic type, the only kind a dict entry's key may be.
    fn basic(&self) -> bool {
        !matches!(self, Type::Array(_) | Type::Struct(_) | Type::Dict(..) | Type::Variant)
    }

    /// How many types it is made of, itself among them.
    fn nodes(&self) -> usize {
        1 + match self {
            Type::Array(el) => el.nodes(),
            Type::Struct(fs) => fs.iter().map(Type::nodes).sum(),
            Type::Dict(k, v) => k.nodes() + v.nodes(),
            _ => 0,
        }
    }
}

impl Value {
    /// The value's own type.
    pub fn type_of(&self) -> Type {
        match self {
            Value::Byte(_) => Type::Byte,
            Value::Bool(_) => Type::Bool,
            Value::I16(_) => Type::I16,
            Value::U16(_) => Type::U16,
            Value::I32(_) => Type::I32,
            Value::U32(_) => Type::U32,
            Value::I64(_) => Type::I64,
            Value::U64(_) => Type::U64,
            Value::Double(_) => Type::Double,
            Value::Str(_) => Type::Str,
            Value::Path(_) => Type::Path,
            Value::Sig(_) => Type::Sig,
            Value::Array(t, _) => Type::Array(Box::new(t.clone())),
            Value::Struct(vs) => Type::Struct(vs.iter().map(Value::type_of).collect()),
            Value::Dict(k, v) => Type::Dict(Box::new(k.type_of()), Box::new(v.type_of())),
            Value::Variant(..) => Type::Variant,
        }
    }
}

/// One element of a name: at least one of `[A-Za-z0-9_]`, and `-` where
/// `dash` allows it, not starting with a digit unless `digit_first`.
fn element_ok(e: &str, dash: bool, digit_first: bool) -> bool {
    !e.is_empty()
        && e.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || (dash && b == b'-'))
        && (digit_first || !e.as_bytes()[0].is_ascii_digit())
}

/// An object path (the specification's "Valid Object Paths").
pub fn valid_path(s: &str) -> bool {
    if s == "/" {
        return true;
    }
    s.strip_prefix('/').is_some_and(|rest| rest.split('/').all(|e| element_ok(e, false, true)))
}

/// An interface name, and so an error name too ("Interface names").
pub fn valid_interface(s: &str) -> bool {
    s.len() <= MAX_NAME && s.split('.').count() >= 2 && s.split('.').all(|e| element_ok(e, false, false))
}

/// A method or signal name ("Member names").
pub fn valid_member(s: &str) -> bool {
    s.len() <= MAX_NAME && element_ok(s, false, false)
}

/// A bus name, unique or well-known ("Bus names").
pub fn valid_bus_name(s: &str) -> bool {
    if s.len() > MAX_NAME {
        return false;
    }
    let (rest, unique) = match s.strip_prefix(':') {
        Some(r) => (r, true),
        None => (s, false),
    };
    rest.split('.').count() >= 2 && rest.split('.').all(|e| element_ok(e, true, unique))
}

/// A signature's types, each a single complete type ("Valid Signatures"):
/// at most 255 bytes, 32 arrays and 32 structs deep, a dict entry only as
/// an array's element, its key a basic type.
pub fn parse_signature(s: &str) -> Result<Vec<Type>, Malformed> {
    if s.len() > MAX_NAME {
        return bad("a signature longer than 255 bytes");
    }
    let b = s.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        out.push(one_type(b, &mut i, 0, 0)?);
    }
    Ok(out)
}

fn one_type(b: &[u8], i: &mut usize, arrays: u32, structs: u32) -> Result<Type, Malformed> {
    let Some(&c) = b.get(*i) else {
        return bad("a signature cut short");
    };
    *i += 1;
    Ok(match c {
        b'y' => Type::Byte,
        b'b' => Type::Bool,
        b'n' => Type::I16,
        b'q' => Type::U16,
        b'i' => Type::I32,
        b'u' => Type::U32,
        b'x' => Type::I64,
        b't' => Type::U64,
        b'd' => Type::Double,
        b's' => Type::Str,
        b'o' => Type::Path,
        b'g' => Type::Sig,
        b'h' => Type::Fd,
        b'v' => Type::Variant,
        b'a' => {
            if arrays + 1 > MAX_ARRAYS {
                return bad("a signature nested more than 32 arrays deep");
            }
            if b.get(*i) == Some(&b'{') {
                *i += 1;
                if structs + 1 > MAX_STRUCTS {
                    return bad("a signature nested more than 32 structs deep");
                }
                let k = one_type(b, i, arrays + 1, structs + 1)?;
                if !k.basic() {
                    return bad("a dict entry whose key is not a basic type");
                }
                let v = one_type(b, i, arrays + 1, structs + 1)?;
                if b.get(*i) != Some(&b'}') {
                    return bad("a dict entry of other than two types");
                }
                *i += 1;
                Type::Array(Box::new(Type::Dict(Box::new(k), Box::new(v))))
            } else {
                Type::Array(Box::new(one_type(b, i, arrays + 1, structs)?))
            }
        }
        b'(' => {
            if structs + 1 > MAX_STRUCTS {
                return bad("a signature nested more than 32 structs deep");
            }
            let mut fs = Vec::new();
            loop {
                match b.get(*i) {
                    Some(b')') => {
                        *i += 1;
                        break;
                    }
                    None => return bad("a struct not closed"),
                    Some(_) => fs.push(one_type(b, i, arrays, structs + 1)?),
                }
            }
            if fs.is_empty() {
                return bad("an empty struct");
            }
            Type::Struct(fs)
        }
        _ => return bad("a type code that is not D-Bus's"),
    })
}

/// The signature of `values`, as a body holding them has.
pub fn signature_of(values: &[Value]) -> String {
    values.iter().map(|v| v.type_of().signature()).collect()
}

/// The most values and types one read may make for each byte it reads,
/// beyond a floor that no small message reaches. A byte array makes one
/// for each byte, and what a client writes no more than one or two; but
/// every array read keeps its element's type, so an array of empty arrays
/// of a long struct type would make hundreds for each, some 760 times its
/// bytes in memory. Plans.
const NODES_PER_BYTE: usize = 4;
const NODES_SPARE: usize = 16 * 1024;

/// A reader of values, its alignment counted from the start of the
/// message, which for a body is its own start, a body starting on a
/// multiple of 8.
struct Dec<'a> {
    b: &'a [u8],
    at: usize,
    e: Endian,
    /// The values and types it may still make.
    left: usize,
}

impl<'a> Dec<'a> {
    fn new(b: &'a [u8], at: usize, e: Endian) -> Dec<'a> {
        Dec { b, at, e, left: b.len().saturating_mul(NODES_PER_BYTE).saturating_add(NODES_SPARE) }
    }

    /// `n` more values or types made, within what the read may make.
    fn spend(&mut self, n: usize) -> Result<(), Malformed> {
        match self.left.checked_sub(n) {
            Some(left) => {
                self.left = left;
                Ok(())
            }
            None => bad(format!("values that would take more than {NODES_PER_BYTE} values and types for each byte they came in")),
        }
    }

    fn pad(&mut self, n: usize) -> Result<(), Malformed> {
        while !self.at.is_multiple_of(n) {
            match self.b.get(self.at) {
                Some(0) => self.at += 1,
                Some(_) => return bad("alignment padding that is not nul"),
                None => return bad("cut short in its alignment padding"),
            }
        }
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        let end = self.at.checked_add(n).filter(|e| *e <= self.b.len());
        let Some(end) = end else {
            return bad("a value past the end");
        };
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Malformed> {
        self.pad(2)?;
        Ok(self.e.u16(self.take(2)?.try_into().map_err(|_| Malformed("cut".into()))?))
    }

    fn u32(&mut self) -> Result<u32, Malformed> {
        self.pad(4)?;
        Ok(self.e.u32(self.take(4)?.try_into().map_err(|_| Malformed("cut".into()))?))
    }

    fn u64(&mut self) -> Result<u64, Malformed> {
        self.pad(8)?;
        Ok(self.e.u64(self.take(8)?.try_into().map_err(|_| Malformed("cut".into()))?))
    }

    /// A string's bytes, then its nul, with no nul inside, in UTF-8.
    fn text(&mut self, n: usize) -> Result<String, Malformed> {
        let s = self.take(n)?;
        if self.take(1)? != [0] {
            return bad("a string with no nul after it");
        }
        if s.contains(&0) {
            return bad("a string holding a nul");
        }
        String::from_utf8(s.to_vec()).map_err(|_| Malformed("a string that is not UTF-8".into()))
    }

    fn string(&mut self) -> Result<String, Malformed> {
        let n = self.u32()? as usize;
        self.text(n)
    }

    fn signature(&mut self) -> Result<String, Malformed> {
        let n = self.u8()? as usize;
        let s = self.text(n)?;
        parse_signature(&s)?;
        Ok(s)
    }

    /// One value of type `t`, inside `depth` containers.
    fn value(&mut self, t: &Type, depth: u32) -> Result<Value, Malformed> {
        let inner = depth + 1;
        self.spend(1)?;
        Ok(match t {
            Type::Byte => Value::Byte(self.u8()?),
            Type::Bool => match self.u32()? {
                0 => Value::Bool(false),
                1 => Value::Bool(true),
                _ => return bad("a boolean other than 0 or 1"),
            },
            Type::I16 => Value::I16(self.u16()? as i16),
            Type::U16 => Value::U16(self.u16()?),
            Type::I32 => Value::I32(self.u32()? as i32),
            Type::U32 => Value::U32(self.u32()?),
            Type::I64 => Value::I64(self.u64()? as i64),
            Type::U64 => Value::U64(self.u64()?),
            Type::Double => Value::Double(self.u64()?),
            Type::Str => Value::Str(self.string()?),
            Type::Path => {
                let p = self.string()?;
                if !valid_path(&p) {
                    return bad("an object path that is not one");
                }
                Value::Path(p)
            }
            Type::Sig => Value::Sig(self.signature()?),
            Type::Fd => return bad("a file descriptor, which Guard's bus proxy never passes"),
            _ if inner > MAX_DEPTH => return bad("values nested more than 64 deep"),
            Type::Array(el) => {
                let n = self.u32()? as usize;
                if n > MAX_ARRAY {
                    return bad("an array longer than 64 MiB");
                }
                // The array keeps its element's type, read or not.
                self.spend(el.nodes())?;
                self.pad(el.align())?;
                let end = self.at.checked_add(n).filter(|e| *e <= self.b.len());
                let Some(end) = end else {
                    return bad("an array past the end");
                };
                let mut items = Vec::new();
                while self.at < end {
                    items.push(self.value(el, inner)?);
                }
                if self.at != end {
                    return bad("an array whose elements do not end at its length");
                }
                Value::Array((**el).clone(), items)
            }
            Type::Struct(fs) => {
                self.pad(8)?;
                let mut vs = Vec::with_capacity(fs.len());
                for f in fs {
                    vs.push(self.value(f, inner)?);
                }
                Value::Struct(vs)
            }
            Type::Dict(k, v) => {
                self.pad(8)?;
                let key = self.value(k, inner)?;
                let val = self.value(v, inner)?;
                Value::Dict(Box::new(key), Box::new(val))
            }
            Type::Variant => {
                let s = self.signature()?;
                let mut ts = parse_signature(&s)?;
                if ts.len() != 1 {
                    return bad("a variant whose signature is not one complete type");
                }
                let t = ts.remove(0);
                self.spend(t.nodes())?;
                let v = self.value(&t, inner)?;
                Value::Variant(t, Box::new(v))
            }
        })
    }
}

/// A body's values, read strictly against `sig`: every byte of it, padding
/// nul, no value left over.
pub fn decode(e: Endian, sig: &str, body: &[u8]) -> Result<Vec<Value>, Malformed> {
    let types = parse_signature(sig)?;
    let mut d = Dec::new(body, 0, e);
    let mut out = Vec::with_capacity(types.len());
    for t in &types {
        out.push(d.value(t, 0)?);
    }
    if d.at != body.len() {
        return bad("bytes left over after the body's values");
    }
    Ok(out)
}

/// A writer of values, its alignment counted from its own first byte.
struct Enc {
    buf: Vec<u8>,
    e: Endian,
}

impl Enc {
    fn pad(&mut self, n: usize) {
        while !self.buf.len().is_multiple_of(n) {
            self.buf.push(0);
        }
    }

    fn u32(&mut self, v: u32) {
        self.pad(4);
        self.buf.extend_from_slice(&self.e.put32(v));
    }

    fn string(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
    }

    fn signature(&mut self, s: &str) {
        self.buf.push(s.len() as u8);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
    }

    fn value(&mut self, v: &Value) {
        match v {
            Value::Byte(b) => self.buf.push(*b),
            Value::Bool(b) => self.u32(u32::from(*b)),
            Value::I16(n) => {
                self.pad(2);
                self.buf.extend_from_slice(&self.e.put16(*n as u16));
            }
            Value::U16(n) => {
                self.pad(2);
                self.buf.extend_from_slice(&self.e.put16(*n));
            }
            Value::I32(n) => self.u32(*n as u32),
            Value::U32(n) => self.u32(*n),
            Value::I64(n) => {
                self.pad(8);
                self.buf.extend_from_slice(&self.e.put64(*n as u64));
            }
            Value::U64(n) | Value::Double(n) => {
                self.pad(8);
                self.buf.extend_from_slice(&self.e.put64(*n));
            }
            Value::Str(s) | Value::Path(s) => self.string(s),
            Value::Sig(s) => self.signature(s),
            Value::Array(el, items) => {
                self.pad(4);
                let at = self.buf.len();
                self.buf.extend_from_slice(&[0; 4]);
                self.pad(el.align());
                let start = self.buf.len();
                for i in items {
                    self.value(i);
                }
                let n = (self.buf.len() - start) as u32;
                let put = self.e.put32(n);
                self.buf[at..at + 4].copy_from_slice(&put);
            }
            Value::Struct(vs) => {
                self.pad(8);
                for v in vs {
                    self.value(v);
                }
            }
            Value::Dict(k, v) => {
                self.pad(8);
                self.value(k);
                self.value(v);
            }
            Value::Variant(t, inner) => {
                self.signature(&t.signature());
                self.value(inner);
            }
        }
    }
}

/// `values` written as a body, in byte order `e`.
pub fn encode(e: Endian, values: &[Value]) -> Vec<u8> {
    let mut w = Enc { buf: Vec::new(), e };
    for v in values {
        w.value(v);
    }
    w.buf
}

/// The whole length of the message whose first 16 bytes are `fixed`: its
/// header fields' array padded to 8, then its body. Past [`MAX_MESSAGE`],
/// or with fields past [`MAX_FIELDS`], it is refused before it is read.
pub fn frame_len(fixed: &[u8; 16]) -> Result<usize, Malformed> {
    let Some(e) = Endian::from_byte(fixed[0]) else {
        return bad("a first byte that names no byte order");
    };
    let body = e.u32([fixed[4], fixed[5], fixed[6], fixed[7]]) as usize;
    let fields = e.u32([fixed[12], fixed[13], fixed[14], fixed[15]]) as usize;
    if fields > MAX_FIELDS {
        return bad(format!("header fields of {fields} bytes, past the proxy's {MAX_FIELDS}"));
    }
    match align8(16 + fields).checked_add(body) {
        Some(total) if total <= MAX_MESSAGE => Ok(total),
        _ => bad(format!("a message longer than the proxy's {MAX_MESSAGE} bytes")),
    }
}

/// The next whole message on `r`, its bytes: None at an end between two
/// messages; an error when it ends inside one, as when a peer disconnects
/// mid-message, or when its length is past the bound.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut fixed = [0u8; 16];
    let mut got = 0;
    while got < fixed.len() {
        match r.read(&mut fixed[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the peer ended in the middle of a message")),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let total = frame_len(&fixed).map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m.0))?;
    let mut buf = vec![0u8; total];
    buf[..16].copy_from_slice(&fixed);
    r.read_exact(&mut buf[16..]).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof { io::Error::new(io::ErrorKind::UnexpectedEof, "the peer ended in the middle of a message") } else { e }
    })?;
    Ok(Some(buf))
}

impl Message {
    /// A whole message's bytes, read strictly: its byte order, version 1,
    /// a serial that is not 0, its length what its header says, each known
    /// header field at most once and of its type, its names valid, the
    /// fields its type needs, padding nul, and no body without a signature.
    pub fn parse(bytes: &[u8]) -> Result<Message, Malformed> {
        let Some(fixed) = bytes.get(..16) else {
            return bad("shorter than a header");
        };
        let fixed: [u8; 16] = fixed.try_into().map_err(|_| Malformed("shorter than a header".into()))?;
        let total = frame_len(&fixed)?;
        if total != bytes.len() {
            return bad("a length other than its header says");
        }
        let endian = Endian::from_byte(bytes[0]).ok_or_else(|| Malformed("no byte order".into()))?;
        let kind = Kind::from_code(bytes[1])?;
        let flags = bytes[2];
        if bytes[3] != 1 {
            return bad(format!("major protocol version {}, not 1", bytes[3]));
        }
        let body_len = endian.u32([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        let serial = endian.u32([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if serial == 0 {
            return bad("serial 0");
        }
        let fields_end = 16 + endian.u32([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let header_end = align8(fields_end);
        if bytes[fields_end..header_end].iter().any(|b| *b != 0) {
            return bad("padding after the header fields that is not nul");
        }
        let mut d = Dec::new(&bytes[..fields_end], 16, endian);
        let mut fields = Fields::default();
        let mut seen = [false; 10];
        while d.at < fields_end {
            d.pad(8)?;
            let code = d.u8()?;
            let sig = d.signature()?;
            let mut ts = parse_signature(&sig)?;
            if ts.len() != 1 {
                return bad("a header field's variant is not one complete type");
            }
            let t = ts.remove(0);
            if code == 0 {
                return bad("header field code 0");
            }
            if usize::from(code) >= seen.len() {
                // An unknown field, read so that it is well formed, then
                // ignored, and never written on.
                d.value(&t, 1)?;
                continue;
            }
            if std::mem::replace(&mut seen[usize::from(code)], true) {
                return bad(format!("header field {code} twice"));
            }
            let want = match code {
                PATH => Type::Path,
                REPLY_SERIAL | UNIX_FDS => Type::U32,
                SIGNATURE => Type::Sig,
                _ => Type::Str,
            };
            if t != want {
                return bad(format!("header field {code} of type {}", t.signature()));
            }
            let v = d.value(&want, 1)?;
            let text = || match &v {
                Value::Str(s) | Value::Path(s) | Value::Sig(s) => s.clone(),
                _ => String::new(),
            };
            let number = || match v {
                Value::U32(n) => n,
                _ => 0,
            };
            match code {
                PATH => fields.path = Some(text()),
                INTERFACE => fields.interface = Some(text()),
                MEMBER => fields.member = Some(text()),
                ERROR_NAME => fields.error_name = Some(text()),
                REPLY_SERIAL => fields.reply_serial = Some(number()),
                DESTINATION => fields.destination = Some(text()),
                SENDER => fields.sender = Some(text()),
                SIGNATURE => fields.signature = Some(text()),
                _ => fields.unix_fds = Some(number()),
            }
        }
        let names = [
            fields.interface.as_deref().is_none_or(valid_interface),
            fields.member.as_deref().is_none_or(valid_member),
            fields.error_name.as_deref().is_none_or(valid_interface),
            fields.destination.as_deref().is_none_or(valid_bus_name),
            fields.sender.as_deref().is_none_or(valid_bus_name),
        ];
        if names.contains(&false) {
            return bad("a header field that is not a valid name");
        }
        let needs = match kind {
            Kind::MethodCall => fields.path.is_some() && fields.member.is_some(),
            Kind::Signal => fields.path.is_some() && fields.interface.is_some() && fields.member.is_some(),
            Kind::Error => fields.error_name.is_some() && fields.reply_serial.is_some(),
            Kind::MethodReturn => fields.reply_serial.is_some(),
            Kind::Other(_) => true,
        };
        if !needs {
            return bad("a message without the header fields its type needs");
        }
        let body = bytes[header_end..header_end + body_len].to_vec();
        if fields.signature.as_deref().unwrap_or("").is_empty() && !body.is_empty() {
            return bad("a body with no signature");
        }
        Ok(Message { endian, kind, flags, serial, fields, body })
    }

    /// The message written: its header from its fields alone, in code
    /// order, in its own byte order, then its body as it is.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Enc { buf: Vec::with_capacity(256 + self.body.len()), e: self.endian };
        w.buf.extend_from_slice(&[self.endian.byte(), self.kind.code(), self.flags, 1]);
        w.u32(self.body.len() as u32);
        w.u32(self.serial);
        w.u32(0);
        let f = &self.fields;
        let strings = [
            (PATH, "o", f.path.as_deref()),
            (INTERFACE, "s", f.interface.as_deref()),
            (MEMBER, "s", f.member.as_deref()),
            (ERROR_NAME, "s", f.error_name.as_deref()),
        ];
        for (code, sig, v) in strings {
            if let Some(v) = v {
                w.pad(8);
                w.buf.push(code);
                w.signature(sig);
                w.string(v);
            }
        }
        if let Some(n) = f.reply_serial {
            w.pad(8);
            w.buf.push(REPLY_SERIAL);
            w.signature("u");
            w.u32(n);
        }
        for (code, v) in [(DESTINATION, f.destination.as_deref()), (SENDER, f.sender.as_deref())] {
            if let Some(v) = v {
                w.pad(8);
                w.buf.push(code);
                w.signature("s");
                w.string(v);
            }
        }
        if let Some(s) = f.signature.as_deref().filter(|s| !s.is_empty()) {
            w.pad(8);
            w.buf.push(SIGNATURE);
            w.signature("g");
            w.signature(s);
        }
        if let Some(n) = f.unix_fds {
            w.pad(8);
            w.buf.push(UNIX_FDS);
            w.signature("u");
            w.u32(n);
        }
        let n = (w.buf.len() - 16) as u32;
        let put = self.endian.put32(n);
        w.buf[12..16].copy_from_slice(&put);
        w.pad(8);
        w.buf.extend_from_slice(&self.body);
        w.buf
    }

    /// The body's values, read against its signature, taken only when no
    /// longer than [`MAX_JUDGED_BODY`] and only when writing them back gives
    /// the very bytes that came, so that no other reading of them is
    /// possible.
    pub fn args(&self) -> Result<Vec<Value>, Malformed> {
        if self.body.len() > MAX_JUDGED_BODY {
            return bad(format!("a body of {} bytes, past what the proxy reads to judge", self.body.len()));
        }
        let values = decode(self.endian, self.fields.signature.as_deref().unwrap_or(""), &self.body)?;
        if encode(self.endian, &values) != self.body {
            return bad("a body not written as D-Bus writes its values");
        }
        Ok(values)
    }

    /// A method call the proxy makes, little-endian.
    pub fn call(serial: u32, destination: &str, path: &str, interface: &str, member: &str, args: &[Value]) -> Message {
        let sig = signature_of(args);
        Message {
            endian: Endian::Little,
            kind: Kind::MethodCall,
            flags: 0,
            serial,
            fields: Fields {
                path: Some(path.to_owned()),
                interface: Some(interface.to_owned()),
                member: Some(member.to_owned()),
                destination: Some(destination.to_owned()),
                signature: (!sig.is_empty()).then_some(sig),
                ..Fields::default()
            },
            body: encode(Endian::Little, args),
        }
    }

    /// An error reply the proxy makes to the call `reply_serial`, its text
    /// the error's one argument.
    pub fn error(serial: u32, reply_serial: u32, name: &str, text: &str, destination: Option<&str>, sender: &str) -> Message {
        Message {
            endian: Endian::Little,
            kind: Kind::Error,
            flags: NO_REPLY_EXPECTED,
            serial,
            fields: Fields {
                error_name: Some(name.to_owned()),
                reply_serial: Some(reply_serial),
                destination: destination.map(str::to_owned),
                sender: Some(sender.to_owned()),
                signature: Some("s".into()),
                ..Fields::default()
            },
            body: encode(Endian::Little, &[Value::Str(text.to_owned())]),
        }
    }

    /// A reply the proxy makes to the call `reply_serial`.
    pub fn method_return(serial: u32, reply_serial: u32, args: &[Value], destination: Option<&str>, sender: &str) -> Message {
        let sig = signature_of(args);
        Message {
            endian: Endian::Little,
            kind: Kind::MethodReturn,
            flags: NO_REPLY_EXPECTED,
            serial,
            fields: Fields {
                reply_serial: Some(reply_serial),
                destination: destination.map(str::to_owned),
                sender: Some(sender.to_owned()),
                signature: (!sig.is_empty()).then_some(sig),
                ..Fields::default()
            },
            body: encode(Endian::Little, args),
        }
    }
}

// ---- end of implementation ----

/// Messages made for the other modules' tests.
#[cfg(test)]
pub mod testing {
    use super::{Kind, Message, Value};

    /// A call as a client sends it, serial 5.
    pub fn call(destination: &str, path: &str, interface: &str, member: &str, args: &[Value]) -> Message {
        Message::call(5, destination, path, interface, member, args)
    }

    /// A signal, to `destination` or to anyone.
    pub fn signal(destination: Option<&str>, path: &str, interface: &str, member: &str, args: &[Value]) -> Message {
        let mut m = Message::call(6, destination.unwrap_or("a.b"), path, interface, member, args);
        m.kind = Kind::Signal;
        m.fields.destination = destination.map(str::to_owned);
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes put together by hand, piece by piece, with no use of the codec:
    /// each value's alignment padding is written where the specification
    /// says, counted from the message's first byte.
    struct Raw {
        b: Vec<u8>,
        big: bool,
    }

    impl Raw {
        fn new(big: bool) -> Raw {
            Raw { b: Vec::new(), big }
        }
        fn bytes(mut self, b: &[u8]) -> Raw {
            self.b.extend_from_slice(b);
            self
        }
        fn pad(mut self, n: usize) -> Raw {
            while !self.b.len().is_multiple_of(n) {
                self.b.push(0);
            }
            self
        }
        fn u32(self, v: u32) -> Raw {
            let big = self.big;
            self.pad(4).bytes(&if big { v.to_be_bytes() } else { v.to_le_bytes() })
        }
        /// A string or an object path: its length, its bytes and a nul.
        fn string(self, s: &str) -> Raw {
            self.u32(s.len() as u32).bytes(s.as_bytes()).bytes(&[0])
        }
        /// A header field holding a string-like value: the struct's
        /// alignment, its code, the variant's signature, the value.
        fn field(self, code: u8, sig: u8, s: &str) -> Raw {
            let r = self.pad(8).bytes(&[code, 1, sig, 0]);
            if sig == b'g' { r.bytes(&[s.len() as u8]).bytes(s.as_bytes()).bytes(&[0]) } else { r.string(s) }
        }
        fn field_u32(self, code: u8, v: u32) -> Raw {
            self.pad(8).bytes(&[code, 1, b'u', 0]).u32(v)
        }
        /// Set the fields' length and the body's from where the fields end
        /// (`fields_end`) and the body's length.
        fn finish(mut self, fields_end: usize, body_len: usize) -> Vec<u8> {
            let f = (fields_end - 16) as u32;
            let bl = body_len as u32;
            let (fb, bb) = if self.big { (f.to_be_bytes(), bl.to_be_bytes()) } else { (f.to_le_bytes(), bl.to_le_bytes()) };
            self.b[12..16].copy_from_slice(&fb);
            self.b[4..8].copy_from_slice(&bb);
            self.b
        }
    }

    /// The fixed header: byte order, type, flags, version, then the body's
    /// length and the fields' length set by `finish`, and the serial.
    fn fixed(big: bool, kind: u8, flags: u8, serial: u32) -> Raw {
        Raw::new(big).bytes(&[if big { b'B' } else { b'l' }, kind, flags, 1]).u32(0).u32(serial).u32(0)
    }

    /// `Hello` as libdbus writes it, little-endian: its fields in libdbus's
    /// order, path, destination, interface, member, no body.
    fn libdbus_hello() -> Vec<u8> {
        let r = fixed(false, 1, 0, 1)
            .field(PATH, b'o', "/org/freedesktop/DBus")
            .field(DESTINATION, b's', "org.freedesktop.DBus")
            .field(INTERFACE, b's', "org.freedesktop.DBus")
            .field(MEMBER, b's', "Hello");
        let end = r.b.len();
        r.pad(8).finish(end, 0)
    }

    /// A call of `GetNameOwner("org.freedesktop.Notifications")`, its
    /// fields in code order, as this codec writes them, in either byte
    /// order.
    fn get_name_owner(big: bool, serial: u32) -> Vec<u8> {
        let r = fixed(big, 1, 0, serial)
            .field(PATH, b'o', "/org/freedesktop/DBus")
            .field(INTERFACE, b's', "org.freedesktop.DBus")
            .field(MEMBER, b's', "GetNameOwner")
            .field(DESTINATION, b's', "org.freedesktop.DBus")
            .field(SIGNATURE, b'g', "s");
        let end = r.b.len();
        let r = r.pad(8);
        let body_at = r.b.len();
        let r = r.string("org.freedesktop.Notifications");
        let body_len = r.b.len() - body_at;
        r.finish(end, body_len)
    }

    #[test]
    fn a_little_endian_hello_as_libdbus_writes_it_is_read() {
        let bytes = libdbus_hello();
        assert_eq!(bytes.len(), 128, "the specification's layout, worked by hand");
        assert_eq!(&bytes[..4], b"l\x01\x00\x01");
        let m = Message::parse(&bytes).expect("a Hello");
        assert_eq!((m.endian, m.kind, m.flags, m.serial), (Endian::Little, Kind::MethodCall, 0, 1));
        assert_eq!(m.fields.path.as_deref(), Some("/org/freedesktop/DBus"));
        assert_eq!(m.fields.destination.as_deref(), Some("org.freedesktop.DBus"));
        assert_eq!(m.fields.interface.as_deref(), Some("org.freedesktop.DBus"));
        assert_eq!(m.fields.member.as_deref(), Some("Hello"));
        assert_eq!((m.fields.signature.as_deref(), m.body.len()), (None, 0));
        assert_eq!(m.args().unwrap(), Vec::<Value>::new());
        // Written again, its fields come in code order, so its bytes differ
        // from libdbus's but it reads the same.
        let again = Message::parse(&m.encode()).unwrap();
        assert_eq!(again, m);
    }

    #[test]
    fn a_call_in_either_byte_order_is_read_and_written_back_byte_for_byte() {
        for big in [false, true] {
            let bytes = get_name_owner(big, 7);
            assert_eq!(bytes.len(), 144 + 34, "big {big}");
            let m = Message::parse(&bytes).unwrap_or_else(|e| panic!("big {big}: {e}"));
            assert_eq!(m.endian, if big { Endian::Big } else { Endian::Little });
            assert_eq!((m.serial, m.fields.member.as_deref(), m.fields.signature.as_deref()), (7, Some("GetNameOwner"), Some("s")));
            assert_eq!(m.args().unwrap(), vec![Value::Str("org.freedesktop.Notifications".into())]);
            assert_eq!(m.encode(), bytes, "big {big}: written back in its own byte order, byte for byte");
        }
        // The same call made by this codec, little-endian, is those bytes.
        let made = Message::call(7, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetNameOwner", &[Value::Str("org.freedesktop.Notifications".into())]);
        assert_eq!(made.encode(), get_name_owner(false, 7));
    }

    /// A reply and an error, as the proxy makes them, read back.
    #[test]
    fn replies_and_errors_are_made_as_the_specification_lays_them_out() {
        let e = Message::error(3, 9, "org.freedesktop.DBus.Error.AccessDenied", "refused", Some(":1.4"), "org.freedesktop.DBus");
        let back = Message::parse(&e.encode()).unwrap();
        assert_eq!((back.kind, back.serial, back.fields.reply_serial), (Kind::Error, 3, Some(9)));
        assert_eq!(back.fields.error_name.as_deref(), Some("org.freedesktop.DBus.Error.AccessDenied"));
        assert_eq!((back.fields.destination.as_deref(), back.fields.sender.as_deref()), (Some(":1.4"), Some("org.freedesktop.DBus")));
        assert_eq!(back.args().unwrap(), vec![Value::Str("refused".into())]);
        let r = Message::method_return(4, 10, &[], None, "org.freedesktop.DBus");
        let back = Message::parse(&r.encode()).unwrap();
        assert_eq!((back.kind, back.fields.reply_serial, back.fields.signature.as_deref(), back.body.len()), (Kind::MethodReturn, Some(10), None, 0));
    }

    /// Every way a header can be wrong is refused, each with why.
    #[test]
    fn a_header_that_is_wrong_is_refused() {
        let good = get_name_owner(false, 7);
        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        let mut b = good.clone();
        b[0] = b'x';
        cases.push(("byte order", b));
        let mut b = good.clone();
        b[3] = 2;
        cases.push(("version 2", b));
        let mut b = good.clone();
        b[8..12].copy_from_slice(&0u32.to_le_bytes());
        cases.push(("serial 0", b));
        let mut b = good.clone();
        b[1] = 0;
        cases.push(("type 0", b));
        let mut b = good.clone();
        b.push(0);
        cases.push(("a byte past the body", b));
        let mut b = good.clone();
        b.truncate(b.len() - 1);
        cases.push(("cut short", b));
        // A nul pad between two fields made other than nul: the byte after
        // the path's nul, before the interface's struct.
        let mut b = good.clone();
        b[46] = 1;
        cases.push(("padding that is not nul", b));
        // The padding after the fields, before the body.
        let mut b = good.clone();
        b[143] = 1;
        cases.push(("padding before the body", b));
        // The interface field given as a uint32.
        let r = fixed(false, 1, 0, 1).field(PATH, b'o', "/a").field_u32(INTERFACE, 3).field(MEMBER, b's', "M");
        let end = r.b.len();
        cases.push(("a field of the wrong type", r.pad(8).finish(end, 0)));
        let r = fixed(false, 1, 0, 1).field(PATH, b'o', "/a").field(MEMBER, b's', "M").field(MEMBER, b's', "N");
        let end = r.b.len();
        cases.push(("a field twice", r.pad(8).finish(end, 0)));
        let r = fixed(false, 1, 0, 1).field(PATH, b'o', "/a");
        let end = r.b.len();
        cases.push(("a call with no member", r.pad(8).finish(end, 0)));
        let r = fixed(false, 2, 0, 1).field(SENDER, b's', ":1.1");
        let end = r.b.len();
        cases.push(("a return with no reply serial", r.pad(8).finish(end, 0)));
        let r = fixed(false, 4, 0, 1).field(PATH, b'o', "/a").field(MEMBER, b's', "M");
        let end = r.b.len();
        cases.push(("a signal with no interface", r.pad(8).finish(end, 0)));
        let r = fixed(false, 1, 0, 1).field(PATH, b'o', "/a/").field(MEMBER, b's', "M");
        let end = r.b.len();
        cases.push(("a path with a trailing slash", r.pad(8).finish(end, 0)));
        let r = fixed(false, 1, 0, 1).field(PATH, b'o', "/a").field(INTERFACE, b's', "nodot").field(MEMBER, b's', "M");
        let end = r.b.len();
        cases.push(("an interface of one element", r.pad(8).finish(end, 0)));
        let r = fixed(false, 1, 0, 1).field(PATH, b'o', "/a").field(MEMBER, b's', "Get.Name");
        let end = r.b.len();
        cases.push(("a member with a dot", r.pad(8).finish(end, 0)));
        let r = fixed(false, 1, 0, 1).field(PATH, b'o', "/a").field(MEMBER, b's', "M").field(DESTINATION, b's', "org.1digit");
        let end = r.b.len();
        cases.push(("a destination element starting with a digit", r.pad(8).finish(end, 0)));
        let r = fixed(false, 1, 0, 1).field(PATH, b'o', "/a").field(MEMBER, b's', "M").field(SIGNATURE, b'g', "a{vs}");
        let end = r.b.len();
        cases.push(("a signature whose dict key is no basic type", r.pad(8).finish(end, 0)));
        // A body with no signature.
        let r = fixed(false, 1, 0, 1).field(PATH, b'o', "/a").field(MEMBER, b's', "M");
        let end = r.b.len();
        let r = r.pad(8).bytes(&[1, 2, 3, 4]);
        cases.push(("a body with no signature", r.finish(end, 4)));
        // A field code of 0.
        let r = fixed(false, 1, 0, 1).field(PATH, b'o', "/a").field(MEMBER, b's', "M").field(0, b's', "x");
        let end = r.b.len();
        cases.push(("field code 0", r.pad(8).finish(end, 0)));
        // A string holding a nul.
        let r = fixed(false, 1, 0, 1).field(PATH, b'o', "/a").field(MEMBER, b's', "M").field(DESTINATION, b's', "org.a\0b");
        let end = r.b.len();
        cases.push(("a string holding a nul", r.pad(8).finish(end, 0)));
        for (why, bytes) in cases {
            assert!(Message::parse(&bytes).is_err(), "{why}: taken");
        }
        // An unknown field, well formed, is taken and left out when written.
        let r = fixed(false, 1, 0, 1).field(PATH, b'o', "/a").field(MEMBER, b's', "M").field(42, b's', "future");
        let end = r.b.len();
        let m = Message::parse(&r.pad(8).finish(end, 0)).expect("an unknown field is ignored");
        assert!(!String::from_utf8_lossy(&m.encode()).contains("future"), "and not written");
    }

    /// A frame's length is read from its first 16 bytes and bounded.
    #[test]
    fn a_frame_past_its_bound_is_refused_from_its_first_bytes() {
        let good: [u8; 16] = get_name_owner(true, 1)[..16].try_into().unwrap();
        assert_eq!(frame_len(&good), Ok(144 + 34));
        let mut big = good;
        big[4..8].copy_from_slice(&(MAX_MESSAGE as u32).to_be_bytes());
        assert!(frame_len(&big).is_err(), "a body past the bound");
        let mut fields = good;
        fields[12..16].copy_from_slice(&(MAX_FIELDS as u32 + 1).to_be_bytes());
        assert!(frame_len(&fields).is_err(), "fields past their bound");
        let mut wild = good;
        wild[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(frame_len(&wild).is_err());
        let mut order = good;
        order[0] = 0;
        assert!(frame_len(&order).is_err());
    }

    /// Whole messages come off a stream one at a time; an end between two
    /// is no message, an end inside one is said, as when a client
    /// disconnects mid-message.
    #[test]
    fn a_stream_gives_whole_messages_and_says_when_one_is_cut() {
        let a = libdbus_hello();
        let b = get_name_owner(true, 2);
        let mut both = a.clone();
        both.extend_from_slice(&b);
        let mut s = io::Cursor::new(both.clone());
        assert_eq!(read_frame(&mut s).unwrap(), Some(a.clone()));
        assert_eq!(read_frame(&mut s).unwrap(), Some(b.clone()));
        assert_eq!(read_frame(&mut s).unwrap(), None);
        for cut in [3, 16, 20, a.len() + 1, both.len() - 1] {
            let mut s = io::Cursor::new(both[..cut].to_vec());
            let mut last = Ok(None);
            for _ in 0..3 {
                last = read_frame(&mut s);
                if !matches!(last, Ok(Some(_))) {
                    break;
                }
            }
            assert_eq!(last.unwrap_err().kind(), io::ErrorKind::UnexpectedEof, "cut at {cut}");
        }
        let mut huge = b[..16].to_vec();
        huge[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(read_frame(&mut io::Cursor::new(huge)).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    /// The values a Notify, a Secret Service call and a variant carry,
    /// written and read back in both byte orders, alignment and all.
    #[test]
    fn values_are_written_and_read_back_in_both_byte_orders() {
        let hints = Value::Array(
            Type::Dict(Box::new(Type::Str), Box::new(Type::Variant)),
            vec![
                Value::Dict(Box::new(Value::Str("urgency".into())), Box::new(Value::Variant(Type::Byte, Box::new(Value::Byte(1))))),
                Value::Dict(Box::new(Value::Str("x".into())), Box::new(Value::Variant(Type::I64, Box::new(Value::I64(-5))))),
                Value::Dict(
                    Box::new(Value::Str("nest".into())),
                    Box::new(Value::Variant(Type::Variant, Box::new(Value::Variant(Type::Array(Box::new(Type::U64)), Box::new(Value::Array(Type::U64, vec![Value::U64(1), Value::U64(u64::MAX)])))))),
                ),
            ],
        );
        let values = vec![
            Value::Str("guard".into()),
            Value::U32(0),
            Value::Str(String::new()),
            Value::Str("Refused".into()),
            Value::Str("caf\u{e9}".into()),
            Value::Array(Type::Str, vec![]),
            hints,
            Value::I32(-1),
            Value::Struct(vec![Value::Path("/org/freedesktop/secrets/session/s1".into()), Value::Array(Type::Byte, vec![]), Value::Array(Type::Byte, vec![Value::Byte(7)]), Value::Str("text/plain".into())]),
            Value::Bool(true),
            Value::Double(1.5f64.to_bits()),
            Value::Sig("a{ss}".into()),
            Value::I16(-2),
            Value::U16(65535),
        ];
        let sig = signature_of(&values);
        assert_eq!(sig, "susssasa{sv}i(oayays)bdgnq");
        for e in [Endian::Little, Endian::Big] {
            let bytes = encode(e, &values);
            assert_eq!(decode(e, &sig, &bytes).unwrap(), values, "{e:?}");
            assert_eq!(encode(e, &decode(e, &sig, &bytes).unwrap()), bytes, "{e:?}");
        }
        assert_ne!(encode(Endian::Little, &values), encode(Endian::Big, &values));
    }

    /// A body is taken only as its signature's values, canonically written.
    #[test]
    fn a_body_that_is_not_its_signatures_values_written_canonically_is_refused() {
        let e = Endian::Little;
        let s = encode(e, &[Value::Str("ab".into())]);
        assert_eq!(s, [2, 0, 0, 0, b'a', b'b', 0]);
        let mut cases: Vec<(&str, &str, Vec<u8>)> = vec![
            ("no nul after a string", "s", vec![2, 0, 0, 0, b'a', b'b', 1]),
            ("a nul inside a string", "s", vec![2, 0, 0, 0, b'a', 0, 0]),
            ("not UTF-8", "s", vec![2, 0, 0, 0, 0xff, 0xfe, 0]),
            ("a string past the body", "s", vec![9, 0, 0, 0, b'a', 0]),
            ("a byte left over", "s", vec![2, 0, 0, 0, b'a', b'b', 0, 0]),
            ("a boolean of 2", "b", vec![2, 0, 0, 0]),
            ("an object path that is not one", "o", vec![2, 0, 0, 0, b'a', b'b', 0]),
            ("a file descriptor", "h", vec![0, 0, 0, 0]),
            ("a signature that is not one", "g", vec![1, b'{', 0]),
            ("a variant of two types", "v", vec![2, b'y', b'y', 0, 1, 1]),
        ];
        // Padding other than nul before a uint64 in a struct.
        let mut padded = encode(e, &[Value::Byte(1), Value::U64(2)]);
        padded[3] = 9;
        cases.push(("padding that is not nul", "yt", padded));
        // An array whose length cuts an element in two.
        let mut arr = encode(e, &[Value::Array(Type::U32, vec![Value::U32(1), Value::U32(2)])]);
        arr[0] = 6;
        cases.push(("an array whose length cuts an element", "au", arr));
        for (why, sig, bytes) in &cases {
            assert!(decode(e, sig, bytes).is_err(), "{why}: taken");
        }
        // Variants nested past the specification's total depth of 64: a
        // byte in 65 variants is refused, in 64 taken.
        let nest = |n: u32| {
            let mut v = Value::Byte(1);
            for _ in 0..n {
                v = Value::Variant(v.type_of(), Box::new(v));
            }
            v
        };
        assert!(decode(e, "v", &encode(e, &[nest(MAX_DEPTH + 1)])).is_err(), "nested 65 deep");
        assert!(decode(e, "v", &encode(e, &[nest(MAX_DEPTH)])).is_ok(), "64 deep");
    }

    #[test]
    fn signatures_are_judged_as_the_specification_says() {
        for good in ["", "s", "a{sv}", "(ii)", "aai", "a(oayays)", "a{oa{sv}}", "v", "susssasa{sv}i", "ah"] {
            let ts = parse_signature(good).unwrap_or_else(|e| panic!("{good}: {e}"));
            assert_eq!(ts.iter().map(Type::signature).collect::<String>(), good);
        }
        let arrays = "a".repeat(33) + "y";
        let structs = "(".repeat(33) + "y" + &")".repeat(33);
        let long = "y".repeat(256);
        for bad in ["a", "(", "()", "{ss}", "a{vs}", "a{sss}", "a{s}", "r", "e", "(y", "y)", "*", arrays.as_str(), structs.as_str(), long.as_str()] {
            assert!(parse_signature(bad).is_err(), "{bad}: taken");
        }
        assert!(parse_signature(&("a".repeat(32) + "y")).is_ok());
    }

    #[test]
    fn names_are_judged_as_the_specification_says() {
        for p in ["/", "/org/freedesktop/DBus", "/a_1/B"] {
            assert!(valid_path(p), "{p}");
        }
        for p in ["", "org", "/a/", "//a", "/a//b", "/a-b", "/a.b", "/caf\u{e9}"] {
            assert!(!valid_path(p), "{p}");
        }
        for i in ["org.freedesktop.DBus", "a._b", "org.freedesktop.Secret.Service"] {
            assert!(valid_interface(i), "{i}");
        }
        for i in ["org", "org.", ".org.a", "org.1a", "org.a-b", "org..a", &format!("a.{}", "b".repeat(254))] {
            assert!(!valid_interface(i), "{i}");
        }
        for m in ["Hello", "Get_Name2"] {
            assert!(valid_member(m), "{m}");
        }
        for m in ["", "2Get", "Get.Name", "Get-Name"] {
            assert!(!valid_member(m), "{m}");
        }
        for n in ["org.freedesktop.Notifications", ":1.42", ":1.0", "org.a-b.c", "a._1"] {
            assert!(valid_bus_name(n), "{n}");
        }
        for n in ["org", ":1", ".org.a", "org.1a", "org..a", ":1..2", "org.a$", ""] {
            assert!(!valid_bus_name(n), "{n}");
        }
    }
}
