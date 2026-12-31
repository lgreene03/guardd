//! The running kernel's own description of its types, the BTF blob at
//! `/sys/kernel/btf/vmlinux`, read for what Guard's BPF programs need: the
//! identity of each kernel function they attach to or call, each helper's
//! number, each structure member's offset, and the layout of the `bpf`
//! system call's argument. Nothing is guessed: a name the blob lacks is an
//! error, and the programs are then not loaded.
//!
//! The format is the kernel's `include/uapi/linux/btf.h`: a header (magic
//! 0xEB9F, version, flags, header length, then the type and string sections'
//! offsets and lengths after the header), a run of types, each a 12-byte
//! `btf_type` followed by what its kind adds, and a table of NUL-ended
//! names. Type identifiers start at 1, in the order the types are laid out.
//! The same reading as `scripts/linux/outside-probe.py`'s, which was
//! run in a virtual machine.

use std::collections::HashMap;

/// The kinds this reader tells apart, by their numbers in `btf.h`.
pub const INT: u8 = 1;
pub const PTR: u8 = 2;
pub const ARRAY: u8 = 3;
pub const STRUCT: u8 = 4;
pub const UNION: u8 = 5;
pub const ENUM: u8 = 6;
pub const FWD: u8 = 7;
pub const TYPEDEF: u8 = 8;
pub const VOLATILE: u8 = 9;
pub const CONST: u8 = 10;
pub const RESTRICT: u8 = 11;
pub const FUNC: u8 = 12;
pub const FUNC_PROTO: u8 = 13;
pub const VAR: u8 = 14;
pub const DATASEC: u8 = 15;
pub const FLOAT: u8 = 16;
pub const DECL_TAG: u8 = 17;
pub const TYPE_TAG: u8 = 18;
pub const ENUM64: u8 = 19;

/// One type: its name, kind, and what the kind adds.
#[derive(Clone, Debug, Default)]
struct Type {
    name: String,
    kind: u8,
    /// `size` for sized kinds, `type` for the others (a pointer's target,
    /// a modifier's, a function's prototype).
    size_or_type: u32,
    /// Structure and union members: name, type and bit offset; a function
    /// prototype's parameters: name and type.
    members: Vec<(String, u32, u32)>,
    /// An array's element type and length.
    array: Option<(u32, u32)>,
}

/// Where a field of the `bpf` system call's argument lies: byte offset and
/// size.
pub type Layout = HashMap<String, (usize, usize)>;

pub struct Btf {
    types: Vec<Type>,
    funcs: HashMap<String, u32>,
    named: HashMap<(u8, String), u32>,
    enums: HashMap<String, i64>,
}

fn u16_at(d: &[u8], at: usize) -> Result<u16, String> {
    d.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or_else(|| format!("BTF cut short at byte {at}"))
}

fn u32_at(d: &[u8], at: usize) -> Result<u32, String> {
    d.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok_or_else(|| format!("BTF cut short at byte {at}"))
}

/// The name at `off` in the string table.
fn name_at(strs: &[u8], off: u32) -> Result<String, String> {
    let from = off as usize;
    let rest = strs.get(from..).ok_or_else(|| format!("a BTF name at {off}, past the string table"))?;
    let end = rest.iter().position(|b| *b == 0).ok_or("a BTF name with no end")?;
    String::from_utf8(rest[..end].to_vec()).map_err(|_| format!("a BTF name at {off} that is not UTF-8"))
}

impl Btf {
    /// Read a little-endian BTF blob. Every type is read in full, and one
    /// of a kind this reader does not know, or a blob cut short, is refused,
    /// since every identifier after it would be wrong.
    pub fn parse(data: &[u8]) -> Result<Btf, String> {
        if u16_at(data, 0)? != 0xEB9F {
            return Err("not little-endian BTF".into());
        }
        let hdr = u32_at(data, 4)? as usize;
        let (type_off, type_len) = (u32_at(data, 8)? as usize, u32_at(data, 12)? as usize);
        let (str_off, str_len) = (u32_at(data, 16)? as usize, u32_at(data, 20)? as usize);
        let section = |off: usize, len: usize| {
            hdr.checked_add(off).and_then(|a| Some((a, a.checked_add(len)?))).filter(|(_, e)| *e <= data.len()).ok_or("a BTF section past the blob's end")
        };
        let (types_at, types_end) = section(type_off, type_len)?;
        let (strs_at, strs_end) = section(str_off, str_len)?;
        let strs = &data[strs_at..strs_end];
        let mut types = vec![Type::default()];
        let mut at = types_at;
        while at < types_end {
            let name = name_at(strs, u32_at(data, at)?)?;
            let info = u32_at(data, at + 4)?;
            let size_or_type = u32_at(data, at + 8)?;
            at += 12;
            let kind = ((info >> 24) & 0x1f) as u8;
            let vlen = (info & 0xffff) as usize;
            let kflag = info >> 31 == 1;
            let mut t = Type { name, kind, size_or_type, ..Type::default() };
            match kind {
                INT | VAR | DECL_TAG => at += 4,
                PTR | FWD | TYPEDEF | VOLATILE | CONST | RESTRICT | FUNC | FLOAT | TYPE_TAG => {}
                ARRAY => {
                    t.array = Some((u32_at(data, at)?, u32_at(data, at + 8)?));
                    at += 12;
                }
                STRUCT | UNION => {
                    for _ in 0..vlen {
                        let n = name_at(strs, u32_at(data, at)?)?;
                        let ty = u32_at(data, at + 4)?;
                        let off = u32_at(data, at + 8)?;
                        t.members.push((n, ty, if kflag { off & 0x00ff_ffff } else { off }));
                        at += 12;
                    }
                }
                ENUM => {
                    for _ in 0..vlen {
                        let n = name_at(strs, u32_at(data, at)?)?;
                        t.members.push((n, u32_at(data, at + 4)?, 0));
                        at += 8;
                    }
                }
                ENUM64 => {
                    for _ in 0..vlen {
                        let n = name_at(strs, u32_at(data, at)?)?;
                        let (lo, hi) = (u32_at(data, at + 4)?, u32_at(data, at + 8)?);
                        // Kept as the two words, joined below.
                        t.members.push((n, lo, hi));
                        at += 12;
                    }
                }
                // Each parameter's name and type, kept as members are.
                FUNC_PROTO => {
                    for _ in 0..vlen {
                        let n = name_at(strs, u32_at(data, at)?)?;
                        t.members.push((n, u32_at(data, at + 4)?, 0));
                        at += 8;
                    }
                }
                DATASEC => at += 12 * vlen,
                other => return Err(format!("a BTF type of kind {other}, which this reader does not know")),
            }
            if at > types_end {
                return Err("a BTF type runs past its section".into());
            }
            types.push(t);
        }
        let mut b = Btf { types, funcs: HashMap::new(), named: HashMap::new(), enums: HashMap::new() };
        for (id, t) in b.types.iter().enumerate().skip(1) {
            let id = id as u32;
            match t.kind {
                FUNC => {
                    b.funcs.entry(t.name.clone()).or_insert(id);
                }
                STRUCT | UNION if !t.name.is_empty() => {
                    b.named.entry((t.kind, t.name.clone())).or_insert(id);
                }
                ENUM => {
                    for (n, v, _) in &t.members {
                        b.enums.entry(n.clone()).or_insert(i64::from(*v as i32));
                    }
                }
                ENUM64 => {
                    for (n, lo, hi) in &t.members {
                        b.enums.entry(n.clone()).or_insert(((u64::from(*hi) << 32) | u64::from(*lo)) as i64);
                    }
                }
                _ => {}
            }
        }
        Ok(b)
    }

    fn get(&self, id: u32) -> Option<&Type> {
        self.types.get(id as usize).filter(|_| id != 0)
    }

    /// The type `id` is, past typedefs and qualifiers.
    fn resolve(&self, mut id: u32) -> Option<u32> {
        for _ in 0..64 {
            let t = self.get(id)?;
            if !matches!(t.kind, TYPEDEF | VOLATILE | CONST | RESTRICT | TYPE_TAG) {
                return Some(id);
            }
            id = t.size_or_type;
        }
        None
    }

    /// The size in bytes of the type `id`.
    fn size(&self, id: u32) -> Option<u32> {
        let t = self.get(self.resolve(id)?)?;
        match t.kind {
            PTR => Some(8),
            ARRAY => {
                let (elem, n) = t.array?;
                self.size(elem)?.checked_mul(n)
            }
            INT | STRUCT | UNION | ENUM | ENUM64 | FLOAT => Some(t.size_or_type),
            _ => None,
        }
    }

    /// Each member of the structure or union `id`, with those of its
    /// anonymous members brought up to its level: name, type and bit
    /// offset.
    fn flatten(&self, id: u32, base: u32, out: &mut Vec<(String, u32, u32)>, depth: u32) {
        let Some(t) = self.resolve(id).and_then(|r| self.get(r)) else { return };
        if depth > 16 {
            return;
        }
        for (name, ty, bit) in &t.members {
            let inner = self.resolve(*ty).and_then(|r| self.get(r).map(|m| (r, m.kind)));
            match inner {
                Some((r, STRUCT | UNION)) if name.is_empty() => self.flatten(r, base + bit, out, depth + 1),
                _ => out.push((name.clone(), *ty, base + bit)),
            }
        }
    }

    fn member(&self, name: &str, member: &str) -> Option<(u32, u32)> {
        let id = self.struct_id(name)?;
        let mut all = Vec::new();
        self.flatten(id, 0, &mut all, 0);
        all.into_iter().find(|(n, ..)| n == member).map(|(_, ty, bit)| (ty, bit))
    }

    /// The identifier of the kernel function `name`, as a program's attach
    /// target or a kernel function call names it.
    pub fn func(&self, name: &str) -> Option<u32> {
        self.funcs.get(name).copied()
    }

    /// The value of the enumerator `name`, in any enumeration.
    pub fn enum_value(&self, name: &str) -> Option<i64> {
        self.enums.get(name).copied()
    }

    /// The names of the kernel function `name`'s parameters, in order.
    pub fn params(&self, name: &str) -> Option<Vec<String>> {
        let proto = self.get(self.get(self.func(name)?)?.size_or_type)?;
        (proto.kind == FUNC_PROTO).then(|| proto.members.iter().map(|(n, ..)| n.clone()).collect())
    }

    /// The identifier of the structure `name`.
    pub fn struct_id(&self, name: &str) -> Option<u32> {
        self.named.get(&(STRUCT, name.to_owned())).copied()
    }

    /// The byte offset of `member` in the structure `name`, a member of an
    /// anonymous structure or union in it counted at its own place.
    pub fn offset(&self, name: &str, member: &str) -> Option<u32> {
        self.member(name, member).map(|(_, bit)| bit / 8)
    }

    /// Whether `member` of the structure `name` is a pointer.
    pub fn member_is_pointer(&self, name: &str, member: &str) -> Option<bool> {
        let (ty, _) = self.member(name, member)?;
        Some(self.get(self.resolve(ty)?)?.kind == PTR)
    }

    /// The size in bytes of the structure `name`.
    pub fn struct_size(&self, name: &str) -> Option<u32> {
        self.get(self.struct_id(name)?).map(|t| t.size_or_type)
    }

    /// The size in bytes of one element of the array `member` of the
    /// structure `name`.
    pub fn element_size(&self, name: &str, member: &str) -> Option<u32> {
        let (ty, _) = self.member(name, member)?;
        let t = self.get(self.resolve(ty)?)?;
        let (elem, _) = t.array.filter(|_| t.kind == ARRAY)?;
        self.size(elem)
    }

    /// Where each field in `names` lies in `union bpf_attr`, for the command
    /// whose part of it holds them all: an anonymous part, or the part
    /// called `part`.
    pub fn attr_layout(&self, names: &[&str], part: Option<&str>) -> Result<Layout, String> {
        let u = self.named.get(&(UNION, "bpf_attr".to_owned())).ok_or("BTF has no union bpf_attr")?;
        let t = self.get(*u).ok_or("BTF's union bpf_attr cannot be read")?;
        for (mname, ty, bit) in &t.members {
            if part.is_some_and(|p| p != mname) || (part.is_none() && !mname.is_empty()) {
                continue;
            }
            let Some(r) = self.resolve(*ty).filter(|r| self.get(*r).is_some_and(|m| matches!(m.kind, STRUCT | UNION))) else { continue };
            let mut fields = Vec::new();
            self.flatten(r, 0, &mut fields, 0);
            let mut out = Layout::new();
            for want in names {
                if let Some((_, fty, fbit)) = fields.iter().find(|(n, ..)| n == want)
                    && let Some(size) = self.size(*fty)
                {
                    out.insert((*want).to_owned(), (((bit + fbit) / 8) as usize, size as usize));
                }
            }
            if out.len() == names.len() {
                return Ok(out);
            }
        }
        Err(format!("no part of bpf_attr holds {}", names.join(", ")))
    }

    /// The size of `union bpf_attr`, which every call passes whole.
    pub fn attr_size(&self) -> Option<usize> {
        let u = self.named.get(&(UNION, "bpf_attr".to_owned()))?;
        self.get(*u).map(|t| t.size_or_type as usize)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A BTF blob from types, each (name offset, info, size or type, what
    /// its kind adds), and a string table, as `btf.h` lays them out.
    pub fn blob(types: &[(u32, u32, u32, Vec<u8>)], strings: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for (n, info, s, extra) in types {
            body.extend_from_slice(&n.to_le_bytes());
            body.extend_from_slice(&info.to_le_bytes());
            body.extend_from_slice(&s.to_le_bytes());
            body.extend_from_slice(extra);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&0xEB9Fu16.to_le_bytes());
        out.push(1);
        out.push(0);
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(strings);
        out
    }

    fn info(kind: u8, vlen: u32, kflag: bool) -> u32 {
        (u32::from(kind) << 24) | vlen | if kflag { 1 << 31 } else { 0 }
    }

    fn members(m: &[(u32, u32, u32)]) -> Vec<u8> {
        m.iter().flat_map(|(n, t, o)| [n.to_le_bytes(), t.to_le_bytes(), o.to_le_bytes()].concat()).collect()
    }

    /// The names a test blob holds, and where each is in its string table.
    pub struct Strings {
        pub table: Vec<u8>,
        at: HashMap<String, u32>,
    }

    impl Strings {
        pub fn new(names: &[&str]) -> Strings {
            let mut table = vec![0u8];
            let mut at = HashMap::new();
            for n in names {
                at.insert((*n).to_owned(), table.len() as u32);
                table.extend_from_slice(n.as_bytes());
                table.push(0);
            }
            Strings { table, at }
        }

        pub fn of(&self, n: &str) -> u32 {
            self.at[n]
        }
    }

    /// A small kernel: `int`, `struct s { int a; union { int b; int c; }; }`,
    /// `enum e { E_ONE = 7 }`, `union bpf_attr { struct { int x; int y; };
    /// struct { int z; } named; }`, a function `f`, a typedef and a const of
    /// `struct s`, `struct t { struct s inner; int arr[4]; struct s *p; }`,
    /// a 64-bit enumerator, and a structure with a bitfield, its kflag set.
    pub fn sample() -> Vec<u8> {
        let s = Strings::new(&["int", "s", "a", "b", "c", "e", "E_ONE", "bpf_attr", "x", "y", "z", "named", "f", "s_t", "t", "inner", "arr", "p", "e64", "BIG", "bits", "lo", "hi"]);
        let types = vec![
            (s.of("int"), info(INT, 0, false), 4, 32u32.to_le_bytes().to_vec()),                     // 1
            (0, info(UNION, 2, false), 4, members(&[(s.of("b"), 1, 0), (s.of("c"), 1, 0)])),       // 2
            (s.of("s"), info(STRUCT, 2, false), 8, members(&[(s.of("a"), 1, 0), (0, 2, 32)])),      // 3
            (s.of("e"), info(ENUM, 1, false), 4, [s.of("E_ONE").to_le_bytes(), 7i32.to_le_bytes()].concat()), // 4
            (0, info(STRUCT, 2, false), 8, members(&[(s.of("x"), 1, 0), (s.of("y"), 1, 32)])),      // 5
            (0, info(STRUCT, 1, false), 4, members(&[(s.of("z"), 1, 0)])),                          // 6
            (s.of("bpf_attr"), info(UNION, 2, false), 8, members(&[(0, 5, 0), (s.of("named"), 6, 0)])), // 7
            (0, info(FUNC_PROTO, 0, false), 1, Vec::new()),                                         // 8
            (s.of("f"), info(FUNC, 0, false), 8, Vec::new()),                                       // 9
            (s.of("s_t"), info(TYPEDEF, 0, false), 3, Vec::new()),                                  // 10
            (0, info(CONST, 0, false), 10, Vec::new()),                                             // 11
            (0, info(ARRAY, 0, false), 0, [1u32.to_le_bytes(), 1u32.to_le_bytes(), 4u32.to_le_bytes()].concat()), // 12
            (0, info(PTR, 0, false), 3, Vec::new()),                                                // 13
            (s.of("t"), info(STRUCT, 3, false), 32, members(&[(s.of("inner"), 11, 0), (s.of("arr"), 12, 64), (s.of("p"), 13, 192)])), // 14
            (s.of("e64"), info(ENUM64, 1, false), 8, [s.of("BIG").to_le_bytes(), 1u32.to_le_bytes(), 2u32.to_le_bytes()].concat()), // 15
            // struct bits { int lo:3; int hi:5; }, bit offsets in the low 24
            // bits and sizes in the high 8 once kflag is set.
            (s.of("bits"), info(STRUCT, 2, true), 4, members(&[(s.of("lo"), 1, 3 << 24), (s.of("hi"), 1, (5 << 24) | 3)])), // 16
        ];
        blob(&types, &s.table)
    }

    #[test]
    fn functions_enumerators_and_structures_are_found_by_name() {
        let b = Btf::parse(&sample()).expect("a blob");
        assert_eq!(b.func("f"), Some(9));
        assert_eq!(b.func("g"), None);
        assert_eq!(b.enum_value("E_ONE"), Some(7));
        assert_eq!(b.enum_value("BIG"), Some((2 << 32) | 1), "a 64-bit enumerator, low word first");
        assert_eq!(b.struct_id("s"), Some(3));
        assert_eq!(b.struct_id("bpf_attr"), None, "a union is no structure");
    }

    #[test]
    fn member_offsets_count_anonymous_members_at_their_place() {
        let b = Btf::parse(&sample()).unwrap();
        assert_eq!(b.offset("s", "a"), Some(0));
        assert_eq!(b.offset("s", "c"), Some(4), "through the anonymous union");
        assert_eq!(b.offset("t", "arr"), Some(8));
        assert_eq!(b.offset("t", "p"), Some(24));
        assert_eq!(b.offset("t", "nothing"), None);
        assert_eq!(b.offset("nothing", "a"), None);
        assert_eq!(b.offset("bits", "hi"), Some(0), "a bitfield's byte, its kflag read");
        assert_eq!(b.struct_size("t"), Some(32));
        assert_eq!(b.element_size("t", "arr"), Some(4));
        assert_eq!(b.element_size("t", "p"), None, "not an array");
    }

    /// A function's parameters, by name and in order, from its prototype,
    /// as a tracing program's context holds its arguments.
    #[test]
    fn a_functions_parameters_are_named_in_order() {
        let s = Strings::new(&["int", "g", "dir", "dentry", "h"]);
        let params = [s.of("dir").to_le_bytes(), 1u32.to_le_bytes(), s.of("dentry").to_le_bytes(), 1u32.to_le_bytes()].concat();
        let types = vec![
            (s.of("int"), info(INT, 0, false), 4, 32u32.to_le_bytes().to_vec()), // 1
            (0, info(FUNC_PROTO, 2, false), 1, params),                            // 2
            (s.of("g"), info(FUNC, 0, false), 2, Vec::new()),                      // 3
            (s.of("h"), info(FUNC, 0, false), 1, Vec::new()),                      // 4, its prototype no prototype
        ];
        let b = Btf::parse(&blob(&types, &s.table)).expect("a blob");
        assert_eq!(b.params("g"), Some(vec!["dir".to_owned(), "dentry".to_owned()]));
        assert_eq!(b.params("h"), None, "a function whose type is not a prototype");
        assert_eq!(b.params("nothing"), None);
        let none = Btf::parse(&sample()).unwrap();
        assert_eq!(none.params("f"), Some(Vec::new()), "a prototype of no parameters");
    }

    #[test]
    fn the_system_calls_argument_is_laid_out_by_its_parts() {
        let b = Btf::parse(&sample()).unwrap();
        let l = b.attr_layout(&["x", "y"], None).expect("the anonymous part");
        assert_eq!((l["x"], l["y"]), ((0, 4), (4, 4)));
        let l = b.attr_layout(&["z"], Some("named")).expect("the named part");
        assert_eq!(l["z"], (0, 4));
        assert!(b.attr_layout(&["x", "z"], None).is_err(), "no one part holds both");
        assert!(b.attr_layout(&["z"], None).is_err(), "z is only in a named part");
        assert_eq!(b.attr_size(), Some(8));
    }

    #[test]
    fn a_blob_that_is_not_btf_or_is_cut_short_is_refused() {
        assert!(Btf::parse(b"").is_err());
        assert!(Btf::parse(&[0u8; 24]).is_err(), "no magic");
        let mut big_endian = sample();
        big_endian[0..2].copy_from_slice(&0xEB9Fu16.to_be_bytes());
        assert!(Btf::parse(&big_endian).is_err(), "big-endian is not this machine's");
        let whole = sample();
        for cut in [30, whole.len() - 40, whole.len() - 1] {
            let mut short = whole.clone();
            short.truncate(cut);
            assert!(Btf::parse(&short).is_err(), "cut at {cut}");
        }
        // A kind this reader does not know.
        let s = Strings::new(&["int"]);
        let odd = blob(&[(s.of("int"), 31 << 24, 4, Vec::new())], &s.table);
        assert!(Btf::parse(&odd).is_err());
    }
}
