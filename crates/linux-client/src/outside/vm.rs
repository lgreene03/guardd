//! For host tests alone: a small interpreter of the instructions
//! `progs.rs` uses, over a modelled kernel, so that each program's
//! decisions can be run on any system. It is not the kernel's verifier, which
//! only a real kernel can meet: it checks what a program does, not whether the
//! kernel would load it, save that a stack access must be aligned to its size,
//! as the verifier insists. Memory is a set of regions at made-up addresses; a
//! read where none is gives 0, as the kernel's guarded loads through BTF
//! pointers do. Helpers and kernel functions are the test's.

use std::collections::{BTreeMap, HashMap};

use super::asm::Insn;

/// Where the stack lives; R10 points at its top.
pub const STACK: u64 = 0x7f00_0000;
pub const STACK_SIZE: u64 = 512;
/// What a wide load of a map's descriptor gives: this plus the descriptor.
pub const MAP_BASE: u64 = 0xa000_0000;

/// A map: its key size and its entries, each value at an address of its
/// own so that a lookup's pointer stays good.
#[derive(Default)]
pub struct Map {
    pub key: usize,
    pub value: usize,
    pub entries: HashMap<Vec<u8>, u64>,
    /// For a ring buffer, what was written to it.
    pub out: Vec<Vec<u8>>,
    /// How many entries it holds at most, as the kernel's maps do; none
    /// for no limit.
    pub max: Option<usize>,
    /// A longest-prefix trie's (`BPF_MAP_TYPE_LPM_TRIE`): a key is a
    /// prefix's length in bits, four bytes, then the data, and a lookup
    /// finds the entry of the longest prefix the key's data begins with.
    pub lpm: bool,
}

/// Whether `data` begins with the first `bits` bits of `prefix`.
fn begins_with(data: &[u8], prefix: &[u8], bits: usize) -> bool {
    (0..bits).all(|i| {
        let (byte, bit) = (i / 8, 7 - (i % 8));
        data.get(byte).map(|d| (d >> bit) & 1) == prefix.get(byte).map(|p| (p >> bit) & 1)
    })
}

/// What another processor does: given the machine and the address a program is
/// about to read.
pub type Meanwhile = Box<dyn FnMut(&mut Machine, u64)>;

#[derive(Default)]
pub struct Machine {
    /// Each region by its address, so that the one holding an address is
    /// found by the nearest below it.
    regions: BTreeMap<u64, Vec<u8>>,
    next: u64,
    pub maps: HashMap<i32, Map>,
    /// How many lookups each map has had, by its descriptor.
    pub lookups: HashMap<i32, u32>,
    /// Run before each of a program's reads outside its stack, its own loads
    /// and a helper's alike.
    pub meanwhile: Option<Meanwhile>,
}

impl Machine {
    pub fn new() -> Machine {
        let mut m = Machine { next: 0x1000_0000, ..Machine::default() };
        m.regions.insert(STACK, vec![0; STACK_SIZE as usize]);
        m
    }

    /// A region of `size` zero bytes, its address.
    pub fn alloc(&mut self, size: usize) -> u64 {
        let at = self.next;
        self.next += (size as u64 + 0xfff) & !0xfff;
        self.next += 0x1000;
        self.regions.insert(at, vec![0; size]);
        at
    }

    fn find(&mut self, addr: u64, len: usize) -> Option<&mut [u8]> {
        let (base, bytes) = self.regions.range_mut(..=addr).next_back()?;
        let start = (addr - *base) as usize;
        (start + len <= bytes.len()).then(|| &mut bytes[start..start + len])
    }

    /// Whether a region holds `addr`.
    pub fn mapped(&self, addr: u64) -> bool {
        self.regions.range(..=addr).next_back().is_some_and(|(base, bytes)| addr - base < bytes.len() as u64)
    }

    pub fn read(&mut self, addr: u64, len: usize) -> Vec<u8> {
        self.find(addr, len).map(|b| b.to_vec()).unwrap_or_else(|| vec![0; len])
    }

    /// A program's read of memory that is not its stack.
    pub fn program_read(&mut self, addr: u64, len: usize) -> Vec<u8> {
        if let Some(mut f) = self.meanwhile.take() {
            f(self, addr);
            self.meanwhile = Some(f);
        }
        self.read(addr, len)
    }

    /// The kernel's doubly linked list (`include/linux/list.h`): `head` and
    /// each of `entries` the address of a `list_head`, its next and then its
    /// previous, the last one's next the head again.
    pub fn list(&mut self, head: u64, entries: &[u64]) {
        let ring: Vec<u64> = std::iter::once(head).chain(entries.iter().copied()).collect();
        for (i, at) in ring.iter().enumerate() {
            let next = ring[(i + 1) % ring.len()];
            self.put_u64(*at, next);
            self.put_u64(next + 8, *at);
        }
    }

    pub fn write(&mut self, addr: u64, data: &[u8]) {
        let b = self.find(addr, data.len()).unwrap_or_else(|| panic!("a write to {addr:#x}, where no region is"));
        b.copy_from_slice(data);
    }

    pub fn put_u64(&mut self, addr: u64, v: u64) {
        self.write(addr, &v.to_le_bytes());
    }

    pub fn put_u32(&mut self, addr: u64, v: u32) {
        self.write(addr, &v.to_le_bytes());
    }

    pub fn put_u16(&mut self, addr: u64, v: u16) {
        self.write(addr, &v.to_le_bytes());
    }

    pub fn map(&mut self, fd: i32, key: usize, value: usize) {
        self.maps.insert(fd, Map { key, value, ..Map::default() });
    }

    /// Put `value` at `key` in the map `fd`.
    pub fn insert(&mut self, fd: i32, key: &[u8], value: &[u8]) {
        let size = self.maps[&fd].value;
        assert_eq!((key.len(), value.len()), (self.maps[&fd].key, size), "a map entry of the wrong size");
        let at = self.alloc(size);
        self.write(at, value);
        self.maps.get_mut(&fd).unwrap().entries.insert(key.to_vec(), at);
    }

    /// Every entry of the map `fd`, as the daemon reads it.
    pub fn entries(&mut self, fd: i32) -> Vec<(Vec<u8>, Vec<u8>)> {
        let Some(m) = self.maps.get(&fd) else { return Vec::new() };
        let (at, size): (Vec<(Vec<u8>, u64)>, usize) = (m.entries.iter().map(|(k, a)| (k.clone(), *a)).collect(), m.value);
        at.into_iter().map(|(k, a)| (k, self.read(a, size))).collect()
    }

    /// Take the entry at `key` away from the map `fd`; whether there was one.
    pub fn remove(&mut self, fd: i32, key: &[u8]) -> bool {
        self.maps.get_mut(&fd).is_some_and(|m| m.entries.remove(key).is_some())
    }

    pub fn lookup(&mut self, fd: i32, key: &[u8]) -> Option<Vec<u8>> {
        let at = *self.maps.get(&fd)?.entries.get(key)?;
        let size = self.maps[&fd].value;
        Some(self.read(at, size))
    }

    /// The map a register's value names, if it names one.
    pub fn map_of(v: u64) -> Option<i32> {
        v.checked_sub(MAP_BASE).and_then(|d| i32::try_from(d).ok()).filter(|d| *d < 0x1_0000)
    }

    /// A map helper, as the kernel's: lookup gives the value's address or
    /// 0, update and delete give 0 or a negative error.
    pub fn map_helper(&mut self, op: &str, map: u64, key: u64, value: u64) -> u64 {
        let fd = Machine::map_of(map).expect("a map");
        let (ks, vs) = (self.maps[&fd].key, self.maps[&fd].value);
        let k = self.read(key, ks);
        if op == "lookup" {
            *self.lookups.entry(fd).or_default() += 1;
        }
        match op {
            "lookup" if self.maps[&fd].lpm => {
                let want = u32::from_le_bytes([k[0], k[1], k[2], k[3]]) as usize;
                let best = self.maps[&fd]
                    .entries
                    .iter()
                    .filter_map(|(e, at)| {
                        let bits = u32::from_le_bytes([e[0], e[1], e[2], e[3]]) as usize;
                        (bits <= want && begins_with(&k[4..], &e[4..], bits)).then_some((bits, *at))
                    })
                    .max_by_key(|(bits, _)| *bits);
                best.map_or(0, |(_, at)| at)
            }
            "lookup" => self.maps[&fd].entries.get(&k).copied().unwrap_or(0),
            "update" => {
                let m = &self.maps[&fd];
                if m.max.is_some_and(|max| m.entries.len() >= max) && !m.entries.contains_key(&k) {
                    // -E2BIG, as a full hash map gives.
                    return (-7i64) as u64;
                }
                let v = self.read(value, vs);
                let at = self.alloc(vs);
                self.write(at, &v);
                self.maps.get_mut(&fd).unwrap().entries.insert(k, at);
                0
            }
            "delete" => {
                if self.maps.get_mut(&fd).unwrap().entries.remove(&k).is_some() {
                    0
                } else {
                    (-2i64) as u64
                }
            }
            _ => unreachable!(),
        }
    }
}

/// A helper or kernel function: given the machine and R1 to R5, its R0.
pub type Call<'a> = Box<dyn FnMut(&mut Machine, [u64; 5]) -> u64 + 'a>;

/// What a run gives: R0 at the exit, and how many instructions ran.
#[derive(Debug, PartialEq, Eq)]
pub struct Ran {
    pub r0: u64,
    pub steps: usize,
}

/// Run `prog` with R1 = `r1`, helpers by number and kernel functions by
/// BTF identifier.
pub fn run<'a>(prog: &[Insn], m: &mut Machine, r1: u64, helpers: &mut HashMap<i32, Call<'a>>, kfuncs: &mut HashMap<i32, Call<'a>>) -> Result<Ran, String> {
    let mut r = [0u64; 11];
    r[1] = r1;
    r[10] = STACK + STACK_SIZE;
    // A fresh frame each run.
    m.write(STACK, &[0; STACK_SIZE as usize]);
    let mut pc = 0usize;
    for steps in 1..=100_000 {
        let i = *prog.get(pc).ok_or_else(|| format!("ran off the end at {pc}"))?;
        pc += 1;
        let class = i.code & 0x07;
        let (d, s) = (i.dst as usize, i.src as usize);
        let imm = i64::from(i.imm) as u64;
        match class {
            // ALU64.
            0x07 => {
                let v = if i.code & 0x08 != 0 { r[s] } else { imm };
                r[d] = match i.code & 0xf0 {
                    0x00 => r[d].wrapping_add(v),
                    0x10 => r[d].wrapping_sub(v),
                    0x20 => r[d].wrapping_mul(v),
                    0x30 => r[d].checked_div(v).unwrap_or(0),
                    // A remainder by 0 leaves the register as it was.
                    0x90 => r[d].checked_rem(v).unwrap_or(r[d]),
                    0x40 => r[d] | v,
                    0x50 => r[d] & v,
                    0x60 => r[d].wrapping_shl(v as u32),
                    0x70 => r[d].wrapping_shr(v as u32),
                    0xa0 => r[d] ^ v,
                    0xb0 => v,
                    op => return Err(format!("ALU op {op:#x} at {}", pc - 1)),
                };
            }
            // JMP.
            0x05 => {
                let op = i.code & 0xf0;
                if op == 0x80 {
                    let args = [r[1], r[2], r[3], r[4], r[5]];
                    let table = if i.src == 2 { &mut *kfuncs } else { &mut *helpers };
                    let f = table.get_mut(&i.imm).ok_or_else(|| format!("no call {} ({}) at {}", i.imm, if i.src == 2 { "kernel function" } else { "helper" }, pc - 1))?;
                    r[0] = f(m, args);
                    // R1 to R5 are not kept across a call.
                    for x in &mut r[1..=5] {
                        *x = 0xdead_beef;
                    }
                    continue;
                }
                if op == 0x90 {
                    return Ok(Ran { r0: r[0], steps });
                }
                let v = if i.code & 0x08 != 0 { r[s] } else { imm };
                let (a, sa, sv) = (r[d], r[d] as i64, v as i64);
                let take = match op {
                    0x00 => true,
                    0x10 => a == v,
                    0x20 => a > v,
                    0x30 => a >= v,
                    0x50 => a != v,
                    0x60 => sa > sv,
                    0x70 => sa >= sv,
                    0xa0 => a < v,
                    0xb0 => a <= v,
                    0xc0 => sa < sv,
                    0xd0 => sa <= sv,
                    op => return Err(format!("jump op {op:#x} at {}", pc - 1)),
                };
                if take {
                    pc = (pc as i64 + i64::from(i.off)) as usize;
                }
            }
            // LDX, STX, ST and the wide load.
            0x00..=0x03 => {
                let size = match i.code & 0x18 {
                    0x00 => 4,
                    0x08 => 2,
                    0x10 => 1,
                    _ => 8,
                };
                // The verifier's strict alignment for the stack, the frame
                // itself aligned to eight (kernel/bpf/verifier.c,
                // check_ptr_alignment).
                let addr = if class == 0x01 { r[s] } else { r[d] }.wrapping_add(i64::from(i.off) as u64);
                if class != 0x00 && (STACK..STACK + STACK_SIZE).contains(&addr) && !addr.is_multiple_of(size as u64) {
                    let off = addr as i64 - (STACK + STACK_SIZE) as i64;
                    return Err(format!("misaligned stack access off {off} size {size} at {}", pc - 1));
                }
                match class {
                    0x00 => {
                        let next = *prog.get(pc).ok_or("a wide load cut short")?;
                        pc += 1;
                        let v = (i.imm as u32 as u64) | ((next.imm as u32 as u64) << 32);
                        r[d] = if i.src == 1 { MAP_BASE + v } else { v };
                    }
                    0x01 => {
                        let addr = r[s].wrapping_add(i64::from(i.off) as u64);
                        let b = if (STACK..STACK + STACK_SIZE).contains(&addr) { m.read(addr, size) } else { m.program_read(addr, size) };
                        let mut w = [0u8; 8];
                        w[..size].copy_from_slice(&b);
                        r[d] = u64::from_le_bytes(w);
                    }
                    // `BPF_CMPXCHG`, as the kernel runs it: R0 compared,
                    // `src` stored where equal, R0 given the old value; and
                    // `BPF_ADD` without `BPF_FETCH`, `src` added there.
                    0x03 if i.code & 0xe0 == 0xc0 => {
                        if !matches!(i.imm, 0xf1 | 0x00) || size != 8 {
                            return Err(format!("atomic operation {:#x} at {}", i.imm, pc - 1));
                        }
                        let addr = r[d].wrapping_add(i64::from(i.off) as u64);
                        let old = u64::from_le_bytes(m.read(addr, 8).try_into().map_err(|_| "an atomic read")?);
                        if i.imm == 0x00 {
                            m.write(addr, &old.wrapping_add(r[s]).to_le_bytes());
                        } else {
                            if old == r[0] {
                                m.write(addr, &r[s].to_le_bytes());
                            }
                            r[0] = old;
                        }
                    }
                    _ => {
                        let addr = r[d].wrapping_add(i64::from(i.off) as u64);
                        let v = if class == 0x03 { r[s] } else { imm };
                        m.write(addr, &v.to_le_bytes()[..size]);
                    }
                }
            }
            c => return Err(format!("class {c:#x} at {}", pc - 1)),
        }
    }
    Err("more than 100000 steps".into())
}

/// The instructions no path from the first reaches, which the verifier
/// refuses ("unreachable insn", `check_cfg` in `kernel/bpf/verifier.c`): each
/// followed by the next, a jump by its target too, an unconditional jump and
/// an exit by their own alone, a wide load taking two. A conditional jump of
/// 32 bits is a jump as one of 64 is.
pub fn unreachable(prog: &[Insn]) -> Vec<usize> {
    unreachable_given(prog, &HashMap::new())
}

/// As [`unreachable`], with each conditional jump `decided` names taken as
/// the verifier takes one whose outcome it knows, to whether it jumps: the
/// other way is no path.
pub fn unreachable_given(prog: &[Insn], decided: &HashMap<usize, bool>) -> Vec<usize> {
    let wide = |i: &Insn| i.code == 0x18;
    let mut seen = vec![false; prog.len()];
    let mut todo = vec![0usize];
    while let Some(pc) = todo.pop() {
        if pc >= prog.len() || seen[pc] {
            continue;
        }
        seen[pc] = true;
        let i = prog[pc];
        if wide(&i) {
            if pc + 1 < prog.len() {
                seen[pc + 1] = true;
            }
            todo.push(pc + 2);
            continue;
        }
        let target = (pc as i64 + 1 + i64::from(i.off)) as usize;
        match (i.code & 0x07, i.code & 0xf0) {
            (0x05, 0x90) => {}
            (0x05, 0x80) => todo.push(pc + 1),
            (0x05, 0x00) => todo.push(target),
            (0x05 | 0x06, _) => match decided.get(&pc) {
                Some(true) => todo.push(target),
                Some(false) => todo.push(pc + 1),
                None => {
                    todo.push(pc + 1);
                    todo.push(target);
                }
            },
            _ => todo.push(pc + 1),
        }
    }
    seen.iter().enumerate().filter(|(_, s)| !**s).map(|(pc, _)| pc).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outside::asm::{B, DW, H, R0, R1, R10, W, exit, load, mov_imm, store};

    /// An instruction no path reaches is found, as the verifier finds it; a
    /// wide load's second half is no instruction of its own.
    #[test]
    fn an_unreachable_instruction_is_found() {
        use crate::outside::asm::{Asm, Cond, wide};
        let mut a = Asm::new();
        a.op(mov_imm(R0, 0)).jump_imm(Cond::Eq, R0, 0, "end").ops(&wide(R1, 7, 0)).goto("end").op(mov_imm(R0, 1)).label("end").op(exit());
        let code = a.assemble().unwrap();
        assert_eq!(unreachable(&code), vec![5], "the move after the jump to the end");
        let mut b = Asm::new();
        b.op(mov_imm(R0, 0)).ops(&wide(R1, 7, 0)).op(exit());
        assert!(unreachable(&b.assemble().unwrap()).is_empty());
    }

    /// A list is walked from its head through each entry and back, either way,
    /// and an empty one is its head alone.
    #[test]
    fn a_list_is_a_ring_from_its_head_through_each_entry() {
        let mut m = Machine::new();
        let at: Vec<u64> = (0..4).map(|_| m.alloc(16)).collect();
        m.list(at[0], &at[1..]);
        let word = |m: &mut Machine, a: u64| u64::from_le_bytes(m.read(a, 8).try_into().unwrap());
        for i in 0..4 {
            assert_eq!(word(&mut m, at[i]), at[(i + 1) % 4], "next of {i}");
            assert_eq!(word(&mut m, at[i] + 8), at[(i + 3) % 4], "previous of {i}");
        }
        m.list(at[0], &[]);
        assert_eq!((word(&mut m, at[0]), word(&mut m, at[0] + 8)), (at[0], at[0]));
    }

    /// What another processor does is done before the read it precedes, for
    /// every read but the stack's.
    #[test]
    fn what_another_processor_does_is_seen_by_the_next_read() {
        let mut m = Machine::new();
        let at = m.alloc(8);
        m.meanwhile = Some(Box::new(move |m, addr| {
            assert_eq!(addr, at, "the stack is the program's own");
            let v = m.read(at, 1)[0];
            m.write(at, &[v + 1]);
        }));
        let prog = [store(DW, R10, -8, R1), load(DW, R1, R10, -8), load(DW, R0, R1, 0), load(DW, R0, R1, 0), exit()];
        assert_eq!(run(&prog, &mut m, at, &mut HashMap::new(), &mut HashMap::new()).expect("runs").r0, 2);
    }

    fn ran(prog: &[Insn]) -> Result<Ran, String> {
        run(prog, &mut Machine::new(), 0, &mut HashMap::new(), &mut HashMap::new())
    }

    /// The verifier is strict for the stack: an access of N bytes there
    /// must be at an offset from the frame that N divides, or the program
    /// is refused with "misaligned stack access" (kernel/bpf/verifier.c,
    /// check_ptr_alignment), as a 7.0 kernel refused the tcp program's
    /// eight-byte store at fp-116.
    #[test]
    fn a_misaligned_stack_access_is_refused_as_the_verifier_refuses_it() {
        let at = |size: u8, off: i16| ran(&[mov_imm(R1, 1), store(size, R10, off, R1), load(size, R0, R10, off), exit()]);
        for (size, n) in [(DW, 8i16), (W, 4), (H, 2)] {
            assert!(at(size, -8 * n).is_ok(), "{n} bytes at a multiple of {n}");
            for off in (1..n).map(|d| -8 * n - d) {
                let e = at(size, off).unwrap_err();
                assert!(e.contains("misaligned stack access"), "{n} bytes at fp{off}: {e}");
            }
        }
        assert!(at(B, -117).is_ok(), "a byte anywhere");
        let e = ran(&[mov_imm(R1, 1), store(W, R10, -120, R1), load(DW, R0, R10, -116), exit()]).unwrap_err();
        assert!(e.contains("misaligned stack access"), "a load too: {e}");
    }

    /// OR and XOR, on 64 bits, an immediate sign-extended as the kernel
    /// extends it (`BPF_ALU64` in `kernel/bpf/core.c`), as the reads
    /// programs fold a name's capitals with them.
    #[test]
    fn or_and_xor_are_run_as_the_kernel_runs_them() {
        use crate::outside::asm::{Alu, R2, alu, alu_imm, wide};
        let mut p = vec![];
        p.extend_from_slice(&wide(R0, 0x0f0f_0000_ffff_0000, 0));
        p.extend_from_slice(&wide(R2, 0x00f0_0000_0000_00ff, 0));
        p.push(alu(Alu::Or, R0, R2));
        p.push(alu_imm(Alu::Xor, R0, -1));
        p.push(exit());
        assert_eq!(ran(&p).expect("runs").r0, !(0x0f0f_0000_ffff_0000u64 | 0x00f0_0000_0000_00ff));
        let q = [mov_imm(R0, 0x55), alu_imm(Alu::Xor, R0, 0x0f), alu_imm(Alu::Or, R0, 0x100), exit()];
        assert_eq!(ran(&q).expect("runs").r0, (0x55 ^ 0x0f) | 0x100);
    }

    /// Multiplication, wrapping, and the unsigned remainder, as the kernel
    /// runs them on 64 bits (`BPF_ALU64` in `kernel/bpf/core.c`): a
    /// remainder by 0 leaves the register as it was, where a division by 0
    /// gives 0, as R-014's count meets neither.
    #[test]
    fn mul_and_mod_are_run_as_the_kernel_runs_them() {
        use crate::outside::asm::{Alu, R2, alu, alu_imm, wide};
        let mut p = vec![];
        p.extend_from_slice(&wide(R0, 1_764_000_123, 0));
        p.push(alu_imm(Alu::Mul, R0, 1_000_000_000));
        p.push(exit());
        assert_eq!(ran(&p).expect("runs").r0, 1_764_000_123u64 * 1_000_000_000);
        let q = [mov_imm(R0, 1_764_000_123), alu_imm(Alu::Mod, R0, 11), exit()];
        assert_eq!(ran(&q).expect("runs").r0, 1_764_000_123 % 11);
        let r = [mov_imm(R0, 7), mov_imm(R2, 0), alu(Alu::Mod, R0, R2), exit()];
        assert_eq!(ran(&r).expect("runs").r0, 7, "a remainder by 0 leaves it");
        let s = [mov_imm(R0, -1), mov_imm(R2, 3), alu(Alu::Mul, R0, R2), exit()];
        assert_eq!(ran(&s).expect("runs").r0, u64::MAX.wrapping_mul(3), "wrapping");
    }

    /// `BPF_ADD` among the atomic operations, without `BPF_FETCH`: the
    /// sixty-four bits there added to, the source left as it was, as R-014's
    /// count adds to a bucket of this second.
    #[test]
    fn an_atomic_add_is_run_as_the_kernel_runs_it() {
        use crate::outside::asm::{R2, atomic_add, wide};
        let mut p = vec![];
        p.extend_from_slice(&wide(R1, (7 << 32) | 41, 0));
        p.push(store(DW, R10, -8, R1));
        p.push(mov_imm(R2, 1));
        p.push(atomic_add(R10, -8, R2));
        p.push(load(DW, R0, R10, -8));
        p.push(crate::outside::asm::alu(crate::outside::asm::Alu::Add, R0, R2));
        p.push(exit());
        assert_eq!(ran(&p).expect("runs").r0, ((7 << 32) | 42) + 1, "added to, and the source still 1");
    }
}
