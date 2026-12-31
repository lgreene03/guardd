//! BPF instructions, as the kernel's `include/uapi/linux/bpf.h` and
//! `bpf_common.h` encode them: eight bytes each, an opcode, the destination
//! register in the low four bits of the next byte and the source in the
//! high four, a signed 16-bit offset and a signed 32-bit immediate, little
//! endian. A wide load of a 64-bit value takes two. The opcodes are the
//! kernel's stable ABI and are not in BTF, so they are written here, each
//! checked by a test against the encoding the kernel's own tools give.
//!
//! [`Asm`] lays out a program with named places to jump to, so that each
//! program in `progs.rs` reads as a short list of steps.

/// The registers: R0 holds a call's result and the program's return value,
/// R1 to R5 a call's arguments, R6 to R9 survive calls, R10 is the frame.
pub const R0: u8 = 0;
pub const R1: u8 = 1;
pub const R2: u8 = 2;
pub const R3: u8 = 3;
pub const R4: u8 = 4;
pub const R5: u8 = 5;
pub const R6: u8 = 6;
pub const R7: u8 = 7;
pub const R8: u8 = 8;
pub const R9: u8 = 9;
pub const R10: u8 = 10;

// Classes.
const LD: u8 = 0x00;
const LDX: u8 = 0x01;
const ST: u8 = 0x02;
const STX: u8 = 0x03;
const ALU64: u8 = 0x07;
const JMP: u8 = 0x05;
// Sizes.
pub const W: u8 = 0x00;
pub const H: u8 = 0x08;
pub const B: u8 = 0x10;
pub const DW: u8 = 0x18;
// Modes.
const IMM: u8 = 0x00;
const MEM: u8 = 0x60;
const ATOMIC: u8 = 0xc0;
/// `BPF_CMPXCHG`: `BPF_FETCH` with the exchange's own number.
const CMPXCHG: i32 = 0xf1;
/// `BPF_ADD`, without `BPF_FETCH`.
const ATOMIC_ADD: i32 = 0x00;
// Sources.
const K: u8 = 0x00;
const X: u8 = 0x08;

/// An arithmetic operation, on 64 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alu {
    Add = 0x00,
    Sub = 0x10,
    Mul = 0x20,
    Div = 0x30,
    Or = 0x40,
    And = 0x50,
    Lsh = 0x60,
    Rsh = 0x70,
    /// The unsigned remainder.
    Mod = 0x90,
    Xor = 0xa0,
    Mov = 0xb0,
}

/// A conditional jump's test, on 64 bits; the signed tests are `S`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    Eq = 0x10,
    Gt = 0x20,
    Ne = 0x50,
    Sgt = 0x60,
    Slt = 0xc0,
    Sle = 0xd0,
}

/// How a wide load's value is read: as it is, or as a map's descriptor.
pub const PSEUDO_MAP_FD: u8 = 1;
/// A call's source register for a kernel function, by its BTF identifier.
pub const PSEUDO_KFUNC_CALL: u8 = 2;

/// One instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    pub code: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
}

impl Insn {
    pub fn bytes(&self) -> [u8; 8] {
        let off = self.off.to_le_bytes();
        let imm = self.imm.to_le_bytes();
        [self.code, (self.src << 4) | (self.dst & 0x0f), off[0], off[1], imm[0], imm[1], imm[2], imm[3]]
    }

    #[cfg(test)]
    pub fn from_bytes(b: &[u8; 8]) -> Insn {
        Insn { code: b[0], dst: b[1] & 0x0f, src: b[1] >> 4, off: i16::from_le_bytes([b[2], b[3]]), imm: i32::from_le_bytes([b[4], b[5], b[6], b[7]]) }
    }
}

fn insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Insn {
    Insn { code, dst, src, off, imm }
}

/// `dst = src`, 64 bits.
pub fn mov(dst: u8, src: u8) -> Insn {
    insn(ALU64 | Alu::Mov as u8 | X, dst, src, 0, 0)
}

/// `dst = imm`, sign-extended to 64 bits.
pub fn mov_imm(dst: u8, imm: i32) -> Insn {
    insn(ALU64 | Alu::Mov as u8 | K, dst, 0, 0, imm)
}

/// `dst op= imm`.
pub fn alu_imm(op: Alu, dst: u8, imm: i32) -> Insn {
    insn(ALU64 | op as u8 | K, dst, 0, 0, imm)
}

/// `dst op= src`.
pub fn alu(op: Alu, dst: u8, src: u8) -> Insn {
    insn(ALU64 | op as u8 | X, dst, src, 0, 0)
}

/// `dst = *(size *)(src + off)`.
pub fn load(size: u8, dst: u8, src: u8, off: i16) -> Insn {
    insn(LDX | MEM | size, dst, src, off, 0)
}

/// `*(size *)(dst + off) = src`.
pub fn store(size: u8, dst: u8, off: i16, src: u8) -> Insn {
    insn(STX | MEM | size, dst, src, off, 0)
}

/// `*(size *)(dst + off) = imm`.
pub fn store_imm(size: u8, dst: u8, off: i16, imm: i32) -> Insn {
    insn(ST | MEM | size, dst, 0, off, imm)
}

/// `R0 = cmpxchg((u64 *)(dst + off), R0, src)`: where the 64 bits there are
/// R0's, `src` put there, at once; R0 then holds what was there.
pub fn cmpxchg(dst: u8, off: i16, src: u8) -> Insn {
    insn(STX | ATOMIC | DW, dst, src, off, CMPXCHG)
}

/// `*(u64 *)(dst + off) += src`, at once, whatever another processor does
/// there meanwhile (`BPF_ADD` among the atomic operations).
pub fn atomic_add(dst: u8, off: i16, src: u8) -> Insn {
    insn(STX | ATOMIC | DW, dst, src, off, ATOMIC_ADD)
}

/// A call of the helper numbered `id` (`enum bpf_func_id`).
pub fn call(id: i32) -> Insn {
    insn(JMP | 0x80, 0, 0, 0, id)
}

/// A call of the kernel function whose BTF identifier is `btf_id`, in the
/// kernel's own BTF.
pub fn kcall(btf_id: i32) -> Insn {
    insn(JMP | 0x80, 0, PSEUDO_KFUNC_CALL, 0, btf_id)
}

pub fn exit() -> Insn {
    insn(JMP | 0x90, 0, 0, 0, 0)
}

/// `dst = imm64`, two instructions, the second holding the high word.
pub fn wide(dst: u8, imm: u64, src: u8) -> [Insn; 2] {
    [insn(LD | IMM | DW, dst, src, 0, imm as u32 as i32), insn(0, 0, 0, 0, (imm >> 32) as u32 as i32)]
}

/// `dst =` the map whose descriptor is `fd`.
pub fn map(dst: u8, fd: i32) -> [Insn; 2] {
    wide(dst, fd as u32 as u64, PSEUDO_MAP_FD)
}

/// A label's name: a fixed one, or one made for a step a program repeats,
/// as each level of a walk up a name's folders.
pub type Label = std::borrow::Cow<'static, str>;

/// A step of a program being laid out.
#[derive(Clone, Debug)]
enum Item {
    Insn(Insn),
    Label(Label),
    /// A jump to a label, if `dst` compared with an immediate or a register
    /// passes, or always.
    Jump { cond: Option<Cond>, dst: u8, src: Option<u8>, imm: i32, to: Label },
}

/// A program laid out with named places to jump to.
#[derive(Clone, Debug, Default)]
pub struct Asm {
    items: Vec<Item>,
}

impl Asm {
    pub fn new() -> Asm {
        Asm::default()
    }

    /// Add instructions.
    pub fn op(&mut self, i: Insn) -> &mut Asm {
        self.items.push(Item::Insn(i));
        self
    }

    pub fn ops(&mut self, is: &[Insn]) -> &mut Asm {
        for i in is {
            self.op(*i);
        }
        self
    }

    /// Name the next instruction's place.
    pub fn label(&mut self, name: impl Into<Label>) -> &mut Asm {
        self.items.push(Item::Label(name.into()));
        self
    }

    /// Jump to `to` if `dst cond imm`.
    pub fn jump_imm(&mut self, cond: Cond, dst: u8, imm: i32, to: impl Into<Label>) -> &mut Asm {
        self.items.push(Item::Jump { cond: Some(cond), dst, src: None, imm, to: to.into() });
        self
    }

    /// Jump to `to` if `dst cond src`.
    pub fn jump_reg(&mut self, cond: Cond, dst: u8, src: u8, to: impl Into<Label>) -> &mut Asm {
        self.items.push(Item::Jump { cond: Some(cond), dst, src: Some(src), imm: 0, to: to.into() });
        self
    }

    /// Jump to `to`.
    pub fn goto(&mut self, to: impl Into<Label>) -> &mut Asm {
        self.items.push(Item::Jump { cond: None, dst: 0, src: None, imm: 0, to: to.into() });
        self
    }

    /// The program's instructions, each jump's offset counted from the
    /// instruction after it; a label named twice, or a jump to one never
    /// named, is refused.
    pub fn assemble(&self) -> Result<Vec<Insn>, String> {
        let mut at = std::collections::HashMap::new();
        let mut pos = 0usize;
        for item in &self.items {
            match item {
                Item::Label(name) => {
                    if at.insert(name.as_ref(), pos).is_some() {
                        return Err(format!("the label {name} is named twice"));
                    }
                }
                Item::Insn(_) | Item::Jump { .. } => pos += 1,
            }
        }
        let mut out = Vec::with_capacity(pos);
        for item in &self.items {
            match item {
                Item::Label(_) => {}
                Item::Insn(i) => out.push(*i),
                Item::Jump { cond, dst, src, imm, to } => {
                    let target = *at.get(to.as_ref()).ok_or_else(|| format!("a jump to {to}, which is never named"))?;
                    let off = i16::try_from(target as i64 - (out.len() as i64 + 1)).map_err(|_| format!("a jump to {to} too far"))?;
                    let code = match (cond, src) {
                        (None, _) => JMP,
                        (Some(c), None) => JMP | *c as u8 | K,
                        (Some(c), Some(_)) => JMP | *c as u8 | X,
                    };
                    out.push(insn(code, *dst, src.unwrap_or(0), off, *imm));
                }
            }
        }
        Ok(out)
    }
}

/// A program's instructions as the kernel takes them.
pub fn encode(insns: &[Insn]) -> Vec<u8> {
    insns.iter().flat_map(Insn::bytes).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(i: &[Insn]) -> String {
        encode(i).iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Each encoding by the opcode values of the kernel's `bpf.h` and
    /// `bpf_common.h`: class, size, mode and source or operation added
    /// together. The first ten are those `outside-probe.py`'s self-test
    /// checks, whose programs, written the same way, passed a kernel's
    /// verifier.
    #[test]
    fn each_instruction_is_encoded_as_the_kernel_reads_it() {
        assert_eq!(hex(&[mov_imm(R0, 0)]), "b700000000000000");
        assert_eq!(hex(&[mov_imm(R0, -1)]), "b7000000ffffffff");
        assert_eq!(hex(&[mov(R6, R1)]), "bf16000000000000");
        assert_eq!(hex(&[exit()]), "9500000000000000");
        assert_eq!(hex(&[call(1)]), "8500000001000000");
        assert_eq!(hex(&[kcall(77)]), "852000004d000000");
        assert_eq!(hex(&map(R1, 5)), "18110000050000000000000000000000");
        assert_eq!(hex(&[store(DW, R10, -8, R0)]), "7b0af8ff00000000");
        assert_eq!(hex(&[store_imm(DW, R10, -16, 0)]), "7a0af0ff00000000");
        assert_eq!(hex(&[store_imm(W, R10, -4, 7)]), "620afcff07000000");
        assert_eq!(hex(&[load(DW, R1, R6, 8)]), "7961080000000000");
        assert_eq!(hex(&[load(W, R8, R7, 0x40)]), "6178400000000000");
        assert_eq!(hex(&[load(H, R2, R1, 2)]), "6912020000000000");
        assert_eq!(hex(&[load(B, R2, R1, 2)]), "7112020000000000");
        assert_eq!(hex(&[alu_imm(Alu::Add, R2, -8)]), "07020000f8ffffff");
        assert_eq!(hex(&[alu_imm(Alu::Rsh, R0, 32)]), "7700000020000000");
        assert_eq!(hex(&[alu_imm(Alu::Div, R1, 10_000_000)]), "3701000080969800");
        assert_eq!(hex(&[alu(Alu::And, R1, R2)]), "5f21000000000000");
        assert_eq!(hex(&[alu(Alu::Sub, R2, R1)]), "1f12000000000000");
        assert_eq!(hex(&[alu(Alu::Or, R1, R3)]), "4f31000000000000");
        assert_eq!(hex(&[alu_imm(Alu::Xor, R2, -1)]), "a7020000ffffffff");
        assert_eq!(hex(&wide(R1, 0x1122_3344_5566_7788, 0)), "18010000887766550000000044332211");
        // As `llvm-objdump` gives `r0 = cmpxchg_64(r7 + 0, r0, r8)`.
        assert_eq!(hex(&[cmpxchg(R7, 0, R8)]), "db870000f1000000");
        // As `llvm-objdump` gives `lock *(u64 *)(r2 + 16) += r1`, for R-014's
        // count.
        assert_eq!(hex(&[atomic_add(R2, 16, R1)]), "db12100000000000");
        // `BPF_MUL` and `BPF_MOD`, 0x20 and 0x90, for R-014's count.
        assert_eq!(hex(&[alu_imm(Alu::Mul, R1, 1_000_000_000)]), "2701000000ca9a3b");
        assert_eq!(hex(&[alu_imm(Alu::Mod, R2, 11)]), "970200000b000000");
        assert_eq!(hex(&[alu(Alu::Mul, R3, R2)]), "2f23000000000000");
    }

    #[test]
    fn instructions_read_back_as_written() {
        for i in [mov_imm(R0, -1), load(DW, R1, R6, -8), kcall(110_284), store(W, R10, -4, R9)] {
            assert_eq!(Insn::from_bytes(&i.bytes()), i);
        }
    }

    /// A jump's offset counts instructions from the one after it, a wide
    /// load as two, forwards and back.
    #[test]
    fn jumps_are_resolved_to_their_labels() {
        let mut a = Asm::new();
        a.op(mov_imm(R0, 1)).jump_imm(Cond::Eq, R0, 0, "end").ops(&wide(R1, 2, 0)).op(mov_imm(R0, 2)).label("end").op(exit());
        let code = a.assemble().expect("assembled");
        assert_eq!(code.len(), 6);
        assert_eq!(hex(&code[1..2]), "1500030000000000");
        let mut back = Asm::new();
        back.label("top").op(mov_imm(R0, 0)).jump_reg(Cond::Ne, R1, R2, "top").goto("top").op(exit());
        let code = back.assemble().unwrap();
        assert_eq!((code[1].code, code[1].dst, code[1].src, code[1].off), (0x5d, R1, R2, -2));
        assert_eq!((code[2].code, code[2].off), (0x05, -3));
        // A label made for a repeated step, as each level of a walk names its
        // own, is the same place as a fixed one of that name.
        let mut made = Asm::new();
        for level in 0..2 {
            made.jump_imm(Cond::Eq, R0, 0, format!("next{level}")).op(mov_imm(R0, level)).label(format!("next{level}"));
        }
        made.goto("next1").op(exit());
        let code = made.assemble().unwrap();
        assert_eq!((code[0].off, code[2].off, code[4].off), (1, 1, -1));
    }

    #[test]
    fn a_missing_or_doubled_label_is_refused() {
        let mut a = Asm::new();
        a.goto("nowhere").op(exit());
        assert!(a.assemble().is_err());
        let mut b = Asm::new();
        b.label("x").op(exit()).label("x").op(exit());
        assert!(b.assemble().is_err());
    }
}
