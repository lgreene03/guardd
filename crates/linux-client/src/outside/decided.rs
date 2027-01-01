//! What the kernel's verifier decides from a program's instructions alone.
//! It types each pointer argument of a BPF LSM hook as a trusted pointer it
//! knows is never NULL (`R1=trusted_ptr_cred()`), so a test of one for NULL is
//! decided: it is hard-wired, and the code on the side never taken is removed,
//! whatever the argument holds at run time (`security_task_kill` is called
//! with a NULL `cred`). A test for NULL to leave early removes only the
//! leaving, which another path reaches as well and costs nothing; one that
//! decides what runs removes the program behind it. The host interpreter runs
//! each test on the value it is given and cannot see this, so the tests for
//! NULL of a pointer are found here, on the instructions, by following what
//! each register and each word of the stack may hold; the runtime guard
//! allows for the jumps the verifier decides (`load::gutted`), and a host test
//! holds that none of them removes code.
//!
//! The walk follows the shapes it models: the hook's context, a trusted
//! pointer (a hook's argument, a field walked from one, the current task), a
//! register's value where it is known through moves, arithmetic and byte
//! swaps, a copy of the frame pointer, and a word of the stack written whole
//! and read back, or as two half words of zero, through R10 or a copy of it;
//! and a test for NULL by `jeq` or `jne`, 64 bits or 32, against a zero or a
//! register that holds one. It is not a model of every register the verifier
//! trusts: a pointer it types any other way, a stack word a helper writes
//! through any but its first argument, what a branch shows of a register, and the body of a
//! function a BPF-to-BPF call reaches are not followed, and one followed that
//! it does not trust is counted as a test it decides, which only makes the
//! allowance wider. That the verifier would decide each shape modelled is
//! reasoned from its rules, not run.

use super::asm::Insn;

/// What the walk follows of a register or a word of the stack.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Val {
    /// The hook's context itself.
    ctx: bool,
    /// A pointer the verifier types as trusted, so as never NULL.
    ptr: bool,
    /// Its value, where it is known.
    konst: Option<i64>,
    /// An offset from the frame pointer, where it is a copy of it.
    fp: Option<i64>,
}

const UNKNOWN: Val = Val { ctx: false, ptr: false, konst: None, fp: None };

fn number(v: i64) -> Val {
    Val { konst: Some(v), ..UNKNOWN }
}

/// How many words of the stack the verifier allows a program.
const SLOTS: usize = 64;

/// What the walk holds at one instruction: the registers, the stack, and which
/// half words of the stack are known to be zero (a bit for each, from the top).
#[derive(Clone, PartialEq, Eq)]
struct State {
    regs: [Val; 11],
    stack: [Val; SLOTS],
    zero4: u128,
}

/// A value two paths bring to one place: a pointer or the context if it is one
/// on either, and a number or an offset only if both agree.
fn meet(a: Val, b: Val) -> Val {
    Val { ctx: a.ctx || b.ctx, ptr: a.ptr || b.ptr, konst: if a.konst == b.konst { a.konst } else { None }, fp: if a.fp == b.fp { a.fp } else { None } }
}

/// The word of the stack at `off` from the frame pointer, if it is an aligned one.
fn slot(off: i64) -> Option<usize> {
    ((-512..0).contains(&off) && off % 8 == 0).then(|| (off.unsigned_abs() / 8 - 1) as usize)
}

/// The half word of the stack at `off` from the frame pointer, as its bit.
fn half(off: i64) -> u32 {
    (-off / 4 - 1) as u32
}

/// Whether every byte from `at` for `bytes` is in a half word known to be zero.
fn zeros_at(zero4: u128, at: i64, bytes: i64) -> bool {
    (at..at + bytes).all(|b| (-512..0).contains(&b) && zero4 >> ((-b - 1) / 4) & 1 == 1)
}

/// Note a store of `bytes` at `at`, of a zero or not: the half words it touches
/// are no longer known to be zero, and those it fills with zero are.
fn store_zero(zero4: &mut u128, at: i64, bytes: i64, zero: bool) {
    for b in at..at + bytes {
        if (-512..0).contains(&b) {
            *zero4 &= !(1 << ((-b - 1) / 4));
        }
    }
    if zero && bytes >= 4 && at % 4 == 0 && (-512..0).contains(&at) {
        for k in 0..bytes / 4 {
            *zero4 |= 1 << half(at + 4 * k);
        }
    }
}

/// A number as a byte swap or a truncation makes it, on a little-endian machine:
/// `bits` of it, swapped or not, zero-extended; none for any other width.
fn convert(v: i64, bits: i32, swap: bool) -> Option<i64> {
    let x = v as u64;
    Some(match (bits, swap) {
        (16, false) => i64::from(x as u16),
        (16, true) => i64::from((x as u16).swap_bytes()),
        (32, false) => i64::from(x as u32),
        (32, true) => i64::from((x as u32).swap_bytes()),
        (64, false) => v,
        (64, true) => x.swap_bytes() as i64,
        _ => return None,
    })
}

/// What `a op b` is where both are known, on 64 bits or 32 (zero-extended).
/// A division or a remainder by zero, which the machine gives another meaning,
/// is not followed.
fn fold(op: u8, a: i64, b: i64, wide: bool) -> Option<i64> {
    let (x, y) = (a as u64, b as u64);
    let v = match op {
        0x30 | 0x90 if (wide && y == 0) || (!wide && y as u32 == 0) => return None,
        0x30 if wide => x / y,
        0x30 => u64::from((x as u32) / (y as u32)),
        0x90 if wide => x % y,
        0x90 => u64::from((x as u32) % (y as u32)),
        0xc0 if wide => (a >> (y & 63)) as u64,
        0xc0 => u64::from(((a as i32) >> (y & 31)) as u32),
        0x00 => x.wrapping_add(y),
        0x10 => x.wrapping_sub(y),
        0x20 => x.wrapping_mul(y),
        0x40 => x | y,
        0x50 => x & y,
        0x60 if wide => x.wrapping_shl(y as u32),
        0x60 => u64::from((x as u32).wrapping_shl(y as u32)),
        0x70 if wide => x.wrapping_shr(y as u32),
        0x70 => u64::from((x as u32).wrapping_shr(y as u32)),
        0xa0 => x ^ y,
        _ => return None,
    };
    Some(if wide { v as i64 } else { i64::from(v as u32) })
}

/// What an arithmetic or move instruction makes of its destination.
fn alu_of(i: &Insn, regs: &[Val; 11]) -> Val {
    let (d, s) = (i.dst as usize, i.src as usize);
    let wide = i.code & 0x07 == 0x07;
    let op = i.code & 0xf0;
    let src = if i.code & 0x08 != 0 { regs[s] } else { number(if wide { i64::from(i.imm) } else { i64::from(i.imm as u32) }) };
    let dst = regs[d];
    if op == 0xb0 {
        return if wide { src } else { Val { konst: src.konst.map(|k| i64::from(k as u32)), ..UNKNOWN } };
    }
    if op == 0x80 {
        return Val { konst: dst.konst.and_then(|k| fold(0x10, 0, k, wide)), ..UNKNOWN };
    }
    // A byte swap or a truncation: to big endian, or in 64 bits always, a swap.
    if op == 0xd0 {
        return Val { konst: dst.konst.and_then(|k| convert(k, i.imm, wide || i.code & 0x08 != 0)), ..UNKNOWN };
    }
    // Anded or multiplied with a known zero, a number is zero whatever it was.
    let zeroed = matches!(op, 0x50 | 0x20) && (src.konst == Some(0) || dst.konst == Some(0));
    let konst = if zeroed {
        Some(0)
    } else {
        match (dst.konst, src.konst) {
            // The signed division and remainder, an offset of 1, are not followed.
            (Some(a), Some(b)) if !(matches!(op, 0x30 | 0x90) && i.off != 0) => fold(op, a, b, wide),
            _ => None,
        }
    };
    let add_sub = wide && matches!(op, 0x00 | 0x10);
    let add = op == 0x00;
    Val {
        ctx: add_sub && ((dst.ctx && src.konst == Some(0)) || (add && src.ctx && dst.konst == Some(0))),
        ptr: add_sub && (dst.ptr || (add && src.ptr)),
        konst,
        fp: if add_sub {
            match (dst.fp, src.konst, src.fp, dst.konst) {
                (Some(f), Some(k), _, _) => Some(if add { f.wrapping_add(k) } else { f.wrapping_sub(k) }),
                (None, _, Some(f), Some(k)) if add => Some(f.wrapping_add(k)),
                _ => None,
            }
        } else {
            None
        },
    }
}

/// The bytes a load or a store of this size touches.
fn width(code: u8) -> i64 {
    match code & 0x18 {
        0x00 => 4,
        0x08 => 2,
        0x10 => 1,
        _ => 8,
    }
}

/// Forget each word of the stack that `bytes` from `at` overlap.
fn forget(stack: &mut [Val; SLOTS], at: i64, bytes: i64) {
    for (k, word) in stack.iter_mut().enumerate() {
        let low = -8 * (k as i64 + 1);
        if at < low + 8 && at + bytes > low {
            *word = UNKNOWN;
        }
    }
}

/// What one instruction does to what the walk follows.
fn step(code: &[Insn], pc: usize, mut st: State, task_helper: i32) -> State {
    let i = &code[pc];
    let (d, s) = (i.dst as usize, i.src as usize);
    match i.code & 0x07 {
        // ALU64 and ALU.
        0x07 | 0x04 => {
            let out = alu_of(i, &st.regs);
            if d != 10 {
                st.regs[d] = out;
            }
        }
        // LDX: from the stack, a word stored whole is what it held; from the
        // context or a trusted pointer, a double word is a trusted pointer.
        0x01 => {
            let base = st.regs[s];
            let dw = i.code & 0x18 == 0x18;
            st.regs[d] = match base.fp {
                Some(f) => {
                    let off = f.wrapping_add(i64::from(i.off));
                    match slot(off) {
                        Some(_) if zeros_at(st.zero4, off, 8) && dw => number(0),
                        Some(k) if dw => st.stack[k],
                        _ if zeros_at(st.zero4, off, width(i.code)) => number(0),
                        _ => UNKNOWN,
                    }
                }
                None => Val { ptr: dw && (base.ctx || base.ptr), ..UNKNOWN },
            };
        }
        // LD: the wide load of a number, or an abs or ind load.
        0x00 => {
            if i.code == 0x18 {
                let high = code.get(pc + 1).map_or(0, |n| u64::from(n.imm as u32));
                st.regs[d] = Val { konst: (i.src == 0).then_some((high << 32 | u64::from(i.imm as u32)) as i64), ..UNKNOWN };
            } else {
                st.regs[..=5].fill(UNKNOWN);
            }
        }
        // ST and STX through the frame pointer or a copy of it.
        0x02 | 0x03 => {
            if let Some(f) = st.regs[d].fp {
                let off = f.wrapping_add(i64::from(i.off));
                let whole = i.code & 0x18 == 0x18 && i.code & 0xe0 == 0x60;
                let zero = i.code & 0xe0 == 0x60 && if i.code & 0x07 == 0x03 { st.regs[s].konst == Some(0) } else { i.imm == 0 };
                match (slot(off), whole, i.code & 0x07) {
                    (Some(k), true, 0x03) => st.stack[k] = st.regs[s],
                    (Some(k), true, _) => st.stack[k] = number(i64::from(i.imm)),
                    _ => forget(&mut st.stack, off, width(i.code)),
                }
                store_zero(&mut st.zero4, off, width(i.code), zero);
            }
            // An atomic exchange leaves what was there in R0, or the source.
            if i.code & 0x07 == 0x03 && i.code & 0xe0 == 0xc0 {
                st.regs[0] = UNKNOWN;
                st.regs[s] = UNKNOWN;
            }
        }
        // A call leaves R0 to R5 unknown; a helper that gives the current task
        // gives a trusted pointer, and a kernel function's or a map's result
        // may be NULL.
        // A helper given a place on the stack and a size is taken to fill it, as
        // `bpf_probe_read_kernel` does, so what was stored there is gone; one
        // that only reads there is taken to write too. A size not known is not
        // followed, and what was stored there stays known.
        0x05 if i.code == 0x85 => {
            if let (0, Some(at), Some(bytes)) = (i.src, st.regs[1].fp, st.regs[2].konst) {
                forget(&mut st.stack, at, bytes);
                store_zero(&mut st.zero4, at, bytes.clamp(0, 512), false);
            }
            st.regs[..=5].fill(UNKNOWN);
            st.regs[0].ptr = i.src == 0 && i.imm == task_helper;
        }
        _ => {}
    }
    st
}

/// The places an instruction goes on to. A conditional jump goes on and to its
/// target, in either width.
fn next(code: &[Insn], pc: usize) -> Vec<usize> {
    let i = code[pc];
    if i.code == 0x18 {
        return vec![pc + 2];
    }
    let target = (pc as i64 + 1 + i64::from(i.off)) as usize;
    match (i.code & 0x07, i.code & 0xf0) {
        (0x05, 0x90) => vec![],
        (0x05, 0x80) => vec![pc + 1],
        (0x05, 0x00) => vec![target],
        (0x05 | 0x06, _) => vec![pc + 1, target],
        _ => vec![pc + 1],
    }
}

/// What the walk of a program holds at each instruction a path reaches, from
/// the context in R1 and the frame pointer in R10 at the start, until nothing
/// changes, and how many steps that took; None if that takes more than `cap`.
fn flows(code: &[Insn], task_helper: i32, cap: usize) -> (Option<Vec<Option<State>>>, usize) {
    let mut at: Vec<Option<State>> = vec![None; code.len()];
    if code.is_empty() {
        return (Some(at), 0);
    }
    let mut regs = [UNKNOWN; 11];
    regs[1].ctx = true;
    regs[10].fp = Some(0);
    at[0] = Some(State { regs, stack: [UNKNOWN; SLOTS], zero4: 0 });
    let mut todo = vec![0usize];
    let mut steps = 0usize;
    while let Some(pc) = todo.pop() {
        steps += 1;
        if steps > cap {
            return (None, steps);
        }
        let Some(st) = at[pc].clone() else { continue };
        let out = step(code, pc, st, task_helper);
        for to in next(code, pc) {
            if to >= code.len() {
                continue;
            }
            let joined = match &at[to] {
                None => out.clone(),
                Some(old) => State {
                    regs: std::array::from_fn(|k| meet(old.regs[k], out.regs[k])),
                    stack: std::array::from_fn(|k| meet(old.stack[k], out.stack[k])),
                    zero4: old.zero4 & out.zero4,
                },
            };
            if at[to].as_ref() != Some(&joined) {
                at[to] = Some(joined);
                todo.push(to);
            }
        }
    }
    (Some(at), steps)
}

/// How many steps the walk of a program may take, for each of its
/// instructions, before it is given up.
const STEPS_PER_INSN: usize = 256;

/// Whether an instruction is a test by `jeq` or `jne`, in either width, and
/// if it is, whether it is a `jne`.
fn zero_test(i: &Insn) -> Option<bool> {
    (matches!(i.code & 0x07, 0x05 | 0x06) && matches!(i.code & 0xf0, 0x10 | 0x50)).then_some(i.code & 0xf0 == 0x50)
}

/// Each test of a register that may hold a trusted pointer against zero, by
/// `jeq` or `jne`, with an immediate 0 or a register known to be 0, as the
/// place and whether the verifier, which knows such a pointer is never NULL,
/// takes it as always jumping. `task_helper` is the number of the helper that
/// gives the current task. Where the walk takes more steps than it is allowed,
/// every test of a register against zero is taken as one, which can only widen
/// what the guard allows for.
pub fn null_tests(code: &[Insn], task_helper: i32) -> Vec<(usize, bool)> {
    null_tests_within(code, task_helper, STEPS_PER_INSN.saturating_mul(code.len()))
}

fn null_tests_within(code: &[Insn], task_helper: i32, cap: usize) -> Vec<(usize, bool)> {
    let (at, _) = flows(code, task_helper, cap);
    let mut found = Vec::new();
    for (pc, i) in code.iter().enumerate() {
        let Some(jne) = zero_test(i) else { continue };
        let against_zero = match &at {
            None => i.code & 0x08 != 0 || i.imm == 0,
            Some(at) => {
                let Some(st) = &at[pc] else { continue };
                let (dst, src) = (st.regs[i.dst as usize], st.regs[i.src as usize]);
                if i.code & 0x08 == 0 { i.imm == 0 && dst.ptr } else { (dst.ptr && src.konst == Some(0)) || (src.ptr && dst.konst == Some(0)) }
            }
        };
        if against_zero {
            found.push((pc, jne));
        }
    }
    found
}

/// The jumps to nowhere, which the verifier removes whatever it decides.
pub fn nops(code: &[Insn]) -> usize {
    code.iter().filter(|i| i.code == 0x05 && i.off == 0).count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outside::asm::{Alu, Asm, B, Cond, DW, R0, R1, R2, R3, R6, R10, W, alu, alu_imm, call, cmpxchg, exit, kcall, load, mov, mov_imm, store, store_imm, wide};
    use crate::outside::vm;
    use std::collections::HashMap;

    const TASK: i32 = 158;

    /// The null tests of a program, and those of them that, taken as decided
    /// the way the verifier takes them, make instructions no path reaches
    /// (with how many), each alone and then all together (how many).
    fn removing(code: &[Insn]) -> (usize, Vec<(usize, usize)>, usize) {
        let tests = null_tests(code, TASK);
        let base = vm::unreachable(code).len();
        let mut removing = Vec::new();
        for &(pc, jumps) in &tests {
            let removed = vm::unreachable_given(code, &HashMap::from([(pc, jumps)])).len() - base;
            if removed > 0 {
                removing.push((pc, removed));
            }
        }
        let together = vm::unreachable_given(code, &tests.iter().copied().collect()).len() - base;
        (tests.len(), removing, together)
    }

    /// A 32-bit `jne` of `r1` against zero, over the three instructions after
    /// it, which the assembler cannot write.
    fn jne32() -> Insn {
        Insn { code: 0x56, dst: 1, src: 0, off: 3, imm: 0 }
    }

    /// The dumping signal's gate, as the program's first and as each way found
    /// to write it, then a body that no other path reaches and an exit that lets
    /// through; and what is not such a test.
    fn gate(shape: &str) -> Vec<Insn> {
        let mut a = Asm::new();
        if shape == "the current task" {
            a.op(call(TASK)).jump_imm(Cond::Ne, R0, 0, "allow");
        } else {
            a.op(mov(R6, R1)).op(load(DW, R1, R6, 24));
            match shape {
                "context load" => {
                    a.jump_imm(Cond::Ne, R1, 0, "allow");
                }
                "jeq to the judge" => {
                    a.jump_imm(Cond::Eq, R1, 0, "judge").goto("allow").label("judge");
                }
                "spilled and filled" => {
                    a.op(store(DW, R10, -8, R1)).op(load(DW, R2, R10, -8)).jump_imm(Cond::Ne, R2, 0, "allow");
                }
                "added zero" => {
                    a.op(alu_imm(Alu::Add, R1, 0)).jump_imm(Cond::Ne, R1, 0, "allow");
                }
                "against a zero register" => {
                    a.op(mov_imm(R2, 0)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "walked from it" => {
                    a.op(load(DW, R2, R1, 8)).jump_imm(Cond::Ne, R2, 0, "allow");
                }
                // The context kept on the stack, the argument read from what was filled.
                "context spilled and filled" => {
                    a.op(store(DW, R10, -8, R6)).op(load(DW, R1, R10, -8)).op(load(DW, R1, R1, 24)).jump_imm(Cond::Ne, R1, 0, "allow");
                }
                // A zero register, made each way a program can make one.
                "zero from a wide load" => {
                    a.ops(&wide(R2, 0, 0)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero from one minus one" => {
                    a.op(mov_imm(R2, 1)).op(alu_imm(Alu::Sub, R2, 1)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero from an and" => {
                    a.op(mov_imm(R2, 7)).op(alu_imm(Alu::And, R2, 0)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero from an and of what is not known" => {
                    a.op(load(DW, R2, R6, 0)).op(alu_imm(Alu::And, R2, 0)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero from a thirty-two bit move" => {
                    a.op(Insn { code: 0xb4, dst: 2, src: 0, off: 0, imm: 0 }).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero from a stack word stored as zero" => {
                    a.op(store_imm(DW, R10, -16, 0)).op(load(DW, R2, R10, -16)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero from a narrow read of a zero word" => {
                    a.op(store_imm(DW, R10, -16, 0)).op(load(W, R2, R10, -16)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero from a negation" => {
                    a.op(mov_imm(R2, 0)).op(Insn { code: 0x87, dst: 2, src: 0, off: 0, imm: 0 }).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                // Half words either side of the one the pointer is kept in are written.
                "an adjacent word written" => {
                    a.op(store(DW, R10, -16, R1)).op(store_imm(W, R10, -8, 5)).op(store_imm(W, R10, -20, 5)).op(load(DW, R2, R10, -16)).jump_imm(Cond::Ne, R2, 0, "allow");
                }
                // A zero made by an arithmetic shift, a division, a remainder and a byte swap.
                "zero by an arithmetic shift" => {
                    a.op(mov_imm(R2, 0)).op(Insn { code: 0xc7, dst: 2, src: 0, off: 0, imm: 3 }).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero by a division" => {
                    a.op(mov_imm(R2, 3)).op(alu_imm(Alu::Div, R2, 7)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero by a remainder" => {
                    a.op(mov_imm(R2, 7)).op(alu_imm(Alu::Mod, R2, 7)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero by a byte swap" => {
                    a.op(mov_imm(R2, 0)).op(Insn { code: 0xdc, dst: 2, src: 0, off: 0, imm: 64 }).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                // The number a swap makes, which a swap and a truncation make differently.
                "zero from a swapped number less one" => {
                    a.op(mov_imm(R2, 0x100)).op(Insn { code: 0xdc, dst: 2, src: 0, off: 0, imm: 16 }).op(alu_imm(Alu::Sub, R2, 1)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero from a swapped number less one, in 64 bits" => {
                    a.op(mov_imm(R2, 0x100)).op(Insn { code: 0xd7, dst: 2, src: 0, off: 0, imm: 16 }).op(alu_imm(Alu::Sub, R2, 1)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                // A word of zero written as two half words.
                "zero from two half words" => {
                    a.op(store_imm(W, R10, -16, 0)).op(store_imm(W, R10, -12, 0)).op(load(DW, R2, R10, -16)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero from two half words, the higher first" => {
                    a.op(store_imm(W, R10, -12, 0)).op(store_imm(W, R10, -16, 0)).op(load(DW, R2, R10, -16)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero from two half words of a zero register" => {
                    a.op(mov_imm(R3, 0)).op(store(W, R10, -16, R3)).op(store(W, R10, -12, R3)).op(load(DW, R2, R10, -16)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero from a half word read of two" => {
                    a.op(store_imm(W, R10, -16, 0)).op(store_imm(W, R10, -12, 0)).op(load(W, R2, R10, -12)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                // A frame pointer made by adding R10 to a number.
                "spilled through a frame pointer made by adding R10 to a number" => {
                    a.op(mov_imm(R3, -16)).op(alu(Alu::Add, R3, R10)).op(store(DW, R3, 0, R1)).op(load(DW, R1, R10, -16)).jump_imm(Cond::Ne, R1, 0, "allow");
                }
                // A zero made by a move of 32 bits of a number whose low half is zero.
                "zero by a move of 32 bits that cuts a number" => {
                    a.ops(&wide(R2, 1 << 32, 0)).op(Insn { code: 0xbc, dst: 2, src: 2, off: 0, imm: 0 }).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                // The argument spilled through a copy of the frame pointer.
                "spilled through a copy of the frame pointer" => {
                    a.op(mov(R3, R10)).op(store(DW, R3, -8, R1)).op(load(DW, R1, R10, -8)).jump_imm(Cond::Ne, R1, 0, "allow");
                }
                "spilled through a moved copy of the frame pointer" => {
                    a.op(mov(R3, R10)).op(alu_imm(Alu::Add, R3, -16)).op(store(DW, R3, 8, R1)).op(load(DW, R1, R10, -8)).jump_imm(Cond::Ne, R1, 0, "allow");
                }
                // The context and a zero register added.
                "context plus a zero register" => {
                    a.op(mov(R1, R6)).op(mov_imm(R2, 0)).op(alu(Alu::Add, R1, R2)).op(load(DW, R1, R1, 24)).jump_imm(Cond::Ne, R1, 0, "allow");
                }
                "a zero register plus the context" => {
                    a.op(mov_imm(R1, 0)).op(alu(Alu::Add, R1, R6)).op(load(DW, R1, R1, 24)).jump_imm(Cond::Ne, R1, 0, "allow");
                }
                "thirty-two bit test" => {
                    a.op(jne32());
                }
                // The test is reached by a jump of 32 bits alone.
                "behind a thirty-two bit jump" => {
                    a.op(load(DW, R3, R6, 0)).op(Insn { code: 0xa6, dst: 3, src: 0, off: 3, imm: 5 }).op(mov_imm(R0, -1)).op(mov_imm(R0, -2)).op(exit()).jump_imm(Cond::Ne, R1, 0, "allow");
                }
                // The leaving is reached by another path as well.
                "to leave early" => {
                    a.jump_imm(Cond::Eq, R1, 0, "allow").op(load(DW, R2, R6, 0)).jump_imm(Cond::Gt, R2, 3, "allow");
                }
                "a kernel function's result" => {
                    a.op(kcall(1005)).jump_imm(Cond::Ne, R0, 0, "allow");
                }
                "a map's value" => {
                    a.op(call(1)).jump_imm(Cond::Ne, R0, 0, "allow");
                }
                "masked" => {
                    a.op(alu_imm(Alu::And, R1, 4)).jump_imm(Cond::Ne, R1, 0, "allow");
                }
                "a narrow load" => {
                    a.op(load(W, R1, R6, 24)).jump_imm(Cond::Ne, R1, 0, "allow");
                }
                "overwritten" => {
                    a.op(mov_imm(R1, 1)).jump_imm(Cond::Ne, R1, 0, "allow");
                }
                // The result of an exchange is what was there, not the pointer R0 held.
                "after an atomic exchange" => {
                    a.op(call(TASK)).op(cmpxchg(R10, -8, R2)).jump_imm(Cond::Ne, R0, 0, "allow");
                }
                // Not a test against zero: a register that is not zero.
                "against a register that is one" => {
                    a.op(mov_imm(R2, 1)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "against a register made one" => {
                    a.op(mov_imm(R2, 1)).op(alu_imm(Alu::Sub, R2, 0)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "against a register that was zero and is not" => {
                    a.op(mov_imm(R2, 0)).op(alu_imm(Alu::Add, R2, 1)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "against a wide load that is not zero" => {
                    a.ops(&wide(R2, 1 << 32, 0)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "against a remainder that is not zero" => {
                    a.op(mov_imm(R2, 7)).op(alu_imm(Alu::Mod, R2, 4)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "against a quotient that is not zero" => {
                    a.op(mov_imm(R2, 9)).op(alu_imm(Alu::Div, R2, 2)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "against a swapped number that is not zero" => {
                    a.op(mov_imm(R2, 1)).op(Insn { code: 0xdc, dst: 2, src: 0, off: 0, imm: 16 }).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "against a shifted number that is not zero" => {
                    a.op(mov_imm(R2, -8)).op(Insn { code: 0xc7, dst: 2, src: 0, off: 0, imm: 3 }).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                // A signed division is not followed: this one is not zero, as an unsigned one would say.
                "against a signed division that is not zero" => {
                    a.op(mov_imm(R2, 5)).op(mov_imm(R3, -2)).op(Insn { code: 0x3f, dst: 2, src: 3, off: 1, imm: 0 }).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                // Half words of zero on one path only.
                "zero half words on one path only" => {
                    a.op(load(DW, R3, R6, 0)).jump_imm(Cond::Gt, R3, 7, "none").op(store_imm(W, R10, -16, 0)).op(store_imm(W, R10, -12, 0)).goto("meet").label("none").op(store_imm(W, R10, -16, 1)).label("meet");
                    a.op(load(DW, R2, R10, -16)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                // Half of a word of zero is not a word of zero.
                "zero in one half word only" => {
                    a.op(store_imm(W, R10, -16, 0)).op(load(DW, R2, R10, -16)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "zero in one half word and a number in the other" => {
                    a.op(store_imm(W, R10, -16, 0)).op(store_imm(W, R10, -12, 5)).op(load(DW, R2, R10, -16)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "a half word of zero written over" => {
                    a.op(store_imm(W, R10, -16, 0)).op(store_imm(W, R10, -12, 0)).op(store_imm(B, R10, -13, 5)).op(load(DW, R2, R10, -16)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "a half word of zero written over by a register" => {
                    a.op(store_imm(W, R10, -16, 0)).op(store_imm(W, R10, -12, 0)).op(store(W, R10, -12, R6)).op(load(DW, R2, R10, -16)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                // The word is no longer the pointer.
                "a stack word half overwritten" => {
                    a.op(store(DW, R10, -8, R1)).op(store_imm(W, R10, -4, 5)).op(load(DW, R2, R10, -8)).jump_imm(Cond::Ne, R2, 0, "allow");
                }
                "a stack word of another place" => {
                    a.op(store(DW, R10, -8, R1)).op(load(DW, R2, R10, -16)).jump_imm(Cond::Ne, R2, 0, "allow");
                }
                "a store through a pointer that is not the frame" => {
                    a.op(store(DW, R6, -8, R1)).op(load(DW, R2, R10, -8)).jump_imm(Cond::Ne, R2, 0, "allow");
                }
                "the frame pointer moved to another word" => {
                    a.op(mov(R3, R10)).op(alu_imm(Alu::Add, R3, -8)).op(store(DW, R3, -8, R1)).op(load(DW, R2, R10, -8)).jump_imm(Cond::Ne, R2, 0, "allow");
                }
                // A helper fills its first argument's words, and no other.
                "against a zero word a helper fills" | "against a zero word beside one a helper fills" => {
                    let size = if shape == "against a zero word a helper fills" { 16 } else { 8 };
                    a.op(store(DW, R10, -32, R1)).op(store_imm(DW, R10, -16, 0)).op(mov(R1, R10)).op(alu_imm(Alu::Add, R1, -24)).op(mov_imm(R2, size)).op(load(DW, R3, R6, 0)).op(call(113));
                    a.op(load(DW, R1, R10, -32)).op(load(DW, R2, R10, -16)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                "a zero register overwritten" => {
                    a.op(mov_imm(R2, 0)).op(load(DW, R2, R6, 0)).jump_reg(Cond::Ne, R1, R2, "allow");
                }
                other => panic!("no shape {other}"),
            }
        }
        a.op(mov_imm(R0, -1)).op(mov_imm(R0, -2)).op(exit()).label("allow").op(mov_imm(R0, 0)).op(exit());
        a.assemble().expect("assembled")
    }

    /// The walk finds each way found to write the gate, and the stack,
    /// current-task and walked-field shapes the verifier decides as well; and
    /// passes a test to leave early, a number, a result that may be NULL, a
    /// register written since, and a register that is not zero.
    #[test]
    fn the_walk_for_a_null_test_the_verifier_decides_finds_each_shape() {
        let found = [
            "context load",
            "jeq to the judge",
            "spilled and filled",
            "added zero",
            "against a zero register",
            "walked from it",
            "the current task",
            "context spilled and filled",
            "zero from a wide load",
            "zero from one minus one",
            "zero from an and",
            "zero from an and of what is not known",
            "zero from a thirty-two bit move",
            "zero from a stack word stored as zero",
            "zero from a narrow read of a zero word",
            "spilled through a copy of the frame pointer",
            "spilled through a moved copy of the frame pointer",
            "context plus a zero register",
            "a zero register plus the context",
            "thirty-two bit test",
            "behind a thirty-two bit jump",
            "zero from a negation",
            "an adjacent word written",
            "zero by an arithmetic shift",
            "zero by a division",
            "zero by a remainder",
            "zero by a byte swap",
            "zero from two half words",
            "zero from two half words, the higher first",
            "zero from two half words of a zero register",
            "zero from a half word read of two",
            "spilled through a frame pointer made by adding R10 to a number",
            "zero by a move of 32 bits that cuts a number",
            "zero from a swapped number less one",
            "zero from a swapped number less one, in 64 bits",
            "against a zero word beside one a helper fills",
        ];
        for shape in found {
            let (tests, removing, together) = removing(&gate(shape));
            assert!(tests == 1 && removing.len() == 1 && removing[0].1 >= 2 && together >= 2, "{shape}: {tests} tests, {removing:?}, {together}");
        }
        let passed = [
            "to leave early",
            "a kernel function's result",
            "a map's value",
            "masked",
            "a narrow load",
            "overwritten",
            "against a register that is one",
            "against a register made one",
            "against a register that was zero and is not",
            "against a wide load that is not zero",
            "a stack word half overwritten",
            "a stack word of another place",
            "a store through a pointer that is not the frame",
            "the frame pointer moved to another word",
            "a zero register overwritten",
            "after an atomic exchange",
            "against a remainder that is not zero",
            "against a quotient that is not zero",
            "against a swapped number that is not zero",
            "against a shifted number that is not zero",
            "zero in one half word only",
            "zero in one half word and a number in the other",
            "a half word of zero written over",
            "a half word of zero written over by a register",
            "against a signed division that is not zero",
            "zero half words on one path only",
            "against a zero word a helper fills",
        ];
        for shape in passed {
            let (tests, removing, together) = removing(&gate(shape));
            assert_eq!((removing, together), (Vec::new(), 0), "{shape}");
            assert_eq!(tests, usize::from(shape == "to leave early"), "{shape}: a test to leave early is one, the others are none");
        }
        // The stack word is forgotten when written over with a number, and the
        // pointer when a call returns.
        let mut a = Asm::new();
        a.op(mov(R6, R1)).op(load(DW, R1, R6, 24)).op(store(DW, R10, -8, R1)).op(store_imm(DW, R10, -8, 0)).op(load(DW, R2, R10, -8)).jump_imm(Cond::Ne, R2, 0, "allow");
        a.op(mov_imm(R0, -1)).op(exit()).label("allow").op(mov_imm(R0, 0)).op(exit());
        assert_eq!(null_tests(&a.assemble().expect("assembled"), TASK).len(), 0, "a stack word written over");
        let mut a = Asm::new();
        a.op(mov(R6, R1)).op(load(DW, R1, R6, 24)).op(call(5)).jump_imm(Cond::Ne, R1, 0, "allow");
        a.op(mov_imm(R0, -1)).op(exit()).label("allow").op(mov_imm(R0, 0)).op(exit());
        assert_eq!(null_tests(&a.assemble().expect("assembled"), TASK).len(), 0, "after a call");
        // Two paths meet where one made the register a pointer: it may be one.
        let mut a = Asm::new();
        a.op(mov(R6, R1)).op(load(DW, R2, R6, 0)).jump_imm(Cond::Gt, R2, 7, "number").op(load(DW, R1, R6, 24)).goto("meet").label("number").op(mov_imm(R1, 1)).label("meet");
        a.jump_imm(Cond::Ne, R1, 0, "allow").op(mov_imm(R0, -1)).op(mov_imm(R0, -2)).op(exit()).label("allow").op(mov_imm(R0, 0)).op(exit());
        assert_eq!(null_tests(&a.assemble().expect("assembled"), TASK).len(), 1, "a pointer on one path");
        // Two paths meet where one made the register not zero: it is not known to be.
        let mut a = Asm::new();
        a.op(mov(R6, R1)).op(load(DW, R1, R6, 24)).op(load(DW, R3, R6, 0)).op(mov_imm(R2, 0)).jump_imm(Cond::Gt, R3, 7, "other").goto("meet").label("other").op(mov_imm(R2, 1)).label("meet");
        a.jump_reg(Cond::Ne, R1, R2, "allow").op(mov_imm(R0, -1)).op(exit()).label("allow").op(mov_imm(R0, 0)).op(exit());
        assert_eq!(null_tests(&a.assemble().expect("assembled"), TASK).len(), 0, "a register that is zero on one path");
        // And the other way about, so that neither path met first is the one kept.
        let mut a = Asm::new();
        a.op(mov(R6, R1)).op(load(DW, R1, R6, 24)).op(load(DW, R3, R6, 0)).op(mov_imm(R2, 1)).jump_imm(Cond::Gt, R3, 7, "other").goto("meet").label("other").op(mov_imm(R2, 0)).label("meet");
        a.jump_reg(Cond::Ne, R1, R2, "allow").op(mov_imm(R0, -1)).op(exit()).label("allow").op(mov_imm(R0, 0)).op(exit());
        assert_eq!(null_tests(&a.assemble().expect("assembled"), TASK).len(), 0, "a register that is zero on the other path");
    }

    /// Which way a decided test goes: `jne` against a pointer always jumps, and
    /// `jeq` never does, in either width.
    #[test]
    fn a_test_of_a_pointer_for_not_null_always_jumps_and_for_null_never_does() {
        assert_eq!(null_tests(&gate("context load"), TASK), vec![(2, true)]);
        assert_eq!(null_tests(&gate("jeq to the judge"), TASK), vec![(2, false)]);
        assert_eq!(null_tests(&gate("thirty-two bit test"), TASK), vec![(2, true)]);
        let mut code = gate("thirty-two bit test");
        code[2].code = 0x16;
        assert_eq!(null_tests(&code, TASK), vec![(2, false)], "a thirty-two bit jeq");
    }

    /// A jump to nowhere is a no-op and only that.
    #[test]
    fn a_jump_to_nowhere_is_a_nop() {
        let ja = |off| Insn { code: 0x05, dst: 0, src: 0, off, imm: 0 };
        assert_eq!(nops(&[ja(0), ja(0), ja(3), mov_imm(R0, 0), exit()]), 2);
        assert_eq!(nops(&gate("context load")), 0);
    }

    /// A walk that takes more steps than it is allowed gives up and takes every
    /// test of a register against zero as one the verifier decides, which can
    /// only widen what the guard allows for.
    #[test]
    fn a_walk_that_takes_too_many_steps_counts_every_test_against_zero() {
        let code = gate("masked");
        assert_eq!(null_tests(&code, TASK).len(), 0, "the walk finishes and finds none");
        assert_eq!(null_tests_within(&code, TASK, 1), vec![(3, true)], "given up: the test is counted");
        let code = gate("against a register that is one");
        assert_eq!(null_tests_within(&code, TASK, 1), vec![(3, true)], "given up: a test of two registers is counted");
        let mut other = gate("context load");
        other[2].imm = 5;
        assert_eq!(null_tests_within(&other, TASK, 1), Vec::new(), "given up: a test against a number that is not zero is not");
    }

    /// The walk of each loaded program, in both forms, ends well within its
    /// allowance: no more than a quarter of the steps for each instruction that
    /// it is given.
    #[test]
    fn the_walk_of_every_program_ends_well_within_its_allowance() {
        let (mut k, f) = (crate::outside::progs::tests::kernel(), crate::outside::progs::tests::fds());
        let task = k.helper.get_current_task_btf;
        let mut most = 0.0f64;
        for spec in crate::outside::load::every_program() {
            for lsm in [true, false] {
                k.lsm_form = lsm;
                let code = crate::outside::progs::build(spec.prog, &k, &f).expect("assembled");
                let (done, steps) = flows(&code, task, STEPS_PER_INSN * code.len());
                assert!(done.is_some(), "{}: the walk was given up", spec.name);
                most = most.max(steps as f64 / code.len() as f64);
            }
        }
        assert!(most * 4.0 <= STEPS_PER_INSN as f64, "{most} steps for an instruction, of the {STEPS_PER_INSN} allowed");
    }

    /// A byte swap and a truncation make of a number what a little-endian
    /// machine makes of it, and of no other width nothing.
    #[test]
    fn a_number_is_swapped_or_cut_as_a_little_endian_machine_does() {
        assert_eq!(convert(0x0102, 16, true), Some(0x0201));
        assert_eq!(convert(0x0001_0203, 16, true), Some(0x0302), "of the low half word");
        assert_eq!(convert(0x0102_0304, 32, true), Some(0x0403_0201));
        assert_eq!(convert(1, 64, true), Some(1 << 56));
        assert_eq!(convert(0x1_0000_0001, 32, false), Some(1), "cut, not swapped");
        assert_eq!(convert(0x1_0001, 16, false), Some(1));
        assert_eq!(convert(-1, 64, false), Some(-1));
        assert_eq!(convert(-1, 32, true), Some(0xffff_ffff));
        assert_eq!(convert(5, 8, true), None);
        assert_eq!(convert(5, 0, false), None);
    }

    /// What is known of a number is what the arithmetic makes of it, in 64 bits
    /// or 32, and nothing where it is not.
    #[test]
    fn a_known_number_is_folded_through_arithmetic_in_either_width() {
        assert_eq!(fold(0x00, 1, -1, true), Some(0));
        assert_eq!(fold(0x10, 1, 1, true), Some(0));
        assert_eq!(fold(0x20, 3, 5, true), Some(15));
        assert_eq!(fold(0x40, 1, 2, true), Some(3));
        assert_eq!(fold(0x50, 7, 0, true), Some(0));
        assert_eq!(fold(0xa0, 5, 5, true), Some(0));
        assert_eq!(fold(0x60, 1, 4, true), Some(16));
        assert_eq!(fold(0x70, 16, 4, true), Some(1));
        assert_eq!(fold(0x00, -1, 1, false), Some(0), "thirty-two bits wrap");
        assert_eq!(fold(0x60, 1, 32, false), Some(1), "a thirty-two bit shift is by the count modulo 32");
        assert_eq!(fold(0x60, 1, 40, true), Some(1 << 40), "a shift in 64 bits past 32");
        assert_eq!(fold(0x70, 1 << 40, 40, true), Some(1));
        assert_eq!(fold(0x70, -1, 63, true), Some(1), "a right shift fills with zeros");
        assert_eq!(fold(0xc0, -8, 1, true), Some(-4), "an arithmetic shift keeps the sign");
        assert_eq!(fold(0xc0, -8, 1, false), Some(4_294_967_292), "in 32 bits, as a 32-bit number");
        assert_eq!(fold(0xc0, 8, 65, true), Some(4), "by the count modulo 64");
        assert_eq!(fold(0xc0, 5, 3, true), Some(0));
        assert_eq!(fold(0x30, 7, 2, true), Some(3), "a division is unsigned");
        assert_eq!(fold(0x30, 3, 7, true), Some(0));
        assert_eq!(fold(0x30, -1, 2, true), Some(i64::MAX), "of the 64 bits as they are");
        assert_eq!(fold(0x30, (1 << 32) + 6, 3, false), Some(2), "in 32 bits, of the low half");
        assert_eq!(fold(0x90, 7, 4, true), Some(3));
        assert_eq!(fold(0x90, 7, 7, true), Some(0));
        assert_eq!(fold(0x90, (1 << 32) + 7, 4, false), Some(3), "in 32 bits, of the low half");
        for (op, wide) in [(0x30, true), (0x90, true), (0x30, false), (0x90, false)] {
            assert_eq!(fold(op, 4, 0, wide), None, "{op:#x}: by zero is not followed");
        }
        assert_eq!(fold(0x30, 4, 1 << 32, false), None, "by a number whose low half is zero, in 32 bits");
        assert_eq!(fold(0xb0, 4, 2, true), None);
    }
}
