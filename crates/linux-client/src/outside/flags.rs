//! How each open is made, told by a program of Guard's where the kernel opens
//! the file. fanotify does not say it, and the opener's own system call can
//! be read only while its thread sleeps (`opener.rs`): each answer the daemon
//! writes wakes every thread that waits for one, so among many of them, or
//! beside busy programs, a thread may never be found asleep.
//!
//! The program runs at `security_file_open`, which the kernel calls for every
//! open but one with `O_PATH`, on the thread that makes it, before it sends
//! the permission event (`security_file_open` itself in Linux 6.8,
//! `do_dentry_open` after it in 7.0). It leaves the file's flags in a slot
//! chosen by the thread's number, with that number, the time and the inode's
//! number. The event names the thread, which makes no other open until it is
//! answered, so what it left last is of this open: provided the program ran
//! for it. A tracing program's run can be skipped, which the kernel counts, so
//! nothing left before the count last rose is believed ([`Whole`]).
//!
//! It refuses nothing, tells nobody, and asks of nobody whether it is in a
//! session. Where its word is not to be had, the opener's call is read as it
//! was before. Its map and its link are held by the daemon alone and end with
//! it: nothing is pinned.

use super::asm::{Alu, Asm, Cond, DW, Insn, R0, R1, R2, R6, R7, R8, R9, R10, W, alu, alu_imm, call, exit, load, map, mov, mov_imm, store};
use super::btf::Btf;

/// The slots, a power of two. Two threads whose numbers differ by a multiple
/// of it share one, and the later takes it: the other's open is then read as
/// it was before the program, so a session that seeks this out wins nothing.
pub const SLOTS: u32 = 1 << 16;

/// A slot: one word that holds the thread, the flags and the time, written at
/// one stroke, and the inode's number.
pub const VALUE: u32 = 16;

/// A thread's number takes this many bits: `PID_MAX_LIMIT` in
/// `include/linux/threads.h` is 1 << 22.
const TID_BITS: u32 = 22;
/// The flags kept: every one a rule asks of, the access mode's two bits,
/// `O_TRUNC`, `O_APPEND` and `O_CREAT`, which the kernel takes off the file
/// only once it is open.
const FLAG_BITS: u32 = 5;
const O_ACCMODE: u64 = 0o3;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_APPEND: u64 = 0o2000;
/// `O_TRUNC` and `O_APPEND` are bits 9 and 10 of a file's flags, on arm64 and
/// x86-64, and bits 2 and 3 here; `O_CREAT` is bit 6, and bit 4 here.
const HIGH_DOWN: u32 = 7;
const CREAT_DOWN: u32 = 2;
/// The time is the monotonic clock's in units of 2^21 ns, about two
/// milliseconds, which fills the word's other 37 bits after nine years.
const TICK: u32 = 21;

/// What the log says at the start, with how it runs or why it does not after.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const RUNS: &str = "how each open is made is told by Guard's own program where the kernel opens the file";
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const RUNS_NOT: &str = "Guard's program that tells how each open is made does not run, so that is read from the opener's own call, and an opener that is not seen waiting is taken strictly";

/// What the program needs of the running kernel.
#[derive(Clone, Copy, Debug, Default)]
pub struct Nums {
    /// `security_file_open`'s argument, and `file.f_flags`, `file.f_inode`
    /// and `inode.i_ino`.
    pub open_file: i16,
    pub file_flags: i16,
    pub file_inode: i16,
    pub inode_ino: i16,
    pub get_current_pid_tgid: i32,
    pub ktime_get_ns: i32,
    pub map_lookup_elem: i32,
}

impl Nums {
    /// Each by name from `btf`, or the names it lacks.
    pub fn from_btf(btf: &Btf) -> Result<Nums, String> {
        let mut missing: Vec<String> = Vec::new();
        let mut need = |found: Option<u32>, what: &str| {
            found.unwrap_or_else(|| {
                missing.push(what.to_owned());
                0
            })
        };
        let arg = btf.params(FUNCTION).and_then(|ps| ps.iter().position(|p| p == "file")).and_then(|i| u32::try_from(8 * i).ok());
        let offs = [
            need(arg, "the parameter file of security_file_open"),
            need(btf.offset("file", "f_flags"), "file.f_flags"),
            need(btf.offset("file", "f_inode"), "file.f_inode"),
            need(btf.offset("inode", "i_ino"), "inode.i_ino"),
        ];
        let mut helper = |name: &str| need(btf.enum_value(&format!("BPF_FUNC_{name}")).and_then(|v| u32::try_from(v).ok()), name);
        let helpers = [helper("get_current_pid_tgid"), helper("ktime_get_ns"), helper("map_lookup_elem")];
        if !missing.is_empty() {
            return Err(format!("this kernel's BTF lacks {}", missing.join(", ")));
        }
        let off = |n: usize| i16::try_from(offs[n]).map_err(|_| "an offset in struct file or struct inode is not within 16 bits".to_owned());
        let id = |n: usize| i32::try_from(helpers[n]).map_err(|_| "a helper's number is not within 31 bits".to_owned());
        Ok(Nums {
            open_file: off(0)?,
            file_flags: off(1)?,
            file_inode: off(2)?,
            inode_ino: off(3)?,
            get_current_pid_tgid: id(0)?,
            ktime_get_ns: id(1)?,
            map_lookup_elem: id(2)?,
        })
    }
}

/// The function the program is on, and the BPF LSM's hook where that runs.
const FUNCTION: &str = "security_file_open";
#[cfg(target_os = "linux")]
const HOOK: &str = "bpf_lsm_file_open";

/// The program, `slots` its map's descriptor. The word is stored after the
/// inode's number, and in place, which cannot fail for want of room: a slot
/// is always there.
pub fn program(n: &Nums, slots: i32) -> Result<Vec<Insn>, String> {
    let mut a = Asm::new();
    a.op(load(DW, R6, R1, n.open_file))
        .op(load(W, R7, R6, n.file_flags))
        .op(load(DW, R8, R6, n.file_inode))
        .op(load(DW, R8, R8, n.inode_ino)) // R8 = the inode's number
        // R7 = the flags kept.
        .op(mov(R1, R7))
        .op(mov(R2, R7))
        .op(alu_imm(Alu::And, R1, O_ACCMODE as i32))
        .op(alu_imm(Alu::And, R2, O_CREAT as i32))
        .op(alu_imm(Alu::Rsh, R2, CREAT_DOWN as i32))
        .op(alu_imm(Alu::And, R7, (O_TRUNC | O_APPEND) as i32))
        .op(alu_imm(Alu::Rsh, R7, HIGH_DOWN as i32))
        .op(alu(Alu::Or, R7, R1))
        .op(alu(Alu::Or, R7, R2))
        .op(alu_imm(Alu::Lsh, R7, TID_BITS as i32))
        // R9 = the thread's number, the low half of what this gives.
        .op(call(n.get_current_pid_tgid))
        .op(mov(R9, R0))
        .op(alu_imm(Alu::And, R9, (1 << TID_BITS) - 1))
        .op(alu(Alu::Or, R7, R9))
        .op(call(n.ktime_get_ns))
        .op(alu_imm(Alu::Rsh, R0, TICK as i32))
        .op(alu_imm(Alu::Lsh, R0, (TID_BITS + FLAG_BITS) as i32))
        .op(alu(Alu::Or, R7, R0))
        .op(alu_imm(Alu::And, R9, SLOTS as i32 - 1))
        .op(store(W, R10, -4, R9))
        .ops(&map(R1, slots))
        .op(mov(R2, R10))
        .op(alu_imm(Alu::Add, R2, -4))
        .op(call(n.map_lookup_elem))
        .jump_imm(Cond::Eq, R0, 0, "out")
        .op(store(DW, R0, 8, R8))
        .op(store(DW, R0, 0, R7))
        .label("out")
        .op(mov_imm(R0, 0))
        .op(exit());
    a.assemble()
}

/// The slot of the thread `tid`.
pub fn slot(tid: u32) -> u32 {
    tid & (SLOTS - 1)
}

/// Why the program's word on an open was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Untold {
    /// The slot, the count of runs skipped or the file's number not read, or
    /// the slot written meanwhile.
    Unread,
    /// Another thread has the slot.
    Thread,
    /// It is of another file.
    File,
    /// It was left before the program last missed a run.
    Before,
}

const UNTOLD: [&str; 4] = ["not read", "another thread's", "another file's", "before a run skipped"];

/// The flags the thread `tid` opened the inode `ino` with, as `open(2)` has
/// them, from its slot's `value`, and when, on the monotonic clock in
/// nanoseconds; or why not, as for one left at or before `since`.
pub fn told(value: &[u8], tid: u32, ino: u64, since: u64) -> Result<(u64, u64), Untold> {
    let (word, of) = super::sys::u64_at(value, 0).zip(super::sys::u64_at(value, 8)).ok_or(Untold::Unread)?;
    let low = |bits: u32| (1u64 << bits) - 1;
    let at = word >> (TID_BITS + FLAG_BITS);
    let kept = word >> TID_BITS & low(FLAG_BITS);
    if word & low(TID_BITS) != u64::from(tid) {
        Err(Untold::Thread)
    } else if of != ino {
        Err(Untold::File)
    } else if at <= since >> TICK {
        Err(Untold::Before)
    } else {
        Ok((kept & O_ACCMODE | (kept << HIGH_DOWN & (O_TRUNC | O_APPEND)) | (kept << CREAT_DOWN & O_CREAT), at << TICK))
    }
}

/// [`told`] of the open that `tid` waits in, by reads of the kernel: `slot`
/// gives a slot by its key, read twice, since another thread of the slot may
/// write as it is copied; then, and only then, `skipped` the count of runs
/// skipped, so that one skipped for this very open is in it.
pub fn ask(
    tid: u32,
    ino: u64,
    mut slot_at: impl FnMut(&[u8; 4]) -> Option<Vec<u8>>,
    skipped: impl FnOnce() -> Option<u64>,
    whole: &std::sync::Mutex<Whole>,
    now: impl FnOnce() -> u64,
) -> Result<(u64, u64), Untold> {
    let key = slot(tid).to_le_bytes();
    let value = slot_at(&key).filter(|v| slot_at(&key).as_ref() == Some(v)).ok_or(Untold::Unread)?;
    let since = {
        let mut whole = whole.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        whole.since(skipped().ok_or(Untold::Unread)?, now)
    };
    told(&value, tid, ino, since)
}

/// Since when the program has run at every open.
#[derive(Debug, Default)]
pub struct Whole {
    skipped: u64,
    since: u64,
}

impl Whole {
    /// From `now` on, `skipped` runs having been skipped before.
    pub fn new(skipped: u64, now: u64) -> Whole {
        Whole { skipped, since: now }
    }

    /// The time after which no run was skipped, `skipped` being the kernel's
    /// count, read since the open asked of was made, and `now` a time after
    /// that. A run skipped for that open rose the count before its event was
    /// sent, so nothing its thread left before is then believed.
    pub fn since(&mut self, skipped: u64, now: impl FnOnce() -> u64) -> u64 {
        if skipped != self.skipped {
            *self = Whole::new(skipped, now());
        }
        self.since
    }
}

#[cfg(target_os = "linux")]
pub use linux::{look, start, untold, uses};

#[cfg(target_os = "linux")]
mod linux {
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};

    use super::{FUNCTION, HOOK, Nums, SLOTS, UNTOLD, Untold, VALUE, Whole};
    use crate::outside::btf::Btf;
    use crate::outside::load;
    use crate::outside::sys::Sys;

    struct Running {
        sys: Sys,
        slots: OwnedFd,
        prog: OwnedFd,
        _link: OwnedFd,
        whole: Mutex<Whole>,
    }

    static RUNNING: OnceLock<Running> = OnceLock::new();
    static USES: AtomicU64 = AtomicU64::new(0);
    static NOT: [AtomicU64; UNTOLD.len()] = [const { AtomicU64::new(0) }; UNTOLD.len()];
    /// The longest between an open and a look at it, in microseconds.
    static OLDEST: AtomicU64 = AtomicU64::new(0);

    /// The openers looked at whose open the program told.
    pub fn uses() -> u64 {
        USES.load(Ordering::Relaxed)
    }

    /// Why it did not tell others, and the longest from an open to its look.
    pub fn untold() -> String {
        let not: Vec<String> = NOT.iter().zip(UNTOLD).map(|(n, why)| format!("{} {why}", n.load(Ordering::Relaxed))).collect();
        format!("(not told: {}; the longest from an open to a look {}us)", not.join(", "), OLDEST.load(Ordering::Relaxed))
    }

    /// Load the program and attach it: as a BPF LSM program where the kernel
    /// runs that LSM, whose runs are never skipped, but with `tracing`, a
    /// check's; else as a tracing one. Gives which.
    pub fn start(tracing: bool) -> Result<&'static str, String> {
        let blob = std::fs::read("/sys/kernel/btf/vmlinux").map_err(|e| format!("this kernel gives no BTF at /sys/kernel/btf/vmlinux: {e}"))?;
        let btf = Btf::parse(&blob).map_err(|e| format!("this kernel's BTF cannot be read: {e}"))?;
        let sys = Sys::new(&btf).map_err(|m| format!("this kernel's BTF lacks {}", m.join(", ")))?;
        let nums = Nums::from_btf(&btf)?;
        let slots = sys.map_create("BPF_MAP_TYPE_ARRAY", 4, VALUE, SLOTS, 0, "guard_openflags").map_err(|e| format!("cannot make its map: {e}"))?;
        let code = super::program(&nums, slots.as_raw_fd())?;
        let attached = |kind: &str, attach: &str, target: &str| {
            let id = btf.func(target).ok_or_else(|| format!("no kernel function {target}"))?;
            let prog = sys.prog_load(kind, attach, &code, id, "guard_openflags").map_err(|e| format!("the kernel would not load it: {e}"))?;
            load::vet_loaded("openflags", &code, 0, sys.prog_len(prog.as_fd()).map_err(|e| e.to_string()))?;
            let link = sys.link(prog.as_fd(), None, attach).map_err(|e| format!("cannot attach it: {e}"))?;
            Ok::<_, String>((prog, link))
        };
        let lsm = !tracing
            && std::fs::read_to_string(load::LSM_LIST).is_ok_and(|t| load::bpf_lsm_active(&t))
            && btf.params(FUNCTION).zip(btf.params(HOOK)).is_some_and(|(f, h)| load::args_fit(FUNCTION, &f, &h));
        let as_lsm = if lsm { attached("BPF_PROG_TYPE_LSM", "BPF_LSM_MAC", HOOK).ok() } else { None };
        let (form, (prog, link)) = match as_lsm {
            Some(l) => ("a BPF LSM program", l),
            None => ("a tracing program", attached("BPF_PROG_TYPE_TRACING", "BPF_TRACE_FENTRY", FUNCTION)?),
        };
        // The count first, then the time.
        let skipped = sys.prog_misses(prog.as_fd()).map_err(|e| format!("the count of its runs skipped cannot be read: {e}"))?;
        let whole = Mutex::new(Whole::new(skipped, crate::daemon::monotonic_ns()));
        RUNNING.set(Running { sys, slots, prog, _link: link, whole }).map_err(|_| "it was started before".to_owned())?;
        Ok(form)
    }

    /// The opener `tid` of the file `fd` is open on, whose event waits, as the
    /// program left it.
    pub fn look(fd: i32, tid: u32) -> Option<crate::opener::Look> {
        let r = RUNNING.get()?;
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat fills the stat where it gives 0, and only then is it read.
        let ino = unsafe { (libc::fstat(fd, st.as_mut_ptr()) == 0).then(|| st.assume_init().st_ino) };
        let slot_at = |key: &[u8; 4]| r.sys.lookup(r.slots.as_fd(), key, VALUE as usize).ok().flatten();
        let skipped = || r.sys.prog_misses(r.prog.as_fd()).ok();
        let asked = ino.ok_or(Untold::Unread).and_then(|ino| super::ask(tid, ino, slot_at, skipped, &r.whole, crate::daemon::monotonic_ns));
        match asked {
            Ok((flags, at)) => {
                USES.fetch_add(1, Ordering::Relaxed);
                OLDEST.fetch_max(crate::daemon::monotonic_ns().saturating_sub(at) / 1000, Ordering::Relaxed);
                Some(crate::opener::Look::told(flags))
            }
            Err(why) => {
                NOT[why as usize].fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::super::vm::{self, Call, Machine};
    use super::*;

    const N: Nums = Nums { open_file: 0, file_flags: 40, file_inode: 32, inode_ino: 64, get_current_pid_tgid: 14, ktime_get_ns: 5, map_lookup_elem: 1 };
    const MAP: i32 = 7;
    const MS: u64 = 1 << TICK;

    struct World {
        m: Machine,
        now: u64,
    }

    impl World {
        fn new() -> World {
            let mut m = Machine::new();
            m.map(MAP, 4, VALUE as usize);
            World { m, now: 5 * MS }
        }

        /// The thread `tid` of the process 40 opens the inode `ino` with
        /// `flags`; what its slot then holds.
        fn open(&mut self, tid: u32, ino: u64, flags: u32) -> Vec<u8> {
            let key = slot(tid).to_le_bytes();
            if self.m.lookup(MAP, &key).is_none() {
                self.m.insert(MAP, &key, &[0; VALUE as usize]);
            }
            let (ctx, file, inode) = (self.m.alloc(16), self.m.alloc(64), self.m.alloc(128));
            self.m.put_u64(ctx, file);
            self.m.put_u32(file + 40, flags);
            // The field beside the flags is not theirs.
            self.m.put_u32(file + 44, u32::MAX);
            self.m.put_u64(file + 32, inode);
            self.m.put_u64(inode + 64, ino);
            let now = self.now;
            let mut helpers: HashMap<i32, Call> = HashMap::new();
            helpers.insert(14, Box::new(move |_, _| 40 << 32 | u64::from(tid)));
            helpers.insert(5, Box::new(move |_, _| now));
            helpers.insert(1, Box::new(|m, r| m.map_helper("lookup", r[0], r[1], 0)));
            let code = program(&N, MAP).expect("assembles");
            assert_eq!(vm::run(&code, &mut self.m, ctx, &mut helpers, &mut HashMap::new()).expect("runs").r0, 0, "it lets every open through");
            self.m.lookup(MAP, &key).unwrap()
        }
    }

    /// What a slot's `value` tells, its time left out.
    fn flags(value: &[u8], tid: u32, ino: u64, since: u64) -> Result<u64, Untold> {
        told(value, tid, ino, since).map(|(flags, _)| flags)
    }

    /// Whatever else an open's flags hold, its access, and whether it
    /// truncates, appends or may make the file, come back as `open(2)` was
    /// given them.
    #[test]
    fn an_opens_flags_come_back_as_they_were() {
        let mut w = World::new();
        let ino = 0xdead_beef_0042;
        for flags in 0..0o1_000_000u32 {
            // Each pair of bits is enough of the flags the program leaves out.
            if (flags & !0o3103).count_ones() > 2 {
                continue;
            }
            let v = w.open(4_194_303, ino, flags | 0o2_000_000);
            assert_eq!(told(&v, 4_194_303, ino, 0), Ok((u64::from(flags & 0o3103), 5 * MS)), "{flags:o}");
        }
    }

    /// Only what this thread left at an open of this file, and after the time
    /// asked, is believed.
    #[test]
    fn what_is_left_by_another_or_before_is_not_believed() {
        let mut w = World::new();
        assert_eq!(told(&[0; 16], 1, 0, 0), Err(Untold::Thread), "a slot never taken");
        let v = w.open(70_000, 9, 0);
        assert_eq!(flags(&v, 70_000, 9, 4 * MS), Ok(0));
        assert_eq!(flags(&v, 70_000, 9, 5 * MS - 1), Ok(0), "the tick before");
        for (tid, ino, since, why) in [(70_000 - SLOTS, 9, 0, Untold::Thread), (70_000 + SLOTS, 9, 0, Untold::Thread), (70_000, 8, 0, Untold::File), (70_000, 9, 5 * MS, Untold::Before), (70_000, 9, 6 * MS, Untold::Before)] {
            assert_eq!(told(&v, tid, ino, since), Err(why), "{tid} {ino} {since}");
        }
        assert_eq!(told(&v[..8], 70_000, 9, 0), Err(Untold::Unread), "cut short");
        // A thread of the same slot takes it.
        let taken = w.open(70_000 - SLOTS, 9, 1);
        assert_eq!((flags(&taken, 70_000, 9, 0), flags(&taken, 70_000 - SLOTS, 9, 0)), (Err(Untold::Thread), Ok(1)));
    }

    /// The time is kept whole for years, and a thread's next open replaces
    /// its last.
    #[test]
    fn the_last_open_stands() {
        let mut w = World::new();
        w.now = 9 * 365 * 24 * 3600 * 1_000_000_000;
        w.open(12, 9, 1);
        w.now += MS;
        let v = w.open(12, 9, 0);
        assert_eq!((flags(&v, 12, 9, w.now - MS), flags(&v, 12, 9, w.now)), (Ok(0), Err(Untold::Before)));
    }

    /// Once a run is skipped nothing left before it was found is believed: a
    /// thread that opens a file to read it and then, its run skipped, to write
    /// it, is not taken at its first.
    #[test]
    fn a_skipped_run_ends_belief_in_what_was_left_before() {
        let mut w = World::new();
        let mut whole = Whole::new(3, 2 * MS);
        let read = w.open(12, 9, 0);
        assert_eq!(flags(&read, 12, 9, whole.since(3, || unreachable!())), Ok(0));
        // Its open to write is skipped, so its slot stands as it was.
        assert_eq!(flags(&read, 12, 9, whole.since(4, || 8 * MS)), Err(Untold::Before));
        assert_eq!(flags(&read, 12, 9, whole.since(4, || unreachable!())), Err(Untold::Before), "nor later");
        w.now = 9 * MS;
        let next = w.open(12, 9, 1);
        assert_eq!(flags(&next, 12, 9, whole.since(4, || unreachable!())), Ok(1), "the next is");
    }

    /// The daemon reads the thread's own slot, twice, and then, not before,
    /// how many runs were skipped: a slot being written, one it cannot read
    /// and a count it cannot read are not believed, and neither is what was
    /// left before the program began.
    #[test]
    fn a_slot_is_read_twice_and_then_the_runs_skipped() {
        use std::cell::RefCell;
        use std::sync::Mutex;
        let mut w = World::new();
        let (read, write) = (w.open(70_000, 9, 0), w.open(70_000, 9, 1));
        let steps = RefCell::new(Vec::new());
        let asked = |tid: u32, ino: u64, slots: [Option<&Vec<u8>>; 2], skipped: Option<u64>, whole: Whole| {
            steps.borrow_mut().clear();
            let mut slots = slots.into_iter();
            let slot_at = |key: &[u8; 4]| {
                steps.borrow_mut().push(format!("slot {}", u32::from_le_bytes(*key)));
                slots.next().expect("no third read").cloned()
            };
            let count = || {
                steps.borrow_mut().push("skipped".to_owned());
                skipped
            };
            ask(tid, ino, slot_at, count, &Mutex::new(whole), || 8 * MS)
        };
        let started = || Whole::new(3, 2 * MS);
        assert_eq!(asked(70_000, 9, [Some(&read); 2], Some(3), started()), Ok((0, 5 * MS)));
        assert_eq!(*steps.borrow(), ["slot 4464", "slot 4464", "skipped"]);
        assert_eq!(asked(70_000, 9, [Some(&write); 2], Some(3), started()), Ok((1, 5 * MS)));
        assert_eq!(asked(4_464, 9, [Some(&read); 2], Some(3), started()), Err(Untold::Thread));
        assert_eq!(asked(70_000, 8, [Some(&read); 2], Some(3), started()), Err(Untold::File));
        for slots in [[Some(&read), Some(&write)], [Some(&read), None], [None, None]] {
            assert_eq!(asked(70_000, 9, slots, Some(3), started()), Err(Untold::Unread));
        }
        assert_eq!(asked(70_000, 9, [Some(&read); 2], None, started()), Err(Untold::Unread));
        assert_eq!(asked(70_000, 9, [Some(&read); 2], Some(4), started()), Err(Untold::Before), "skipped since");
        assert_eq!(asked(70_000, 9, [Some(&read); 2], Some(3), Whole::new(3, 5 * MS)), Err(Untold::Before), "left before it began");
    }

    /// The kernel's verifier refuses an instruction no path reaches.
    #[test]
    fn every_instruction_is_reached() {
        let code = program(&N, MAP).unwrap();
        assert!(vm::unreachable(&code).is_empty());
        assert!(code.len() < 48, "{}", code.len());
    }

    /// The kernel must have each name, and none is asked for silently.
    #[test]
    fn what_the_kernel_lacks_is_named() {
        let btf = Btf::parse(&crate::outside::btf::tests::sample()).unwrap();
        let e = Nums::from_btf(&btf).unwrap_err();
        for what in ["the parameter file of security_file_open", "file.f_flags", "file.f_inode", "inode.i_ino", "get_current_pid_tgid", "ktime_get_ns", "map_lookup_elem"] {
            assert!(e.contains(what), "{what}: {e}");
        }
    }

    /// It is asked at every place the daemon reads an opener's call, and it is
    /// loaded with nothing that refuses or that outlives the daemon.
    #[test]
    fn it_is_asked_first_and_refuses_nothing() {
        let me = include_str!("flags.rs").split("#[cfg(test)]\nmod tests {").next().unwrap();
        assert!(!me.contains("BPF_MODIFY_RETURN") && !me.contains(".pin("));
        assert_eq!(me.matches("BPF_TRACE_FENTRY").count(), 1);
        let opener = include_str!("../opener.rs").split("#[cfg(test)]\nmod tests {").next().unwrap();
        assert_eq!(opener.matches("crate::outside::flags::look(fd, tid)").count(), 2, "the worker's first look and the fail-closed path's");
        assert_eq!(include_str!("../selfprotect.rs").matches("crate::outside::flags::look(fd, tid)").count(), 1);
        let daemon = include_str!("../daemon.rs");
        assert_eq!(daemon.matches("|| opener::first(fd, pid, tid)").count(), 1);
        // Started where the setting says so, before the worker's first event,
        // and believed from the count and the time it began with; each look by
        // the thread and the file asked of, with the running program's own.
        let squeeze = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
        let (me, daemon) = (squeeze(me), squeeze(daemon));
        let start = "if config.open_flags { match crate::watchdog::contained(|| crate::outside::flags::start(config.test_tracing))";
        assert_eq!(daemon.matches(start).count(), 1);
        assert!(daemon.find(start) < daemon.find("// The worker. let mut seq"));
        for held in [
            "let whole = Mutex::new(Whole::new(skipped, crate::daemon::monotonic_ns())); RUNNING.set(Running { sys, slots, prog, _link: link, whole })",
            "libc::fstat(fd, st.as_mut_ptr()) == 0",
            "super::ask(tid, ino, slot_at, skipped, &r.whole, crate::daemon::monotonic_ns)",
            "let slot_at = |key: &[u8; 4]| r.sys.lookup(r.slots.as_fd(), key, VALUE as usize).ok().flatten(); let skipped = || r.sys.prog_misses(r.prog.as_fd()).ok();",
            "Ok((flags, at)) => {",
            "Some(crate::opener::Look::told(flags))",
        ] {
            assert_eq!(me.matches(held).count(), 1, "{held}");
        }
    }
}
