//! Reading the programs' ring buffer, as `kernel/bpf/ringbuf.c` lays it
//! out for a reader in user space: a page holding the consumer's position,
//! which the reader writes; a page holding the producer's, which only the
//! kernel writes; then the data, mapped twice in a row so that a record
//! that wraps past the end reads as one. Each record is an eight-byte header,
//! its length with a busy and a discard bit (`BPF_RINGBUF_BUSY_BIT`,
//! `BPF_RINGBUF_DISCARD_BIT` in `include/uapi/linux/bpf.h`) and its page
//! offset, then its bytes, the whole rounded up to eight.

/// The header's two flags and its size.
pub const BUSY: u32 = 1 << 31;
pub const DISCARD: u32 = 1 << 30;
pub const HEADER: u64 = 8;

/// The records between `consumer` and `producer` in `data`, the data area
/// mapped twice, of `size` bytes once, a power of two; and the position to
/// give the kernel as read. A record still being written stops the walk
/// there; one discarded is passed over.
pub fn take(data: &[u8], size: u64, consumer: u64, producer: u64) -> (Vec<Vec<u8>>, u64) {
    let mut out = Vec::new();
    let mut pos = consumer;
    while pos < producer {
        let at = (pos & (size - 1)) as usize;
        let Some(h) = data.get(at..at + 4) else { break };
        let word = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        if word & BUSY != 0 {
            break;
        }
        let len = u64::from(word & !(BUSY | DISCARD));
        let total = (HEADER + len).div_ceil(8) * 8;
        // A record can never be longer than the ring, nor end past what
        // was written.
        if total > size || pos + total > producer {
            break;
        }
        if word & DISCARD == 0 {
            let from = at + HEADER as usize;
            match data.get(from..from + len as usize) {
                Some(b) => out.push(b.to_vec()),
                None => break,
            }
        }
        pos += total;
    }
    (out, pos)
}

#[cfg(target_os = "linux")]
pub use mapped::Ring;

#[cfg(target_os = "linux")]
mod mapped {
    use std::io;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A ring buffer map, mapped for reading.
    pub struct Ring {
        fd: OwnedFd,
        consumer: *mut u8,
        producer: *mut u8,
        page: usize,
        size: usize,
    }

    // SAFETY: the mappings belong to this value alone, and are reached only
    // through `&mut self` or atomics.
    unsafe impl Send for Ring {}

    impl Ring {
        /// Map the ring buffer `fd`, of `size` bytes of data.
        pub fn new(fd: OwnedFd, size: usize) -> io::Result<Ring> {
            // SAFETY: asks for the page size.
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
            // SAFETY: maps the consumer's page, writable, as the kernel
            // allows at offset 0 alone (`ringbuf_map_mmap_user`).
            let consumer = unsafe { libc::mmap(std::ptr::null_mut(), page, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd.as_raw_fd(), 0) };
            if consumer == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: maps the producer's page and the data twice, read only.
            let producer = unsafe { libc::mmap(std::ptr::null_mut(), page + 2 * size, libc::PROT_READ, libc::MAP_SHARED, fd.as_raw_fd(), page as libc::off_t) };
            if producer == libc::MAP_FAILED {
                let e = io::Error::last_os_error();
                // SAFETY: the mapping just made.
                unsafe { libc::munmap(consumer, page) };
                return Err(e);
            }
            Ok(Ring { fd, consumer: consumer.cast(), producer: producer.cast(), page, size })
        }

        /// Wait up to `ms` for a record, of this ring's or of `other`'s.
        pub fn wait(&self, other: Option<&Ring>, ms: i32) {
            // A descriptor below 0 is passed over.
            let mut p = [self.fd.as_raw_fd(), other.map_or(-1, |o| o.fd.as_raw_fd())].map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
            // SAFETY: waits on the descriptors the two values own.
            unsafe { libc::poll(p.as_mut_ptr(), 2, ms) };
        }

        /// Every whole record written since the last call.
        pub fn drain(&mut self) -> Vec<Vec<u8>> {
            // SAFETY: both positions are eight-byte words at the start of
            // their pages, which the kernel writes and reads atomically.
            let cons = unsafe { &*(self.consumer as *const AtomicU64) };
            let prod = unsafe { &*(self.producer as *const AtomicU64) };
            let (c, p) = (cons.load(Ordering::Acquire), prod.load(Ordering::Acquire));
            // SAFETY: the data area, mapped twice after the producer's page.
            let data = unsafe { std::slice::from_raw_parts(self.producer.add(self.page), 2 * self.size) };
            let (records, done) = super::take(data, self.size as u64, c, p);
            cons.store(done, Ordering::Release);
            records
        }
    }

    impl Drop for Ring {
        fn drop(&mut self) {
            // SAFETY: the two mappings this value made.
            unsafe {
                libc::munmap(self.consumer.cast(), self.page);
                libc::munmap(self.producer.cast(), self.page + 2 * self.size);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ring of `size` bytes holding `records` from `start`, each with its
    /// header's flags, mapped twice as the kernel maps it.
    fn ring(size: u64, start: u64, records: &[(&[u8], u32)]) -> (Vec<u8>, u64) {
        let mut once = vec![0u8; size as usize];
        let mut pos = start;
        for (r, flags) in records {
            let hdr = (r.len() as u32) | flags;
            let mut put = |at: u64, b: u8| once[(at % size) as usize] = b;
            for (i, b) in hdr.to_le_bytes().iter().enumerate() {
                put(pos + i as u64, *b);
            }
            for (i, b) in r.iter().enumerate() {
                put(pos + HEADER + i as u64, *b);
            }
            pos += (HEADER + r.len() as u64).div_ceil(8) * 8;
        }
        let mut twice = once.clone();
        twice.extend_from_slice(&once);
        (twice, pos)
    }

    #[test]
    fn records_are_read_in_order_each_rounded_to_eight_bytes() {
        let (data, end) = ring(64, 0, &[(b"abc", 0), (b"0123456789", 0)]);
        let (got, done) = take(&data, 64, 0, end);
        assert_eq!(got, [b"abc".to_vec(), b"0123456789".to_vec()]);
        assert_eq!(done, 16 + 24);
    }

    /// A record that wraps past the end reads whole, through the second
    /// mapping; positions only grow, and are taken modulo the size.
    #[test]
    fn a_record_that_wraps_reads_whole() {
        let (data, end) = ring(64, 120, &[(b"0123456789abcdef", 0)]);
        let (got, done) = take(&data, 64, 120, end);
        assert_eq!(got, [b"0123456789abcdef".to_vec()]);
        assert_eq!(done, end);
    }

    #[test]
    fn a_busy_record_stops_the_walk_and_a_discarded_one_is_passed_over() {
        let (data, end) = ring(128, 0, &[(b"one", 0), (b"gone", DISCARD), (b"two", 0), (b"half", BUSY), (b"after", 0)]);
        let (got, done) = take(&data, 128, 0, end);
        assert_eq!(got, [b"one".to_vec(), b"two".to_vec()]);
        assert_eq!(done, 3 * 16, "stopped at the busy one, to be read again");
        let (nothing, same) = take(&data, 128, 48, 48);
        assert!(nothing.is_empty());
        assert_eq!(same, 48);
    }

    /// A header naming more than the ring holds is no record: the walk
    /// stops rather than read past the data.
    #[test]
    fn a_length_past_the_ring_stops_the_walk() {
        let mut data = vec![0u8; 128];
        data[..4].copy_from_slice(&1000u32.to_le_bytes());
        let (got, done) = take(&data, 64, 0, 64);
        assert!(got.is_empty());
        assert_eq!(done, 0);
    }
}
