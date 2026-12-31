//! The blocks `guardd` has made, kept on disk so they outlive it.
//!
//! Each block is one JSON line, written by a `dlog::Writer` after the reply.
//! The file rotates at [`MAX_BYTES`], keeping [`KEEP`] earlier file. At start
//! `guardd` reads it back ([`load`]) and numbers new blocks after the newest.
//! The file is read only if root alone can have written it, as the
//! configuration is. A line that does not read, such as one cut short by a
//! power cut, is skipped and counted: enforcement never depends on history.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use control::protocol::Block;
use control::trust;

/// The size at which the history file rotates: some thousands of blocks.
pub const MAX_BYTES: u64 = 2 * 1024 * 1024;
/// Earlier files kept.
pub const KEEP: usize = 1;
/// Blocks queued for the writer thread before one is dropped.
pub const QUEUE: usize = 4096;
/// A line longer than this is skipped unread. A block is a few kilobytes at
/// most.
pub const MAX_LINE: usize = 64 * 1024;
/// The most read from the end of one file: a file never holds more than
/// this unless something other than `guardd` wrote it.
pub const MAX_READ: u64 = MAX_BYTES + MAX_LINE as u64;

pub fn rotation() -> dlog::Rotation {
    dlog::Rotation {
        max_bytes: MAX_BYTES,
        keep: KEEP,
    }
}

/// The writer that keeps each block at `path`, root's alone, on a thread of
/// its own, and hands each to `tap` there as well, if given
/// (`crate::forward`).
pub fn writer(path: &Path, tap: Option<dlog::Tap<Block>>) -> io::Result<dlog::Writer<Block>> {
    dlog::Writer::spawn_tapped(path, QUEUE, Some(rotation()), 0o600, tap)
}

/// What [`load`] read back.
#[derive(Debug, Default)]
pub struct Loaded {
    /// The newest blocks, oldest first, each numbered above the one before.
    pub blocks: Vec<Block>,
    /// Lines that did not parse, or were numbered out of order.
    pub skipped: usize,
}

/// `PATH.KEEP` down to `PATH.1`, then `PATH`: oldest first.
fn files(path: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = (1..=KEEP)
        .rev()
        .map(|n| {
            let mut name = OsString::from(path.as_os_str());
            name.push(format!(".{n}"));
            PathBuf::from(name)
        })
        .collect();
    out.push(path.to_path_buf());
    out
}

/// Read the history at `path` and its earlier file, keeping the newest
/// `limit` blocks. Files not there yet are no history, not an error; a file
/// someone other than root could have written is an error
/// (`control::trust::open_trusted`).
pub fn load(path: &Path, limit: usize) -> io::Result<Loaded> {
    load_with(path, limit, |f| trust::open_trusted(f).map_err(|e| io::Error::other(format!("{}: {e}", f.display()))))
}

/// `load`, opening each file with `open`.
pub(crate) fn load_with(path: &Path, limit: usize, open: impl Fn(&Path) -> io::Result<File>) -> io::Result<Loaded> {
    let mut kept: VecDeque<Block> = VecDeque::new();
    let mut skipped = 0;
    let mut last = 0u64;
    for f in files(path) {
        match std::fs::symlink_metadata(&f) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        let mut file = open(&f)?;
        let len = file.metadata()?.len();
        // Only the newest part of an oversized file, from its first whole line.
        let mut torn = false;
        if len > MAX_READ {
            file.seek(SeekFrom::Start(len - MAX_READ))?;
            torn = true;
        }
        let mut reader = BufReader::new(file);
        loop {
            let mut line = Vec::new();
            let n = (&mut reader).take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line)?;
            if n == 0 {
                break;
            }
            if line.len() > MAX_LINE && line.last() != Some(&b'\n') {
                skip_line(&mut reader)?;
                skipped += 1;
                torn = false;
                continue;
            }
            if std::mem::take(&mut torn) || line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            match serde_json::from_slice::<Block>(&line) {
                Ok(b) if b.seq > last => {
                    last = b.seq;
                    if kept.len() == limit {
                        kept.pop_front();
                    }
                    if limit > 0 {
                        kept.push_back(b);
                    }
                }
                _ => skipped += 1,
            }
        }
    }
    Ok(Loaded {
        blocks: kept.into(),
        skipped,
    })
}

/// Read past the rest of a line without keeping it.
fn skip_line(reader: &mut impl BufRead) -> io::Result<()> {
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(());
        }
        match buf.iter().position(|&b| b == b'\n') {
            Some(i) => {
                reader.consume(i + 1);
                return Ok(());
            }
            None => {
                let n = buf.len();
                reader.consume(n);
            }
        }
    }
}

/// `load` without the ownership checks, for tests, whose files are never
/// root's.
#[cfg(test)]
pub(crate) fn load_any(path: &Path, limit: usize) -> io::Result<Loaded> {
    load_with(path, limit, |f| File::open(f))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::tests::block_numbered;
    use std::fs;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(name: &str) -> PathBuf {
        let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("guard-history-{name}-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir.join("blocks.jsonl")
    }

    fn line(seq: u64) -> String {
        let mut s = serde_json::to_string(&block_numbered(seq)).unwrap();
        s.push('\n');
        s
    }

    #[test]
    fn no_file_is_no_history() {
        let path = temp_path("none");
        let loaded = load(&path, 10).unwrap();
        assert!(loaded.blocks.is_empty());
        assert_eq!(loaded.skipped, 0);
    }

    #[test]
    fn a_history_the_developer_could_have_written_is_refused() {
        use std::os::unix::fs::MetadataExt;
        let path = temp_path("owner");
        fs::write(&path, line(1)).unwrap();
        // Written by this test, so never root's here.
        if fs::metadata(&path).unwrap().uid() != 0 {
            assert!(load(&path, 10).is_err());
        }
        let link = temp_path("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(load(&link, 10).is_err(), "a link is never followed");
    }

    #[test]
    fn reads_the_earlier_file_first_and_keeps_the_newest() {
        let path = temp_path("order");
        let mut one = String::new();
        for seq in 1..=4 {
            one.push_str(&line(seq));
        }
        fs::write(files(&path)[0].clone(), one).unwrap();
        fs::write(&path, format!("{}{}", line(5), line(6))).unwrap();
        let loaded = load_any(&path, 3).unwrap();
        let seqs: Vec<u64> = loaded.blocks.iter().map(|b| b.seq).collect();
        assert_eq!(seqs, vec![4, 5, 6]);
        assert_eq!(loaded.skipped, 0);
    }

    #[test]
    fn a_torn_or_out_of_order_line_is_skipped_and_counted() {
        let path = temp_path("torn");
        let torn = &line(9)[..40];
        let mut f = fs::File::create(&path).unwrap();
        write!(f, "{}{}\n{}{}{}", line(7), torn, line(8), line(3), line(10)).unwrap();
        let loaded = load_any(&path, 10).unwrap();
        let seqs: Vec<u64> = loaded.blocks.iter().map(|b| b.seq).collect();
        assert_eq!(seqs, vec![7, 8, 10]);
        assert_eq!(loaded.skipped, 2);
    }

    /// Reading is bounded: an over-long line is skipped unread, and of an
    /// oversized file only the newest part is read.
    #[test]
    fn a_long_line_is_skipped_and_an_oversized_file_is_read_from_its_end() {
        let path = temp_path("long");
        let long = format!("{}\n", "x".repeat(MAX_LINE * 3));
        fs::write(&path, format!("{}{long}{}", line(1), line(2))).unwrap();
        let loaded = load_any(&path, 10).unwrap();
        assert_eq!((loaded.blocks.iter().map(|b| b.seq).collect::<Vec<_>>(), loaded.skipped), (vec![1, 2], 1));

        let big = temp_path("big");
        let mut f = fs::File::create(&big).unwrap();
        let mut seq = 0;
        while f.metadata().unwrap().len() <= MAX_READ + 4096 {
            seq += 1;
            f.write_all(line(seq).as_bytes()).unwrap();
        }
        let loaded = load_any(&big, usize::MAX).unwrap();
        assert_eq!(loaded.blocks.last().map(|b| b.seq), Some(seq), "the newest are read");
        assert!(loaded.blocks.first().is_some_and(|b| b.seq > 1), "the oldest are not");
        assert_eq!(loaded.skipped, 0, "the cut line is not counted as a bad one");
    }

    /// What `writer` writes reads back, from a file only its owner may read.
    #[test]
    fn what_the_writer_writes_reads_back() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("round");
        let w = writer(&path, None).unwrap();
        for seq in 1..=3 {
            assert!(w.log(block_numbered(seq)));
        }
        w.finish().unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let loaded = load_any(&path, 10).unwrap();
        assert_eq!(loaded.blocks, vec![block_numbered(1), block_numbered(2), block_numbered(3)]);
    }
}
