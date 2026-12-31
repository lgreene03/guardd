//! The five messages two daemons say to each other, each one line of plain
//! text, and the reader that turns bytes into them. A line holds at most
//! [`MAX_LINE`] bytes, each a space or a printable ASCII character, and there
//! is one way to write each message, so that what is read is what was sent
//! and nothing else is taken for it.
//!
//! ```text
//! hello SLOT RUN VERSION         each side, once, as its first message
//! snapshot-ready WATERMARK       the active side: what it holds is offered
//! promote                        the shadow: it is ready and asks to take over
//! promoted                       the active side: it has stopped being primary
//! abort WHY                      either side: this handover is not going on
//! ```

use model::Slot;

/// The protocol's version. A `hello` of any other is refused.
pub const VERSION: u32 = 1;

/// The most one line may hold, its newline not counted.
pub const MAX_LINE: usize = 128;

/// The most a run's name may hold.
const MAX_RUN: usize = 64;

/// A daemon's run, as it names itself: one to 64 letters, digits and the
/// characters `.`, `_`, `:` and `-`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run(String);

impl Run {
    pub fn new(name: &str) -> Option<Run> {
        let fits = !name.is_empty() && name.len() <= MAX_RUN && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
        fits.then(|| Run(name.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a side ends a handover, in a word a log can hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// A wait ended with no word from the other side.
    Timeout,
    /// The other side said what the protocol does not allow.
    Protocol,
    /// The process at the other end is not the other slot's daemon.
    Peer,
    /// The operator ended it.
    Operator,
}

impl Why {
    const ALL: [Why; 4] = [Why::Timeout, Why::Protocol, Why::Peer, Why::Operator];

    pub fn word(self) -> &'static str {
        match self {
            Why::Timeout => "timeout",
            Why::Protocol => "protocol",
            Why::Peer => "peer",
            Why::Operator => "operator",
        }
    }

    fn parse(word: &str) -> Option<Why> {
        Why::ALL.into_iter().find(|w| w.word() == word)
    }
}

/// One message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Hello { slot: Slot, run: Run, version: u32 },
    SnapshotReady { watermark: u64 },
    Promote,
    Promoted,
    Abort(Why),
}

/// Why bytes are not a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// A line longer than [`MAX_LINE`], or bytes with no end of line past it.
    TooLong,
    /// A byte that is not a space or a printable ASCII character.
    Control,
    /// A line that names no message.
    Unknown,
    /// A message with the wrong number of fields, or a space where there is
    /// none to be.
    Fields,
    /// A slot that is not `a` or `b`.
    Slot,
    /// A run that is not [`Run::new`]'s.
    Run,
    /// A number that is not written as the one way, digits and no leading
    /// zero, or does not fit.
    Number,
    /// A reason that is not one of [`Why`]'s.
    Why,
}

impl Message {
    /// The message as one line, with its newline.
    pub fn line(&self) -> String {
        match self {
            Message::Hello { slot, run, version } => format!("hello {slot} {} {version}\n", run.as_str()),
            Message::SnapshotReady { watermark } => format!("snapshot-ready {watermark}\n"),
            Message::Promote => "promote\n".to_owned(),
            Message::Promoted => "promoted\n".to_owned(),
            Message::Abort(why) => format!("abort {}\n", why.word()),
        }
    }

    /// The message a line, without its newline, is.
    pub fn parse(line: &str) -> Result<Message, WireError> {
        if line.len() > MAX_LINE {
            return Err(WireError::TooLong);
        }
        if !line.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(WireError::Control);
        }
        let fields: Vec<&str> = line.split(' ').collect();
        let [verb, rest @ ..] = fields.as_slice() else {
            return Err(WireError::Fields);
        };
        match (*verb, rest) {
            ("hello", [slot, run, version]) => Ok(Message::Hello {
                slot: Slot::parse(slot).ok_or(WireError::Slot)?,
                run: Run::new(run).ok_or(WireError::Run)?,
                version: number(version)?.try_into().map_err(|_| WireError::Number)?,
            }),
            ("snapshot-ready", [watermark]) => Ok(Message::SnapshotReady { watermark: number(watermark)? }),
            ("promote", []) => Ok(Message::Promote),
            ("promoted", []) => Ok(Message::Promoted),
            ("abort", [why]) => Ok(Message::Abort(Why::parse(why).ok_or(WireError::Why)?)),
            ("hello" | "snapshot-ready" | "promote" | "promoted" | "abort", _) => Err(WireError::Fields),
            _ => Err(WireError::Unknown),
        }
    }
}

/// A number as `u64` writes it: digits alone, none leading but a lone zero.
fn number(text: &str) -> Result<u64, WireError> {
    let n: u64 = text.parse().map_err(|_| WireError::Number)?;
    (n.to_string() == text).then_some(n).ok_or(WireError::Number)
}

/// The reader of a stream of lines: bytes are pushed as they come, each
/// complete line is a message or an error, and no more than one line's bytes
/// are ever held.
#[derive(Debug, Default)]
pub struct Decoder {
    held: Vec<u8>,
    fault: Option<WireError>,
}

impl Decoder {
    /// Take `bytes`; give each message they complete, up to the first error.
    /// The error itself is given at once if no message came before it, else
    /// from the next push on; [`Decoder::fault`] has it either way. The
    /// messages before it count, as they would had they come in a read of
    /// their own.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Message>, WireError> {
        let mut out = Vec::new();
        for &b in bytes {
            if self.fault.is_some() {
                break;
            }
            match self.take(b) {
                Ok(m) => out.extend(m),
                Err(e) => self.fault = Some(e),
            }
        }
        match self.fault {
            Some(e) if out.is_empty() => Err(e),
            _ => Ok(out),
        }
    }

    /// The first error, after which the stream is not to be read any more.
    pub fn fault(&self) -> Option<WireError> {
        self.fault
    }

    fn take(&mut self, b: u8) -> Result<Option<Message>, WireError> {
        if b != b'\n' {
            if self.held.len() >= MAX_LINE {
                return Err(WireError::TooLong);
            }
            self.held.push(b);
            return Ok(None);
        }
        let line = std::mem::take(&mut self.held);
        let text = std::str::from_utf8(&line).map_err(|_| WireError::Control)?;
        Message::parse(text).map(Some)
    }

    /// The bytes held for a line not yet ended.
    pub fn held(&self) -> usize {
        self.held.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(name: &str) -> Run {
        Run::new(name).unwrap()
    }

    fn every_shape() -> Vec<Message> {
        let mut all = vec![Message::Promote, Message::Promoted];
        all.extend(Why::ALL.map(Message::Abort));
        for slot in Slot::ALL {
            for name in ["20261218T101500Z", "r", "a.b_c:d-e", &"x".repeat(64)] {
                for version in [0, 1, 7, u32::MAX] {
                    all.push(Message::Hello { slot, run: run(name), version });
                }
            }
        }
        all.extend([0, 1, 9, 10, 4_294_967_296, u64::MAX].map(|watermark| Message::SnapshotReady { watermark }));
        all
    }

    /// Each message has one line, and the line reads back as the message.
    #[test]
    fn what_is_sent_is_what_is_read() {
        for m in every_shape() {
            let line = m.line();
            assert!(line.ends_with('\n') && !line[..line.len() - 1].contains('\n'), "{line:?}");
            assert!(line.len() <= MAX_LINE + 1, "{line:?}");
            assert_eq!(Message::parse(&line[..line.len() - 1]), Ok(m.clone()), "{line:?}");
        }
        assert_eq!(Message::Hello { slot: Slot::B, run: run("r1"), version: VERSION }.line(), "hello b r1 1\n");
        assert_eq!(Message::SnapshotReady { watermark: 42 }.line(), "snapshot-ready 42\n");
        assert_eq!(Message::Abort(Why::Timeout).line(), "abort timeout\n");
    }

    /// Every line refused, each for its own reason, and none read as a message.
    #[test]
    fn a_line_that_is_not_the_one_way_a_message_is_written_is_refused() {
        let cases: &[(&str, WireError)] = &[
            ("", WireError::Unknown),
            (" ", WireError::Unknown),
            ("Promote", WireError::Unknown),
            ("PROMOTE", WireError::Unknown),
            ("promote ", WireError::Fields),
            (" promote", WireError::Unknown),
            ("promote now", WireError::Fields),
            ("promoted 1", WireError::Fields),
            ("hello", WireError::Fields),
            ("hello a r1", WireError::Fields),
            ("hello a r1 1 extra", WireError::Fields),
            ("hello  a r1 1", WireError::Fields),
            ("hello a  r1 1", WireError::Fields),
            ("hello c r1 1", WireError::Slot),
            ("hello A r1 1", WireError::Slot),
            ("hello a r/1 1", WireError::Run),
            ("hello a r1  1", WireError::Fields),
            ("hello a r1 01", WireError::Number),
            ("hello a r1 +1", WireError::Number),
            ("hello a r1 -1", WireError::Number),
            ("hello a r1 1.0", WireError::Number),
            ("hello a r1 0x1", WireError::Number),
            ("hello a r1 4294967296", WireError::Number),
            ("hello a r1 99999999999999999999999", WireError::Number),
            ("snapshot-ready", WireError::Fields),
            ("snapshot-ready 1 2", WireError::Fields),
            ("snapshot-ready 01", WireError::Number),
            ("snapshot-ready -1", WireError::Number),
            ("snapshot-ready 18446744073709551616", WireError::Number),
            ("snapshot-ready ", WireError::Number),
            ("abort", WireError::Fields),
            ("abort later", WireError::Why),
            ("abort Timeout", WireError::Why),
            ("abort timeout now", WireError::Fields),
            ("goodbye", WireError::Unknown),
            ("hello\ta r1 1", WireError::Control),
            ("promote\r", WireError::Control),
            ("promote\0", WireError::Control),
            ("promote\u{7f}", WireError::Control),
            ("promote\u{e9}", WireError::Control),
        ];
        for (line, why) in cases {
            let got = Message::parse(line);
            assert_eq!(got, Err(*why), "{line:?}");
        }
        assert_eq!(Message::parse(&"x".repeat(MAX_LINE + 1)), Err(WireError::TooLong));
        assert_eq!(Message::parse(&format!("hello a {} 1", "r".repeat(MAX_LINE))), Err(WireError::TooLong));
        assert_eq!(Message::parse(&format!("hello a {} 1", "r".repeat(65))), Err(WireError::Run));
    }

    /// A line the reader takes is one the writer would have written.
    #[test]
    fn only_a_line_in_the_one_way_is_taken() {
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let shapes: Vec<String> = every_shape().iter().map(|m| m.line().trim_end().to_owned()).collect();
        let mut taken = 0;
        for _ in 0..20_000 {
            let mut line = shapes[(next() % shapes.len() as u64) as usize].clone().into_bytes();
            for _ in 0..(next() % 4) {
                let at = (next() % (line.len() as u64 + 1)) as usize;
                match next() % 4 {
                    0 if at < line.len() => line[at] = (next() % 256) as u8,
                    1 if at < line.len() => {
                        line.remove(at);
                    }
                    2 => line.insert(at, b" 0a-+x\t"[(next() % 7) as usize]),
                    _ => line.insert(at, b'0' + (next() % 10) as u8),
                }
            }
            let Ok(text) = String::from_utf8(line) else { continue };
            if let Ok(m) = Message::parse(&text) {
                taken += 1;
                assert_eq!(m.line(), format!("{text}\n"), "{text:?}");
            }
        }
        assert!(taken > 0, "some mutated lines are still messages");
    }

    #[test]
    fn a_run_is_a_short_name_of_plain_characters() {
        for ok in ["r", "2026-12-18T10:15:00Z", "a_b.c", &"z".repeat(64)] {
            assert!(Run::new(ok).is_some(), "{ok}");
        }
        for bad in ["", "a b", "a/b", "a\n", "é", &"z".repeat(65), "a\0"] {
            assert!(Run::new(bad).is_none(), "{bad:?}");
        }
    }

    /// The reader takes messages as bytes come, however they are cut, holds
    /// no more than one line, and ends at the first error.
    #[test]
    fn the_reader_takes_messages_however_the_bytes_are_cut() {
        let all = every_shape();
        let bytes: Vec<u8> = all.iter().flat_map(|m| m.line().into_bytes()).collect();
        for cut in [1, 2, 3, 7, 50, bytes.len()] {
            let mut d = Decoder::default();
            let mut got = Vec::new();
            for piece in bytes.chunks(cut) {
                got.extend(d.push(piece).unwrap());
                assert!(d.held() <= MAX_LINE);
            }
            assert_eq!(got, all, "cut every {cut} bytes");
            assert_eq!(d.held(), 0);
        }
        let mut d = Decoder::default();
        assert_eq!(d.push(b"promote\npromoted\nabo").unwrap(), [Message::Promote, Message::Promoted]);
        assert_eq!(d.held(), 3);
        assert_eq!(d.push(b"rt operator\n").unwrap(), [Message::Abort(Why::Operator)]);
        // The messages before a line that is none are given first, and the
        // error at the next push, whatever it brings.
        for more in [&b""[..], b"promoted\n"] {
            let mut d = Decoder::default();
            assert_eq!(d.push(b"promote\nfly\npromoted\n"), Ok(vec![Message::Promote]));
            assert_eq!(d.fault(), Some(WireError::Unknown));
            assert_eq!(d.push(more), Err(WireError::Unknown));
            assert_eq!(d.push(b"promote\n"), Err(WireError::Unknown), "for good");
        }
        assert_eq!(Decoder::default().push(b"fly\npromote\n"), Err(WireError::Unknown));
        assert_eq!(Decoder::default().push(&[b'x'; MAX_LINE + 1]), Err(WireError::TooLong));
        assert_eq!(Decoder::default().push(b"promote\xff\n"), Err(WireError::Control));
        let mut d = Decoder::default();
        assert!(d.push(&[b'x'; MAX_LINE]).unwrap().is_empty());
        assert_eq!(d.push(b"x"), Err(WireError::TooLong), "one byte too many with no end of line");
    }

    /// Bytes of any kind end in messages or an error, never a panic, and
    /// never in more held than a line.
    #[test]
    fn any_bytes_end_in_messages_or_an_error() {
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..5_000 {
            let mut d = Decoder::default();
            let n = {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                (rng % 400) as usize
            };
            let mut bytes = Vec::with_capacity(n);
            for _ in 0..n {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                bytes.push(if rng % 5 < 1 { b'\n' } else { (rng >> 8) as u8 });
            }
            let _ = d.push(&bytes);
            assert!(d.held() <= MAX_LINE);
        }
    }
}
