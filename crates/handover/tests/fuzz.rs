//! What the two daemons read of each other fed mutated input: one line of the
//! handover protocol, and the reader that takes lines from a stream however
//! its bytes are cut.

#[path = "../../model/src/fuzz.rs"]
mod fuzz;

#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

use fuzz::Target;
use handover::wire::MAX_LINE;
use handover::{Action, Decoder, Event, Machine, Message, Run, Slot, State, Why};

fn messages() -> Vec<Message> {
    let run = |name: &str| Run::new(name).expect("a plain name");
    vec![
        Message::Hello { slot: Slot::A, run: run("20261218T101500Z.a"), version: 1 },
        Message::Hello { slot: Slot::B, run: run("r"), version: u32::MAX },
        Message::SnapshotReady { watermark: 0 },
        Message::SnapshotReady { watermark: u64::MAX },
        Message::Promote,
        Message::Promoted,
        Message::Abort(Why::Timeout),
        Message::Abort(Why::Protocol),
        Message::Abort(Why::Peer),
        Message::Abort(Why::Operator),
    ]
}

/// A line taken is one the writer would have written, and no longer than a
/// line may be.
#[test]
fn a_line_is_taken_whole_and_reads_back() {
    let corpus: Vec<Vec<u8>> = messages().iter().map(|m| m.line().trim_end().as_bytes().to_vec()).collect();
    fuzz::run(Target::new("handover-line", corpus), |bytes| {
        let line = String::from_utf8_lossy(bytes).into_owned();
        let Ok(m) = Message::parse(&line) else { return };
        assert!(line.len() <= MAX_LINE, "taken, so it is no longer than a line may be");
        assert_eq!(m.line(), format!("{line}\n"), "written again, the same line");
    });
}

/// The reader takes what a stream gives it, cut anywhere, holds no more than
/// a line, and every message it gives is one the writer would have written.
#[test]
fn the_reader_holds_no_more_than_a_line_whatever_the_stream() {
    let corpus: Vec<Vec<u8>> = messages().iter().map(|m| m.line().into_bytes()).chain([messages().iter().flat_map(|m| m.line().into_bytes()).collect()]).collect();
    fuzz::run(Target::new("handover-stream", corpus).dict(&[b"\n", b"hello ", b"abort ", b"snapshot-ready "]), |bytes| {
        for cut in [1usize, 3, 7, 64, 1 << 20] {
            let mut d = Decoder::default();
            for piece in bytes.chunks(cut) {
                match d.push(piece) {
                    Ok(messages) => {
                        for m in messages {
                            let line = m.line();
                            assert!(line.len() <= MAX_LINE + 1);
                            assert_eq!(Message::parse(line.trim_end()), Ok(m));
                        }
                    }
                    Err(_) => break,
                }
                assert!(d.held() <= MAX_LINE, "held {} bytes", d.held());
            }
        }
    });
}

/// One side over a connection: what comes on `bytes`, cut in pieces, then
/// the connection's end, as `guardd` gives them to its machine. Gives each
/// message it sent.
fn drive(m: &mut Machine, bytes: &[u8], cut: usize, mut before: impl FnMut(&mut Machine) -> Vec<Action>) -> Vec<Message> {
    let mut actions = m.step(0, Event::Accepted).actions;
    let mut d = Decoder::default();
    for piece in bytes.chunks(cut) {
        let Ok(messages) = d.push(piece) else { break };
        for message in messages {
            actions.extend(before(m));
            actions.extend(m.step(0, Event::Received(message)).actions);
        }
    }
    actions.extend(before(m));
    actions.extend(m.step(0, Event::Disconnected).actions);
    actions.into_iter().filter_map(|a| if let Action::Send(m) = a { Some(m) } else { None }).collect()
}

/// A peer that says anything at all, is cut off anywhere, and then goes:
/// the active side stops being primary only once it has read `promote`, and
/// a shadow is primary only once it has asked and read `promoted`; neither
/// is left waiting.
#[test]
fn a_peer_cut_off_anywhere_leaves_no_side_waiting_or_wrongly_primary() {
    let run = |name: &str| Run::new(name).expect("a plain name");
    let hello = |slot, name| Message::Hello { slot, run: run(name), version: handover::wire::VERSION }.line();
    let corpus = vec![format!("{}promote\n", hello(Slot::B, "rb")).into_bytes(), format!("{}snapshot-ready 7\npromoted\n", hello(Slot::A, "ra")).into_bytes()];
    fuzz::run(Target::new("handover-cut", corpus).dict(&[b"promote\n", b"promoted\n", b"snapshot-ready 7\n", b"abort timeout\n"]), move |bytes| {
        for cut in [1, 5, 1 << 20] {
            let mut active = Machine::active(Slot::A, run("ra"));
            let sent = drive(&mut active, bytes, cut, |_| Vec::new());
            assert!(matches!(active.state(), State::Primary | State::Retired), "{:?}", active.state());
            assert_eq!(active.is_primary(), !sent.contains(&Message::Promoted));
            assert!(active.is_primary() || bytes.windows(8).any(|w| w == b"promote\n"));

            let mut shadow = Machine::shadow(Slot::B, run("rb"));
            let sent = drive(&mut shadow, bytes, cut, |m| if m.state() == State::Ready { m.step(0, Event::Promote).actions } else { Vec::new() });
            assert!(matches!(shadow.state(), State::Withdrawn | State::Promoted), "{:?}", shadow.state());
            assert!(!shadow.is_primary() || sent.contains(&Message::Promote) && bytes.windows(9).any(|w| w == b"promoted\n"));
        }
    });
}

/// The two sides' own streams, each cut off anywhere: never both primary,
/// and none only where `promoted` was sent and did not arrive.
#[test]
fn a_connection_cut_at_any_byte_never_leaves_two_primaries() {
    let run = |name: &str| Run::new(name).expect("a plain name");
    let (mut none, mut handed_over) = (0, 0);
    // Room for every byte either side sends: a hello, an offer or an order,
    // and an answer.
    for at in 0..=80 {
        for order in [false, true] {
            let mut sides = [Machine::active(Slot::A, run("ra")), Machine::shadow(Slot::B, run("rb"))];
            let mut left = [at, 80 - at];
            let mut decoders = [Decoder::default(), Decoder::default()];
            let mut sent_promoted = false;
            let mut events = std::collections::VecDeque::from([(0, Event::Accepted), (1, Event::Accepted)]);
            let mut ordered = false;
            loop {
                let Some((side, event)) = events.pop_front() else {
                    if order && !ordered && sides[1].state() == State::Ready {
                        ordered = true;
                        events.push_back((1, Event::Promote));
                        continue;
                    }
                    break;
                };
                for action in sides[side].step(0, event).actions {
                    let Action::Send(m) = action else { continue };
                    sent_promoted |= m == Message::Promoted;
                    let line = m.line();
                    let through = line.len().min(left[side]);
                    left[side] -= through;
                    let to = 1 - side;
                    let got = decoders[to].push(&line.as_bytes()[..through]).expect("a line cut short is no error");
                    events.extend(got.into_iter().map(|m| (to, Event::Received(m))));
                }
                assert!(!(sides[0].is_primary() && sides[1].is_primary()), "cut after {at}");
            }
            for s in &mut sides {
                s.step(0, Event::Disconnected);
            }
            match (sides[0].is_primary(), sides[1].is_primary()) {
                (true, true) => panic!("two primaries, cut after {at}"),
                (false, false) => {
                    assert!(sent_promoted, "none primary, and none given up, cut after {at}");
                    none += 1;
                }
                (_, true) => handed_over += 1,
                _ => {}
            }
        }
    }
    assert!(none > 0 && handed_over > 0, "{none} with none primary, {handed_over} handed over");
}
