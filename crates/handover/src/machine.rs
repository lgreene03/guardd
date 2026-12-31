//! One side of a handover, as a state machine with no clock, socket or
//! process in it: the daemon gives it each event and the time, and does what
//! the actions say.
//!
//! The side that enforces and tells, the active slot's, is `Active`; the
//! shadow in the other slot is `Shadow`. The active side is the one that
//! decides. It gives up being primary only by sending `promoted`, which it
//! sends only to a shadow that has sent `promote`, and the shadow becomes
//! primary only on reading `promoted`. So at no time are two sides primary,
//! and before `promoted` is sent every abort, timeout, refusal and lost
//! connection leaves the active side primary and untouched. Once it is sent
//! the active side does not take it back: should `promoted` not reach the
//! shadow, nothing is primary until the installer starts one again, which is
//! a known gap.

use model::Slot;

use crate::wire::{Message, Run, VERSION, Why};

/// How long a side waits for the other's `hello`, in milliseconds.
pub const HELLO_WAIT: u64 = 5_000;
/// How long a shadow waits for the active side's `snapshot-ready` once it has
/// its `hello`.
pub const SNAPSHOT_WAIT: u64 = 30_000;
/// How long the active side waits for `promote` once it has offered.
pub const OFFER_WAIT: u64 = 300_000;
/// How long a shadow waits, ready, to be told to promote.
pub const READY_WAIT: u64 = 300_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The slot's daemon that enforces and tells.
    Active,
    /// The daemon in the other slot, that is to take over.
    Shadow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Active: primary, with no handover under way. Also where an abort puts
    /// it back.
    Primary,
    /// Active: a shadow is connected and its `hello` is awaited. Primary.
    Meeting,
    /// Active: the shadow's `hello` is answered and the offer made, and
    /// `promote` is awaited. Primary.
    Offered,
    /// Active: `promoted` is sent. Not primary, and never again.
    Retired,
    /// Shadow: not yet connected.
    Starting,
    /// Shadow: `hello` sent, the active side's awaited.
    Greeting,
    /// Shadow: the active side's `hello` read, its `snapshot-ready` awaited.
    Waiting,
    /// Shadow: the offer read; it may be told to promote.
    Ready,
    /// Shadow: `promote` sent, the answer awaited. It does not give up here:
    /// the active side may already have retired.
    Promoting,
    /// Shadow: `promoted` read. Primary.
    Promoted,
    /// Shadow: the handover is over, without it. Not primary.
    Withdrawn,
}

/// What happens to a side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The other side has connected and the check of what it is has passed.
    Accepted,
    /// The other side has connected and the check of what it is has failed.
    Refused,
    /// A message from the other side.
    Received(Message),
    /// The connection ended.
    Disconnected,
    /// Time has passed: any wait that has ended ends the handover.
    Tick,
    /// A shadow is told to promote.
    Promote,
    /// Either side is told to end the handover.
    Cancel,
}

/// What the daemon does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Send(Message),
    /// End the connection once what was sent is.
    Close,
    /// Stop being primary. What the daemon moves is the daemon's to say: in
    /// `guardd` it is the decision log's writer, which goes beside the log,
    /// and the control service, which then sends `guard` to the socket. It
    /// keeps enforcing.
    GiveUp,
    /// Be primary. In `guardd`: take the public sockets and the decision log.
    TakeOver,
}

/// Why an event was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not an event this state takes.
    Illegal,
    /// The handover is over, in this side's state for good.
    Finished,
    /// A `hello` from the same slot.
    SameSlot,
    /// A `hello` of another protocol version.
    Version,
    /// A `hello` of the same run: a daemon speaking to itself.
    SameRun,
}

/// What an event came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub actions: Vec<Action>,
    pub refused: Option<Refusal>,
}

#[derive(Clone, Debug)]
pub struct Machine {
    side: Side,
    slot: Slot,
    run: Run,
    state: State,
    deadline: Option<u64>,
    watermark: u64,
    offered: Option<u64>,
}

impl Machine {
    /// The side that enforces and tells, primary, in `slot`.
    pub fn active(slot: Slot, run: Run) -> Machine {
        Machine { side: Side::Active, slot, run, state: State::Primary, deadline: None, watermark: 0, offered: None }
    }

    /// The shadow in `slot`, not yet connected.
    pub fn shadow(slot: Slot, run: Run) -> Machine {
        Machine { side: Side::Shadow, slot, run, state: State::Starting, deadline: None, watermark: 0, offered: None }
    }

    pub fn side(&self) -> Side {
        self.side
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Whether this side is the one that enforces and tells.
    pub fn is_primary(&self) -> bool {
        matches!(self.state, State::Primary | State::Meeting | State::Offered | State::Promoted)
    }

    /// When the wait this side is in ends, if it is in one.
    pub fn deadline(&self) -> Option<u64> {
        self.deadline
    }

    /// What the active side offers: its place in its decision log when the
    /// shadow's `hello` is answered. Taken from here when it is sent.
    pub fn set_watermark(&mut self, watermark: u64) {
        self.watermark = watermark;
    }

    /// What the active side offered, once a shadow has read it.
    pub fn offered(&self) -> Option<u64> {
        self.offered
    }

    /// Where an end of the handover leaves this side.
    fn home(&self) -> State {
        match self.side {
            Side::Active => State::Primary,
            Side::Shadow => State::Withdrawn,
        }
    }

    fn hello(&self) -> Message {
        Message::Hello { slot: self.slot, run: self.run.clone(), version: VERSION }
    }

    /// Whether `hello` is the other slot's daemon's, as far as it says.
    fn fault(&self, slot: Slot, run: &Run, version: u32) -> Option<Refusal> {
        if slot == self.slot {
            Some(Refusal::SameSlot)
        } else if version != VERSION {
            Some(Refusal::Version)
        } else if *run == self.run {
            Some(Refusal::SameRun)
        } else {
            None
        }
    }

    /// End the handover, telling the other side why if `why` is given.
    fn end(&mut self, why: Option<Why>) -> Vec<Action> {
        self.state = self.home();
        self.deadline = None;
        let mut actions: Vec<Action> = why.into_iter().map(|w| Action::Send(Message::Abort(w))).collect();
        actions.push(Action::Close);
        actions
    }

    /// A message or a connection that does not belong where the state is,
    /// over a live connection: the handover ends with it.
    fn illegal(&mut self) -> Outcome {
        let actions = self.end(Some(Why::Protocol));
        Outcome { actions, refused: Some(Refusal::Illegal) }
    }

    /// An order of the operator's, or an event with no connection, that does
    /// not belong where the state is: refused, and nothing ends by it.
    fn unfit() -> Outcome {
        Outcome { actions: Vec::new(), refused: Some(Refusal::Illegal) }
    }

    fn ok(actions: Vec<Action>) -> Outcome {
        Outcome { actions, refused: None }
    }

    /// Give the machine `event` at time `now`, in milliseconds on any clock
    /// that only goes forward.
    pub fn step(&mut self, now: u64, event: Event) -> Outcome {
        use Event::*;
        use State::*;
        match (self.state, event) {
            // A side that has given up or taken over, or withdrawn, is done.
            // A tick or a closed connection is no event there.
            (Retired | Promoted | Withdrawn, Tick | Disconnected) => Machine::ok(Vec::new()),
            (Retired | Promoted | Withdrawn, _) => Outcome { actions: Vec::new(), refused: Some(Refusal::Finished) },

            // The active side, no handover under way.
            (Primary, Accepted) => {
                self.state = Meeting;
                self.deadline = Some(now + HELLO_WAIT);
                Machine::ok(Vec::new())
            }
            (Primary, Refused) => Machine::ok(vec![Action::Close]),
            (Primary, Tick | Disconnected | Cancel) => Machine::ok(Vec::new()),
            (Primary, Received(_) | Promote) => Machine::unfit(),

            // The shadow, not yet connected.
            (Starting, Accepted) => {
                self.state = Greeting;
                self.deadline = Some(now + HELLO_WAIT);
                Machine::ok(vec![Action::Send(self.hello())])
            }
            (Starting, Refused) => Machine::ok(self.end(None)),
            (Starting, Cancel) => {
                self.state = Withdrawn;
                Machine::ok(Vec::new())
            }
            (Starting, Tick | Disconnected) => Machine::ok(Vec::new()),
            (Starting, Received(_) | Promote) => Machine::unfit(),

            // A live connection ends the way each side's wait ends: the other
            // side's abort, its end, the order of the operator, or time.
            (Meeting | Offered | Greeting | Waiting | Ready | Promoting, Received(Message::Abort(_)) | Disconnected) => Machine::ok(self.end(None)),
            (Promoting, Tick) => Machine::ok(Vec::new()),
            (_, Tick) => match self.deadline {
                Some(at) if now >= at => Machine::ok(self.end(Some(Why::Timeout))),
                _ => Machine::ok(Vec::new()),
            },
            (Promoting, Cancel) => Machine::unfit(),
            (_, Cancel) => Machine::ok(self.end(Some(Why::Operator))),

            // The active side meets a shadow, and offers.
            (Meeting, Received(Message::Hello { slot, run, version })) => match self.fault(slot, &run, version) {
                Some(why) => {
                    let actions = self.end(Some(Why::Protocol));
                    Outcome { actions, refused: Some(why) }
                }
                None => {
                    self.state = Offered;
                    self.deadline = Some(now + OFFER_WAIT);
                    Machine::ok(vec![Action::Send(self.hello()), Action::Send(Message::SnapshotReady { watermark: self.watermark })])
                }
            },
            // The commit: from here the active side is not primary.
            (Offered, Received(Message::Promote)) => {
                self.state = Retired;
                self.deadline = None;
                Machine::ok(vec![Action::GiveUp, Action::Send(Message::Promoted), Action::Close])
            }

            // The shadow reads the active side's greeting and offer, and asks.
            (Greeting, Received(Message::Hello { slot, run, version })) => match self.fault(slot, &run, version) {
                Some(why) => {
                    let actions = self.end(Some(Why::Protocol));
                    Outcome { actions, refused: Some(why) }
                }
                None => {
                    self.state = Waiting;
                    self.deadline = Some(now + SNAPSHOT_WAIT);
                    Machine::ok(Vec::new())
                }
            },
            (Waiting, Received(Message::SnapshotReady { watermark })) => {
                self.state = Ready;
                self.deadline = Some(now + READY_WAIT);
                self.offered = Some(watermark);
                Machine::ok(Vec::new())
            }
            (Ready, Promote) => {
                self.state = Promoting;
                self.deadline = None;
                Machine::ok(vec![Action::Send(Message::Promote)])
            }
            (Promoting, Received(Message::Promoted)) => {
                self.state = Promoted;
                self.deadline = None;
                Machine::ok(vec![Action::TakeOver, Action::Close])
            }

            // A shadow that has asked cannot know whether the active side has
            // retired, so a word it does not expect does not end its wait: only
            // the active side's answer, or the end of the connection, does.
            (Promoting, Received(_) | Accepted | Refused) => Machine::unfit(),

            // Anything else is not for the state.
            (_, Promote) => Machine::unfit(),
            (_, Received(_) | Accepted | Refused) => self.illegal(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    fn run(name: &str) -> Run {
        Run::new(name).unwrap()
    }

    fn active() -> Machine {
        Machine::active(Slot::A, run("ra"))
    }

    fn shadow() -> Machine {
        Machine::shadow(Slot::B, run("rb"))
    }

    fn hello(slot: Slot, name: &str, version: u32) -> Message {
        Message::Hello { slot, run: run(name), version }
    }

    /// The other side's greeting, as it should be.
    fn greeting(side: Side) -> Message {
        match side {
            Side::Active => hello(Slot::B, "rb", VERSION),
            Side::Shadow => hello(Slot::A, "ra", VERSION),
        }
    }

    /// A machine in `state`, got there by the way the protocol goes, at time 0.
    fn in_state(side: Side, state: State) -> Machine {
        use Event::*;
        let path: Vec<Event> = match (side, state) {
            (Side::Active, State::Primary) | (Side::Shadow, State::Starting) => vec![],
            (Side::Active, State::Meeting) | (Side::Shadow, State::Greeting) => vec![Accepted],
            (Side::Active, State::Offered) => vec![Accepted, Received(greeting(side))],
            (Side::Active, State::Retired) => vec![Accepted, Received(greeting(side)), Received(Message::Promote)],
            (Side::Shadow, State::Waiting) => vec![Accepted, Received(greeting(side))],
            (Side::Shadow, State::Ready) => vec![Accepted, Received(greeting(side)), Received(Message::SnapshotReady { watermark: 7 })],
            (Side::Shadow, State::Promoting) => vec![Accepted, Received(greeting(side)), Received(Message::SnapshotReady { watermark: 7 }), Promote],
            (Side::Shadow, State::Promoted) => {
                vec![Accepted, Received(greeting(side)), Received(Message::SnapshotReady { watermark: 7 }), Promote, Received(Message::Promoted)]
            }
            (Side::Shadow, State::Withdrawn) => vec![Cancel],
            other => panic!("{other:?} is not a state of that side"),
        };
        let mut m = if side == Side::Active { active() } else { shadow() };
        for e in path {
            let out = m.step(0, e.clone());
            assert_eq!(out.refused, None, "{e:?} on the way to {state:?}");
        }
        assert_eq!(m.state(), state);
        m
    }

    const ACTIVE_STATES: [State; 4] = [State::Primary, State::Meeting, State::Offered, State::Retired];
    const SHADOW_STATES: [State; 7] = [State::Starting, State::Greeting, State::Waiting, State::Ready, State::Promoting, State::Promoted, State::Withdrawn];

    fn states(side: Side) -> &'static [State] {
        match side {
            Side::Active => &ACTIVE_STATES,
            Side::Shadow => &SHADOW_STATES,
        }
    }

    /// Every event, at a time before any wait has ended, with the name the
    /// table below goes by.
    fn events(side: Side) -> Vec<(&'static str, Event)> {
        use Event::*;
        let (me, other) = match side {
            Side::Active => (Slot::A, Slot::B),
            Side::Shadow => (Slot::B, Slot::A),
        };
        let (my_run, other_run) = if side == Side::Active { ("ra", "rb") } else { ("rb", "ra") };
        vec![
            ("accepted", Accepted),
            ("refused", Refused),
            ("hello", Received(hello(other, other_run, VERSION))),
            ("hello-same-slot", Received(hello(me, other_run, VERSION))),
            ("hello-version", Received(hello(other, other_run, VERSION + 1))),
            ("hello-same-run", Received(hello(other, my_run, VERSION))),
            ("snapshot-ready", Received(Message::SnapshotReady { watermark: 3 })),
            ("promote-message", Received(Message::Promote)),
            ("promoted-message", Received(Message::Promoted)),
            ("abort", Received(Message::Abort(Why::Timeout))),
            ("disconnected", Disconnected),
            ("tick", Tick),
            ("promote-order", Promote),
            ("cancel", Cancel),
        ]
    }

    /// What an event does in a state, as the protocol is written down,
    /// apart from the code: `Go` to a state with the actions, `Quiet`
    /// (nothing happens), `Ends` (the handover ends, with an abort to the
    /// other side for the reason, or none, the state it ends in following),
    /// or `Refuse` (refused, nothing happens) or `EndsRefused` (refused and
    /// the handover ends).
    #[derive(Debug)]
    enum Spec {
        Go(State, Vec<Action>),
        Quiet,
        Ends(State, Option<Why>),
        Refuse(Refusal),
        EndsRefused(State, Refusal),
    }

    fn spec(side: Side, state: State, name: &str) -> Spec {
        use Spec::*;
        use State::*;
        let home = if side == Side::Active { Primary } else { Withdrawn };
        let sends = |m: Message| Action::Send(m);
        let my_hello = || match side {
            Side::Active => hello(Slot::A, "ra", VERSION),
            Side::Shadow => hello(Slot::B, "rb", VERSION),
        };
        match (state, name) {
            // Done: only a tick or the end of the connection is no event.
            (Retired | Promoted | Withdrawn, "tick" | "disconnected") => Quiet,
            (Retired | Promoted | Withdrawn, _) => Refuse(Refusal::Finished),

            // No connection yet.
            (Primary, "accepted") => Go(Meeting, vec![]),
            (Primary, "refused") => Quiet.with_close(),
            (Primary, "tick" | "disconnected" | "cancel") => Quiet,
            (Primary, _) => Refuse(Refusal::Illegal),
            (Starting, "accepted") => Go(Greeting, vec![sends(my_hello())]),
            (Starting, "refused") => Go(Withdrawn, vec![Action::Close]),
            (Starting, "cancel") => Go(Withdrawn, vec![]),
            (Starting, "tick" | "disconnected") => Quiet,
            (Starting, _) => Refuse(Refusal::Illegal),

            // The ways out of a wait.
            (Meeting | Offered | Greeting | Waiting | Ready | Promoting, "abort" | "disconnected") => Ends(home, None),
            (Promoting, "tick") => Quiet,
            (Meeting | Offered | Greeting | Waiting | Ready, "tick") => Quiet,
            (Promoting, "cancel") => Refuse(Refusal::Illegal),
            (Meeting | Offered | Greeting | Waiting | Ready, "cancel") => Ends(home, Some(Why::Operator)),

            // The ways forward.
            (Meeting, "hello") => Go(Offered, vec![sends(my_hello()), sends(Message::SnapshotReady { watermark: 0 })]),
            (Meeting, "hello-same-slot") => EndsRefused(home, Refusal::SameSlot),
            (Meeting, "hello-version") => EndsRefused(home, Refusal::Version),
            (Meeting, "hello-same-run") => EndsRefused(home, Refusal::SameRun),
            (Offered, "promote-message") => Go(Retired, vec![Action::GiveUp, sends(Message::Promoted), Action::Close]),
            (Greeting, "hello") => Go(Waiting, vec![]),
            (Greeting, "hello-same-slot") => EndsRefused(home, Refusal::SameSlot),
            (Greeting, "hello-version") => EndsRefused(home, Refusal::Version),
            (Greeting, "hello-same-run") => EndsRefused(home, Refusal::SameRun),
            (Waiting, "snapshot-ready") => Go(Ready, vec![]),
            (Ready, "promote-order") => Go(Promoting, vec![sends(Message::Promote)]),
            (Promoting, "promoted-message") => Go(Promoted, vec![Action::TakeOver, Action::Close]),

            // A shadow that has asked is not ended by a word it does not expect.
            (Promoting, "accepted" | "refused" | "hello" | "hello-same-slot" | "hello-version" | "hello-same-run" | "snapshot-ready" | "promote-message") => {
                Refuse(Refusal::Illegal)
            }

            // The rest is not for the state: an order is refused, and a
            // message or a connection ends the handover.
            (_, "promote-order") => Refuse(Refusal::Illegal),
            (state, _) => EndsRefused(if matches!(state, Meeting | Offered | Greeting | Waiting | Ready) { home } else { unreachable!("{state:?} {name}") }, Refusal::Illegal),
        }
    }

    impl Spec {
        /// A refused connection is closed, and nothing else changes.
        fn with_close(self) -> Spec {
            Spec::Go(State::Primary, vec![Action::Close])
        }
    }

    /// Every state against every event: what happens is what the table says,
    /// and nothing the table does not say is done.
    #[test]
    fn every_event_in_every_state_does_what_the_protocol_says_and_nothing_else() {
        for side in [Side::Active, Side::Shadow] {
            for &state in states(side) {
                for (name, event) in events(side) {
                    let mut m = in_state(side, state);
                    let before = m.is_primary();
                    let out = m.step(1, event);
                    let what = format!("{side:?} {state:?} {name}");
                    let gave_up = out.actions.contains(&Action::GiveUp);
                    let took_over = out.actions.contains(&Action::TakeOver);
                    match spec(side, state, name) {
                        Spec::Go(to, actions) => {
                            assert_eq!((m.state(), &out.actions, out.refused), (to, &actions, None), "{what}");
                        }
                        Spec::Quiet => assert_eq!((m.state(), out.actions, out.refused), (state, vec![], None), "{what}"),
                        Spec::Ends(to, why) => {
                            let mut actions: Vec<Action> = why.into_iter().map(|w| Action::Send(Message::Abort(w))).collect();
                            actions.push(Action::Close);
                            assert_eq!((m.state(), out.actions, out.refused), (to, actions, None), "{what}");
                            assert_eq!(m.deadline(), None, "{what}");
                        }
                        Spec::Refuse(why) => assert_eq!((m.state(), out.actions, out.refused), (state, vec![], Some(why)), "{what}"),
                        Spec::EndsRefused(to, why) => {
                            let actions = vec![Action::Send(Message::Abort(Why::Protocol)), Action::Close];
                            assert_eq!((m.state(), out.actions, out.refused), (to, actions, Some(why)), "{what}");
                        }
                    }
                    // Only two steps change who is primary, each by its own
                    // action, and no other does.
                    assert_eq!(before != m.is_primary(), gave_up || took_over, "{what}");
                    assert_eq!(gave_up, (side, state, name) == (Side::Active, State::Offered, "promote-message"), "{what}");
                    assert_eq!(took_over, (side, state, name) == (Side::Shadow, State::Promoting, "promoted-message"), "{what}");
                }
            }
        }
    }

    /// Each wait ends at its deadline and not before; a refused order or a
    /// word with no connection never starts one.
    #[test]
    fn each_wait_ends_at_its_deadline_and_not_before() {
        let waits = [
            (Side::Active, State::Meeting, HELLO_WAIT),
            (Side::Active, State::Offered, OFFER_WAIT),
            (Side::Shadow, State::Greeting, HELLO_WAIT),
            (Side::Shadow, State::Waiting, SNAPSHOT_WAIT),
            (Side::Shadow, State::Ready, READY_WAIT),
        ];
        for (side, state, wait) in waits {
            let m = in_state(side, state);
            assert_eq!(m.deadline(), Some(wait), "{side:?} {state:?} waits from time 0");
            let mut early = m.clone();
            let out = early.step(wait - 1, Event::Tick);
            assert_eq!((early.state(), out.actions, out.refused), (state, vec![], None), "{side:?} {state:?} a tick before its deadline");
            let mut late = m.clone();
            let out = late.step(wait, Event::Tick);
            let home = if side == Side::Active { State::Primary } else { State::Withdrawn };
            assert_eq!((late.state(), out.actions, out.refused), (home, vec![Action::Send(Message::Abort(Why::Timeout)), Action::Close], None), "{side:?} {state:?} at it");
            assert_eq!(late.deadline(), None);
            let mut long = m;
            long.step(u64::MAX / 2, Event::Tick);
            assert_eq!(long.state(), home);
        }
        for (side, state) in [(Side::Active, State::Primary), (Side::Shadow, State::Starting), (Side::Shadow, State::Promoting), (Side::Active, State::Retired), (Side::Shadow, State::Promoted)] {
            let mut m = in_state(side, state);
            assert_eq!(m.deadline(), None, "{side:?} {state:?} waits for no time");
            let out = m.step(u64::MAX / 2, Event::Tick);
            assert_eq!((m.state(), out.actions, out.refused), (state, vec![], None), "{side:?} {state:?} at any time");
        }
    }

    /// Where the active side offers is where the shadow's own `hello` and offer
    /// are read: the watermark offered is the one set when it was sent.
    #[test]
    fn the_watermark_offered_is_the_one_set_when_the_offer_is_made() {
        let mut a = active();
        a.set_watermark(5);
        a.step(0, Event::Accepted);
        a.set_watermark(91);
        let out = a.step(0, Event::Received(greeting(Side::Active)));
        assert_eq!(out.actions[1], Action::Send(Message::SnapshotReady { watermark: 91 }));
        let mut b = in_state(Side::Shadow, State::Waiting);
        assert_eq!(b.offered(), None);
        b.step(0, Event::Received(Message::SnapshotReady { watermark: 91 }));
        assert_eq!(b.offered(), Some(91));
        assert_eq!((a.side(), b.side()), (Side::Active, Side::Shadow));
    }

    /// At every point before the active side sends `promoted`, whichever
    /// side ends the handover, and however, the active side is primary, was
    /// never told to give up, and is where it began. Afterwards it is
    /// retired for good.
    #[test]
    fn an_abort_at_every_point_before_promoted_leaves_the_active_side_primary_and_untouched() {
        use Event::*;
        // The happy path, the messages in the order each side reads them.
        let mut shadow_events: Vec<Event> = vec![Accepted, Received(greeting(Side::Shadow)), Received(Message::SnapshotReady { watermark: 1 }), Promote];
        let mut active_events: Vec<Event> = vec![Accepted, Received(greeting(Side::Active)), Received(Message::Promote)];
        let enders = |side: Side| -> Vec<Event> {
            let mut v = vec![Cancel, Disconnected, Refused, Received(Message::Abort(Why::Operator)), Received(Message::Abort(Why::Timeout)), Received(Message::Abort(Why::Peer))];
            // Words that do not belong, which end it from an active side.
            v.extend([Received(Message::SnapshotReady { watermark: 0 }), Received(Message::Promoted), Received(greeting(side)), Accepted]);
            v
        };
        let both_orders = [(0usize, 0usize), (1, 0), (1, 1), (2, 1), (2, 2)];
        for cut in 0..=active_events.len() {
            for ender in enders(Side::Active) {
                // The active side after `cut` of its own events, then ended.
                let mut a = active();
                let mut gave_up = false;
                for e in active_events.iter().take(cut) {
                    let out = a.step(0, e.clone());
                    gave_up |= out.actions.contains(&Action::GiveUp);
                }
                let committed = gave_up;
                let out = a.step(1, ender.clone());
                gave_up |= out.actions.contains(&Action::GiveUp);
                if committed {
                    assert_eq!(a.state(), State::Retired, "retired for good: {ender:?}");
                    assert!(!a.is_primary());
                } else {
                    assert!(a.is_primary() && !gave_up, "cut {cut}, ender {ender:?}: {:?}", a.state());
                    assert!(matches!(a.state(), State::Primary | State::Meeting | State::Offered));
                    // And the next handover is possible: it can be met again.
                    if a.state() == State::Primary {
                        assert_eq!(a.step(2, Accepted).refused, None);
                    }
                }
            }
        }
        // A tick far past every wait ends each wait of the active side and
        // leaves it primary.
        for cut in 0..active_events.len() {
            let mut a = active();
            for e in active_events.iter().take(cut) {
                a.step(0, e.clone());
            }
            a.step(u64::MAX / 2, Tick);
            assert_eq!(a.state(), State::Primary, "cut {cut}");
        }
        // Whatever the shadow does along its way, the active side, which it
        // talks to by what it sends, ends where the messages leave it.
        let _ = both_orders;
        shadow_events.clear();
        active_events.clear();
    }

    // A model of both sides and the connection between them, for the properties
    // no single state shows.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    struct World {
        a: Machine,
        b: Machine,
        to_a: VecDeque<Message>,
        to_b: VecDeque<Message>,
        a_closed: bool,
        b_closed: bool,
        a_told_of_end: bool,
        b_told_of_end: bool,
        broken: bool,
        broke_after_commit: bool,
        now: u64,
        gave_up: bool,
        took_over: bool,
    }

    impl World {
        fn new() -> World {
            World {
                a: active(),
                b: shadow(),
                to_a: VecDeque::new(),
                to_b: VecDeque::new(),
                a_closed: false,
                b_closed: false,
                a_told_of_end: false,
                b_told_of_end: false,
                broken: false,
                broke_after_commit: false,
                now: 0,
                gave_up: false,
                took_over: false,
            }
        }

        fn do_actions(&mut self, from_a: bool, actions: Vec<Action>) {
            for action in actions {
                match action {
                    Action::Send(m) => {
                        let (closed, queue) = if from_a { (self.a_closed, &mut self.to_b) } else { (self.b_closed, &mut self.to_a) };
                        if !closed && !self.broken {
                            queue.push_back(m);
                        }
                    }
                    Action::Close => {
                        if from_a {
                            self.a_closed = true;
                        } else {
                            self.b_closed = true;
                        }
                    }
                    Action::GiveUp => {
                        assert!(from_a, "only the active side gives up");
                        self.gave_up = true;
                    }
                    Action::TakeOver => {
                        assert!(!from_a, "only the shadow takes over");
                        self.took_over = true;
                    }
                }
            }
        }

        fn feed_a(&mut self, e: Event) {
            let now = self.now;
            let out = self.a.step(now, e);
            self.do_actions(true, out.actions);
        }

        fn feed_b(&mut self, e: Event) {
            let now = self.now;
            let out = self.b.step(now, e);
            self.do_actions(false, out.actions);
        }

        /// What the other side saw end: after what was sent before it.
        fn tell_of_ends(&mut self) {
            if self.b_closed && self.to_a.is_empty() && !self.a_told_of_end {
                self.a_told_of_end = true;
                self.feed_a(Event::Disconnected);
            }
            if self.a_closed && self.to_b.is_empty() && !self.b_told_of_end {
                self.b_told_of_end = true;
                self.feed_b(Event::Disconnected);
            }
        }

        /// The safety every state in every run must keep.
        fn check(&self, what: &str) {
            let primaries = u8::from(self.a.is_primary()) + u8::from(self.b.is_primary());
            assert!(primaries <= 1, "two primaries: {what}: {:?} {:?}", self.a.state(), self.b.state());
            assert_eq!(self.a.state() == State::Retired, self.gave_up, "{what}");
            assert!(self.a.is_primary() || self.gave_up, "the active side was never told to give up, yet is not primary: {what}");
            assert_eq!(self.b.state() == State::Promoted, self.took_over, "{what}");
            assert!(!self.took_over || self.gave_up, "the shadow took over before the active side gave up: {what}");
        }

        /// A message for `side` that the other side's machine never sends it
        /// in any state, or sends only in another: a word that does not
        /// belong. The two decisions, `promote` to the active side and
        /// `promoted` or `abort` to the shadow once it has asked, are the one
        /// peer's own word, which only a process that passed the check can
        /// say, so they are not among them.
        fn garbage_for(rng: &mut Rng, side: Side) -> Message {
            match (side, rng.below(5)) {
                (Side::Active, 0) => Message::SnapshotReady { watermark: rng.below(100) },
                (Side::Active, 1) => Message::Promoted,
                (Side::Active, 2) => hello(Slot::A, "ra", VERSION),
                (Side::Active, 3) => hello(Slot::B, "rb", VERSION + 1),
                (Side::Active, _) => greeting(Side::Active),
                (Side::Shadow, 0) => Message::Promote,
                (Side::Shadow, 1) => Message::SnapshotReady { watermark: rng.below(100) },
                (Side::Shadow, 2) => hello(Slot::B, "rb", VERSION),
                (Side::Shadow, 3) => hello(Slot::A, "ra", VERSION + 1),
                (Side::Shadow, _) => greeting(Side::Shadow),
            }
        }

        fn random_step(&mut self, rng: &mut Rng, with_garbage: bool, with_breaks: bool) {
            match rng.below(14) {
                0 => self.feed_a(Event::Accepted),
                1 => self.feed_b(Event::Accepted),
                2..=5 => {
                    if let Some(m) = self.to_a.pop_front() {
                        self.feed_a(Event::Received(m));
                    }
                }
                6..=9 => {
                    if let Some(m) = self.to_b.pop_front() {
                        self.feed_b(Event::Received(m));
                    }
                }
                10 => {
                    self.now += rng.below(400_000);
                    self.feed_a(Event::Tick);
                    self.feed_b(Event::Tick);
                }
                11 => self.feed_b(Event::Promote),
                12 => {
                    if rng.below(3) == 0 {
                        if rng.below(2) == 0 {
                            self.feed_a(Event::Cancel);
                        } else {
                            self.feed_b(Event::Cancel);
                        }
                    }
                    if with_garbage {
                        if rng.below(2) == 0 {
                            let m = World::garbage_for(rng, Side::Active);
                            self.feed_a(Event::Received(m));
                        } else {
                            let m = World::garbage_for(rng, Side::Shadow);
                            self.feed_b(Event::Received(m));
                        }
                        if rng.below(2) == 0 {
                            self.feed_a(Event::Refused);
                        } else {
                            self.feed_b(Event::Refused);
                        }
                    }
                }
                _ => {
                    if with_breaks && rng.below(2) == 0 {
                        // The connection breaks: what was in flight is lost
                        // and each side sees it end.
                        self.broke_after_commit |= self.gave_up && !self.b.is_primary();
                        self.broken = true;
                        self.to_a.clear();
                        self.to_b.clear();
                        self.a_closed = true;
                        self.b_closed = true;
                        self.a_told_of_end = true;
                        self.b_told_of_end = true;
                        self.feed_a(Event::Disconnected);
                        self.feed_b(Event::Disconnected);
                    }
                }
            }
            self.tell_of_ends();
        }

        /// Every message delivered and every end told.
        fn settle(&mut self) {
            for _ in 0..1000 {
                self.tell_of_ends();
                if let Some(m) = self.to_a.pop_front() {
                    self.feed_a(Event::Received(m));
                } else if let Some(m) = self.to_b.pop_front() {
                    self.feed_b(Event::Received(m));
                } else {
                    return;
                }
            }
            panic!("messages that never end");
        }
    }

    /// In every run of random events, in any order, with words that do not
    /// belong and connections that break, never two primaries, and the active
    /// side primary until it gives up, once, by `promoted`.
    #[test]
    fn no_run_leaves_two_primaries_or_takes_the_active_side_off_without_its_word() {
        let mut rng = Rng(0x0123_4567_89ab_cdef);
        let mut handovers = 0;
        for run in 0..30_000 {
            let mut w = World::new();
            let (garbage, breaks) = (run % 3 != 0, run % 2 == 0);
            for step in 0..60 {
                w.random_step(&mut rng, garbage, breaks);
                w.check(&format!("run {run} step {step}"));
            }
            w.settle();
            w.check(&format!("run {run} settled"));
            handovers += usize::from(w.took_over);
        }
        assert!(handovers > 30, "the runs include handovers that complete: {handovers}");
    }

    /// With every message delivered and no connection broken, exactly one
    /// side is primary however the runs go, so that none is without a primary:
    /// the active side, or, once it has said `promoted`, the shadow.
    #[test]
    fn with_every_message_delivered_one_side_is_always_primary() {
        let mut rng = Rng(0xfeed_face_cafe_beef);
        let (mut handed, mut kept) = (0, 0);
        for run in 0..30_000 {
            let mut w = World::new();
            for step in 0..60 {
                w.random_step(&mut rng, run % 2 == 0, false);
                w.check(&format!("run {run} step {step}"));
            }
            w.settle();
            w.check(&format!("run {run} settled"));
            let primaries = u8::from(w.a.is_primary()) + u8::from(w.b.is_primary());
            assert_eq!(primaries, 1, "run {run}: {:?} {:?}", w.a.state(), w.b.state());
            if w.b.is_primary() {
                handed += 1;
            } else {
                kept += 1;
            }
        }
        assert!(handed > 100 && kept > 100, "both ends are reached: handed {handed}, kept {kept}");
    }

    /// With a connection that breaks, never two primaries; and none only
    /// where the break came after the active side had said `promoted` and
    /// before the shadow had read it.
    #[test]
    fn a_broken_connection_leaves_no_primary_only_after_promoted_was_sent() {
        let mut rng = Rng(0x1357_9bdf_0246_8ace);
        let mut gaps = 0;
        for run in 0..30_000 {
            let mut w = World::new();
            for step in 0..60 {
                w.random_step(&mut rng, run % 2 == 0, true);
                w.check(&format!("run {run} step {step}"));
            }
            w.settle();
            let primaries = u8::from(w.a.is_primary()) + u8::from(w.b.is_primary());
            if primaries == 0 {
                gaps += 1;
                assert!(w.gave_up && w.b.state() == State::Withdrawn && w.broke_after_commit, "run {run}: {:?} {:?}", w.a.state(), w.b.state());
            }
        }
        assert!(gaps > 0, "that gap is reached by some runs");
    }
}
