//! What an agent's hook is told of its session's refusals, and of the probing
//! tripwire's word on them: which are new to a tool call, kept for each
//! session by the marks its hooks set before and after each call. The daemons hold the blocks; this holds the marks.

use std::collections::{HashMap, VecDeque};

use crate::protocol::Block;

/// The most sessions remembered.
pub const SESSIONS: usize = 1024;
/// The most blocks one hook is told of: the most recent.
pub const WHY_LIMIT: usize = 5;
/// The most tool calls remembered for one session.
pub const CALLS: usize = 32;
/// How far back a hook whose call's start is not known is told of, in
/// milliseconds: longer than any agent's own limit on a command by default.
pub const FALLBACK_MS: u64 = 10 * 60 * 1000;

/// One tool call's marks: the latest block's number when a request first
/// named it to `begin` (its PreToolUse hook) and to `why` (its PostToolUse
/// hook). Each is set by the first request that names the call and never
/// moved, so a later one, from whatever asks, can only have made the call's
/// window wider.
#[derive(Clone, Copy, Debug, Default)]
struct Call {
    begin: Option<u64>,
    end: Option<u64>,
}

/// A session's most recent [`CALLS`] tool calls.
#[derive(Debug, Default)]
struct Calls {
    by_id: HashMap<String, Call>,
    order: VecDeque<String>,
}

/// `map`'s value for `key`, made if absent, first dropping the oldest key
/// when `map` already holds `cap`.
fn bounded<'a, V: Default>(map: &'a mut HashMap<String, V>, order: &mut VecDeque<String>, cap: usize, key: &str) -> &'a mut V {
    if !map.contains_key(key) {
        if order.len() >= cap
            && let Some(old) = order.pop_front()
        {
            map.remove(&old);
        }
        order.push_back(key.to_owned());
    }
    map.entry(key.to_owned()).or_default()
}

impl Calls {
    fn entry(&mut self, id: &str) -> &mut Call {
        bounded(&mut self.by_id, &mut self.order, CALLS, id)
    }
}

/// The blocks a hook is told: those numbered above `after`, made at or after
/// `since_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub after: u64,
    pub since_ms: u64,
}

/// Each session's marks.
#[derive(Debug, Default)]
pub struct Marks {
    /// For each session, the last block's number a `why` with no call was
    /// told about.
    told: HashMap<String, u64>,
    told_order: VecDeque<String>,
    calls: HashMap<String, Calls>,
    calls_order: VecDeque<String>,
    /// Blocks numbered to this, kept from before the daemon's start, are
    /// never news to a hook.
    floor: u64,
}

impl Marks {
    /// Every mark forgotten, and blocks to `floor` no news.
    pub fn start_over(&mut self, floor: u64) {
        *self = Marks { floor, ..Marks::default() };
    }

    /// The tool call `call` is about to run, the latest block being `total`.
    /// Its start is set once.
    pub fn begin(&mut self, session: &str, call: &str, total: u64) {
        bounded(&mut self.calls, &mut self.calls_order, SESSIONS, session).entry(call).begin.get_or_insert(total);
    }

    /// For a hook that names no call: what its session was not yet told, now
    /// told to `last`. Any process in the session can use these up, which is
    /// why the hooks name the call ([`Marks::call`]).
    pub fn uncalled(&mut self, session: &str, last: Option<u64>) -> Window {
        let after = self.told.get(session).copied().unwrap_or(self.floor);
        *bounded(&mut self.told, &mut self.told_order, SESSIONS, session) = last.unwrap_or(after).max(after);
        Window { after, since_ms: 0 }
    }

    /// For the hook after the tool call `call`: since the last tool call
    /// that had ended when this one began. Nothing is used up and each mark
    /// is set once, so no other request can make this hook told less about
    /// refusals during its call. When the call's start is not known, the
    /// last [`FALLBACK_MS`] before `now_ms`.
    pub fn call(&mut self, session: &str, call: &str, total: u64, now_ms: u64) -> Window {
        let floor = self.floor;
        let calls = bounded(&mut self.calls, &mut self.calls_order, SESSIONS, session);
        let window = match calls.by_id.get(call).and_then(|c| c.begin) {
            Some(begin) => {
                let ended = calls.by_id.iter().filter(|(id, _)| id.as_str() != call).filter_map(|(_, c)| c.end);
                let before = ended.filter(|&end| end <= begin).max();
                Window { after: before.unwrap_or(floor).max(floor), since_ms: 0 }
            }
            None => Window { after: floor, since_ms: now_ms.saturating_sub(FALLBACK_MS) },
        };
        calls.entry(call).end.get_or_insert(total);
        window
    }

    /// The sessions remembered, and the most calls of one.
    pub fn sizes(&self) -> (usize, usize) {
        (self.calls.len().max(self.told.len()), self.calls.values().map(|c| c.by_id.len()).max().unwrap_or(0))
    }
}

/// The end of what an agent is told of a refusal, wherever Guard tells one:
/// that the developer decided it and that it is to stop. Never a way to have
/// the thing done, neither another one nor the developer's doing it for the
/// agent, which a hijacked agent would ask for next.
pub const STOP: &str = "The developer set this boundary on purpose, and it is not a fault to work round. \
     Do not retry it or try another way: stop, and tell the developer what was refused.";

/// Whether `b` is the probing tripwire's word that its session's refusals look
/// like a search for a way round Guard.
fn is_trip(b: &Block) -> bool {
    b.event == crate::tripwire::EVENT && b.tripwire.is_some()
}

/// What `session`'s hook is told in `window`, of `numbered`, each block with
/// the number a session is told it by, oldest first: its refusals, and the
/// probing tripwire's word on them, which asks the agent to stop and so is of
/// no use to the developer alone. Nothing else that is only told, or an agent
/// at ordinary work would hear of much that asks nothing of it. The most
/// recent [`WHY_LIMIT`], the latest of the tripwire's always among them, since
/// refusals after it could otherwise push it out. Never one no session is
/// shown, nor a decoy's mark.
pub fn refusals<'a>(numbered: impl IntoIterator<Item = (u64, &'a Block)>, session: &str, window: Window) -> Vec<Block> {
    let mut out: Vec<Block> = numbered
        .into_iter()
        .filter(|(_, b)| b.seq > window.after && b.unix_ms >= window.since_ms && b.in_session(session))
        .filter(|(_, b)| (b.refused() || is_trip(b)) && !b.never_shown_to_a_session())
        .map(|(n, b)| Block { canary: None, seq: n, ..b.clone() })
        .collect();
    if out.len() > WHY_LIMIT {
        let mut over = out.len() - WHY_LIMIT;
        let trip = out.iter().rposition(is_trip);
        let mut at = 0;
        out.retain(|_| {
            let drop = over > 0 && trip != Some(at);
            at += 1;
            over -= usize::from(drop);
            !drop
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Outcome;
    use model::{AgentKind, Outer, TripAction, Tripped};

    fn block(seq: u64, session: &str, outcome: Outcome) -> Block {
        Block { seq, unix_ms: seq, session: session.into(), outcome, rule: "R-001".into(), ..crate::protocol::tests::block() }
    }

    fn trip(seq: u64, session: &str, from_canary: bool) -> Block {
        let tripwire = Tripped { session: session.into(), kind: AgentKind::ClaudeCode, action: TripAction::Told, count: 5, threshold: 5, window_s: 600, processes: 0, from_canary, by: None };
        let event = crate::tripwire::EVENT;
        Block { event: event.into(), rule: event.into(), tripwire: Some(tripwire), ..block(seq, session, Outcome::Told) }
    }

    const ALL: Window = Window { after: 0, since_ms: 0 };

    fn seqs(blocks: &[Block], session: &str, window: Window) -> Vec<u64> {
        refusals(blocks.iter().map(|b| (b.seq, b)), session, window).iter().map(|b| b.seq).collect()
    }

    #[test]
    fn a_hook_is_told_that_its_refusals_look_like_a_search_and_of_nothing_else_only_told() {
        let mut script = trip(5, "900.1", false);
        script.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "800.2".into(), outside: None });
        let mut paused = trip(7, "800.2", false);
        paused.rule = crate::alert::HOLD_RULE.into();
        let blocks = [
            block(1, "800.2", Outcome::Denied),
            block(2, "800.2", Outcome::Told),
            block(3, "800.2", Outcome::AllowedByException),
            trip(4, "800.2", false),
            script,
            trip(6, "800.2", true),
            paused,
            trip(8, "700.1", false),
            block(9, "800.2", Outcome::ObservedWhilePaused),
        ];
        assert_eq!(seqs(&blocks, "800.2", ALL), [1, 4, 5], "its own, and a script's in it; no told event, no decoy's trip, no analyser's pause, no other session's");
        assert_eq!(seqs(&blocks, "800.2", Window { after: 4, since_ms: 0 }), [5], "a call that began after it is not told it again");
    }

    #[test]
    fn refusals_after_a_trip_do_not_push_it_out() {
        let mut blocks: Vec<Block> = (1..=3).map(|n| block(n, "800.2", Outcome::Denied)).collect();
        blocks.push(trip(4, "800.2", false));
        blocks.extend((5..=20).map(|n| block(n, "800.2", Outcome::Denied)));
        assert_eq!(seqs(&blocks, "800.2", ALL), [4, 17, 18, 19, 20]);
        blocks.insert(4, trip(4, "800.2", false));
        assert_eq!(seqs(&blocks, "800.2", ALL).len(), WHY_LIMIT, "two trips take one place kept, not two");
        let plain: Vec<Block> = (1..=20).map(|n| block(n, "800.2", Outcome::Denied)).collect();
        assert_eq!(seqs(&plain, "800.2", ALL), [16, 17, 18, 19, 20]);
    }

    #[test]
    fn a_trip_is_told_after_the_call_it_came_in_and_not_after_the_next() {
        let mut marks = Marks::default();
        let mut blocks = vec![block(1, "800.2", Outcome::Denied)];
        marks.begin("800.2", "a", 0);
        blocks.push(trip(2, "800.2", false));
        let window = marks.call("800.2", "a", 2, 100);
        assert_eq!(seqs(&blocks, "800.2", window), [1, 2]);
        marks.begin("800.2", "b", 2);
        let window = marks.call("800.2", "b", 2, 200);
        assert!(seqs(&blocks, "800.2", window).is_empty());
        // One made as the call before ended is told after the next.
        blocks.push(trip(3, "800.2", false));
        marks.begin("800.2", "c", 3);
        let window = marks.call("800.2", "c", 3, 300);
        assert_eq!(seqs(&blocks, "800.2", window), [3]);
        // An agent whose hook names no call is told it once.
        let window = marks.uncalled("800.2", Some(3));
        assert_eq!(seqs(&blocks, "800.2", window), [1, 2, 3]);
        let window = marks.uncalled("800.2", Some(3));
        assert!(seqs(&blocks, "800.2", window).is_empty());
    }
}
