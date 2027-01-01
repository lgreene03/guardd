//! What a session is told of once, and no more than so many times.

/// What each session was told of by one rule: each thing once, and so many in
/// all.
#[derive(Default)]
pub struct ToldOnce {
    once: policy::persist::Told,
    count: policy::disguise::Told,
}

impl ToldOnce {
    /// Whether `session` is told of `thing` now. `things` names them all, for
    /// the line that says a session has reached its most.
    pub fn first(&mut self, session: &str, thing: &str, rule: &str, things: &str) -> bool {
        if self.once.seen(session, thing) {
            return false;
        }
        if !self.count.room(session) {
            self.count.over += 1;
            return false;
        }
        if self.count.spend(session) {
            model::stderr_line!(
                "guardd: session {session} was told of {} {things} ({rule}), the most for one session; it is told of no more of them",
                policy::disguise::MAX_TOLD
            );
        }
        self.once.first(session, thing)
    }
}
