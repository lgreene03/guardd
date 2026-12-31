//! The connections open at once, counted so that no session can hold the
//! places its developer, or another account, is served from.

use std::collections::HashMap;

use control::broker::{Answer, Membership};
use model::ProcessKey;

/// Connections open at once before `guardd` has placed their askers, and
/// again at most as many of developers', every account's.
pub const MAX_OPEN: usize = 32;
/// Connections one account may have open at once in each of those, and its
/// sessions together.
pub const MAX_PER_ACCOUNT: usize = 8;
/// Connections one session may have open at once, and those of one account
/// whose session cannot be told, together.
pub const MAX_PER_SESSION: usize = 4;
/// Connections open at once from sessions and askers that cannot be told,
/// every account's.
pub const MAX_IN_SESSIONS: usize = 16;
/// Connections one process may have open at once before `guardd` has placed
/// it, so that no one process holds all of its account's. `guard-cred` opens
/// one.
pub const MAX_ARRIVING_PER_PROCESS: usize = 2;

/// Whose places were all held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Share {
    /// One process's, among its account's new connections.
    Process,
    Account,
    /// A session's, or those of its account's sessions together.
    Session,
}

/// Whose place a connection holds within its account.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Holder {
    /// Just accepted, for as long as `guardd` takes to say whose it is and
    /// never for as long as the asker chooses.
    Arriving(ProcessKey),
    /// Outside every session.
    Developer,
    Session(String),
    /// In a session or not: `guardd` could not say, or was not reached.
    Untold,
}

impl Holder {
    /// Whose place `guardd`'s answer about a connector gives it.
    pub fn from_answer(answer: Option<Answer>) -> Holder {
        match answer {
            Some(Answer::Identity { session: Membership::Outside, .. }) => Holder::Developer,
            Some(Answer::Identity { session: Membership::In(tag), .. }) => Holder::Session(tag.session),
            _ => Holder::Untold,
        }
    }

    /// Whether `other`'s places are counted with this one's.
    fn shares_with(&self, other: &Holder) -> bool {
        let kind = |h: &Holder| match h {
            Holder::Arriving(_) => Share::Process,
            Holder::Developer => Share::Account,
            Holder::Session(_) | Holder::Untold => Share::Session,
        };
        kind(self) == kind(other)
    }
}

#[derive(Debug, Default)]
pub struct Open(HashMap<(u32, Holder), usize>);

impl Open {
    /// How many are held, of any account's, that `these` picks; and of
    /// `uid`'s.
    fn held(&self, uid: u32, these: impl Fn(&Holder) -> bool) -> (usize, usize) {
        let of = |mine: bool| self.0.iter().filter(|((u, h), _)| these(h) && (!mine || *u == uid)).map(|(_, n)| n).sum();
        (of(false), of(true))
    }

    /// A place for a connection of `uid`'s, or whose places are all held.
    pub fn take(&mut self, uid: u32, holder: &Holder) -> Result<(), Share> {
        let key = (uid, holder.clone());
        let mine = self.0.get(&key).copied().unwrap_or(0);
        let (all, account) = self.held(uid, |h| h.shares_with(holder));
        let (room, share) = match holder {
            Holder::Session(_) | Holder::Untold => (mine < MAX_PER_SESSION && account < MAX_PER_ACCOUNT && all < MAX_IN_SESSIONS, Share::Session),
            Holder::Arriving(_) if mine >= MAX_ARRIVING_PER_PROCESS => (false, Share::Process),
            Holder::Arriving(_) | Holder::Developer => (account < MAX_PER_ACCOUNT && all < MAX_OPEN, Share::Account),
        };
        if !room {
            return Err(share);
        }
        self.0.insert(key, mine + 1);
        Ok(())
    }

    pub fn give(&mut self, uid: u32, holder: &Holder) {
        let key = (uid, holder.clone());
        if let Some(n) = self.0.get_mut(&key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.0.remove(&key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(n: usize) -> Holder {
        Holder::Session(format!("{n}.1"))
    }

    fn arriving(pid: u32) -> Holder {
        Holder::Arriving(ProcessKey { pid, generation: 1 })
    }

    /// Every place `holder` can take for `uid`.
    fn fill(o: &mut Open, uid: u32, holder: &Holder) -> usize {
        (0..1000).take_while(|_| o.take(uid, holder).is_ok()).count()
    }

    /// Every place new connections can take for `uid`, a process for each.
    fn fill_arriving(o: &mut Open, uid: u32) -> usize {
        (0..1000).take_while(|pid| o.take(uid, &arriving(*pid)).is_ok()).count()
    }

    #[test]
    fn a_sessions_places_are_apart_from_its_developers_and_from_another_sessions() {
        let mut o = Open::default();
        assert_eq!(fill(&mut o, 501, &session(1)), MAX_PER_SESSION);
        assert_eq!(fill(&mut o, 501, &session(2)), MAX_PER_SESSION, "another session's are its own");
        assert_eq!(fill(&mut o, 501, &session(3)), 0, "an account's sessions together have a bound");
        assert_eq!(fill(&mut o, 501, &Holder::Untold), 0, "which those that cannot be told share");
        assert_eq!(fill(&mut o, 501, &Holder::Developer), MAX_PER_ACCOUNT, "and the developer does not");
        assert_eq!(fill_arriving(&mut o, 501), MAX_PER_ACCOUNT);

        o.give(501, &session(1));
        assert_eq!(o.take(501, &session(2)), Err(Share::Session), "one session's bound still holds");
        assert_eq!(o.take(501, &session(3)), Ok(()));
    }

    #[test]
    fn every_accounts_sessions_together_leave_every_developer_served() {
        let mut o = Open::default();
        let held: usize = (0..200).map(|i| fill(&mut o, 600 + i as u32, &session(i)) + fill(&mut o, 600 + i as u32, &Holder::Untold)).sum();
        assert_eq!(held, MAX_IN_SESSIONS);
        assert_eq!(fill(&mut o, 501, &Holder::Developer), MAX_PER_ACCOUNT);
    }

    #[test]
    fn developers_and_arrivals_are_capped_for_each_account_and_together() {
        for (holder, fill) in [(Holder::Developer, (|o, uid| fill(o, uid, &Holder::Developer)) as fn(&mut Open, u32) -> usize), (arriving(0), fill_arriving)] {
            let mut o = Open::default();
            assert_eq!(fill(&mut o, 501), MAX_PER_ACCOUNT);
            assert_eq!(o.take(501, &holder), Err(Share::Account));
            assert_eq!(o.take(502, &holder), Ok(()), "another account's places are its own");
            o.give(501, &holder);
            assert_eq!(o.take(501, &holder), Ok(()));

            let mut o = Open::default();
            let held: usize = (600..800).map(|uid| fill(&mut o, uid)).sum();
            assert_eq!(held, MAX_OPEN);
            o.give(600, &holder);
            assert_eq!(o.take(900, &holder), Ok(()));
        }
    }

    #[test]
    fn one_process_cannot_hold_every_place_for_new_connections() {
        let mut o = Open::default();
        assert_eq!(fill(&mut o, 501, &arriving(7)), MAX_ARRIVING_PER_PROCESS);
        assert_eq!(o.take(501, &arriving(7)), Err(Share::Process));
        assert_eq!(o.take(501, &Holder::Arriving(ProcessKey { pid: 7, generation: 2 })), Ok(()), "a later process given the same pid");
        o.give(501, &arriving(7));
        assert_eq!(o.take(501, &arriving(7)), Ok(()));
    }

    #[test]
    fn a_place_given_back_leaves_nothing_and_one_never_taken_gives_none() {
        let mut o = Open::default();
        o.give(501, &session(1));
        assert_eq!(o.take(501, &session(1)), Ok(()));
        o.give(501, &session(1));
        assert!(o.0.is_empty());
    }

    #[test]
    fn only_an_asker_guardd_puts_outside_every_session_takes_the_developers_place() {
        use control::broker::IdentityRefusal;
        for answer in [None, Some(Answer::Refused { why: IdentityRefusal::Gone }), Some(Answer::Recorded {}), Some(Answer::NotRemembered {})] {
            assert_eq!(Holder::from_answer(answer), Holder::Untold);
        }
    }
}
