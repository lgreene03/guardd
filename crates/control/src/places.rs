//! Whose share of a control socket's places each client counts against, for
//! both daemons, so that no session keeps its developer from an answer and
//! no account another's.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Clients served at once of every account's sessions beyond their
/// reserves, root's apart.
pub const MAX_CLIENTS: usize = 32;
/// Clients served at once of one account outside every session, and as many
/// not yet placed.
pub const PER_ACCOUNT: usize = 4;
/// Connections of one account accepted and not yet placed, at once.
pub const ARRIVING: usize = 8;
/// Clients served at once of one agent session, a script's inside it
/// counted with it, so that one session cannot keep another's hooks from
/// an answer.
pub const PER_SESSION: usize = 4;
/// Clients served at once of every session of one account, and of its
/// processes not yet placed, together, the reserves below among them: at
/// this, the account's sessions together refuse even a new session's first
/// hook.
pub const SESSIONS_PER_ACCOUNT: usize = 16;
/// Of those, the first of each session, and of each account's callers not
/// yet placed, are its own, never counted in [`MAX_CLIENTS`], so other
/// accounts' sessions cannot refuse an agent's hooks or a caller still
/// being placed, nor can one of the account's own sessions alone; its
/// sessions together can, at [`SESSIONS_PER_ACCOUNT`].
pub const SESSION_RESERVE: usize = 2;

/// Whose share a place is of. A connection lineage cannot place at once is
/// taken as arriving, by its account alone, and moved once lineage has
/// placed it: so a session's child whose fork is still queued is never
/// counted as the developer's own, and one still found nowhere counts apart
/// from the developer's too, with the account's sessions. A caller that
/// cannot be told counts as `u32::MAX`, which names no account.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    Arriving(u32),
    Outside(u32),
    Session(u32, String),
    Unplaced(u32),
}

impl Key {
    /// The share `tag`'s session, of `uid`, counts against: a script's
    /// started inside an agent's session, which has a session of its own,
    /// counts with that agent's; any other with its own, an agent's inside a
    /// remote login among them, so the agents of one login do not share one
    /// share.
    pub fn of_session(uid: u32, tag: &model::AgentTag) -> Key {
        let session = match &tag.outer {
            Some(o) if tag.kind.is_script() && o.kind.is_agent() => &o.session,
            _ => &tag.session,
        };
        Key::Session(uid, session.clone())
    }

    fn uid(&self) -> u32 {
        match self {
            Key::Arriving(u) | Key::Outside(u) | Key::Session(u, _) | Key::Unplaced(u) => *u,
        }
    }

    /// Whether this share is one of `uid`'s sessions', or not yet placed.
    fn in_sessions_of(&self, uid: u32) -> bool {
        matches!(self, Key::Session(u, _) | Key::Unplaced(u) if *u == uid)
    }
}

/// The places in use: at most [`ARRIVING`] of one account arriving,
/// [`PER_ACCOUNT`] of its own outside every session, [`PER_SESSION`] of
/// each session, and [`MAX_CLIENTS`] of every account's sessions and
/// callers not yet placed beyond each session's and each account's callers'
/// [`SESSION_RESERVE`], root's apart. An account's own places, its arriving
/// ones and those reserves are never counted in that total, so no other
/// account can keep the developer, or root, from an answer, and no session can while
/// lineage places its processes in it or as not yet placed: every one it
/// saw start, and an orphan the seed found, what ran below it then, and
/// what any of them starts. A session's process lineage records outside
/// every session, through another program it had start it or an orphan
/// that made itself its own group's leader before a restart, with what runs
/// below it, counts as the developer's, as it is judged so for enforcement
/// too. An orphan that leads no group of its own, which lineage records
/// outside every session but cannot show is, and what runs below it, is the
/// one counted above as not yet placed, with the account's sessions.
#[derive(Default)]
pub struct Places {
    held: Mutex<HashMap<Key, usize>>,
}

/// One place, given back when dropped: when its client ends, panics, or
/// never starts. None once given up.
pub struct Place {
    places: Arc<Places>,
    key: Option<Key>,
}

impl Places {
    pub fn take(self: &Arc<Self>, key: Key) -> Result<Place, String> {
        let mut held = lock(&self.held);
        admit(&held, &key)?;
        *held.entry(key.clone()).or_default() += 1;
        Ok(Place { places: Arc::clone(self), key: Some(key) })
    }
}

/// Whether one more place of `key`'s share may be taken.
fn admit(held: &HashMap<Key, usize>, key: &Key) -> Result<(), String> {
    let mine = held.get(key).copied().unwrap_or(0);
    match key {
        Key::Arriving(_) if mine >= ARRIVING => return Err(format!("too many clients of this account arriving at once ({ARRIVING})")),
        Key::Session(..) if mine >= PER_SESSION => return Err(format!("too many clients of this session ({PER_SESSION})")),
        Key::Outside(_) | Key::Unplaced(_) if mine >= PER_ACCOUNT => return Err(format!("too many clients of this account ({PER_ACCOUNT})")),
        _ => {}
    }
    let uid = key.uid();
    if !key.in_sessions_of(uid) {
        return Ok(());
    }
    // The account's sessions' and callers' not yet placed, together.
    let account: usize = held.iter().filter(|(k, _)| k.in_sessions_of(uid)).map(|(_, n)| n).sum();
    if account >= SESSIONS_PER_ACCOUNT {
        return Err(format!("too many clients of this account's sessions ({SESSIONS_PER_ACCOUNT})"));
    }
    // Within each share's reserve, never counted in the total; beyond it,
    // counted.
    if uid == 0 || mine < SESSION_RESERVE {
        return Ok(());
    }
    let beyond: usize = held
        .iter()
        .filter(|(k, _)| k.uid() != 0 && k.in_sessions_of(k.uid()))
        .map(|(_, n)| n.saturating_sub(SESSION_RESERVE))
        .sum();
    if beyond >= MAX_CLIENTS {
        return Err(format!("too many clients ({MAX_CLIENTS})"));
    }
    Ok(())
}

/// One fewer place of `key`'s share.
fn release(held: &mut HashMap<Key, usize>, key: &Key) {
    if let Some(n) = held.get_mut(key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            held.remove(key);
        }
    }
}

impl Place {
    /// This place moved to `key`'s share, or given up, and why, where that
    /// share is full.
    pub fn rekey(mut self, key: Key) -> Result<Place, String> {
        let mut held = lock(&self.places.held);
        if let Some(old) = self.key.take() {
            if old == key {
                self.key = Some(old);
                drop(held);
                return Ok(self);
            }
            release(&mut held, &old);
        }
        admit(&held, &key)?;
        *held.entry(key.clone()).or_default() += 1;
        self.key = Some(key);
        drop(held);
        Ok(self)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            release(&mut lock(&self.places.held), &key);
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_thread_that_never_starts_gives_its_place_back() {
        let places = Arc::new(Places::default());
        let place = places.take(Key::Arriving(501)).expect("a place");
        let never_run = move || drop(place);
        drop(never_run);
        assert!(lock(&places.held).is_empty());
    }

    /// Each account has its own share, its sessions' and those not yet
    /// placed apart from its own, and root's places are counted apart from
    /// every other account's.
    #[test]
    fn places_are_shared_out_by_account_and_session() {
        let p = Arc::new(Places::default());
        let full = format!("too many clients of this account ({PER_ACCOUNT})");
        let dev: Vec<Place> = (0..PER_ACCOUNT).map(|_| p.take(Key::Outside(501)).expect("a place")).collect();
        assert_eq!(p.take(Key::Outside(501)).err(), Some(full.clone()));
        let sessions: Vec<Place> = (0..PER_SESSION).map(|_| p.take(Key::Session(501, "700.3".into())).expect("a session's own place")).collect();
        assert_eq!(p.take(Key::Session(501, "700.3".into())).err(), Some(format!("too many clients of this session ({PER_SESSION})")));
        let unplaced: Vec<Place> = (0..PER_ACCOUNT).map(|_| p.take(Key::Unplaced(501)).expect("a place not yet placed")).collect();
        assert_eq!(p.take(Key::Unplaced(501)).err(), Some(full));
        let many = fill_the_total(&p);
        // A fresh account's session's reserve, then nothing more of it; and
        // its other session's reserve, and its callers' not yet placed.
        let total = Some(format!("too many clients ({MAX_CLIENTS})"));
        let reserve: Vec<Place> = (0..SESSION_RESERVE).map(|_| p.take(Key::Session(5000, "1.1".into())).expect("its reserve")).collect();
        assert_eq!(p.take(Key::Session(5000, "1.1".into())).err(), total);
        let other: Vec<Place> = (0..SESSION_RESERVE).map(|_| p.take(Key::Session(5000, "2.1".into())).expect("another session's reserve")).collect();
        let callers: Vec<Place> = (0..SESSION_RESERVE).map(|_| p.take(Key::Unplaced(5000)).expect("its callers' reserve")).collect();
        assert_eq!(p.take(Key::Unplaced(5000)).err(), total);
        let roots: Vec<Place> = (0..PER_ACCOUNT).map(|_| p.take(Key::Outside(0)).expect("root's own place")).collect();
        assert_eq!(roots.len(), PER_ACCOUNT);
        drop(many);
        assert!(p.take(Key::Session(5000, "1.1".into())).is_ok(), "a place given back is free again");
        drop((dev, sessions, unplaced, reserve, other, callers));
    }

    /// Other accounts' sessions, sixteen places each, until the total
    /// beyond their reserves is full.
    fn fill_the_total(p: &Arc<Places>) -> Vec<Place> {
        let mut held = Vec::new();
        for uid in 600..700u32 {
            for s in 0..(SESSIONS_PER_ACCOUNT / PER_SESSION) as u32 {
                for _ in 0..PER_SESSION {
                    match p.take(Key::Session(uid, format!("{s}.1"))) {
                        Ok(place) => held.push(place),
                        Err(e) => {
                            assert_eq!(e, format!("too many clients ({MAX_CLIENTS})"));
                            return held;
                        }
                    }
                }
            }
        }
        panic!("the total never filled");
    }

    /// Other accounts' sessions that
    /// fill the total, and one of the developer's own sessions holding all
    /// its places, refuse neither another of the developer's agents' hooks
    /// nor its callers not yet placed, each within its own reserve.
    #[test]
    fn other_accounts_sessions_never_refuse_the_developers_agents_hooks() {
        let p = Arc::new(Places::default());
        let total = Some(format!("too many clients ({MAX_CLIENTS})"));
        let hostile: Vec<Place> = (0..PER_SESSION).map(|_| p.take(Key::Session(501, "700.3".into())).expect("the hostile session's own")).collect();
        let others = fill_the_total(&p);
        let hooks: Vec<Place> = (0..SESSION_RESERVE).map(|_| p.take(Key::Session(501, "800.3".into())).expect("another agent's hook")).collect();
        assert_eq!(p.take(Key::Session(501, "800.3".into())).err(), total, "beyond its reserve");
        let unplaced: Vec<Place> = (0..SESSION_RESERVE).map(|_| p.take(Key::Unplaced(501)).expect("a caller not yet placed")).collect();
        assert_eq!(p.take(Key::Unplaced(501)).err(), total, "beyond theirs");
        assert!(p.take(Key::Session(501, "900.3".into())).is_ok(), "a third agent's hook all the same");
        drop((others, hooks, unplaced, hostile));
    }

    /// A share's first `SESSION_RESERVE` places are
    /// kept outside the total, so a hundred accounts' reserves, held, leave
    /// the places beyond them all of `MAX_CLIENTS`, as with none held.
    #[test]
    fn the_reserves_are_kept_outside_the_total() {
        let fresh = fill_the_total(&Arc::new(Places::default())).len();
        let p = Arc::new(Places::default());
        let reserves: Vec<Place> = (700..800u32)
            .flat_map(|uid| (0..SESSION_RESERVE).map(move |_| Key::Session(uid, "9.9".into())))
            .map(|key| p.take(key).expect("a reserve, never refused"))
            .collect();
        assert_eq!(reserves.len(), 100 * SESSION_RESERVE);
        assert_eq!(fill_the_total(&p).len(), fresh, "the reserves held take nothing from the total");
    }

    /// Accounts that fill every shared place,
    /// four of them at their own share and their sessions', keep neither the
    /// developer nor root from an answer, arriving or placed.
    #[test]
    fn other_accounts_cannot_fill_the_developers_or_roots_places() {
        let p = Arc::new(Places::default());
        let mut held = fill_the_total(&p);
        for uid in 601..=(600 + (MAX_CLIENTS / PER_SESSION) as u32) {
            for _ in 0..PER_ACCOUNT {
                held.push(p.take(Key::Outside(uid)).expect("each account's own"));
            }
        }
        let dev = p.take(Key::Arriving(501)).expect("the developer arrives");
        assert!(dev.rekey(Key::Outside(501)).is_ok(), "and is placed outside every session");
        assert!(p.take(Key::Outside(0)).is_ok(), "root too");
    }

    /// A place is taken as arriving, by its account, and
    /// moved to the share its caller is placed in, or given up where that
    /// share is full, never left counted.
    #[test]
    fn an_arriving_place_moves_to_its_callers_share_or_is_given_up() {
        let p = Arc::new(Places::default());
        let arriving: Vec<Place> = (0..ARRIVING).map(|_| p.take(Key::Arriving(501)).expect("arriving")).collect();
        assert_eq!(p.take(Key::Arriving(501)).err(), Some(format!("too many clients of this account arriving at once ({ARRIVING})")));
        let mut moved = Vec::new();
        let mut turned = 0;
        for a in arriving {
            match a.rekey(Key::Unplaced(501)) {
                Ok(m) => moved.push(m),
                Err(e) => {
                    assert_eq!(e, format!("too many clients of this account ({PER_ACCOUNT})"));
                    turned += 1;
                }
            }
        }
        assert_eq!((moved.len(), turned), (PER_ACCOUNT, ARRIVING - PER_ACCOUNT));
        let held = lock(&p.held).clone();
        assert_eq!(held, HashMap::from([(Key::Unplaced(501), PER_ACCOUNT)]), "nothing left arriving, nothing counted twice");
        drop(moved);
        assert!(lock(&p.held).is_empty());
    }
}
