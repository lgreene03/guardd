//! What macOS's proxy adds to the agent protocol's judging, which both
//! platforms share (`policy::agent`): a connection bound for judging must
//! begin with a bind for signing in, since Apple's `ssh` sends one first on
//! every connection it makes itself
//! (measured on macOS 26), and a `-R` socket's far side sends none; and each
//! session `ssh` process is given one such connection, refused any later one,
//! since ordinary use makes no second.

use std::collections::{HashMap, HashSet, VecDeque};

use control::agent::Refusal;
use model::ProcessKey;
use policy::agent::{self, Ended, Step};

/// What one message of a judged connection comes to on macOS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Judged {
    /// As `policy::agent` judges it.
    Step(Step),
    /// The connection ends: refused for this, the client answered failure.
    End(Refusal),
}

/// Judge `body`, the connection's message, `first` if no message came
/// before it: the shared judging, but the first must be a bind for signing
/// in, else the connection ends.
pub fn judge(binding: &agent::Binding, body: &[u8], own: &[Vec<u8>], first: bool) -> Judged {
    match binding.judge(body, own) {
        Step::End(e) if first => Judged::End(ended(e)),
        step @ Step::Bind { .. } => Judged::Step(step),
        _ if first => Judged::End(Refusal::Unbound),
        step => Judged::Step(step),
    }
}

/// What a refused request was, by its number.
pub fn refusal_of(body: &[u8]) -> Refusal {
    match body.first() {
        Some(&(agent::ADD_IDENTITY | agent::ADD_ID_CONSTRAINED | agent::ADD_SMARTCARD_KEY | agent::ADD_SMARTCARD_KEY_CONSTRAINED)) => Refusal::Add,
        Some(&(agent::REMOVE_IDENTITY | agent::REMOVE_ALL_IDENTITIES | agent::REMOVE_SMARTCARD_KEY)) => Refusal::Remove,
        Some(&(agent::LOCK | agent::UNLOCK)) => Refusal::Lock,
        Some(&agent::SIGN_REQUEST) => Refusal::Signature,
        _ => Refusal::Other,
    }
}

/// The refusal an ended connection stands for.
pub fn ended(e: Ended) -> Refusal {
    match e {
        Ended::Forwarding => Refusal::Forwarding,
        Ended::ThisMachine => Refusal::ThisMachine,
        Ended::BadBind => Refusal::BadBind,
    }
}

/// What a connection's first message was refused for, when the connection
/// is refused whole because its `ssh` had its one already: a bind for
/// forwarding is told as forwarding, which is what `ssh -A` sends there;
/// anything else as a second connection.
pub fn again(first: &[u8]) -> Refusal {
    match first.split_first() {
        Some((&agent::EXTENSION, rest)) if matches!(agent::extension(rest), agent::Extension::Bind(b) if b.forwarding) => Refusal::Forwarding,
        _ => Refusal::Again,
    }
}

/// The most `ssh` processes remembered as having had their connection; the
/// oldest is forgotten past it, which gives that one, if it still runs, one
/// more.
pub const MAX_GRANTS: usize = 4096;

/// The most refusals of one process told to `guardd`, over all its
/// connections, so that a forwarded socket's far side, opening one
/// connection after another, cannot fill the block history.
pub const MAX_TOLD_PER_PROCESS: usize = 16;

/// The `ssh` processes, by process key, that have had their one bound
/// connection, and how many of each one's refusals were told.
#[derive(Debug, Default)]
pub struct Grants {
    given: HashSet<ProcessKey>,
    order: VecDeque<ProcessKey>,
    told: HashMap<ProcessKey, usize>,
}

impl Grants {
    /// Whether a refusal of `key`'s may be told to `guardd`: true for its
    /// first [`MAX_TOLD_PER_PROCESS`], false after. The count is kept for at
    /// most [`MAX_GRANTS`] processes, and begins again for all past that.
    pub fn tell(&mut self, key: ProcessKey) -> bool {
        if self.told.len() >= MAX_GRANTS && !self.told.contains_key(&key) {
            self.told.clear();
        }
        let n = self.told.entry(key).or_insert(0);
        if *n >= MAX_TOLD_PER_PROCESS {
            return false;
        }
        *n += 1;
        true
    }

    /// Whether `key` may have a bound connection now: true the first time,
    /// false after.
    pub fn take(&mut self, key: ProcessKey) -> bool {
        if !self.given.insert(key) {
            return false;
        }
        self.order.push_back(key);
        while self.order.len() > MAX_GRANTS {
            if let Some(old) = self.order.pop_front() {
                self.given.remove(&old);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy::agent::build::{bind, bind_for, hostkey, sign, userauth_data};
    use policy::agent::{ADD_IDENTITY, ADD_ID_CONSTRAINED, EXTENSION, LOCK, REMOVE_ALL_IDENTITIES, REMOVE_IDENTITY, REQUEST_IDENTITIES, SIGN_REQUEST, UNLOCK};

    /// A connection's first message must be a bind for signing in: the
    /// list of keys first, as a `-R` socket's far side asks, ends it, and so
    /// does anything else; a bind for forwarding or naming this Mac ends it
    /// as the shared judging says.
    #[test]
    fn the_first_message_must_be_a_bind_for_signing_in() {
        let b = agent::Binding::default();
        let own = vec![hostkey(9)];
        assert_eq!(judge(&b, &bind(0), &own, true), Judged::Step(Step::Bind { hostkey: hostkey(1), session_id: vec![7; 32] }));
        assert_eq!(judge(&b, &[REQUEST_IDENTITIES], &own, true), Judged::End(Refusal::Unbound));
        assert_eq!(judge(&b, &[ADD_IDENTITY, 1], &own, true), Judged::End(Refusal::Unbound));
        assert_eq!(judge(&b, &sign(&userauth_data(&[7; 32], b"publickey", None)), &own, true), Judged::End(Refusal::Unbound));
        assert_eq!(judge(&b, &bind(1), &own, true), Judged::End(Refusal::Forwarding));
        assert_eq!(judge(&b, &bind(2), &own, true), Judged::End(Refusal::BadBind));
        assert_eq!(judge(&b, &bind_for(&hostkey(9), &[7; 32], 0), &own, true), Judged::End(Refusal::ThisMachine));
        let mut query = vec![EXTENSION];
        query.extend(policy::agent::build::s(b"query"));
        assert_eq!(judge(&b, &query, &own, true), Judged::End(Refusal::Unbound));
    }

    /// After the bind, the shared judging alone.
    #[test]
    fn after_the_bind_the_shared_judging_decides() {
        let mut b = agent::Binding::default();
        b.answered(hostkey(1), vec![7; 32], &[agent::SUCCESS]);
        assert_eq!(judge(&b, &[REQUEST_IDENTITIES], &[], false), Judged::Step(Step::Pass));
        assert_eq!(judge(&b, &sign(&userauth_data(&[7; 32], b"publickey", None)), &[], false), Judged::Step(Step::Pass));
        assert!(matches!(judge(&b, &[LOCK], &[], false), Judged::Step(Step::Refuse(_))));
        assert_eq!(judge(&b, &bind(0), &[], false), Judged::Step(Step::End(Ended::BadBind)));
        assert_eq!(judge(&b, &bind(1), &[], false), Judged::Step(Step::End(Ended::Forwarding)));
    }

    #[test]
    fn each_refused_request_is_named_by_its_number() {
        for (body, r) in [
            (&[ADD_IDENTITY][..], Refusal::Add),
            (&[ADD_ID_CONSTRAINED], Refusal::Add),
            (&[20], Refusal::Add),
            (&[26], Refusal::Add),
            (&[REMOVE_IDENTITY], Refusal::Remove),
            (&[REMOVE_ALL_IDENTITIES], Refusal::Remove),
            (&[21], Refusal::Remove),
            (&[LOCK], Refusal::Lock),
            (&[UNLOCK], Refusal::Lock),
            (&[SIGN_REQUEST, 1], Refusal::Signature),
            (&[EXTENSION], Refusal::Other),
            (&[200], Refusal::Other),
            (&[], Refusal::Other),
        ] {
            assert_eq!(refusal_of(body), r, "{body:?}");
        }
        assert_eq!(ended(Ended::Forwarding), Refusal::Forwarding);
        assert_eq!(again(&bind(1)), Refusal::Forwarding, "ssh -A's forwarded channel");
        assert_eq!(again(&bind(0)), Refusal::Again);
        assert_eq!(again(&[REQUEST_IDENTITIES]), Refusal::Again);
    }

    /// One bound connection for each `ssh` process, by its key: a new image
    /// at the same pid is another process; the oldest is forgotten past the
    /// bound.
    #[test]
    fn each_ssh_process_has_one_bound_connection() {
        let key = |pid, generation| ProcessKey { pid, generation };
        let mut g = Grants::default();
        assert!(g.take(key(812, 1)));
        assert!(!g.take(key(812, 1)), "its second");
        assert!(g.take(key(812, 2)), "another image at that pid");
        assert!(g.take(key(813, 1)));
        let mut g = Grants::default();
        for pid in 0..MAX_GRANTS as u32 {
            assert!(g.take(key(pid, 1)));
        }
        assert!(!g.take(key(1, 1)));
        assert!(g.take(key(99_999, 1)), "one more");
        assert!(g.take(key(0, 1)), "the oldest was forgotten");
        assert!(!g.take(key(2, 1)), "the rest are kept");
        assert!(g.given.len() <= MAX_GRANTS);
    }

    /// Each process's refusals are told up to its share, another's apart;
    /// the counts are bounded.
    #[test]
    fn a_processs_refusals_are_told_up_to_its_share() {
        let key = |pid| ProcessKey { pid, generation: 1 };
        let mut g = Grants::default();
        for _ in 0..MAX_TOLD_PER_PROCESS {
            assert!(g.tell(key(812)));
        }
        assert!(!g.tell(key(812)));
        assert!(g.tell(key(813)), "another's are its own");
        for pid in 0..MAX_GRANTS as u32 * 2 {
            g.tell(key(10_000 + pid));
        }
        assert!(g.told.len() <= MAX_GRANTS);
    }
}
