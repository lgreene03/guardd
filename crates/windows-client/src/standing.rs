//! What the observer says of itself, as one value the words and the coverage
//! view read.

use crate::claim::AuditState;

/// A snapshot of the observer: how many sessions it may claim each thing of,
/// and what it has told, refused and could not see.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standing {
    /// The observer has read the processes already running and is reading events.
    pub running: bool,
    /// Sessions whose claim is to refuse, in what Guard started.
    pub refuses: u64,
    /// Sessions whose claim is to tell.
    pub tells: u64,
    /// Sessions Guard cannot vouch for.
    pub ends: u64,
    /// Sessions Guard started.
    pub launched: u64,
    /// Records of what was told, holes among them.
    pub told: u64,
    /// Records of what Windows itself refused.
    pub refused: u64,
    /// Acts Guard's access list covers that were done anyway.
    pub holes: u64,
    /// Events the sensor says it lost.
    pub lost_events: u64,
    /// Services and tasks whose registry key no table names.
    pub unjudged: u64,
    /// What was judged on less than was wanted: programs in sessions whose image
    /// could not be read, starts placed without a creator, sessions with no
    /// facts.
    pub doubt: u64,
    pub audit: AuditState,
    /// Sessions with a token of High or System integrity.
    pub elevated: u64,
    /// The observer cannot vouch for what it did not see.
    pub blind: bool,
    /// Records that could not be written.
    pub records_lost: u64,
    /// Processes it could not track, for want of room.
    pub overflowed: u64,
    /// The machine's profiles and names were read.
    pub machine_known: bool,
    /// Sessions stopped for touching a decoy.
    pub trips: u64,
}

impl Standing {
    /// What it says where no observer runs: nothing is claimed.
    pub fn not_running() -> Standing {
        Standing {
            running: false,
            refuses: 0,
            tells: 0,
            ends: 0,
            launched: 0,
            told: 0,
            refused: 0,
            holes: 0,
            lost_events: 0,
            unjudged: 0,
            doubt: 0,
            audit: AuditState::Unreadable,
            elevated: 0,
            blind: false,
            records_lost: 0,
            overflowed: 0,
            machine_known: false,
            trips: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where no observer runs, nothing is claimed of any session.
    #[test]
    fn where_no_observer_runs_nothing_is_claimed() {
        let s = Standing::not_running();
        assert!(!s.running && s.refuses == 0 && s.launched == 0 && s.refused == 0 && s.holes == 0);
        assert_eq!(s.audit, AuditState::Unreadable);
    }
}
