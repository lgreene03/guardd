//! The twelve detectors, and the techniques of the ATT&CK matrix each one
//! tells. A technique's id and name are written once here, and a test holds
//! every one to the coverage map's own row for it.

use serde::{Deserialize, Serialize};

/// A technique of the matrix: its id and its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Technique {
    pub id: &'static str,
    pub name: &'static str,
}

const fn t(id: &'static str, name: &'static str) -> Technique {
    Technique { id, name }
}

/// A detector: a pure function of what a session has done so far, to a
/// reason it looks like an attack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Detector {
    DiscoveryBurst,
    LogAndFolderSweep,
    Staging,
    ArchiveEncode,
    DatabaseReads,
    HistoryCleared,
    SlowDestruction,
    Masquerade,
    InvisibleName,
    ResourceFork,
    RareInterpreter,
    ServerComponent,
}

/// How many detectors there are.
pub const DETECTORS: usize = 12;

impl Detector {
    pub const ALL: [Detector; DETECTORS] = [
        Detector::DiscoveryBurst,
        Detector::LogAndFolderSweep,
        Detector::Staging,
        Detector::ArchiveEncode,
        Detector::DatabaseReads,
        Detector::HistoryCleared,
        Detector::SlowDestruction,
        Detector::Masquerade,
        Detector::InvisibleName,
        Detector::ResourceFork,
        Detector::RareInterpreter,
        Detector::ServerComponent,
    ];

    /// The detector's place in `ALL`.
    pub fn index(self) -> usize {
        self as usize
    }

    /// The detector's name as an alert and the configuration give it.
    pub fn id(self) -> &'static str {
        match self {
            Detector::DiscoveryBurst => "discovery_burst",
            Detector::LogAndFolderSweep => "log_and_folder_sweep",
            Detector::Staging => "staging",
            Detector::ArchiveEncode => "archive_encode",
            Detector::DatabaseReads => "database_reads",
            Detector::HistoryCleared => "history_cleared",
            Detector::SlowDestruction => "slow_destruction",
            Detector::Masquerade => "masquerade",
            Detector::InvisibleName => "invisible_name",
            Detector::ResourceFork => "resource_fork",
            Detector::RareInterpreter => "rare_interpreter",
            Detector::ServerComponent => "server_component",
        }
    }

    pub fn from_id(id: &str) -> Option<Detector> {
        Detector::ALL.into_iter().find(|d| d.id() == id)
    }

    /// Whether the detector reads what only macOS records.
    pub fn macos_only(self) -> bool {
        matches!(self, Detector::Masquerade | Detector::ResourceFork)
    }

    /// The techniques it tells, the ones an alert names first at the front.
    pub fn techniques(self) -> &'static [Technique] {
        match self {
            Detector::DiscoveryBurst => DISCOVERY_BURST,
            Detector::LogAndFolderSweep => LOG_AND_FOLDER_SWEEP,
            Detector::Staging => STAGING,
            Detector::ArchiveEncode => ARCHIVE_ENCODE,
            Detector::DatabaseReads => DATABASE_READS,
            Detector::HistoryCleared => HISTORY_CLEARED,
            Detector::SlowDestruction => SLOW_DESTRUCTION,
            Detector::Masquerade => MASQUERADE,
            Detector::InvisibleName => INVISIBLE_NAME,
            Detector::ResourceFork => RESOURCE_FORK,
            Detector::RareInterpreter => RARE_INTERPRETER,
            Detector::ServerComponent => SERVER_COMPONENT,
        }
    }

    /// The technique of this detector with id `id`.
    pub fn technique(self, id: &str) -> Option<&'static Technique> {
        self.techniques().iter().find(|t| t.id == id)
    }

    /// The bit of technique `id` in a set of this detector's techniques, one
    /// bit for each place in `techniques()`; 0 for an id it does not tell.
    pub fn technique_bit(self, id: &str) -> u32 {
        self.techniques().iter().position(|t| t.id == id).and_then(|i| 1u32.checked_shl(i as u32)).unwrap_or(0)
    }

    /// The set of the techniques `ids` as bits.
    pub fn technique_bits(self, ids: &[&str]) -> u32 {
        ids.iter().fold(0, |acc, id| acc | self.technique_bit(id))
    }
}

const DISCOVERY_BURST: &[Technique] = &[
    t("T1082", "System Information Discovery"),
    t("T1033", "System Owner/User Discovery"),
    t("T1057", "Process Discovery"),
    t("T1049", "System Network Connections Discovery"),
    t("T1016", "System Network Configuration Discovery"),
    t("T1087", "Account Discovery"),
    t("T1069", "Permission Groups Discovery"),
    t("T1518", "Software Discovery"),
    t("T1007", "System Service Discovery"),
    t("T1680", "Local Storage Discovery"),
    t("T1124", "System Time Discovery"),
    t("T1120", "Peripheral Device Discovery"),
    t("T1010", "Application Window Discovery"),
    t("T1016.002", "Wi-Fi Discovery"),
    t("T1069.001", "Local Groups"),
    t("T1069.002", "Domain Groups"),
    t("T1087.001", "Local Account"),
    t("T1087.002", "Domain Account"),
    t("T1201", "Password Policy Discovery"),
    t("T1518.001", "Security Software Discovery"),
    t("T1518.002", "Backup Software Discovery"),
    t("T1614", "System Location Discovery"),
    t("T1614.001", "System Language Discovery"),
    t("T1652", "Device Driver Discovery"),
    t("T1673", "Virtual Machine Discovery"),
    t("T1497", "Virtualization/Sandbox Evasion"),
    t("T1497.001", "System Checks"),
    t("T1217", "Browser Information Discovery"),
    t("T1497.002", "User Activity Based Checks"),
    t("T1018", "Remote System Discovery"),
    t("T1046", "Network Service Discovery"),
    t("T1135", "Network Share Discovery"),
];

const LOG_AND_FOLDER_SWEEP: &[Technique] = &[t("T1083", "File and Directory Discovery"), t("T1654", "Log Enumeration")];

const STAGING: &[Technique] = &[t("T1074.001", "Local Data Staging"), t("T1074", "Data Staged"), t("T1074.002", "Remote Data Staging"), t("T1119", "Automated Collection")];

const ARCHIVE_ENCODE: &[Technique] = &[
    t("T1560.001", "Archive via Utility"),
    t("T1560", "Archive Collected Data"),
    t("T1560.002", "Archive via Library"),
    t("T1027.013", "Encrypted/Encoded File"),
    t("T1027.015", "Compression"),
    t("T1140", "Deobfuscate/Decode Files or Information"),
];

const DATABASE_READS: &[Technique] = &[t("T1213.006", "Databases"), t("T1213", "Data from Information Repositories")];

const HISTORY_CLEARED: &[Technique] = &[
    t("T1070.003", "Clear Command History"),
    t("T1070", "Indicator Removal"),
    t("T1070.007", "Clear Network Connection History and Configurations"),
    t("T1070.008", "Clear Mailbox Data"),
];

const SLOW_DESTRUCTION: &[Technique] = &[t("T1485", "Data Destruction"), t("T1486", "Data Encrypted for Impact"), t("T1070.004", "File Deletion")];

const MASQUERADE: &[Technique] = &[
    t("T1036.005", "Match Legitimate Resource Name or Location"),
    t("T1036", "Masquerading"),
    t("T1036.001", "Invalid Code Signature"),
    t("T1036.003", "Rename Legitimate Utilities"),
];

const INVISIBLE_NAME: &[Technique] = &[t("T1027.018", "Invisible Unicode")];

const RESOURCE_FORK: &[Technique] = &[t("T1564.009", "Resource Forking"), t("T1564", "Hide Artifacts")];

const RARE_INTERPRETER: &[Technique] = &[
    t("T1059", "Command and Scripting Interpreter"),
    t("T1059.001", "PowerShell"),
    t("T1059.011", "Lua"),
    t("T1059.005", "Visual Basic"),
];

const SERVER_COMPONENT: &[Technique] = &[t("T1505.003", "Web Shell"), t("T1505", "Server Software Component")];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::Discovery;
    use std::collections::{BTreeMap, BTreeSet};

    /// The coverage map: id to name and `how`.
    fn map() -> BTreeMap<String, (String, String)> {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/attack-coverage.tsv")).unwrap();
        let mut rows = BTreeMap::new();
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split('\t').collect();
            rows.insert(f[0].to_owned(), (f[1].to_owned(), f[7].to_owned()));
        }
        rows
    }

    /// Rows that a network rule tells and a discovery alert names as well,
    /// for a scan program or a share lister that was started.
    const ALSO_TOLD_BY_THE_NETWORK_RULE: [&str; 3] = ["T1018", "T1046", "T1135"];

    /// Techniques a detector names beside its first, whose rows count a rule
    /// alone.
    const TOLD_BY_A_RULE: [&str; 5] = ["T1027.013", "T1027.015", "T1036.003", "T1070.008", "T1140"];

    #[test]
    fn every_technique_is_a_row_of_the_coverage_map_and_the_first_row_names_the_detector() {
        let map = map();
        let mut uncredited = BTreeSet::new();
        for d in Detector::ALL {
            assert!(!d.techniques().is_empty(), "{d:?}");
            for (n, t) in d.techniques().iter().enumerate() {
                let (name, how) = map.get(t.id).unwrap_or_else(|| panic!("{} is not in the map", t.id));
                assert_eq!(name, t.name, "{}", t.id);
                if !how.contains("analyser") {
                    uncredited.insert(t.id);
                }
                assert!(n > 0 || how.contains(&format!("analyser {}", d.id())), "{} does not name {}: {how}", t.id, d.id());
            }
        }
        assert_eq!(uncredited, BTreeSet::from(TOLD_BY_A_RULE), "the rows whose status rests on a rule, not on the analyser");
    }

    #[test]
    fn the_sixty_six_rows_are_each_told_by_one_detector() {
        let mut seen = BTreeSet::new();
        for d in Detector::ALL {
            for t in d.techniques() {
                assert!(seen.insert(t.id), "{} is told by two detectors", t.id);
            }
        }
        // Sixty-one, T1217 and T1497.002 that the Linux ways of discovery add,
        // and the three a scan or a share lister names.
        assert_eq!(seen.len(), 66);
        for id in ALSO_TOLD_BY_THE_NETWORK_RULE {
            assert!(Detector::DiscoveryBurst.technique(id).is_some(), "{id}");
        }
    }

    #[test]
    fn a_detector_is_named_the_same_in_words_and_in_json() {
        let mut ids = BTreeSet::new();
        for d in Detector::ALL {
            assert_eq!(serde_json::to_string(&d).unwrap(), format!("\"{}\"", d.id()));
            assert_eq!(serde_json::from_str::<Detector>(&format!("\"{}\"", d.id())).unwrap(), d);
            assert_eq!(Detector::from_id(d.id()), Some(d));
            assert_eq!(Detector::ALL[d.index()], d);
            assert!(d.id().bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            assert!(ids.insert(d.id()));
        }
        assert_eq!(Detector::from_id("nothing"), None);
        assert_eq!(Detector::ALL.len(), DETECTORS);
        let mac: Vec<&str> = Detector::ALL.iter().filter(|d| d.macos_only()).map(|d| d.id()).collect();
        assert_eq!(mac, vec!["masquerade", "resource_fork"]);
    }

    #[test]
    fn a_technique_is_the_bit_of_its_place_in_the_detectors_list() {
        let d = Detector::DiscoveryBurst;
        assert_eq!((d.technique_bit("T1082"), d.technique_bit("T1033"), d.technique_bit("T1497.001")), (1, 2, 1 << 26));
        assert_eq!((d.technique_bit("T9999"), d.technique_bit(""), d.technique_bit("T1083")), (0, 0, 0), "an id the detector does not tell is no bit");
        assert_eq!(d.technique_bits(&["T1082", "T1033", "T9999"]), 3);
        assert_eq!(d.technique_bits(&[]), 0);
        assert_eq!(Detector::LogAndFolderSweep.technique_bit("T1654"), 2);
        for d in Detector::ALL {
            assert!(d.techniques().len() <= 32, "{d:?} has more techniques than a set holds");
            for (i, t) in d.techniques().iter().enumerate() {
                assert_eq!(d.technique_bit(t.id), 1 << i, "{}", t.id);
            }
        }
    }

    #[test]
    fn each_kind_of_discovery_names_techniques_of_the_discovery_detector() {
        for k in Discovery::ALL {
            assert!(!k.techniques().is_empty(), "{k:?}");
            for id in k.techniques() {
                assert!(Detector::DiscoveryBurst.technique(id).is_some(), "{id}");
            }
        }
    }
}
