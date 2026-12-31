//! What the observer is set to.

/// The observer's one setting and the name of its run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The run's name, which every record carries.
    pub run: String,
    /// Whether the first process of a logon session made from another machine
    /// is the root of a session. Off: a developer's own remote sign-in is the
    /// developer, and the foothold kinds are later work.
    pub remote_logons: bool,
}

impl Default for Config {
    fn default() -> Config {
        Config { run: "windows".to_owned(), remote_logons: false }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A remote sign-in is the developer's own until the setting says it is
    /// not.
    #[test]
    fn remote_logons_are_off_unless_asked_for() {
        assert!(!Config::default().remote_logons);
        assert!(!Config::default().run.is_empty());
    }
}
