//! The boundary on Windows, as pure decisions on strings.
//!
//! Nothing here calls Windows: a path, a registry key, a command line or an
//! address arrives as text the sensor read, with the machine's facts beside
//! it, and the answer is the same on any host. macOS and Linux keep their own
//! tables untouched. Where a Windows place has the same shape as a Linux one,
//! the path is projected onto the Linux form and Linux's functions judge it;
//! the places only Windows has are named in this tree.
//!
//! A rule macOS and Linux have keeps its number ([`rules`]).

pub mod rules;

// Names, places and the registry.
pub mod browsers;
pub mod names;
pub mod path;
pub mod places;
pub mod ports;
pub mod profile;
pub mod regplaces;
pub mod registry;

// Programs, processes and sessions.
pub mod cmdline;
pub mod identity;
pub mod psline;
pub mod reach;
pub mod subject;
pub mod tools;
