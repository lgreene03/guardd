//! A handover between two daemons, each in a slot of its own: the one that
//! enforces and tells, the active slot's, and a shadow in the other slot that
//! takes over.
//!
//! Nothing here reads a socket, a clock or a process: every part is a pure
//! function of what it is given, so that every transition, refusal and
//! timeout can be tested on any host.
//!
//! - `wire`: the five messages, as lines of text, and a reader for them that
//!   holds no more than one line.
//! - `machine`: the state of each side, what each event does to it and what
//!   the daemon must then do.
//! - `peer`: whether the process at the other end of the socket is the other
//!   slot's daemon, from facts the daemon reads of it.

pub mod machine;
pub mod peer;
pub mod wire;

pub use machine::{Action, Event, Machine, Outcome, Refusal, Side, State};
pub use model::Slot;
pub use peer::{Expected, Facts, PeerRefusal, Standing};
pub use wire::{Decoder, Message, Run, Why, WireError};
