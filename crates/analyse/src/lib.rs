//! Guard's analyser: twelve detectors, and an optional local model, read the
//! decision log and tell the developer about patterns no rule names. It never blocks, never loosens anything, and never acts on
//! anything outside a session.
//!
//! - `summary`: each session's records, in windows, reduced to a bounded
//!   summary. Pure.
//! - `gate`: whether a window is worth a model call. Ordinary ones never are.
//! - `judge`: the fixed instructions, the answer's schema, and the strict
//!   check of an answer.
//! - `backend`: the `Model` trait, the only thing the rest knows about a
//!   model, and the Ollama and OpenAI-compatible backends.
//! - `http`: the HTTP/1.1 client those use, to a numeric loopback address
//!   only.
//! - `peer`: who holds the server's end of a connection, and whether it is
//!   the configured server; checked before anything is sent.
//! - `proc_peer`: the Linux half of that check, by `/proc`, an account and a
//!   file's digest.
//! - `limits`: background priority, the bounded queue, the hourly cap,
//!   each session's share of both, and backoff.
//! - `finding`: the record a suspicious verdict becomes.
//! - `config`: the configuration file.
//! - `features`: what a window did that the detectors read.
//! - `detect`: the twelve detectors, each a pure function of those.
//! - `alert`: what a detector's find becomes, in Guard's own words.
//! - `tools`: the programs and places the detectors know, as data.
//! - `attack`: the detectors, and the techniques each one tells.
//! - `measure`: alerts for every 100 hours of session time, with the bound,
//!   and the digests that keep long use as small files.
//! - `rates`: what that measured of the recorded logs, as each alert shows it.
//! - `outside`: a sweep of credentials by a program outside every session.
//! - `push`: alerts and hold requests sent to `guardd`, bounded.
//! - `replay`: a log run through the summary and held to a labels file.
//! - `run`: `once`, `eval` and `watch`.

pub mod alert;
pub mod attack;
pub mod backend;
pub mod config;
pub mod detect;
pub mod features;
pub mod finding;
pub mod gate;
pub mod http;
pub mod judge;
pub mod limits;
pub mod measure;
pub mod outside;
pub mod peer;
pub mod proc_peer;
pub mod push;
pub mod rates;
pub mod replay;
pub mod run;
pub mod summary;
pub mod tools;

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod evasions;
#[cfg(test)]
mod ordinary;
#[cfg(test)]
mod testing;

#[cfg(test)]
#[path = "../../model/src/fuzz.rs"]
mod fuzz;
#[cfg(test)]
mod fuzz_tests;

#[cfg(test)]
#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;
