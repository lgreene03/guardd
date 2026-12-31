//! The Windows observer's pure core, over a fake Windows.
//!
//! What it is: a flight recorder and a teller for every session wherever it
//! came from, and a refuser only inside a session Guard started itself, where
//! Windows' own access check holds the token and the job Guard gave it. It
//! refuses nothing in a session it did not start. Everything here runs on any
//! host: every call to Windows is a method of [`os::Os`], and nothing is wired
//! to a real Windows. What Windows reports is unverified until the probes.

#![forbid(unsafe_code)]

pub mod claim;
pub mod config;
pub mod cover;
pub mod fake;
pub mod judge;
pub mod observer;
pub mod os;
mod real;
pub mod records;
pub mod sessions;
pub mod standing;
pub mod text;
