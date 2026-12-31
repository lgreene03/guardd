//! The detectors' measured rates: what `measure::render_rates` made of the
//! recorded logs of ordinary use, kept as it was made. A test holds this file
//! to what that makes again.

/// The benign session time measured, in microseconds.
pub const BENIGN_US: i64 = 512924164;

/// Each detector's alerts on that time, in the order of `Detector::ALL`.
pub const BENIGN_ALERTS: [u64; 12] = [0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0];
