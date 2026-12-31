//! How long answers take, kept as counts in fixed buckets, so a long run
//! costs no memory and a summary can be printed at any time.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Each bucket's upper bound in microseconds; one more holds the rest.
const BOUNDS_US: [u64; 14] = [5, 10, 20, 50, 100, 200, 500, 1_000, 2_000, 5_000, 10_000, 100_000, 1_000_000, 10_000_000];

#[derive(Default)]
pub struct Latency {
    buckets: [AtomicU64; BOUNDS_US.len() + 1],
    count: AtomicU64,
    sum_ns: AtomicU64,
    max_ns: AtomicU64,
}

impl Latency {
    pub fn add(&self, d: Duration) {
        let ns = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        let us = ns / 1_000;
        let i = BOUNDS_US.iter().position(|b| us < *b).unwrap_or(BOUNDS_US.len());
        self.buckets[i].fetch_add(1, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_ns.fetch_add(ns, Ordering::Relaxed);
        self.max_ns.fetch_max(ns, Ordering::Relaxed);
    }

    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// The bucket bound under which a share `q` of the answers fell, in
    /// microseconds: "p99 < 50" means 99 in 100 took under 50 µs.
    fn quantile_bound(&self, q: f64) -> String {
        let n = self.count();
        let want = ((n as f64) * q).ceil() as u64;
        let mut seen = 0;
        for (i, b) in self.buckets.iter().enumerate() {
            seen += b.load(Ordering::Relaxed);
            if seen >= want.max(1) {
                return BOUNDS_US.get(i).map_or_else(|| "more".to_owned(), |b| b.to_string());
            }
        }
        "none".to_owned()
    }

    /// `n=… mean=…us p50<…us p99<…us max=…us`.
    pub fn summary(&self) -> String {
        let n = self.count();
        if n == 0 {
            return "n=0".to_owned();
        }
        let mean = self.sum_ns.load(Ordering::Relaxed) as f64 / n as f64 / 1_000.0;
        let max = self.max_ns.load(Ordering::Relaxed) as f64 / 1_000.0;
        format!("n={n} mean={mean:.1}us p50<{}us p99<{}us max={max:.1}us", self.quantile_bound(0.5), self.quantile_bound(0.99))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_summary_gives_the_mean_bounds_and_maximum() {
        let l = Latency::default();
        assert_eq!(l.summary(), "n=0");
        for _ in 0..98 {
            l.add(Duration::from_micros(30));
        }
        l.add(Duration::from_micros(700));
        l.add(Duration::from_millis(20));
        assert_eq!(l.count(), 100);
        let s = l.summary();
        assert!(s.starts_with("n=100 mean=236.4us p50<50us p99<1000us max=20000.0us"), "{s}");
    }
}
