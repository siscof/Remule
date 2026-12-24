// SPDX-License-Identifier: GPL-2.0-or-later
//! `CFastKad` (aMule-org #2987): how long a lookup waits on a node, from
//! the response times seen rather than a fixed 3 s.
//!
//! The most recent response time of up to [`MAX_SAMPLES`] addresses is
//! kept, and the ceiling is their mean plus two standard deviations, plus
//! [`MARGIN_MS`], within [`MARGIN_MS`] and [`MAX_MS`]. Every unfilled slot
//! counts as [`DEFAULT_MS`] and both moments are divided by the full window,
//! so it takes a full window of fast answers to earn a short wait. A sample
//! younger than [`MIN_EVICTION_AGE_MS`] is never evicted to make room, so a
//! burst of new addresses cannot churn the window at once.

use std::collections::HashMap;

/// Addresses whose response time is remembered.
pub const MAX_SAMPLES: usize = 100;
/// The time of each unfilled slot, and the answer while there are none.
pub const DEFAULT_MS: u32 = 1000;
/// The ceiling, however bad the samples look.
pub const MAX_MS: u32 = 3000;
/// Added to the estimate for jitter, and its floor.
pub const MARGIN_MS: u32 = 100;
/// Samples younger than this stay when the window is full.
pub const MIN_EVICTION_AGE_MS: u64 = 5 * 60 * 1000;

#[derive(Debug, Clone)]
pub struct FastKad {
    /// Per address: its last response time and when it was seen.
    samples: HashMap<u32, (u32, u64)>,
    estimate: u32,
}

impl Default for FastKad {
    fn default() -> Self {
        FastKad {
            samples: HashMap::new(),
            estimate: DEFAULT_MS,
        }
    }
}

impl FastKad {
    /// `AddResponseTime`: the node at `ip` answered in `ms`; dropped when
    /// the window is full of samples too young to evict.
    pub fn add(&mut self, ip: u32, ms: u32, now_ms: u64) {
        if let Some(s) = self.samples.get_mut(&ip) {
            *s = (ms, now_ms);
        } else {
            if self.samples.len() >= MAX_SAMPLES {
                let oldest = self
                    .samples
                    .iter()
                    .map(|(ip, &(_, seen))| (now_ms.saturating_sub(seen), *ip))
                    .filter(|&(age, _)| age > MIN_EVICTION_AGE_MS)
                    .max();
                let Some((_, ip)) = oldest else { return };
                self.samples.remove(&ip);
            }
            self.samples.insert(ip, (ms, now_ms));
        }
        self.recalculate();
    }

    /// `GetEstMaxResponseTime`, within [`MARGIN_MS`] and [`MAX_MS`].
    pub fn estimate(&self) -> u32 {
        self.estimate
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    fn recalculate(&mut self) {
        let window = MAX_SAMPLES as f64;
        let missing = window - self.samples.len().min(MAX_SAMPLES) as f64;
        let default = f64::from(DEFAULT_MS);
        let sum: f64 = self
            .samples
            .values()
            .map(|&(ms, _)| f64::from(ms))
            .sum::<f64>()
            + missing * default;
        let mean = sum / window;
        let var_sum: f64 = self
            .samples
            .values()
            .map(|&(ms, _)| (f64::from(ms) - mean).powi(2))
            .sum::<f64>()
            + missing * (default - mean).powi(2);
        let variance = var_sum / (window - 1.0);
        let est = mean + 2.0 * variance.sqrt() + f64::from(MARGIN_MS);
        self.estimate = if est >= f64::from(MAX_MS) {
            MAX_MS
        } else {
            (est as u32).max(MARGIN_MS)
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cold_window_keeps_the_default_plus_its_margin() {
        let mut f = FastKad::default();
        assert_eq!(f.estimate(), DEFAULT_MS);
        // One fast answer barely moves it: 99 slots still count as 1000 ms.
        f.add(1, 100, 0);
        let one = f.estimate();
        assert!(one > 1000 && one < 1300, "{one}");
    }

    #[test]
    fn a_full_window_of_fast_answers_earns_a_short_wait() {
        let mut f = FastKad::default();
        for ip in 0..100 {
            f.add(ip, 200, 0);
        }
        // No spread: 200 plus the margin.
        assert_eq!(f.estimate(), 300);
        // Slow answers raise it, never past the cap.
        for ip in 0..100 {
            f.add(ip, 20_000, 1);
        }
        assert_eq!(f.estimate(), MAX_MS);
        // A repeated address replaces its sample rather than adding one.
        assert_eq!(f.len(), 100);
    }

    #[test]
    fn the_estimate_never_falls_under_the_margin() {
        let mut f = FastKad::default();
        for ip in 0..100 {
            f.add(ip, 0, 0);
        }
        assert_eq!(f.estimate(), MARGIN_MS);
    }

    #[test]
    fn only_old_samples_make_room() {
        let mut f = FastKad::default();
        for ip in 0..100 {
            f.add(ip, 500, u64::from(ip));
        }
        // All recent: a new address is dropped.
        f.add(1000, 50, 1000);
        assert!(!f.samples.contains_key(&1000));
        // Once old enough, the least recently seen goes.
        let later = MIN_EVICTION_AGE_MS + 200;
        f.add(1000, 50, later);
        assert!(f.samples.contains_key(&1000));
        assert!(!f.samples.contains_key(&0));
        assert_eq!(f.len(), 100);
    }
}
