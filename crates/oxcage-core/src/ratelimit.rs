//! Sliding-window requests-per-minute limiter, one window per budget key.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct RateLimiter {
    windows: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl RateLimiter {
    /// Counts one request for `key`. `Err` carries how long until a slot frees up.
    pub fn check(&self, key: &str, rpm: u64) -> Result<(), Duration> {
        self.check_at(key, rpm, Instant::now())
    }

    fn check_at(&self, key: &str, rpm: u64, now: Instant) -> Result<(), Duration> {
        if rpm == 0 {
            return Ok(());
        }
        let mut windows = self.windows.lock().expect("rate limiter lock");
        let w = windows.entry(key.to_string()).or_default();
        while w.front().is_some_and(|t| now.duration_since(*t) >= WINDOW) {
            w.pop_front();
        }
        if w.len() as u64 >= rpm {
            let oldest = *w.front().expect("window is full");
            return Err(WINDOW - now.duration_since(oldest));
        }
        w.push_back(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_per_key_and_frees_slots_over_time() {
        let rl = RateLimiter::default();
        let t0 = Instant::now();
        assert!(rl.check_at("a", 2, t0).is_ok());
        assert!(rl.check_at("a", 2, t0 + Duration::from_secs(10)).is_ok());
        let wait = rl
            .check_at("a", 2, t0 + Duration::from_secs(20))
            .unwrap_err();
        assert_eq!(wait, Duration::from_secs(40));
        assert!(rl.check_at("b", 2, t0).is_ok(), "keys are independent");
        assert!(rl.check_at("a", 2, t0 + Duration::from_secs(61)).is_ok());
        assert!(rl.check_at("a", 0, t0).is_ok(), "0 = unlimited");
    }
}
