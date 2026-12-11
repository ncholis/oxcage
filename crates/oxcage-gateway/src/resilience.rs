//! Per-provider circuit breaker and retry backoff.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct State {
    failures: u32,
    open_until: Option<Instant>,
}

#[derive(Default)]
pub struct Breaker {
    state: Mutex<HashMap<String, State>>,
}

impl Breaker {
    /// True while the provider's circuit is open and it should be skipped.
    pub fn is_open(&self, provider: &str) -> bool {
        self.state
            .lock()
            .expect("breaker lock")
            .get(provider)
            .and_then(|s| s.open_until)
            .is_some_and(|t| t > Instant::now())
    }

    pub fn success(&self, provider: &str) {
        self.state.lock().expect("breaker lock").remove(provider);
    }

    /// Counts a failure; at `threshold` consecutive failures the circuit opens for
    /// `cooldown`. The count is kept, so one failure after the cooldown reopens it.
    pub fn failure(&self, provider: &str, threshold: u32, cooldown: Duration) {
        if threshold == 0 {
            return;
        }
        let mut m = self.state.lock().expect("breaker lock");
        let s = m.entry(provider.to_string()).or_insert(State {
            failures: 0,
            open_until: None,
        });
        s.failures += 1;
        if s.failures >= threshold {
            s.open_until = Some(Instant::now() + cooldown);
        }
    }

    pub fn open_providers(&self) -> Vec<String> {
        let now = Instant::now();
        self.state
            .lock()
            .expect("breaker lock")
            .iter()
            .filter(|(_, s)| s.open_until.is_some_and(|t| t > now))
            .map(|(p, _)| p.clone())
            .collect()
    }
}

/// Delay before retry number `attempt` (0-based): base, 2x base, 4x base, capped at 5 s.
pub fn backoff(base_ms: u64, attempt: u32) -> Duration {
    Duration::from_millis(base_ms.saturating_mul(1 << attempt.min(16)).min(5000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_after_threshold_and_resets_on_success() {
        let b = Breaker::default();
        let cool = Duration::from_secs(30);
        b.failure("p", 2, cool);
        assert!(!b.is_open("p"));
        b.failure("p", 2, cool);
        assert!(b.is_open("p"));
        assert_eq!(b.open_providers(), vec!["p".to_string()]);
        b.success("p");
        assert!(!b.is_open("p"));
        b.failure("p", 0, cool);
        b.failure("p", 0, cool);
        assert!(!b.is_open("p"), "threshold 0 disables the breaker");
    }

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(backoff(200, 0), Duration::from_millis(200));
        assert_eq!(backoff(200, 2), Duration::from_millis(800));
        assert_eq!(backoff(200, 10), Duration::from_millis(5000));
    }
}
