//! Per-key token and USD accounting with lock-free counters.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use serde::Serialize;

use crate::config::{BudgetConfig, BudgetLimit};

#[derive(Default)]
struct Counters {
    tokens: AtomicU64,
    micro_usd: AtomicU64,
    requests: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Usage {
    pub tokens: u64,
    pub usd: f64,
    pub requests: u64,
}

#[derive(Debug, Clone)]
pub struct BudgetExceeded {
    pub key: String,
    pub usage: Usage,
    pub limit: BudgetLimit,
}

impl fmt::Display for BudgetExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "budget '{}' exhausted: {} tokens / ${:.4} used (limits: {} tokens, ${:.4}; 0 = unlimited)",
            self.key, self.usage.tokens, self.usage.usd, self.limit.max_tokens, self.limit.max_usd
        )
    }
}

impl std::error::Error for BudgetExceeded {}

pub struct BudgetTracker {
    cfg: BudgetConfig,
    usage: RwLock<HashMap<String, Arc<Counters>>>,
}

impl BudgetTracker {
    pub fn new(cfg: BudgetConfig) -> Self {
        Self {
            cfg,
            usage: RwLock::default(),
        }
    }

    fn limit(&self, key: &str) -> BudgetLimit {
        self.cfg.keys.get(key).cloned().unwrap_or(BudgetLimit {
            max_tokens: self.cfg.max_tokens,
            max_usd: self.cfg.max_usd,
        })
    }

    fn counters(&self, key: &str) -> Arc<Counters> {
        if let Some(c) = self.usage.read().expect("budget lock").get(key) {
            return c.clone();
        }
        self.usage
            .write()
            .expect("budget lock")
            .entry(key.to_string())
            .or_default()
            .clone()
    }

    /// Fails once a key has reached either limit. The request that crosses a
    /// limit completes; the next one is refused.
    pub fn check(&self, key: &str) -> Result<(), BudgetExceeded> {
        let limit = self.limit(key);
        let usage = self.usage(key);
        let over_tokens = limit.max_tokens > 0 && usage.tokens >= limit.max_tokens;
        let over_usd = limit.max_usd > 0.0 && usage.usd >= limit.max_usd;
        if over_tokens || over_usd {
            return Err(BudgetExceeded {
                key: key.to_string(),
                usage,
                limit,
            });
        }
        Ok(())
    }

    pub fn record(&self, key: &str, tokens: u64, usd: f64) -> Usage {
        let c = self.counters(key);
        c.tokens.fetch_add(tokens, Ordering::Relaxed);
        c.micro_usd
            .fetch_add((usd * 1_000_000.0).round() as u64, Ordering::Relaxed);
        c.requests.fetch_add(1, Ordering::Relaxed);
        self.usage(key)
    }

    pub fn usage(&self, key: &str) -> Usage {
        let c = self.counters(key);
        Usage {
            tokens: c.tokens.load(Ordering::Relaxed),
            usd: c.micro_usd.load(Ordering::Relaxed) as f64 / 1_000_000.0,
            requests: c.requests.load(Ordering::Relaxed),
        }
    }
}

/// Cost of one call given per-million-token prices.
pub fn cost_usd(input_tokens: u64, output_tokens: u64, in_per_mtok: f64, out_per_mtok: f64) -> f64 {
    (input_tokens as f64 * in_per_mtok + output_tokens as f64 * out_per_mtok) / 1_000_000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_token_and_usd_limits_per_key() {
        let mut cfg = BudgetConfig {
            max_tokens: 100,
            ..Default::default()
        };
        cfg.keys.insert(
            "team".into(),
            BudgetLimit {
                max_tokens: 0,
                max_usd: 0.01,
            },
        );
        let b = BudgetTracker::new(cfg);
        assert!(b.check("default").is_ok());
        b.record("default", 100, 0.0);
        assert!(b.check("default").is_err());

        b.record("team", 1_000_000, cost_usd(1000, 1000, 2.5, 10.0));
        assert!(b.check("team").is_err(), "0.0125 USD > 0.01");
        assert_eq!(b.usage("team").requests, 1);
        assert!(b.check("other").is_ok(), "keys are tracked independently");
    }

    #[test]
    fn concurrent_records_are_not_lost() {
        let b = Arc::new(BudgetTracker::new(BudgetConfig::default()));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let b = b.clone();
                std::thread::spawn(move || (0..1000).for_each(|_| _ = b.record("k", 1, 0.0)))
            })
            .collect();
        handles.into_iter().for_each(|h| h.join().unwrap());
        assert_eq!(b.usage("k").tokens, 8000);
    }
}
