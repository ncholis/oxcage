//! Per-key token and USD accounting with lock-free counters, optional
//! daily/monthly reset and an optional state file that survives restarts.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Value, json};

use crate::audit::{now_ms, rfc3339};
use crate::config::{BudgetConfig, BudgetLimit, BudgetPeriod};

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
    cfg: RwLock<BudgetConfig>,
    usage: RwLock<HashMap<String, Arc<Counters>>>,
    /// Id of the period the counters belong to (`2026-12-12`, `2026-12`, or empty).
    period: Mutex<String>,
    dirty: AtomicBool,
    state_file: Option<PathBuf>,
}

impl BudgetTracker {
    /// In-memory tracker; use [`open`](Self::open) to restore a saved state file.
    pub fn new(cfg: BudgetConfig) -> Self {
        let state_file = Some(cfg.state_file.trim())
            .filter(|p| !p.is_empty())
            .map(PathBuf::from);
        Self {
            cfg: RwLock::new(cfg),
            usage: RwLock::default(),
            period: Mutex::default(),
            dirty: AtomicBool::new(false),
            state_file,
        }
    }

    /// Like `new`, restoring counters from `budget.state_file` when it exists.
    pub fn open(cfg: BudgetConfig) -> Result<Self> {
        let t = Self::new(cfg);
        if let Some(path) = &t.state_file
            && path.exists()
        {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading budget state {}", path.display()))?;
            let v: Value = serde_json::from_str(&text)
                .with_context(|| format!("parsing budget state {}", path.display()))?;
            *t.period.lock().expect("budget lock") =
                v["period"].as_str().unwrap_or_default().to_string();
            for (key, c) in v["keys"].as_object().into_iter().flatten() {
                let counters = t.counters(key);
                counters
                    .tokens
                    .store(c["tokens"].as_u64().unwrap_or(0), Ordering::Relaxed);
                counters
                    .micro_usd
                    .store(c["micro_usd"].as_u64().unwrap_or(0), Ordering::Relaxed);
                counters
                    .requests
                    .store(c["requests"].as_u64().unwrap_or(0), Ordering::Relaxed);
            }
        }
        Ok(t)
    }

    /// Applies new limits and period. The state file path stays as opened.
    pub fn reconfigure(&self, cfg: BudgetConfig) {
        *self.cfg.write().expect("budget lock") = cfg;
    }

    pub fn limit(&self, key: &str) -> BudgetLimit {
        let cfg = self.cfg.read().expect("budget lock");
        cfg.keys.get(key).cloned().unwrap_or(BudgetLimit {
            max_tokens: cfg.max_tokens,
            max_usd: cfg.max_usd,
            max_rpm: cfg.max_rpm,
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

    fn period_id(period: BudgetPeriod, now_ms: u64) -> String {
        let day = rfc3339(now_ms);
        match period {
            BudgetPeriod::None => String::new(),
            BudgetPeriod::Daily => day[..10].to_string(),
            BudgetPeriod::Monthly => day[..7].to_string(),
        }
    }

    /// Starts a fresh period when the clock has crossed a day or month boundary.
    pub fn roll_at(&self, now_ms: u64) {
        let want = Self::period_id(self.cfg.read().expect("budget lock").period, now_ms);
        let mut have = self.period.lock().expect("budget lock");
        if *have == want {
            return;
        }
        if !want.is_empty() && !have.is_empty() {
            for c in self.usage.read().expect("budget lock").values() {
                c.tokens.store(0, Ordering::Relaxed);
                c.micro_usd.store(0, Ordering::Relaxed);
                c.requests.store(0, Ordering::Relaxed);
            }
        }
        *have = want;
        self.dirty.store(true, Ordering::Relaxed);
    }

    /// Fails once a key has reached either limit. The request that crosses a
    /// limit completes; the next one is refused.
    pub fn check(&self, key: &str) -> Result<(), BudgetExceeded> {
        self.roll_at(now_ms());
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
        self.roll_at(now_ms());
        self.add(key, tokens, usd)
    }

    fn add(&self, key: &str, tokens: u64, usd: f64) -> Usage {
        let c = self.counters(key);
        c.tokens.fetch_add(tokens, Ordering::Relaxed);
        c.micro_usd
            .fetch_add((usd * 1_000_000.0).round() as u64, Ordering::Relaxed);
        c.requests.fetch_add(1, Ordering::Relaxed);
        self.dirty.store(true, Ordering::Relaxed);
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

    /// Every key seen so far, for `/usage`.
    pub fn all_usage(&self) -> BTreeMap<String, Usage> {
        self.roll_at(now_ms());
        let keys: Vec<String> = self
            .usage
            .read()
            .expect("budget lock")
            .keys()
            .cloned()
            .collect();
        keys.into_iter()
            .map(|k| {
                let u = self.usage(&k);
                (k, u)
            })
            .collect()
    }

    pub fn period(&self) -> String {
        self.period.lock().expect("budget lock").clone()
    }

    /// Writes the state file if anything changed since the last flush.
    pub fn flush(&self) -> Result<()> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        if !self.dirty.swap(false, Ordering::Relaxed) {
            return Ok(());
        }
        let keys: serde_json::Map<String, Value> = self
            .usage
            .read()
            .expect("budget lock")
            .iter()
            .map(|(k, c)| {
                (
                    k.clone(),
                    json!({
                        "tokens": c.tokens.load(Ordering::Relaxed),
                        "micro_usd": c.micro_usd.load(Ordering::Relaxed),
                        "requests": c.requests.load(Ordering::Relaxed),
                    }),
                )
            })
            .collect();
        let state = json!({"period": self.period(), "keys": keys});
        let tmp = path.with_extension("tmp");
        let written =
            std::fs::write(&tmp, state.to_string()).and_then(|()| std::fs::rename(&tmp, path));
        if let Err(e) = written {
            self.dirty.store(true, Ordering::Relaxed);
            return Err(e).with_context(|| format!("writing budget state {}", path.display()));
        }
        Ok(())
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
                max_rpm: 0,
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

    #[test]
    fn counters_reset_when_the_period_rolls_over() {
        let day = |d: u64| d * 86_400_000;
        let b = BudgetTracker::new(BudgetConfig {
            period: BudgetPeriod::Daily,
            ..Default::default()
        });
        b.roll_at(day(20_000));
        b.add("k", 50, 1.0);
        b.roll_at(day(20_000) + 1000);
        assert_eq!(b.usage("k").tokens, 50, "same day keeps usage");
        b.roll_at(day(20_001));
        assert_eq!(b.usage("k").tokens, 0, "next day starts fresh");

        let m = BudgetTracker::new(BudgetConfig {
            period: BudgetPeriod::Monthly,
            ..Default::default()
        });
        m.roll_at(day(20_000)); // 2024-10-04
        m.add("k", 5, 0.0);
        m.roll_at(day(20_010)); // 2024-10-14
        assert_eq!(m.usage("k").tokens, 5);
        m.roll_at(day(20_030)); // 2024-11-03
        assert_eq!(m.usage("k").tokens, 0);
    }

    #[test]
    fn state_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = BudgetConfig {
            state_file: dir
                .path()
                .join("budget.json")
                .to_string_lossy()
                .into_owned(),
            ..Default::default()
        };
        let a = BudgetTracker::open(cfg.clone()).unwrap();
        a.record("team", 123, 0.5);
        a.flush().unwrap();
        let b = BudgetTracker::open(cfg).unwrap();
        assert_eq!(b.usage("team").tokens, 123);
        assert_eq!(b.usage("team").usd, 0.5);
        assert_eq!(b.usage("team").requests, 1);
    }
}
