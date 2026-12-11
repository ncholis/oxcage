//! Shared building blocks for oxcage: configuration, PII and secret redaction,
//! budget accounting and the append-only JSONL audit log.

pub mod audit;
pub mod budget;
pub mod config;
pub mod injection;
pub mod ratelimit;
pub mod redactor;

pub use audit::AuditLogger;
pub use budget::BudgetTracker;
pub use config::Config;
pub use ratelimit::RateLimiter;
pub use redactor::{Redactor, Vault};
