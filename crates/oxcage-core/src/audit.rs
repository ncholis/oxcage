//! Append-only JSONL audit log. One object per line:
//! `{"ts":"2026-12-11T09:30:00.000Z","kind":"mcp_tool_call",...}`.
//! Records carry counts and decisions, never redacted values.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub ts: String,
    pub kind: String,
    #[serde(flatten)]
    pub fields: Map<String, Value>,
}

#[derive(Clone, Default)]
pub struct AuditLogger {
    sink: Option<Arc<Mutex<File>>>,
}

impl AuditLogger {
    /// Opens `path` for appending. An empty path returns a disabled logger.
    pub fn open(path: &str) -> Result<Self> {
        if path.is_empty() {
            return Ok(Self::disabled());
        }
        if let Some(dir) = Path::new(path)
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
        {
            std::fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening audit log {path}"))?;
        Ok(Self {
            sink: Some(Arc::new(Mutex::new(file))),
        })
    }

    pub fn disabled() -> Self {
        Self { sink: None }
    }

    /// Appends one record. `fields` should be a JSON object; other values are
    /// stored under `"value"`. Write failures go to stderr and never fail the
    /// request being audited.
    pub fn log(&self, kind: &str, fields: Value) {
        let Some(sink) = &self.sink else { return };
        let fields = match fields {
            Value::Object(m) => m,
            other => Map::from_iter([("value".to_string(), other)]),
        };
        let rec = AuditRecord {
            ts: rfc3339(now_ms()),
            kind: kind.to_string(),
            fields,
        };
        let mut line = serde_json::to_vec(&rec).expect("audit record serializes");
        line.push(b'\n');
        let mut file = sink.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = file.write_all(&line) {
            eprintln!("oxcage: audit write failed: {e}");
        }
    }
}

/// Reads every well-formed record; malformed lines (e.g. a torn final write) are skipped.
pub fn read_log(path: &Path) -> Result<Vec<AuditRecord>> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    Ok(BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter_map(|l| serde_json::from_str(&l).ok())
        .collect())
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// UTC RFC 3339 timestamp with milliseconds (civil-from-days, H. Hinnant).
pub fn rfc3339(ms: u64) -> String {
    let secs = ms / 1000;
    let sod = secs % 86_400;
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60,
        ms % 1000
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(1_700_000_000_123), "2023-11-14T22:13:20.123Z");
        assert_eq!(rfc3339(951_782_400_000), "2000-02-29T00:00:00.000Z");
    }

    #[test]
    fn appends_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("logs/audit.jsonl");
        let log = AuditLogger::open(path.to_str().unwrap()).unwrap();
        log.log(
            "mcp_tool_call",
            serde_json::json!({"tool": "shell", "decision": "deny"}),
        );
        log.log("sandbox_run", serde_json::json!({"exit_code": 0}));
        let recs = read_log(&path).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].kind, "mcp_tool_call");
        assert_eq!(recs[0].fields["decision"], "deny");
    }
}
