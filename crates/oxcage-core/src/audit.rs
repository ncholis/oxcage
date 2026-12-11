//! Append-only JSONL audit log. One object per line:
//! `{"ts":"2026-12-11T09:30:00.000Z","kind":"mcp_tool_call","prev":"<sha256>",...}`.
//! Records carry counts and decisions, never redacted values.
//!
//! Each record's `prev` is the SHA-256 of the previous line, so editing or removing
//! a line in the middle breaks the chain (`verify_log`). The log can still be
//! truncated at its tail, or replaced wholesale, without detection.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// `prev` of the first record in a log.
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub ts: String,
    pub kind: String,
    /// SHA-256 (hex) of the previous line. Absent in logs written before chaining.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    #[serde(flatten)]
    pub fields: Map<String, Value>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

struct Sink {
    path: PathBuf,
    /// `None` only while the file is being rotated.
    file: Option<File>,
    size: u64,
    last_hash: String,
    max_bytes: u64,
    keep: u32,
}

#[derive(Clone, Default)]
pub struct AuditLogger {
    sink: Option<Arc<Mutex<Sink>>>,
}

fn last_line_hash(path: &Path) -> String {
    let Ok(file) = File::open(path) else {
        return GENESIS.into();
    };
    BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter(|l| !l.is_empty())
        .last()
        .map_or_else(|| GENESIS.into(), |l| sha256_hex(l.as_bytes()))
}

impl AuditLogger {
    /// Opens `path` for appending, without rotation. An empty path returns a disabled logger.
    pub fn open(path: &str) -> Result<Self> {
        Self::open_with(path, 0, 0)
    }

    /// Like `open`, rotating to `path.1` .. `path.<keep>` once the file would pass
    /// `max_bytes` (0 = never). The hash chain continues across the rotated files.
    pub fn open_with(path: &str, max_bytes: u64, keep: u32) -> Result<Self> {
        if path.is_empty() {
            return Ok(Self::disabled());
        }
        if let Some(dir) = Path::new(path)
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
        {
            std::fs::create_dir_all(dir)?;
        }
        let last_hash = last_line_hash(Path::new(path));
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening audit log {path}"))?;
        Ok(Self {
            sink: Some(Arc::new(Mutex::new(Sink {
                path: PathBuf::from(path),
                size: file.metadata().map_or(0, |m| m.len()),
                file: Some(file),
                last_hash,
                max_bytes,
                keep,
            }))),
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
        let mut s = sink.lock().unwrap_or_else(|e| e.into_inner());
        let rec = AuditRecord {
            ts: rfc3339(now_ms()),
            kind: kind.to_string(),
            prev: Some(s.last_hash.clone()),
            fields,
        };
        let body = serde_json::to_vec(&rec).expect("audit record serializes");
        let mut line = body.clone();
        line.push(b'\n');
        if s.max_bytes > 0 && s.size > 0 && s.size + line.len() as u64 > s.max_bytes {
            s.rotate();
        }
        let Some(file) = s.file.as_mut() else {
            eprintln!("oxcage: audit log is not writable");
            return;
        };
        match file.write_all(&line) {
            Ok(()) => {
                s.size += line.len() as u64;
                s.last_hash = sha256_hex(&body);
            }
            Err(e) => eprintln!("oxcage: audit write failed: {e}"),
        }
    }
}

impl Sink {
    /// `path` -> `path.1`, `path.1` -> `path.2`, ...; the oldest beyond `keep` is deleted.
    fn rotate(&mut self) {
        self.file = None; // Windows cannot rename an open file.
        let numbered = |n: u32| PathBuf::from(format!("{}.{n}", self.path.display()));
        let keep = self.keep.max(1);
        let _ = std::fs::remove_file(numbered(keep));
        for n in (1..keep).rev() {
            let _ = std::fs::rename(numbered(n), numbered(n + 1));
        }
        if let Err(e) = std::fs::rename(&self.path, numbered(1)) {
            eprintln!("oxcage: audit rotation failed: {e}");
        }
        match OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            Ok(f) => {
                self.file = Some(f);
                self.size = 0;
            }
            Err(e) => eprintln!("oxcage: reopening audit log failed: {e}"),
        }
    }
}

/// Result of checking a log's hash chain.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    pub records: usize,
    /// Records written before chaining existed; they cannot be checked.
    pub unchained: usize,
    /// 1-based line number of the first record whose `prev` does not match.
    pub broken_at: Option<usize>,
}

/// Checks that every chained record's `prev` is the hash of the line before it. The
/// first record is accepted as is: its predecessor may be a rotated file.
pub fn verify_log(path: &Path) -> Result<Verified> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut out = Verified {
        records: 0,
        unchained: 0,
        broken_at: None,
    };
    let mut prev_hash: Option<String> = None;
    for (i, line) in BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .enumerate()
    {
        if line.is_empty() {
            continue;
        }
        let Ok(rec) = serde_json::from_str::<AuditRecord>(&line) else {
            // A torn or edited line: nothing after it can be trusted.
            out.broken_at.get_or_insert(i + 1);
            prev_hash = Some(sha256_hex(line.as_bytes()));
            continue;
        };
        out.records += 1;
        match (&rec.prev, &prev_hash) {
            (None, _) => out.unchained += 1,
            (Some(p), Some(h)) if p != h => {
                out.broken_at.get_or_insert(i + 1);
            }
            _ => {}
        }
        prev_hash = Some(sha256_hex(line.as_bytes()));
    }
    Ok(out)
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

    #[test]
    fn chain_detects_edits_and_survives_reopen_and_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let p = path.to_str().unwrap();
        let log = AuditLogger::open(p).unwrap();
        for i in 0..4 {
            log.log("llm_request", serde_json::json!({"n": i}));
        }
        drop(log);
        // A restart continues the chain instead of starting a new one.
        AuditLogger::open(p)
            .unwrap()
            .log("llm_request", serde_json::json!({"n": 4}));
        let ok = verify_log(&path).unwrap();
        assert_eq!((ok.records, ok.unchained, ok.broken_at), (5, 0, None));

        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("\"n\":2", "\"n\":9")).unwrap();
        assert_eq!(verify_log(&path).unwrap().broken_at, Some(4));
        std::fs::write(
            &path,
            text.lines()
                .enumerate()
                .filter(|(i, _)| *i != 2)
                .map(|(_, l)| format!("{l}\n"))
                .collect::<String>(),
        )
        .unwrap();
        assert_eq!(
            verify_log(&path).unwrap().broken_at,
            Some(3),
            "a removed line breaks the next record"
        );

        let rotated = dir.path().join("rot.jsonl");
        let log = AuditLogger::open_with(rotated.to_str().unwrap(), 300, 2).unwrap();
        for i in 0..12 {
            log.log("llm_request", serde_json::json!({"n": i}));
        }
        assert!(rotated.with_extension("jsonl.1").exists());
        assert!(
            !rotated.with_extension("jsonl.3").exists(),
            "only `keep` files remain"
        );
        assert_eq!(verify_log(&rotated).unwrap().broken_at, None);
        let first = read_log(&rotated).unwrap().remove(0);
        let prev_file = std::fs::read_to_string(rotated.with_extension("jsonl.1")).unwrap();
        let last = prev_file.lines().last().unwrap();
        assert_eq!(
            first.prev.as_deref(),
            Some(sha256_hex(last.as_bytes()).as_str())
        );
    }
}
