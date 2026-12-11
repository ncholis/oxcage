//! Deterministic PII and secret redaction with reversible placeholders.
//!
//! Each distinct value maps to one placeholder (`[[OXC_EMAIL_1]]`) for the life
//! of a [`Vault`], so the model sees consistent references and the gateway can
//! restore the originals in the response.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use anyhow::{Context, Result};
use regex::{Captures, Regex};
use serde_json::Value;

use crate::config::RedactionConfig;

type Check = fn(&str) -> bool;

/// Built-in detectors, in the order they run. Order matters: secrets with a
/// distinctive prefix go first, NIK before credit cards, phone numbers last.
const BUILTINS: &[(&str, &str, Check)] = &[
    ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}", any),
    (
        "openai_key",
        r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}",
        any,
    ),
    ("aws_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", any),
    (
        "github_token",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})",
        any,
    ),
    (
        "bearer_token",
        r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{16,}=*",
        any,
    ),
    (
        "email",
        r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
        any,
    ),
    ("nik", r"\b[0-9]{16}\b", nik_ok),
    ("credit_card", r"\b[0-9](?:[ \-]?[0-9]){12,18}\b", luhn_ok),
    (
        "phone",
        r"(?:\+[1-9][0-9]{0,2}|\b0)[ \-]?[0-9]{2,4}(?:[ \-]?[0-9]{3,4}){2}\b",
        phone_ok,
    ),
];

pub const BUILTIN_DETECTORS: &[&str] = &[
    "anthropic_key",
    "openai_key",
    "aws_key",
    "github_token",
    "bearer_token",
    "email",
    "nik",
    "credit_card",
    "phone",
];

static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[\[OXC_[A-Z0-9_]+\]\]").expect("static regex"));

struct Rule {
    label: String,
    re: Regex,
    check: Check,
}

pub struct Redactor {
    rules: Vec<Rule>,
}

impl Redactor {
    pub fn new(cfg: &RedactionConfig) -> Result<Self> {
        for d in &cfg.detectors {
            if !BUILTIN_DETECTORS.contains(&d.as_str()) {
                anyhow::bail!("unknown redaction detector '{d}'");
            }
        }
        let mut rules = Vec::new();
        for (label, pattern, check) in BUILTINS {
            if cfg.detectors.iter().any(|d| d == label) {
                rules.push(Rule {
                    label: label.to_string(),
                    re: Regex::new(pattern).expect("builtin regex"),
                    check: *check,
                });
            }
        }
        for c in &cfg.custom {
            rules.push(Rule {
                label: c.name.clone(),
                re: Regex::new(&c.pattern)
                    .with_context(|| format!("redaction.custom '{}'", c.name))?,
                check: any,
            });
        }
        Ok(Self { rules })
    }

    pub fn redact(&self, text: &str, vault: &mut Vault) -> String {
        let mut out = text.to_string();
        for rule in &self.rules {
            if let Cow::Owned(s) = rule.re.replace_all(&out, |c: &Captures| {
                let m = &c[0];
                if (rule.check)(m) {
                    vault.placeholder_for(&rule.label, m)
                } else {
                    m.to_string()
                }
            }) {
                out = s;
            }
        }
        out
    }

    /// Redacts every string in a JSON document except the `model` field.
    pub fn redact_json(&self, value: &mut Value, vault: &mut Vault) {
        match value {
            Value::String(s) => *s = self.redact(s, vault),
            Value::Array(items) => items.iter_mut().for_each(|v| self.redact_json(v, vault)),
            Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    if k != "model" {
                        self.redact_json(v, vault);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Placeholder <-> original value map for one request.
#[derive(Debug, Default, Clone)]
pub struct Vault {
    by_value: HashMap<String, String>,
    by_placeholder: HashMap<String, String>,
    counts: BTreeMap<String, usize>,
}

impl Vault {
    fn placeholder_for(&mut self, label: &str, value: &str) -> String {
        if let Some(p) = self.by_value.get(value) {
            return p.clone();
        }
        let n = self.counts.entry(label.to_string()).or_default();
        *n += 1;
        let tag: String = label
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        let p = format!("[[OXC_{tag}_{n}]]");
        self.by_value.insert(value.to_string(), p.clone());
        self.by_placeholder.insert(p.clone(), value.to_string());
        p
    }

    pub fn is_empty(&self) -> bool {
        self.by_placeholder.is_empty()
    }

    /// Distinct values redacted, per detector.
    pub fn counts(&self) -> &BTreeMap<String, usize> {
        &self.counts
    }

    pub fn rehydrate<'a>(&self, text: &'a str) -> Cow<'a, str> {
        if self.is_empty() {
            return Cow::Borrowed(text);
        }
        PLACEHOLDER.replace_all(text, |c: &Captures| {
            self.by_placeholder
                .get(&c[0])
                .cloned()
                .unwrap_or_else(|| c[0].to_string())
        })
    }

    pub fn rehydrate_json(&self, value: &mut Value) {
        match value {
            Value::String(s) => {
                if let Cow::Owned(r) = self.rehydrate(s) {
                    *s = r;
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|v| self.rehydrate_json(v)),
            Value::Object(map) => map.values_mut().for_each(|v| self.rehydrate_json(v)),
            _ => {}
        }
    }
}

fn any(_: &str) -> bool {
    true
}

fn digits(s: &str) -> Vec<u32> {
    s.bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| u32::from(b - b'0'))
        .collect()
}

/// Payment card: 13-19 digits, issuer prefix 2-6, valid Luhn checksum.
pub fn luhn_ok(s: &str) -> bool {
    let d = digits(s);
    if !(13..=19).contains(&d.len()) || !(2..=6).contains(&d[0]) {
        return false;
    }
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| match (i % 2, x * 2) {
            (1, y) if y > 9 => y - 9,
            (1, y) => y,
            _ => x,
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Indonesian NIK: PPKKCC DDMMYY SSSS. Province 11-96, day 1-31 (+40 for women),
/// month 1-12, serial not 0000.
pub fn nik_ok(s: &str) -> bool {
    let d = digits(s);
    if d.len() != 16 || s.len() != 16 {
        return false;
    }
    let pair = |i: usize| d[i] * 10 + d[i + 1];
    let (prov, day, month) = (pair(0), pair(6), pair(8));
    (11..=96).contains(&prov)
        && ((1..=31).contains(&day) || (41..=71).contains(&day))
        && (1..=12).contains(&month)
        && d[12..] != [0, 0, 0, 0]
}

fn phone_ok(s: &str) -> bool {
    (9..=15).contains(&digits(s).len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redactor() -> Redactor {
        Redactor::new(&RedactionConfig::default()).unwrap()
    }

    #[test]
    fn redacts_each_detector_and_restores() {
        let input = "mail budi@example.co.id, NIK 3201234501900001, card 4111 1111 1111 1111, \
            call +62 812-3456-7890, keys sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAA \
            sk-proj-BBBBBBBBBBBBBBBBBBBBBBBB AKIAABCDEFGHIJKLMNOP \
            ghp_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC, Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.x";
        let mut v = Vault::default();
        let out = redactor().redact(input, &mut v);
        for secret in [
            "budi@example.co.id",
            "3201234501900001",
            "4111 1111 1111 1111",
            "812-3456-7890",
            "sk-ant-api03",
            "sk-proj-",
            "AKIAABCDEFGHIJKLMNOP",
            "ghp_",
            "eyJhbGci",
        ] {
            assert!(!out.contains(secret), "{secret} leaked: {out}");
        }
        for label in BUILTIN_DETECTORS {
            assert_eq!(v.counts().get(*label), Some(&1), "{label}: {out}");
        }
        assert_eq!(v.rehydrate(&out), input);
    }

    #[test]
    fn same_value_same_placeholder() {
        let mut v = Vault::default();
        let out = redactor().redact("a@b.io and a@b.io and c@d.io", &mut v);
        assert_eq!(
            out,
            "[[OXC_EMAIL_1]] and [[OXC_EMAIL_1]] and [[OXC_EMAIL_2]]"
        );
    }

    #[test]
    fn ignores_non_matching_numbers() {
        let mut v = Vault::default();
        let text = "order 5500000000000005 on 2026-12-11, NIK-like 9901234567890000";
        assert_eq!(redactor().redact(text, &mut v), text);
        assert!(v.is_empty());
    }

    #[test]
    fn luhn_and_nik() {
        assert!(luhn_ok("4111-1111-1111-1111"));
        assert!(!luhn_ok("4111-1111-1111-1112"));
        assert!(nik_ok("3201234501900001"));
        assert!(nik_ok("3201234101900001")); // day 41: female, 1st of month
        assert!(!nik_ok("3201233201900001")); // day 32
        assert!(!nik_ok("0101230101900001")); // province 01
    }

    #[test]
    fn json_redaction_skips_model() {
        let mut v = Vault::default();
        let mut body = serde_json::json!({"model": "a@b.io", "messages": [{"content": "a@b.io"}]});
        redactor().redact_json(&mut body, &mut v);
        assert_eq!(body["model"], "a@b.io");
        assert_eq!(body["messages"][0]["content"], "[[OXC_EMAIL_1]]");
        v.rehydrate_json(&mut body);
        assert_eq!(body["messages"][0]["content"], "a@b.io");
    }

    #[test]
    fn custom_detector() {
        let mut cfg = RedactionConfig::default();
        cfg.custom.push(crate::config::CustomDetector {
            name: "employee-id".into(),
            pattern: "EMP-[0-9]{6}".into(),
        });
        let mut v = Vault::default();
        let out = Redactor::new(&cfg).unwrap().redact("id EMP-123456", &mut v);
        assert_eq!(out, "id [[OXC_EMPLOYEE_ID_1]]");
    }
}

#[cfg(test)]
mod robustness {
    use super::*;

    /// Cheap stand-in for the cargo-fuzz target: odd mixed input must not panic,
    /// and what the redactor hides must come back.
    #[test]
    fn arbitrary_text_round_trips_through_redaction() {
        let r = Redactor::new(&RedactionConfig::default()).unwrap();
        let pieces = [
            "a",
            " ",
            "\n",
            "é",
            "😀",
            "@",
            ".",
            "-",
            "0",
            "1",
            "4111111111111111",
            "3201234501900001",
            "bob@example.com",
            "sk-ant-abcdefghijklmnopqrstuvwxyz",
            "+62 812 3456 7890",
            "Bearer abc.def",
            "[[",
            "]]",
        ];
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..2000 {
            let mut text = String::new();
            for _ in 0..(seed % 12 + 1) {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                text.push_str(pieces[(seed >> 33) as usize % pieces.len()]);
            }
            let mut vault = Vault::default();
            let redacted = r.redact(&text, &mut vault);
            assert_eq!(vault.rehydrate(&redacted), text, "{text:?}");
        }
    }
}
