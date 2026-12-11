#![no_main]
//! Redaction must never panic, and what it hides must come back.
use libfuzzer_sys::fuzz_target;
use oxcage_core::config::RedactionConfig;
use oxcage_core::{Redactor, Vault};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let r = Redactor::new(&RedactionConfig::default()).unwrap();
    let mut vault = Vault::default();
    let redacted = r.redact(text, &mut vault);
    // Input that already contains a placeholder legitimately rehydrates differently.
    if !text.contains("[[OXC_") {
        assert_eq!(vault.rehydrate(&redacted), text);
    }
    let mut json = serde_json::json!({"a": [text, {"b": text}]});
    r.redact_json(&mut json, &mut vault);
    vault.rehydrate_json(&mut json);
});
