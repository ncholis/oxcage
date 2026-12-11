#![no_main]
//! Glob matching and the injection scan must never panic or hang on odd input.
use libfuzzer_sys::fuzz_target;
use oxcage_core::config::glob_match;
use oxcage_core::injection::Scanner;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let (pat, subject) = text.split_at(text.len() / 2);
    let Some((pat, subject)) = text.is_char_boundary(text.len() / 2).then_some((pat, subject)) else {
        return;
    };
    let _ = glob_match(pat, subject);
    let scanner = Scanner::new(&[]).unwrap();
    let _ = scanner.scan_json(&serde_json::Value::String(text.to_string()));
});
