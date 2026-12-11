//! Tiny stdio MCP server for the e2e tests. Parses lines by substring on purpose,
//! so it needs no dependencies.

use std::io::{BufRead, Write};

fn between<'a>(s: &'a str, start: &str, end: char) -> Option<&'a str> {
    let i = s.find(start)? + start.len();
    let rest = &s[i..];
    Some(&rest[..rest.find(end)?])
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines().map_while(Result::ok) {
        let Some(id) = between(&line, "\"id\":", ',').or_else(|| between(&line, "\"id\":", '}'))
        else {
            continue; // notification
        };
        let method = between(&line, "\"method\":\"", '"').unwrap_or_default();
        let result = match method {
            "initialize" => {
                r#"{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"mock","version":"0"}}"#
            }
            "tools/list" => {
                r#"{"tools":[{"name":"echo","description":"Echo"},{"name":"delete_all","description":"Deletes"}]}"#
            }
            _ => r#"{"content":[{"type":"text","text":"stdio ok"}]}"#,
        };
        let _ = writeln!(out, r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#);
        let _ = out.flush();
    }
}
