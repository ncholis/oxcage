//! Stand-in LLM provider for the proof run and demos. It records every request
//! body it receives (so you can see what a provider would have seen) and answers
//! with a chat completion that repeats the user's message. No dependencies.
//!
//! usage: mock_llm <port> <request-log-file>

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;

fn content_of(body: &str) -> String {
    let Some(i) = body.find("\"content\":\"") else {
        return String::new();
    };
    let rest = &body[i + 11..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => out.push(chars.next().unwrap_or('\\')),
            c => out.push(c),
        }
    }
    out
}

fn main() {
    let mut args = std::env::args().skip(1);
    let port = args.next().expect("port");
    let log = args.next().expect("log file");
    let listener = TcpListener::bind(format!("127.0.0.1:{port}")).expect("bind");
    for stream in listener.incoming().flatten() {
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut len = 0usize;
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                len = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; len];
        let _ = reader.read_exact(&mut body);
        let body = String::from_utf8_lossy(&body).into_owned();
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
        {
            let _ = writeln!(f, "{body}");
        }
        let reply = format!(
            r#"{{"id":"chatcmpl-demo","object":"chat.completion","model":"gpt-demo","choices":[{{"index":0,"finish_reason":"stop","message":{{"role":"assistant","content":"You said: {}"}}}}],"usage":{{"prompt_tokens":120,"completion_tokens":30,"total_tokens":150}}}}"#,
            content_of(&body).replace('\\', "\\\\").replace('"', "\\\"")
        );
        let mut s = stream;
        let _ = write!(
            s,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
            reply.len()
        );
    }
}
