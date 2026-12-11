//! Operator approval for risky MCP tool calls. The first call is refused and parked
//! under an id derived from the tool and its exact arguments; once an operator
//! approves that id, an identical retry passes exactly once.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use oxcage_core::audit::sha256_hex;
use serde_json::{Value, json};

const TTL: Duration = Duration::from_secs(600);
const PREVIEW: usize = 300;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Pending,
    Approved,
    Denied,
}

struct Entry {
    tool: String,
    args: String,
    state: State,
    since: Instant,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Gate {
    /// Approved earlier; the approval is now used up.
    Allowed,
    /// Waiting for an operator. `new` is true on the first request.
    Pending {
        id: String,
        new: bool,
    },
    Denied(String),
}

#[derive(Default)]
pub struct Approvals {
    entries: Mutex<HashMap<String, Entry>>,
}

impl Approvals {
    pub fn gate(&self, tool: &str, args: &Value) -> Gate {
        let args_text = args.to_string();
        let id = format!(
            "ap-{}",
            &sha256_hex(format!("{tool}\n{args_text}").as_bytes())[..8]
        );
        let mut m = self.entries.lock().expect("approvals lock");
        m.retain(|_, e| e.since.elapsed() < TTL);
        match m.get(&id).map(|e| e.state) {
            Some(State::Approved) => {
                m.remove(&id);
                Gate::Allowed
            }
            Some(State::Denied) => {
                m.remove(&id);
                Gate::Denied(id)
            }
            Some(State::Pending) => Gate::Pending { id, new: false },
            None => {
                let preview: String = args_text.chars().take(PREVIEW).collect();
                m.insert(
                    id.clone(),
                    Entry {
                        tool: tool.to_string(),
                        args: preview,
                        state: State::Pending,
                        since: Instant::now(),
                    },
                );
                Gate::Pending { id, new: true }
            }
        }
    }

    pub fn list(&self) -> Vec<Value> {
        let mut m = self.entries.lock().expect("approvals lock");
        m.retain(|_, e| e.since.elapsed() < TTL);
        let mut v: Vec<_> = m
            .iter()
            .filter(|(_, e)| e.state == State::Pending)
            .map(|(id, e)| json!({"id": id, "tool": e.tool, "arguments": e.args}))
            .collect();
        v.sort_by_key(|x| x["id"].as_str().unwrap_or_default().to_string());
        v
    }

    /// Settles a pending entry. False when the id is unknown, expired or already settled.
    pub fn decide(&self, id: &str, approve: bool) -> bool {
        let mut m = self.entries.lock().expect("approvals lock");
        match m.get_mut(id) {
            Some(e) if e.state == State::Pending && e.since.elapsed() < TTL => {
                e.state = if approve {
                    State::Approved
                } else {
                    State::Denied
                };
                e.since = Instant::now();
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_is_single_use_and_bound_to_the_exact_call() {
        let a = Approvals::default();
        let args = json!({"path": "/x"});
        let Gate::Pending { id, new: true } = a.gate("write_file", &args) else {
            panic!("first call must park");
        };
        assert!(matches!(
            a.gate("write_file", &args),
            Gate::Pending { new: false, .. }
        ));
        assert_eq!(a.list().len(), 1);
        assert!(a.decide(&id, true));
        assert!(!a.decide(&id, true), "already settled");
        assert_eq!(a.gate("write_file", &args), Gate::Allowed);
        assert!(
            matches!(a.gate("write_file", &args), Gate::Pending { new: true, .. }),
            "used up"
        );
        assert!(
            matches!(
                a.gate("write_file", &json!({"path": "/y"})),
                Gate::Pending { .. }
            ),
            "other args need their own approval"
        );

        let Gate::Pending { id, .. } = a.gate("write_file", &args) else {
            panic!()
        };
        assert!(a.decide(&id, false));
        assert_eq!(a.gate("write_file", &args), Gate::Denied(id));
        assert!(!a.decide("ap-unknown", true));
    }
}
