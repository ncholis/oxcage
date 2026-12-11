//! Opt-in response cache for identical non-streaming requests. Keys include the
//! budget key, so one caller never receives another's cached answer.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bytes::Bytes;

#[derive(Default)]
pub struct Cache {
    entries: Mutex<HashMap<String, (Instant, Bytes)>>,
}

impl Cache {
    pub fn get(&self, key: &str, ttl: Duration) -> Option<Bytes> {
        let mut m = self.entries.lock().expect("cache lock");
        match m.get(key) {
            Some((at, body)) if at.elapsed() < ttl => Some(body.clone()),
            Some(_) => {
                m.remove(key);
                None
            }
            None => None,
        }
    }

    /// Stores `body`, dropping expired entries first and then the oldest while over `max`.
    pub fn put(&self, key: String, body: Bytes, ttl: Duration, max: usize) {
        if max == 0 {
            return;
        }
        let mut m = self.entries.lock().expect("cache lock");
        m.retain(|_, (at, _)| at.elapsed() < ttl);
        while m.len() >= max {
            let Some(oldest) = m
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            m.remove(&oldest);
        }
        m.insert(key, (Instant::now(), body));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expires_and_evicts_the_oldest() {
        let c = Cache::default();
        let ttl = Duration::from_secs(60);
        c.put("a".into(), Bytes::from("1"), ttl, 2);
        c.put("b".into(), Bytes::from("2"), ttl, 2);
        c.put("c".into(), Bytes::from("3"), ttl, 2);
        assert!(c.get("a", ttl).is_none(), "oldest evicted");
        assert_eq!(c.get("c", ttl).unwrap(), "3");
        assert!(c.get("b", Duration::ZERO).is_none(), "expired");
    }
}
