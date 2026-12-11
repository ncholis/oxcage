//! Prometheus text-format counters. Series are created on first use and capped
//! so a client-chosen label (the budget key) cannot grow memory without bound.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Mutex;

const MAX_SERIES: usize = 5000;

#[derive(Default)]
pub struct Metrics {
    series: Mutex<BTreeMap<String, f64>>,
}

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn series_key(name: &str, labels: &[(&str, &str)]) -> String {
    if labels.is_empty() {
        return name.to_string();
    }
    let l: Vec<String> = labels
        .iter()
        .map(|(k, v)| format!("{k}=\"{}\"", escape(v)))
        .collect();
    format!("{name}{{{}}}", l.join(","))
}

impl Metrics {
    pub fn add(&self, name: &str, labels: &[(&str, &str)], by: f64) {
        let key = series_key(name, labels);
        let mut m = self.series.lock().expect("metrics lock");
        if !m.contains_key(&key) && m.len() >= MAX_SERIES {
            return;
        }
        *m.entry(key).or_insert(0.0) += by;
    }

    /// Counters recorded so far, one `# TYPE` header per metric name.
    pub fn render(&self) -> String {
        let m = self.series.lock().expect("metrics lock");
        let mut out = String::new();
        let mut last = "";
        for (key, v) in m.iter() {
            let name = key.split('{').next().unwrap_or(key);
            if name != last {
                let _ = writeln!(out, "# TYPE {name} counter");
                last = name;
            }
            let _ = writeln!(out, "{key} {v}");
        }
        out
    }
}

/// One gauge sample, for values computed at scrape time.
pub fn gauge(out: &mut String, name: &str, labels: &[(&str, &str)], v: f64) {
    let _ = writeln!(out, "{} {v}", series_key(name, labels));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_counters_with_escaped_labels() {
        let m = Metrics::default();
        m.add("oxcage_x_total", &[("k", "a\"b")], 1.0);
        m.add("oxcage_x_total", &[("k", "a\"b")], 2.0);
        m.add("oxcage_y_total", &[], 1.0);
        let text = m.render();
        assert!(text.contains("# TYPE oxcage_x_total counter\n"), "{text}");
        assert!(text.contains("oxcage_x_total{k=\"a\\\"b\"} 3\n"), "{text}");
        assert!(text.contains("oxcage_y_total 1\n"), "{text}");
    }

    #[test]
    fn series_are_capped() {
        let m = Metrics::default();
        for i in 0..MAX_SERIES + 10 {
            m.add("c_total", &[("k", &i.to_string())], 1.0);
        }
        assert_eq!(m.render().lines().count(), MAX_SERIES + 1);
    }
}
