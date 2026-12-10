//! Rust side of the correlation benchmark. Same algorithm as bench.py
//! ("indexed" and "parse" modes): regex-parse each access-log line, evaluate
//! the filter of every web rule, keep per-(rule, group) timestamp deques with
//! window eviction, cooldown and threshold. Reads the same rules.json and
//! events.log, so fire counts must equal Python's.
//!
//! Modes: indexed (same algorithm as Python), ac (indexed + one Aho-Corasick
//! pass per event over all rule fragments, the idiomatic Rust prefilter),
//! parse (regex parse only). Input is streamed line by line, as a log tail.
//!
//! Usage: correlation-bench [indexed|ac|parse] [MAX_EVENTS]

use aho_corasick::AhoCorasick;
use regex::Regex;
use std::io::{BufRead, BufReader};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::time::Instant;

#[derive(Clone, Copy, PartialEq)]
enum Field {
    SourceIp,
    Method,
    Path,
    Status,
    Ua,
    Unknown,
}

fn field_of(name: &str) -> Field {
    match name {
        "source_ip" => Field::SourceIp,
        "method" | "request_method" => Field::Method,
        "path" | "request_path" | "url" => Field::Path,
        "status" | "response_status" => Field::Status,
        "ua" | "user_agent" => Field::Ua,
        _ => Field::Unknown,
    }
}

enum Clause {
    Eq(Field, Value),
    Gt(Field, f64),
    Regex(Field, Regex),
    Contains(Field, Vec<String>, Vec<usize>),
    ContainsAll(Field, Vec<String>, Vec<usize>),
    Excludes(Field, Vec<String>, Vec<usize>),
}

struct Rule {
    clauses: Vec<Clause>,
    thr: Option<usize>,
    window: f64,
    by_ip: bool,
    unique: Option<Field>,
    cooldown: f64,
}

struct Event<'a> {
    ts: f64,
    ip: &'a str,
    method: &'a str,
    path: &'a str,
    status: i64,
    ua: &'a str,
    low_path: String,
    low_ua: String,
}

impl<'a> Event<'a> {
    fn text(&self, f: Field) -> Option<&str> {
        match f {
            Field::SourceIp => Some(self.ip),
            Field::Method => Some(self.method),
            Field::Path => Some(self.path),
            Field::Ua => Some(self.ua),
            _ => None,
        }
    }
    fn low(&self, f: Field) -> Option<&str> {
        match f {
            Field::Path => Some(&self.low_path),
            Field::Ua => Some(&self.low_ua),
            _ => None,
        }
    }
}

fn frags(v: &Value) -> Vec<String> {
    let as_str = |x: &Value| match x {
        Value::String(s) => s.to_lowercase(),
        other => other.to_string().to_lowercase(),
    };
    match v {
        Value::Array(a) => a.iter().map(as_str).collect(),
        other => vec![as_str(other)],
    }
}

fn compile(r: &Value) -> Rule {
    let mut clauses = Vec::new();
    if let Some(filt) = r["filter"].as_object() {
        for (key, exp) in filt {
            let (clause, base) = if let Some(b) = key.strip_suffix("_contains_all") {
                (Clause::ContainsAll(field_of(b), frags(exp), vec![]), b)
            } else if let Some(b) = key.strip_suffix("_contains") {
                (Clause::Contains(field_of(b), frags(exp), vec![]), b)
            } else if let Some(b) = key.strip_suffix("_excludes") {
                (Clause::Excludes(field_of(b), frags(exp), vec![]), b)
            } else if let Some(b) = key.strip_suffix("_regex") {
                let re = Regex::new(exp.as_str().unwrap_or("")).expect("rule regex");
                (Clause::Regex(field_of(b), re), b)
            } else if let Some(b) = key.strip_suffix("_gt") {
                (Clause::Gt(field_of(b), exp.as_f64().unwrap_or(f64::MAX)), b)
            } else {
                (Clause::Eq(field_of(key), exp.clone()), key.as_str())
            };
            let _ = base;
            clauses.push(clause);
        }
    }
    Rule {
        clauses,
        thr: r["count_threshold"].as_u64().map(|x| x as usize),
        window: r["time_window_seconds"].as_f64().unwrap_or(60.0),
        by_ip: r["group_by"].as_str() == Some("source_ip"),
        unique: r["unique_field"].as_str().map(field_of),
        cooldown: r["cooldown_seconds"].as_f64().unwrap_or(60.0),
    }
}

fn eq_value(ev: &Event, f: Field, v: &Value) -> bool {
    match f {
        Field::Status => v.as_i64() == Some(ev.status),
        Field::Unknown => false, // absent field: None != expected
        _ => v.as_str() == ev.text(f),
    }
}

/// `present`: when Some, substring clauses are answered from the per-event
/// Aho-Corasick scan (fragment id -> found) instead of one search per fragment.
fn matches(rule: &Rule, ev: &Event, present: Option<&[bool]>) -> bool {
    for c in &rule.clauses {
        if let Some(p) = present {
            let ok = match c {
                Clause::Contains(_, _, ids) => Some(ids.iter().any(|&i| p[i])),
                Clause::ContainsAll(_, _, ids) => Some(ids.iter().all(|&i| p[i])),
                Clause::Excludes(_, _, ids) => Some(!ids.iter().any(|&i| p[i])),
                _ => None,
            };
            if let Some(ok) = ok {
                if !ok {
                    return false;
                }
                continue;
            }
        }
        let ok = match c {
            Clause::Eq(f, Value::Array(list)) => list.iter().any(|v| eq_value(ev, *f, v)),
            Clause::Eq(f, v) => eq_value(ev, *f, v),
            Clause::Gt(f, x) => *f == Field::Status && (ev.status as f64) > *x,
            Clause::Regex(f, re) => match f {
                Field::Status => re.is_match(&ev.status.to_string()),
                _ => ev.text(*f).map_or(false, |s| re.is_match(s)),
            },
            Clause::Contains(f, fr, _) => ev.low(*f).map_or(false, |h| fr.iter().any(|x| h.contains(x.as_str()))),
            Clause::ContainsAll(f, fr, _) => ev.low(*f).map_or(false, |h| fr.iter().all(|x| h.contains(x.as_str()))),
            Clause::Excludes(f, fr, _) => ev.low(*f).map_or(true, |h| !fr.iter().any(|x| h.contains(x.as_str()))),
        };
        if !ok {
            return false;
        }
    }
    true
}

enum State {
    Count(VecDeque<f64>),
    Distinct(VecDeque<(f64, Option<String>)>, HashMap<String, u32>),
}

fn parse<'a>(re: &Regex, line: &'a str) -> Option<Event<'a>> {
    let c = re.captures(line)?;
    let g = |i| c.get(i).unwrap().as_str();
    let (path, ua) = (g(4), g(6));
    Some(Event {
        ts: g(1).parse().ok()?,
        ip: g(2),
        method: g(3),
        path,
        status: g(5).parse().ok()?,
        ua,
        low_path: path.to_lowercase(),
        low_ua: ua.to_lowercase(),
    })
}

fn peak_rss_mb() -> f64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let scale = if cfg!(target_os = "macos") { 1.0 } else { 1024.0 };
    ru.ru_maxrss as f64 * scale / (1024.0 * 1024.0)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("indexed").to_string();
    let limit: Option<usize> = args.get(2).and_then(|s| s.parse().ok());
    let dir = env!("CARGO_MANIFEST_DIR");
    let rules_json: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{dir}/rules.json")).unwrap()).unwrap();
    let mut rules: Vec<Rule> = rules_json.as_array().unwrap().iter().map(compile).collect();

    // AC mode: give every substring fragment an id, one automaton per field.
    let mut n_ids = 0usize;
    let mut per_field: Vec<(Field, Vec<String>, Vec<usize>)> = Vec::new();
    for r in rules.iter_mut() {
        for c in r.clauses.iter_mut() {
            let (f, fr, ids) = match c {
                Clause::Contains(f, fr, ids) | Clause::ContainsAll(f, fr, ids) | Clause::Excludes(f, fr, ids) => (*f, fr, ids),
                _ => continue,
            };
            let slot = match per_field.iter().position(|(pf, _, _)| *pf == f) {
                Some(i) => i,
                None => {
                    per_field.push((f, vec![], vec![]));
                    per_field.len() - 1
                }
            };
            for frag in fr.iter() {
                ids.push(n_ids);
                per_field[slot].1.push(frag.clone());
                per_field[slot].2.push(n_ids);
                n_ids += 1;
            }
        }
    }
    let automata: Vec<(Field, AhoCorasick, Vec<usize>)> = per_field
        .into_iter()
        .map(|(f, pats, ids)| (f, AhoCorasick::new(&pats).unwrap(), ids))
        .collect();
    let use_ac = mode == "ac";
    let mut present = vec![false; n_ids];

    let mut reader = BufReader::new(std::fs::File::open(format!("{dir}/events.log")).unwrap());
    let mut buf = String::new();
    let mut seen = 0usize;
    let mut next_line = |buf: &mut String| -> bool {
        if limit.map_or(false, |lim| seen >= lim) {
            return false;
        }
        buf.clear();
        let ok = reader.read_line(buf).unwrap() > 0;
        seen += 1;
        ok
    };
    let line_re = Regex::new(
        r#"^(\d+\.\d+) (\S+) \S+ \S+ "([A-Z]+) (\S+) [^"]*" (\d{3}) \d+ "[^"]*" "([^"]*)""#,
    )
    .unwrap();
    let rss_before = peak_rss_mb();

    let t0 = Instant::now();
    let mut n = 0usize;
    let mut fires = 0usize;
    if mode == "parse" {
        while next_line(&mut buf) {
            if parse(&line_re, buf.trim_end()).is_some() {
                n += 1;
            }
        }
    } else {
        let mut ip_ids: HashMap<String, u32> = HashMap::new();
        let mut state: HashMap<(u32, u32), State> = HashMap::new();
        let mut fired: HashMap<(u32, u32), f64> = HashMap::new();
        while next_line(&mut buf) {
            let Some(ev) = parse(&line_re, buf.trim_end()) else { continue };
            n += 1;
            let ip_id = match ip_ids.get(ev.ip) {
                Some(&id) => id,
                None => {
                    let id = ip_ids.len() as u32 + 1;
                    ip_ids.insert(ev.ip.to_string(), id);
                    id
                }
            };
            if use_ac {
                present.iter_mut().for_each(|p| *p = false);
                for (f, ac, ids) in &automata {
                    if let Some(h) = ev.low(*f) {
                        for m in ac.find_overlapping_iter(h) {
                            present[ids[m.pattern().as_usize()]] = true;
                        }
                    }
                }
            }
            let ts = ev.ts;
            for (idx, r) in rules.iter().enumerate() {
                if !matches(r, &ev, if use_ac { Some(&present) } else { None }) {
                    continue;
                }
                let key = (idx as u32, if r.by_ip { ip_id } else { 0 });
                let last = fired.get(&key).copied().unwrap_or(0.0);
                let cooling = r.cooldown > 0.0 && ts - last < r.cooldown;
                let Some(thr) = r.thr else {
                    if !cooling {
                        fired.insert(key, ts);
                        fires += 1;
                    }
                    continue;
                };
                let cutoff = ts - r.window;
                let st = state.entry(key).or_insert_with(|| match r.unique {
                    Some(_) => State::Distinct(VecDeque::new(), HashMap::new()),
                    None => State::Count(VecDeque::new()),
                });
                let count = match st {
                    State::Count(dq) => {
                        dq.push_back(ts);
                        while dq.front().map_or(false, |&t| t < cutoff) {
                            dq.pop_front();
                        }
                        dq.len()
                    }
                    State::Distinct(dq, distinct) => {
                        let val = r.unique.and_then(|f| match f {
                            Field::Status => Some(ev.status.to_string()),
                            _ => ev.text(f).map(str::to_string),
                        });
                        if let Some(v) = &val {
                            *distinct.entry(v.clone()).or_insert(0) += 1;
                        }
                        dq.push_back((ts, val));
                        while dq.front().map_or(false, |(t, _)| *t < cutoff) {
                            if let Some((_, Some(old))) = dq.pop_front() {
                                let c = distinct.get_mut(&old).unwrap();
                                *c -= 1;
                                if *c == 0 {
                                    distinct.remove(&old);
                                }
                            }
                        }
                        distinct.len()
                    }
                };
                if cooling {
                    continue;
                }
                if count >= thr {
                    fired.insert(key, ts);
                    fires += 1;
                }
            }
            if n % 10_000 == 0 {
                let horizon = ts - 300.0;
                state.retain(|_, st| match st {
                    State::Count(dq) => dq.back().map_or(false, |&t| t >= horizon),
                    State::Distinct(dq, _) => dq.back().map_or(false, |(t, _)| *t >= horizon),
                });
            }
        }
    }
    let dt = t0.elapsed().as_secs_f64();
    println!(
        "{{\"impl\": \"rust\", \"mode\": \"{mode}\", \"rules\": {}, \"events\": {n}, \"fires\": {fires}, \"seconds\": {:.3}, \"events_per_s\": {:.0}, \"us_per_event\": {:.3}, \"peak_rss_mb\": {:.1}, \"rss_before_run_mb\": {:.1}}}",
        rules.len(),
        dt,
        n as f64 / dt,
        dt / n as f64 * 1e6,
        peak_rss_mb(),
        rss_before
    );
}
