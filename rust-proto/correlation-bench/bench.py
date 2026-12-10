"""Pure-Python reference for the correlation benchmark.

Same algorithm as src/main.rs, line for line in spirit:
  parse access-log line with a regex -> event
  -> for each candidate web rule: evaluate filter clauses
  -> per (rule, group) state: deque of timestamps (or (ts, value) + distinct
     counter for unique_field), evict older than the rule window, cooldown,
     fire when count >= threshold.

Modes:
  indexed  (default) the algorithm above: work per event = O(matching rules).
  linear   the CURRENT backend algorithm in miniature: a shared deque of the
           last 10,000 events, re-scanned once per rule that matches the
           current event. Used to check that "indexed" fires exactly the same
           alerts, and to size the gap.
  parse    only the regex parse, to split parse cost from evaluation cost.

Usage: python bench.py [indexed|linear|parse] [MAX_EVENTS]
"""
from __future__ import annotations

import json
import os
import re
import resource
import sys
import time
from collections import deque
from itertools import islice

HERE = os.path.dirname(os.path.abspath(__file__))

LINE_RE = re.compile(
    r'^(\d+\.\d+) (\S+) \S+ \S+ "([A-Z]+) (\S+) [^"]*" (\d{3}) \d+ "[^"]*" "([^"]*)"'
)

EQ, GT, REGEX, CONTAINS, CONTAINS_ALL, EXCLUDES = range(6)
SUFFIXES = (
    ("_contains_all", CONTAINS_ALL),
    ("_contains", CONTAINS),
    ("_excludes", EXCLUDES),
    ("_regex", REGEX),
    ("_gt", GT),
)
FIELD_ALIASES = {"request_method": "method", "user_agent": "ua", "request_path": "path",
                 "url": "path", "response_status": "status"}


def compile_rule(r: dict) -> dict:
    clauses = []
    for key, expected in r["filter"].items():
        op, field = EQ, key
        for suf, code in SUFFIXES:
            if key.endswith(suf):
                op, field = code, key[: -len(suf)]
                break
        field = FIELD_ALIASES.get(field, field)
        if op in (CONTAINS, CONTAINS_ALL, EXCLUDES):
            frags = expected if isinstance(expected, list) else [expected]
            expected = tuple(str(f).lower() for f in frags)
        elif op == REGEX:
            expected = re.compile(str(expected))
        clauses.append((op, field, expected))
    return {
        "id": r["id"],
        "clauses": clauses,
        "thr": r["count_threshold"],
        "window": float(r["time_window_seconds"] or 60),
        "by_ip": r["group_by"] == "source_ip",
        "unique": r["unique_field"],
        "cooldown": float(r["cooldown_seconds"]),
    }


def matches(clauses, ev: dict, low: dict) -> bool:
    for op, field, exp in clauses:
        if op == EQ:
            actual = ev.get(field)
            if isinstance(exp, list):
                if actual not in exp:
                    return False
            elif actual != exp:
                return False
        elif op == CONTAINS:
            hay = low.get(field)
            if hay is None:
                return False
            for f in exp:
                if f in hay:
                    break
            else:
                return False
        elif op == CONTAINS_ALL:
            hay = low.get(field)
            if hay is None:
                return False
            for f in exp:
                if f not in hay:
                    return False
        elif op == EXCLUDES:
            hay = low.get(field)
            if hay is not None:
                for f in exp:
                    if f in hay:
                        return False
        elif op == REGEX:
            actual = ev.get(field)
            if actual is None or not exp.search(str(actual)):
                return False
        else:  # GT
            actual = ev.get(field)
            try:
                if actual is None or actual <= exp:
                    return False
            except TypeError:
                return False
    return True


def parse(line: str):
    m = LINE_RE.match(line)
    if m is None:
        return None
    ts, ip, method, path, status, ua = m.groups()
    ev = {"source_ip": ip, "method": method, "path": path, "status": int(status), "ua": ua}
    low = {"path": path.lower(), "ua": ua.lower()}
    return float(ts), ev, low


def run_indexed(lines, rules):
    state: dict = {}
    fired: dict = {}
    fires = 0
    n = 0
    for line in lines:
        p = parse(line)
        if p is None:
            continue
        ts, ev, low = p
        n += 1
        ip = ev["source_ip"]
        for idx, r in enumerate(rules):
            if not matches(r["clauses"], ev, low):
                continue
            key = (idx, ip if r["by_ip"] else "")
            if r["thr"] is None:
                if r["cooldown"] > 0 and ts - fired.get(key, 0.0) < r["cooldown"]:
                    continue
                fired[key] = ts
                fires += 1
                continue
            st = state.get(key)
            if st is None:
                st = state[key] = (deque(), {}) if r["unique"] else (deque(), None)
            dq, distinct = st
            cutoff = ts - r["window"]
            if distinct is None:
                dq.append(ts)
                while dq[0] < cutoff:
                    dq.popleft()
                count = len(dq)
            else:
                val = ev.get(r["unique"])
                dq.append((ts, val))
                if val is not None:
                    distinct[val] = distinct.get(val, 0) + 1
                while dq[0][0] < cutoff:
                    _, old = dq.popleft()
                    if old is not None:
                        c = distinct[old] - 1
                        if c:
                            distinct[old] = c
                        else:
                            del distinct[old]
                count = len(distinct)
            if r["cooldown"] > 0 and ts - fired.get(key, 0.0) < r["cooldown"]:
                continue
            if count >= r["thr"]:
                fired[key] = ts
                fires += 1
        if n % 10_000 == 0:  # drop idle groups, like _prune_state
            horizon = ts - 300.0
            for k in [k for k, (dq, _) in state.items()
                      if (dq[-1] if not isinstance(dq[-1], tuple) else dq[-1][0]) < horizon]:
                del state[k]
    return n, fires


def run_linear(lines, rules):
    window: deque = deque(maxlen=10_000)
    fired: dict = {}
    fires = 0
    n = 0
    for line in lines:
        p = parse(line)
        if p is None:
            continue
        ts, ev, low = p
        n += 1
        window.append((ts, ev, low))
        ip = ev["source_ip"]
        for idx, r in enumerate(rules):
            if not matches(r["clauses"], ev, low):
                continue
            key = (idx, ip if r["by_ip"] else "")
            if r["cooldown"] > 0 and ts - fired.get(key, 0.0) < r["cooldown"]:
                continue
            if r["thr"] is None:
                fired[key] = ts
                fires += 1
                continue
            cutoff = ts - r["window"]
            hits = [e for t, e, lo in window
                    if t >= cutoff
                    and (not r["by_ip"] or e["source_ip"] == ip)
                    and matches(r["clauses"], e, lo)]
            if r["unique"]:
                count = len({e.get(r["unique"]) for e in hits if e.get(r["unique"]) is not None})
            else:
                count = len(hits)
            if count >= r["thr"]:
                fired[key] = ts
                fires += 1
    return n, fires


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else "indexed"
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else None
    with open(os.path.join(HERE, "rules.json"), encoding="utf-8") as fh:
        rules = [compile_rule(r) for r in json.load(fh)]
    fh = open(os.path.join(HERE, "events.log"), encoding="utf-8")
    lines = fh if limit is None else islice(fh, limit)  # streamed, like a log tail
    rss_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    t0 = time.perf_counter()
    if mode == "parse":
        n = sum(1 for line in lines if parse(line) is not None)
        fires = 0
    elif mode == "linear":
        n, fires = run_linear(lines, rules)
    else:
        n, fires = run_indexed(lines, rules)
    dt = time.perf_counter() - t0
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    scale = 1 if sys.platform == "darwin" else 1024  # macOS reports bytes
    print(json.dumps({
        "impl": "python", "mode": mode, "rules": len(rules), "events": n, "fires": fires,
        "seconds": round(dt, 3), "events_per_s": round(n / dt),
        "us_per_event": round(dt / n * 1e6, 2),
        "peak_rss_mb": round(rss * scale / 2**20, 1),
        "rss_before_run_mb": round(rss_before * scale / 2**20, 1),
    }))


if __name__ == "__main__":
    main()
