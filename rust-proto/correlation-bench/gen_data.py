"""Generate the shared inputs for the correlation benchmark.

1. rules.json  -- the real web rules of the repo (backend/app/rules/sigma,
   event_type http_request + web_request, enabled only), reduced to the fields
   the benchmark evaluates: filter, count_threshold, time_window_seconds,
   group_by, unique_field, cooldown_seconds.
2. events.log  -- N synthetic access-log lines, deterministic (seeded), using
   only documentation address ranges (RFC 5737) and example.com.

Both benchmarks (bench.py and the Rust binary) read the SAME two files, so
their fire counts must match exactly: that is the parity check.

Usage: python gen_data.py [N_EVENTS] [EVENTS_PER_SECOND]
"""
from __future__ import annotations

import glob
import json
import os
import random
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
RULES_DIR = os.path.join(HERE, "..", "..", "backend", "app", "rules", "sigma")

WEB_TYPES = ("http_request", "web_request")


def export_rules() -> list[dict]:
    out = []
    for path in sorted(glob.glob(os.path.join(RULES_DIR, "**", "*.yaml"), recursive=True)):
        with open(path, encoding="utf-8") as fh:
            for doc in yaml.safe_load_all(fh):
                if not isinstance(doc, dict) or doc.get("enabled") is False:
                    continue
                cond = doc.get("condition") or {}
                if cond.get("event_type") not in WEB_TYPES:
                    continue
                gb = cond.get("group_by")
                out.append({
                    "id": doc["id"],
                    "filter": cond.get("filter") or {},
                    "count_threshold": cond.get("count_threshold"),
                    "time_window_seconds": cond.get("time_window_seconds", 60),
                    "group_by": gb if isinstance(gb, str) else None,
                    "unique_field": cond.get("unique_field"),
                    "cooldown_seconds": cond.get("cooldown_seconds", 60),
                })
    return out


BENIGN_PATHS = [
    "/", "/index.html", "/static/app.js", "/static/site.css", "/favicon.ico",
    "/api/v1/status", "/api/v1/items?page=2", "/login", "/dashboard",
    "/images/logo.png", "/blog/post-42", "/robots.txt", "/sitemap.xml",
    "/api/v1/search?q=shoes", "/_next/static/chunks/main.js",
]
UAS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36",
    "curl/8.5.0",
    "python-requests/2.32.3",
    "Mozilla/5.0 (compatible; ExampleBot/1.0; +https://example.com/bot)",
    "sqlmap/1.8",
]


def attack_paths(rules: list[dict]) -> list[str]:
    """Build request paths that hit the rules' own fragments."""
    paths = []
    for r in rules:
        f = r["filter"]
        frags = f.get("path_contains") or []
        if isinstance(frags, str):
            frags = [frags]
        for fr in frags[:4]:
            p = str(fr)
            paths.append(p if p.startswith("/") else "/x/" + p)
        allf = f.get("path_contains_all") or []
        if isinstance(allf, str):
            allf = [allf]
        if allf:
            joined = "/" + "/".join(str(x).strip("/") for x in allf)
            paths.append(joined)
    paths.append("/api/v1/namespaces/default/secrets")
    paths.append("/api/v1/nodes/n1/configs")
    return [p.replace(" ", "%20").replace('"', "%22") for p in paths]


def ip(rng: random.Random, pool: str, n: int) -> str:
    return f"{pool}.{rng.randint(1, n)}"


def main() -> None:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 500_000
    eps = float(sys.argv[2]) if len(sys.argv) > 2 else 20.0
    rules = export_rules()
    with open(os.path.join(HERE, "rules.json"), "w", encoding="utf-8") as fh:
        json.dump(rules, fh, indent=1)

    rng = random.Random(1337)
    atk = attack_paths(rules)
    benign_ips = [f"{p}.{i}" for p in ("192.0.2", "198.51.100") for i in range(1, 255)]
    attacker_ips = [f"203.0.113.{i}" for i in range(1, 41)]
    ts = 1_700_000_000.0
    step = 1.0 / eps
    with open(os.path.join(HERE, "events.log"), "w", encoding="utf-8") as fh:
        for _ in range(n):
            ts += step
            if rng.random() < 0.15:
                src = rng.choice(attacker_ips)
                path = rng.choice(atk)
                method = rng.choice(("GET", "GET", "POST", "PUT"))
                status = rng.choice((404, 403, 200, 500))
                ua = rng.choice(UAS[2:])
            else:
                src = rng.choice(benign_ips)
                path = rng.choice(BENIGN_PATHS)
                method = "GET" if rng.random() < 0.9 else "POST"
                status = rng.choice((200, 200, 200, 304, 404))
                ua = rng.choice(UAS[:5])
            fh.write(
                f'{ts:.3f} {src} - - "{method} {path} HTTP/1.1" {status} '
                f'{rng.randint(200, 90000)} "https://example.com/" "{ua}"\n'
            )
    thr = sum(1 for r in rules if r["count_threshold"] is not None)
    print(f"rules={len(rules)} (with threshold={thr}) events={n} attack_paths={len(atk)}")


if __name__ == "__main__":
    main()
