"""Micro-benchmark for CorrelationEngine.evaluate() on the real rule pack.

Builds the engine from backend/app/rules/ (plus the in-code rules it merges),
fills the sliding window to its cap with a realistic mix of events, then
measures how long each further evaluate() takes. No DB, no AI, no event bus:
incident creation and fast-triage are stubbed, the clock is synthetic.

Usage (from backend/):
    python scripts/bench_correlation.py               # timing only
    python scripts/bench_correlation.py --profile     # + cProfile top functions
    python scripts/bench_correlation.py --events 3000 --fill 10000
    python scripts/bench_correlation.py --engine-file /path/to/old/correlation_engine.py

All addresses are documentation ranges (RFC 5737) and hostnames use
example.com, so the output is safe to paste anywhere.
"""
from __future__ import annotations

import argparse
import asyncio
import cProfile
import io
import logging
import os
import pstats
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("AEGIS_AI_MODE", "offline")

T0 = 1_800_000_000.0
WEB_IPS = [f"203.0.113.{i}" for i in range(1, 41)] + [f"198.51.100.{i}" for i in range(1, 21)]
SSH_IPS = [f"192.0.2.{i}" for i in range(1, 21)]
HOSTS = ["host-a.example.com", "host-b.example.com", "host-c.example.com"]
PATHS = [
    "/", "/index.html", "/api/v1/status", "/api/v1/items", "/login", "/static/app.js",
    "/static/app.css", "/favicon.ico", "/robots.txt", "/images/logo.png", "/about",
    "/api/v1/users/me", "/blog/post-1", "/contact", "/sitemap.xml",
]
UAS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
    "curl/8.7.1",
]
PROCS = [
    ("bash", "bash -c ls -la"), ("python3", "python3 manage.py runserver"),
    ("node", "node server.js"), ("git", "git status"), ("ssh", "ssh user@host-b.example.com"),
    ("curl", "curl -s https://example.com/health"),
]


class _Clock:
    def __init__(self, t: float = T0):
        self.t = t

    def __call__(self) -> float:
        return self.t


class _Bus:
    def __init__(self):
        self.published = 0

    async def publish(self, topic, data):
        self.published += 1

    publish_critical = publish
    publish_high = publish

    def subscribe(self, *a, **k):
        pass


def make_events(n: int, seed: int, scanner_share: float = 0.0) -> list[dict]:
    """Deterministic realistic mix: ~70% web, ~15% auth failures, ~15% EDR process starts."""
    rng = random.Random(seed)
    out: list[dict] = []
    for _ in range(n):
        r = rng.random()
        if scanner_share and rng.random() < scanner_share:
            # active scan: scanner UA, probe paths, mostly 404 — the traffic
            # that passes the most count-rule filters
            path = rng.choice(["/.env", "/wp-login.php", "/admin/", "/.git/config",
                               f"/probe{rng.randint(0, 500)}", "/phpinfo.php"])
            out.append({
                "event_type": "http_request", "source_ip": rng.choice(WEB_IPS[:3]),
                "request_path": path, "path": path, "request_method": "GET",
                "response_status": 404, "user_agent": "Nuclei - Open-source project",
                "tags": ["scanner"], "source": "web", "host": "www.example.com",
            })
        elif r < 0.70:
            path = rng.choice(PATHS)
            status = rng.choice([200] * 8 + [304, 404])
            out.append({
                "event_type": "http_request", "source_ip": rng.choice(WEB_IPS),
                "request_path": path, "path": path, "request_method": rng.choice(["GET"] * 5 + ["POST"]),
                "response_status": status, "user_agent": rng.choice(UAS),
                "source": "web", "host": "www.example.com",
            })
        elif r < 0.85:
            out.append({
                "event_type": "auth_failure", "source_ip": rng.choice(SSH_IPS),
                "username": rng.choice(["root", "admin", "ubuntu", "test"]),
                "service": "ssh", "source": "sshd",
            })
        else:
            name, cmd = rng.choice(PROCS)
            host = rng.choice(HOSTS)
            out.append({
                "event_type": "process_creation", "source_ip": "127.0.0.1", "host_only": True,
                "hostname": host, "agent_id": host, "process_name": name,
                "command_line": cmd, "cmdline": cmd, "parent_process_name": "zsh",
                "user": "dev", "source": "edr",
            })
    return out


def load_engine_module(path: str | None):
    """Import correlation_engine, or substitute another copy of it (e.g. the
    previous commit's, saved with `git show REV:backend/app/services/
    correlation_engine.py`) to compare before/after on identical input."""
    if path:
        import importlib.util
        name = "app.services.correlation_engine"
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
        import app.services as pkg
        pkg.correlation_engine = mod
    from app.services import correlation_engine as ce
    return ce


def build_engine(monkeypatch_clock: _Clock):
    from app.services import correlation_engine as ce

    ce._now_ts = monkeypatch_clock  # module-level lookup inside evaluate()
    eng = ce.CorrelationEngine()
    if getattr(eng, "_watcher", None) is not None:
        try:
            eng._watcher.stop()
        except Exception:
            pass
        eng._watcher = None
    eng._event_bus = _Bus()

    async def _noop_incident(rule, alert):
        return None

    async def _noop_triage(event, matches):
        return None

    eng._create_incident = _noop_incident
    eng._run_fast_triage = _noop_triage
    return eng


async def _feed(eng, clock: _Clock, events: list[dict], step: float) -> int:
    fired = 0
    for ev in events:
        clock.t += step
        fired += len(await eng.evaluate(dict(ev)))
        # let fire-and-forget tasks drain so they don't pile up
        await asyncio.sleep(0)
    return fired


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fill", type=int, default=10_000, help="events used to fill the window first")
    ap.add_argument("--events", type=int, default=2_000, help="events measured after the fill")
    ap.add_argument("--step", type=float, default=0.05, help="synthetic seconds between events")
    ap.add_argument("--scanner-share", type=float, default=0.0,
                    help="fraction of events that are an active web scan (0 = ordinary traffic)")
    ap.add_argument("--profile", action="store_true")
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--engine-file", help="benchmark this copy of correlation_engine.py instead")
    args = ap.parse_args()
    load_engine_module(args.engine_file)

    logging.disable(logging.CRITICAL)
    clock = _Clock()
    eng = build_engine(clock)
    n_rules = len(eng._rules)
    n_count = sum(1 for r in eng._rules if "count_threshold" in (r["condition"] or {}))

    fill = make_events(args.fill, seed=1, scanner_share=args.scanner_share)
    measured = make_events(args.events, seed=2, scanner_share=args.scanner_share)

    loop = asyncio.new_event_loop()
    t = time.perf_counter()
    loop.run_until_complete(_feed(eng, clock, fill, args.step))
    fill_s = time.perf_counter() - t

    prof = cProfile.Profile() if args.profile else None
    if prof:
        prof.enable()
    t = time.perf_counter()
    fired = loop.run_until_complete(_feed(eng, clock, measured, args.step))
    run_s = time.perf_counter() - t
    if prof:
        prof.disable()

    print(f"rules={n_rules} count_threshold_rules={n_count} window={len(eng._window)}")
    print(f"fill: {args.fill} events in {fill_s:.2f}s")
    print(f"measured: {args.events} events in {run_s:.3f}s -> "
          f"{args.events / run_s:,.0f} events/s, {run_s / args.events * 1e6:,.0f} us/event "
          f"(rules fired: {fired}){' [under cProfile]' if prof else ''}")
    if prof:
        s = io.StringIO()
        pstats.Stats(prof, stream=s).sort_stats("cumulative").print_stats(args.top)
        print(s.getvalue())
        s = io.StringIO()
        pstats.Stats(prof, stream=s).sort_stats("tottime").print_stats(args.top)
        print(s.getvalue())
    loop.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
