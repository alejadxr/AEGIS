"""Micro-benchmark of the log-line pipeline (log_watcher._process_line).

Usage (from backend/):  python scripts/bench_log_pipeline.py [N]

Synthetic lines only (documentation IPs / example.com). The event bus is
replaced by a no-op so the numbers measure the watcher + normalizer work,
not the queue. Prints microseconds per line for each line class and for a
mix shaped like the production sample (about a third of the traffic is
AEGIS's own logs).
"""
from __future__ import annotations

import asyncio
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("AEGIS_AI_MODE", "offline")

from app.core import events as _events  # noqa: E402
from app.services import log_watcher as lw  # noqa: E402

CLASSES = {
    "own: uvicorn edr/events (127.0.0.1)": 'INFO:     127.0.0.1:51234 - "POST /api/v1/edr/events HTTP/1.1" 200 OK',
    "own: uvicorn heartbeat (100.64.0.7)": 'INFO:     100.64.0.7:40022 - "POST /api/v1/nodes/heartbeat HTTP/1.1" 200 OK',
    "own: uvicorn /health": 'INFO:     127.0.0.1:51300 - "GET /health HTTP/1.1" 200 OK',
    "own: httpx INFO": '2026-12-10 10:00:01,123 [httpx] INFO: HTTP Request: GET http://switch.example.com/api "HTTP/1.1 200 OK"',
    "own: apscheduler INFO": '2026-12-10 10:00:01,123 [apscheduler.executors.default] INFO: Running job "x" (scheduled at 2026)',
    "own: aegis.host_monitor INFO": "2026-12-10 10:00:01,123 [aegis.host_monitor] INFO: sample ok",
    "ext: benign GET 200": '198.51.100.23:50111 - "GET /api/v1/version HTTP/1.1" 200 OK',
    "ext: path traversal": '203.0.113.9:50112 - "GET /../../etc/passwd HTTP/1.1" 404 Not Found',
    "ext: SQLi": '203.0.113.9:50113 - "GET /api/v1/x?id=1%27%20UNION%20SELECT%20password%20FROM%20users-- HTTP/1.1" 500',
    "ext: scanner UA": '192.0.2.77:50114 - "GET /wp-login.php HTTP/1.1" 404 "-" "sqlmap/1.7"',
    "ext: 401 login": '192.0.2.50:50115 - "POST /api/v1/auth/login HTTP/1.1" 401 Unauthorized',
    "ext: unmatched noise": "worker heartbeat tick 42 queue=0 lag=3ms",
}
MIX = {  # weights roughly like the measured minute
    "own: uvicorn edr/events (127.0.0.1)": 14, "own: uvicorn heartbeat (100.64.0.7)": 4,
    "own: uvicorn /health": 4, "own: httpx INFO": 12, "own: apscheduler INFO": 10,
    "own: aegis.host_monitor INFO": 9, "ext: benign GET 200": 60,
    "ext: path traversal": 2, "ext: SQLi": 2, "ext: scanner UA": 2,
    "ext: 401 login": 3, "ext: unmatched noise": 40,
}


async def _noop_publish(*_a, **_k):
    return None


async def _run(lines: list[str], reps: int) -> float:
    w = lw.LogWatcher()
    t0 = time.perf_counter()
    for i in range(reps):
        # Vary the last octet of the external addresses so the per-IP rate
        # tracker does not accumulate one ever-growing window (a bench artefact).
        sfx = f"{i % 200 + 20}"
        for ln in lines:
            if ln[:3] in ("198", "203", "192"):
                head, _, rest = ln.partition(":")
                ln = head.rsplit(".", 1)[0] + "." + sfx + ":" + rest
            await w._process_line(ln, source="cayde6-api")
    return (time.perf_counter() - t0) / (reps * len(lines)) * 1e6


def main() -> None:
    reps = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    _events.event_bus.publish = _noop_publish  # type: ignore[assignment]
    # Python's ipaddress treats the documentation ranges as private, which
    # would make every synthetic "external" line look internal. Classify by
    # the real internal prefixes only so the external lines reach the
    # normalizer like a genuine public IP would.
    lw._is_private_ip = lambda ip: ip.startswith(("127.", "10.", "100.64.", "192.168."))
    lw._attack_detector_is_safe_ip = lambda ip: False

    async def _no_incident(self, *_a, **_k):  # no database in a micro-benchmark
        return None

    lw.LogWatcher._create_incident_from_log = _no_incident  # type: ignore[assignment]
    print(f"{'line class':42s} us/line")
    for name, line in CLASSES.items():
        print(f"{name:42s} {asyncio.run(_run([line], reps)):8.2f}")
    mix = [CLASSES[k] for k, n in MIX.items() for _ in range(n)]
    print(f"{'MIX (production-like)':42s} {asyncio.run(_run(mix, max(10, reps // 50))):8.2f}")


if __name__ == "__main__":
    main()
