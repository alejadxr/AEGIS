"""Noise reduction in the log pipeline must not change what is detected.

Covers: own-line filtering before publish/normalize, the housekeeping-route
drop (internal peers only), the normalizer pre-filter (identical to a brute
force scan), the event_stream skip list and the quiet-logger levels.
Only documentation addresses and example.com are used.
"""
import asyncio
import logging

import pytest

from app.core import events as events_mod
from app.core import log_noise
from app.services import event_normalizer as en
from app.services import log_watcher as lw


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
class _Bus:
    def __init__(self):
        self.published = []

    async def publish(self, event_type, data=None, priority=2):
        self.published.append((event_type, data))


@pytest.fixture
def bus(monkeypatch):
    b = _Bus()
    monkeypatch.setattr(events_mod.event_bus, "publish", b.publish)
    return b


@pytest.fixture
def watcher(monkeypatch):
    # Documentation ranges count as "private" for the stdlib; treat only the
    # real internal prefixes as internal so 203.0.113.x acts like a public IP.
    monkeypatch.setattr(
        lw, "_is_private_ip",
        lambda ip: ip.startswith(("127.", "10.", "100.64.", "192.168.", "::1")),
    )
    monkeypatch.setattr(lw, "_attack_detector_is_safe_ip", lambda ip: False)

    async def _no_incident(self, *a, **k):
        return None

    monkeypatch.setattr(lw.LogWatcher, "_create_incident_from_log", _no_incident)
    return lw.LogWatcher()


def _run(coro):
    return asyncio.run(coro)


UV_EDR = 'INFO:     127.0.0.1:51234 - "POST /api/v1/edr/events HTTP/1.1" 200 OK'
UV_HB = 'INFO:     100.64.0.7:40022 - "POST /api/v1/nodes/heartbeat HTTP/1.1" 200 OK'
UV_HEALTH = 'INFO:     127.0.0.1:51300 - "GET /health HTTP/1.1" 200 OK'
UV_WS = 'INFO:     127.0.0.1:51301 - "WebSocket /ws?token=abc" [accepted]'


# --------------------------------------------------------------------------
# housekeeping drop
# --------------------------------------------------------------------------
@pytest.mark.parametrize("line", [UV_EDR, UV_HB, UV_HEALTH, UV_WS,
                                  "2026-12-10T10:00:00 " + UV_EDR,
                                  'INFO:     [::1]:5555 - "GET /health?x=1 HTTP/1.1" 200 OK',
                                  "INFO:     connection open"])
def test_housekeeping_lines_from_internal_peers_are_dropped(line, watcher, bus):
    assert lw._is_housekeeping_line(line)
    _run(watcher._process_line(line))
    assert bus.published == []


@pytest.mark.parametrize("line", [
    # same routes, external peer: must stay on the normal path
    'INFO:     203.0.113.9:51234 - "POST /api/v1/edr/events HTTP/1.1" 401 Unauthorized',
    'INFO:     198.51.100.4:40022 - "GET /health HTTP/1.1" 200 OK',
    # internal peer but a different route
    'INFO:     127.0.0.1:51234 - "GET /api/v1/admin/users HTTP/1.1" 200 OK',
    # route hidden in the query of another path
    'INFO:     127.0.0.1:51234 - "GET /other?next=/health HTTP/1.1" 200 OK',
    # path merely prefixed like a housekeeping route
    'INFO:     127.0.0.1:51234 - "GET /healthz/../../etc/passwd HTTP/1.1" 404',
])
def test_housekeeping_check_is_address_and_route_exact(line, watcher):
    assert not lw._is_housekeeping_line(line)


def test_external_probe_of_aegis_api_still_detected(watcher, bus):
    line = '203.0.113.9:50112 - "GET /api/v1/edr/events/../../../../etc/passwd HTTP/1.1" 404 Not Found'
    _run(watcher._process_line(line))
    types = [t for t, _ in bus.published]
    assert "log_event" in types
    ev = next(d for t, d in bus.published if t == "log_event")
    assert ev["event_type"] == "web_request" and ev["pattern_name"] == "path_traversal"


# --------------------------------------------------------------------------
# own quiet records / own lines before publish
# --------------------------------------------------------------------------
HTTPX = '2026-12-10 10:00:01,123 [httpx] INFO: HTTP Request: GET http://switch.example.com/api "HTTP/1.1 200 OK"'
APS = '2026-12-10 10:00:01,123 [apscheduler.executors.default] INFO: Running job "x" (scheduled at 2026)'
HOSTMON = "2026-12-10 10:00:01,123 [aegis.host_monitor] INFO: sample ok"


@pytest.mark.parametrize("line", [HTTPX, APS, HOSTMON])
def test_own_lines_do_not_reach_stream_or_normalizer(line, watcher, bus, monkeypatch):
    called = []
    monkeypatch.setattr(en, "normalize", lambda *a, **k: called.append(a) or None)
    _run(watcher._process_line(line))
    assert bus.published == []
    assert called == []


def test_own_lines_can_still_be_streamed_when_opted_in(watcher, bus, monkeypatch):
    monkeypatch.setattr(lw, "_STREAM_INTERNAL_LINES", True)
    called = []
    monkeypatch.setattr(en, "normalize", lambda *a, **k: called.append(a) or None)
    _run(watcher._process_line(HOSTMON))
    assert [t for t, _ in bus.published] == ["log_line"]
    assert called == []  # streamed, but never normalized or correlated


def test_quiet_record_needs_a_real_record_header():
    # A request that merely contains the text must not be treated as own noise.
    forged = '203.0.113.9:50112 - "GET /[httpx] INFO: x HTTP/1.1" 404 "-" "[httpx] INFO: "'
    assert not lw._is_own_quiet_record(forged)
    assert not lw._is_own_quiet_record(
        '2026-12-10 10:00:01,123 [httpx] WARNING: HTTP Request failed')
    assert lw._is_own_quiet_record(HTTPX)


def test_external_lines_still_stream_and_emit_events(watcher, bus):
    line = '203.0.113.9:50113 - "GET /wp-login.php HTTP/1.1" 404 "-" "sqlmap/1.7"'
    _run(watcher._process_line(line))
    types = [t for t, _ in bus.published]
    assert types[0] == "log_line" and "log_event" in types


# --------------------------------------------------------------------------
# normalizer pre-filter == brute force
# --------------------------------------------------------------------------
def _brute_force_match(line):
    for p in en.PATTERNS:
        if p.regex.search(line):
            return p.name
    return None


ATTACK_LINES = [
    '203.0.113.9:50112 - "GET /../../etc/passwd HTTP/1.1" 404 Not Found',
    '203.0.113.9:50112 - "GET /a/..%2f..%2fetc%2fpasswd HTTP/1.1" 404 Not Found',
    '203.0.113.9:50113 - "GET /api/v1/x?id=1%27%20UNION%20SELECT%20password%20FROM%20users-- HTTP/1.1" 500',
    '203.0.113.9:50113 - "GET /x?id=1 OR 1=1 HTTP/1.1" 200 OK',
    '203.0.113.9:50113 - "GET /x?q=1;SELECT+1 HTTP/1.1" 200 OK',
    "203.0.113.9:50113 - \"GET /x?u=a'%20OR%20'1 HTTP/1.1\" 200 OK",
    '198.51.100.7:50114 - "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 OK',
    '198.51.100.7:50114 - "GET /s?x=javascript:alert(1) HTTP/1.1" 200 OK',
    '198.51.100.7:50114 - "GET /s?x=document.cookie HTTP/1.1" 200 OK',
    '198.51.100.7:50115 - "GET /x?c=;cat /etc/hosts HTTP/1.1" 200 OK',
    '198.51.100.7:50115 - "GET /x?c=|whoami HTTP/1.1" 200 OK',
    '198.51.100.7:50115 - "GET /x?c=$(id) HTTP/1.1" 200 OK',
    '198.51.100.7:50115 - "GET /x?c=;ls /tmp HTTP/1.1" 200 OK',
    '192.0.2.77:50116 - "GET /wp-login.php HTTP/1.1" 404 "-" "sqlmap/1.7"',
    '192.0.2.77:50116 - "GET /HNAP1/ HTTP/1.1" 404 "-" "Nikto/2.1"',
    '192.0.2.77:50116 - "GET /SDK HTTP/1.1" 404 "-" "-"',
    '192.0.2.50:50117 - "POST /api/v1/auth/login HTTP/1.1" 401 Unauthorized',
    '192.0.2.50:50117 - "GET /boom HTTP/1.1" 500 Internal Server Error',
    # narrow IOC / CVE signatures
    '192.0.2.60:1 - "GET /ssl-vpn/hipreport.esp HTTP/1.1" 200 OK',
    '192.0.2.60:1 - "GET /terminal/ws/x HTTP/1.1" 200 OK',
    '192.0.2.60:1 - "GET /index.php?option=com_jce&task=plugin.rpc HTTP/1.1" 200 OK',
    '192.0.2.60:1 - "GET /v1/rerank?q={{7*7}} HTTP/1.1" 200 OK',
    '192.0.2.60:1 - "GET /cgi-bin/x.cgi?a=b;bash -i HTTP/1.1" 200 OK',
    '192.0.2.60:1 - "GET /jsonapi/node?filter=UNION SELECT 1 HTTP/1.1" 200 OK',
    '192.0.2.60:1 - "GET /splunkd/__raw/v1/postgres/recovery/x HTTP/1.1" 200 OK',
    '192.0.2.60:1 - "GET /saitel/../x HTTP/1.1" 200 OK',
    "curl https://api.telegram.org/bot123:ABC/sendMessage",
    "fetch http://sfrclak.com/x",
    "conn to 85.11.187.8 established",
    "conn to 23.254.164.92 established",
    "file renamed to doc.prinzeugen",
    'x Authorization: Bearer abc\' OR 1=1',
    "pip install; trust_remote_code=True",
    "ſaitel/../x",  # non-ASCII fold: gate must stay open
]
BENIGN_LINES = [
    '198.51.100.23:50111 - "GET /api/v1/version HTTP/1.1" 200 OK',
    "worker heartbeat tick 42 queue=0 lag=3ms",
    '203.0.113.5:5 - "GET /dashboard/overview HTTP/1.1" 200 OK "-" "Mozilla/5.0"',
    "INFO: nothing to see here for example.com",
]


@pytest.mark.parametrize("line", ATTACK_LINES + BENIGN_LINES)
def test_prefilter_never_changes_the_matched_signature(line):
    got = en.normalize(line, source="cayde6-api")
    expected = _brute_force_match(line)
    if got is None:
        # dropped lines can only be ones no signature matches
        assert expected is None
    else:
        assert got["pattern_name"] == expected


def test_every_gated_pattern_exists_and_has_a_sample():
    names = {p.name for p in en.PATTERNS}
    assert set(en._PREFILTER_LITERALS) <= names
    assert set(en._GENERIC_GATES) <= names


def test_attack_lines_still_produce_expected_normalized_events():
    expected = {
        '203.0.113.9:50112 - "GET /../../etc/passwd HTTP/1.1" 404 Not Found':
            ("web_request", "path_traversal", "high"),
        '198.51.100.7:50114 - "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 OK':
            ("xss", "xss_attempt", None),
        '192.0.2.77:50116 - "GET /wp-login.php HTTP/1.1" 404 "-" "sqlmap/1.7"':
            (None, "scanner_detect", None),
        '192.0.2.50:50117 - "GET /boom HTTP/1.1" 500 Internal Server Error':
            (None, "server_error", None),
    }
    for line, (etype, pname, sev) in expected.items():
        ev = en.normalize(line, source="cayde6-api")
        assert ev is not None, line
        assert ev["pattern_name"] == pname
        assert ev["source_ip"] == line.split(":")[0]
        if etype:
            assert ev["event_type"] == etype
        if sev:
            assert ev["severity_base"] == sev
    sqli = en.normalize(
        '203.0.113.9:50113 - "GET /api/v1/x?id=1%27%20UNION%20SELECT%20p%20FROM%20u-- HTTP/1.1" 500',
        source="cayde6-api")
    assert sqli["pattern_name"] == "sql_injection"
    brute = en.normalize(
        '192.0.2.50:50117 - "POST /api/v1/auth/login HTTP/1.1" 401 Unauthorized',
        source="cayde6-api")
    assert brute["event_type"] in ("http_auth_failure", "auth_failure")
    assert brute["source_ip"] == "192.0.2.50"


def test_external_attacks_survive_the_whole_watcher(watcher, bus):
    for line in ATTACK_LINES[:18]:
        before = len(bus.published)
        _run(watcher._process_line(line))
        types = [t for t, _ in bus.published[before:]]
        assert "log_event" in types, line


# --------------------------------------------------------------------------
# event_stream skip list
# --------------------------------------------------------------------------
class _Stream:
    def __init__(self):
        self.calls = []

    async def publish(self, name, payload):
        self.calls.append((name, payload))


def test_event_bus_skips_stream_copy_for_raw_line_topics(monkeypatch):
    monkeypatch.setattr(events_mod, "_STREAM_FORWARD_ALL", False)
    bus = events_mod.EventBus()
    stream = _Stream()
    bus.set_event_stream(stream)
    _run(bus.publish("log_line", {"line": "x"}))
    _run(bus.publish("log_event", {"event_type": "x"}))
    _run(bus.publish("alert_processed", {"a": 1}))
    assert [c[1]["_event_type"] for c in stream.calls] == ["alert_processed"]


def test_event_bus_forward_all_switch(monkeypatch):
    monkeypatch.setattr(events_mod, "_STREAM_FORWARD_ALL", True)
    bus = events_mod.EventBus()
    stream = _Stream()
    bus.set_event_stream(stream)
    _run(bus.publish("log_line", {"line": "x"}))
    assert len(stream.calls) == 1


# --------------------------------------------------------------------------
# quiet loggers
# --------------------------------------------------------------------------
def _reset():
    for n in ("httpx", "httpcore", "apscheduler.executors", "apscheduler.scheduler"):
        logging.getLogger(n).setLevel(logging.NOTSET)


def test_noisy_loggers_default_to_warning(monkeypatch):
    monkeypatch.delenv("AEGIS_HTTPX_LOG_LEVEL", raising=False)
    monkeypatch.delenv("AEGIS_SCHEDULER_LOG_LEVEL", raising=False)
    try:
        log_noise.install()
        for n in ("httpx", "httpcore", "apscheduler.executors", "apscheduler.scheduler"):
            assert logging.getLogger(n).level == logging.WARNING
        assert not logging.getLogger("httpx").isEnabledFor(logging.INFO)
        assert logging.getLogger("httpx").isEnabledFor(logging.WARNING)
    finally:
        _reset()


def test_noisy_loggers_level_is_configurable(monkeypatch):
    monkeypatch.setenv("AEGIS_HTTPX_LOG_LEVEL", "info")
    monkeypatch.setenv("AEGIS_SCHEDULER_LOG_LEVEL", "bogus")
    try:
        log_noise.install()
        assert logging.getLogger("httpx").level == logging.INFO
        assert logging.getLogger("apscheduler.scheduler").level == logging.WARNING
    finally:
        _reset()


def test_single_line_filter_still_applies_to_warnings():
    from app.core import log_sanitize
    rec = logging.LogRecord("httpx", logging.WARNING, __file__, 1, "a\nb", None, None)
    log_sanitize.SingleLineFilter().filter(rec)
    assert "\n" not in rec.getMessage()
