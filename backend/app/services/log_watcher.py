"""LogWatcher — ingest PM2 / journalctl log lines, normalize, gate, publish.

v1.6.4 refactor (Opus #3):
- The on-disk PATTERNS list (~30 regexes) was removed.  All pattern → event
  type classification now lives in `app.services.event_normalizer`.  The
  watcher no longer creates incidents from regex hits; it publishes typed
  NormalizedEvent dicts onto `event_bus` under the `log_event` topic and
  `correlation_engine` (the single source of truth for rule firing →
  incident creation → response trigger) consumes them.

What this module still owns (kept):
  * File tailing for PM2 logs (rotation-aware) and journalctl fallback.
  * Internal-line filtering (`_is_internal_line` and friends).
  * Safe-IP gating (`AEGIS_SAFE_IPS`/`AEGIS_INTERNAL_IPS`, RFC1918, CGNAT,
    KNOWN_SAFE_IPS) — the range list itself is owned by
    `app.core.attack_detector` and imported here, never duplicated.
  * Inline behavioural detectors that operate ACROSS multiple events and
    are therefore not expressible as a single Sigma rule:
        - brute_force_401 tracker (per-source-IP)
        - high request-rate tracker
        - port-scan tracker (unique ports per IP)
  * Honey-AI breadcrumb scan (`_scan_breadcrumbs`).
  * Tor-exit auto-block escalation in `_create_incident_from_log` (used
    only by the inline behavioural detectors above).
"""

import asyncio
import glob as _glob
import ipaddress as _ipaddress
import logging
import os
import re
import shutil
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Optional


def _resolve_extra_log_paths(raw: str = "") -> list[str]:
    """Glob-expand AEGIS_EXTRA_LOG_PATHS. Colon-separated, supports * and ?.

    Falls back to os.environ if no value passed in. Returns absolute file
    paths that exist. Empty -> empty list. Used by log_watcher to tail
    external log files (e.g. /web-logs/aegis-feed.jsonl) in addition to
    PM2 stdout/stderr.
    """
    if not raw:
        raw = os.environ.get("AEGIS_EXTRA_LOG_PATHS", "")
    result: list[str] = []
    for pattern in (p.strip() for p in raw.split(":") if p.strip()):
        for fpath in sorted(_glob.glob(os.path.expanduser(pattern))):
            if os.path.isfile(fpath):
                result.append(fpath)
    return result


logger = logging.getLogger("aegis.log_watcher")

# Well-known IPs that appear in logs but are NOT attackers
_KNOWN_SAFE_IPS = frozenset({
    "8.8.8.8", "8.8.4.4",           # Google DNS
    "1.1.1.1", "1.0.0.1",           # Cloudflare DNS
    "9.9.9.9",                       # Quad9 DNS
    "208.67.222.222", "208.67.220.220",  # OpenDNS
})


# Attacker allow-list loaded once at module load from AEGIS_ATTACKER_IPS.
from app.config import settings as _settings
from app.core.auth_endpoints import is_credential_attempt


def _is_truncated(fp, inode: int, st) -> bool:
    """True if the file behind ``fp`` was truncated in place (same inode, shrunk).

    ``fp`` is a text-mode file: its ``tell()`` is an opaque cookie that can
    exceed the file size on multi-byte UTF-8 content, so it must not be compared
    with ``st_size``. The OS-level position of the descriptor is a real byte
    offset (bytes consumed by the buffered reader), which is only greater than
    the size when the file really shrank.
    """
    if st.st_ino != inode:
        return False
    try:
        pos = os.lseek(fp.fileno(), 0, os.SEEK_CUR)
    except (OSError, ValueError):
        return False
    return st.st_size < pos


# Resume-after-rewrite tuning. Some writers trim their log by rewriting it in
# place ("w" mode) or via temp file + rename; the rewritten file still holds
# the lines we already processed, so rewinding to 0 would replay megabytes.
_RESUME_SCAN_MAX_BYTES = 8 * 1024 * 1024   # how far back from EOF we look
_RESUME_SCAN_CHUNK = 1024 * 1024
_RESUME_FALLBACK_MAX_BYTES = 2 * 1024 * 1024  # bigger + no anchor -> skip to EOF
_FINGERPRINT_LINE_CAP = 4096  # bytes kept per remembered line


def _find_resume_offset(path: str, fingerprints: list[bytes]) -> Optional[int]:
    """Byte offset just after the last occurrence of an anchor near EOF.

    ``fingerprints`` are tried in order (strongest first). The file is scanned
    backwards in chunks, at most ``_RESUME_SCAN_MAX_BYTES`` from the end.
    Returns None when no anchor is found.
    """
    try:
        with open(path, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            floor = max(0, size - _RESUME_SCAN_MAX_BYTES)
            for needle in fingerprints:
                if not needle:
                    continue
                end = size
                while end > floor:
                    start = max(floor, end - _RESUME_SCAN_CHUNK)
                    f.seek(start)
                    # Over-read by len-1 so a match straddling the chunk edge is seen.
                    buf = f.read(min(size, end + len(needle) - 1) - start)
                    idx = buf.rfind(needle)
                    if idx >= 0:
                        return start + idx + len(needle)
                    end = start
    except OSError:
        return None
    return None


class _TailFile:
    """A tailed log file opened in BINARY mode.

    Binary keeps ``tell()``/``seek()`` true byte offsets (text-mode tell() is an
    opaque cookie), which is what the backward anchor search needs. Lines are
    decoded one by one with ``errors="replace"``.

    It remembers the last two complete lines read. When the file is truncated
    in place or replaced (new inode) we locate those lines in the new file and
    resume right after them instead of re-reading history.
    """

    def __init__(self, path: str, from_end: bool = True):
        self.path = path
        self.fp = open(path, "rb")
        self.inode = os.fstat(self.fp.fileno()).st_ino
        self.tail: deque = deque(maxlen=2)
        if from_end:
            self.fp.seek(0, 2)

    def iter_lines(self):
        """Yield every currently available non-empty line, decoded."""
        while True:
            raw = self.fp.readline()
            if not raw:
                return
            if raw.endswith(b"\n") and raw.strip():
                self.tail.append(raw[-_FINGERPRINT_LINE_CAP:])
            line = raw.decode("utf-8", "replace").rstrip("\n").rstrip("\r")
            if line:
                yield line

    def _anchors(self) -> list[bytes]:
        if not self.tail:
            return []
        anchors = [b"".join(self.tail)]
        if len(self.tail) == 2:
            anchors.append(self.tail[-1])
        return anchors

    def _resume_position(self, size: int) -> int:
        offset = _find_resume_offset(self.path, self._anchors())
        if offset is not None:
            logger.info(f"log_watcher: {self.path} rewritten, resuming at byte {offset}")
            return offset
        if size > _RESUME_FALLBACK_MAX_BYTES:
            logger.warning(
                f"log_watcher: {self.path} rewritten ({size} bytes) and last "
                "processed line not found; skipping to EOF instead of re-reading"
            )
            return size
        return 0

    def check_rotation(self) -> None:
        """Handle truncation (same inode) and rotation (new inode)."""
        try:
            st = os.stat(self.path)
        except OSError:
            return
        if _is_truncated(self.fp, self.inode, st):
            # copytruncate / in-place rewrite. Without a reposition the offset
            # stays past EOF and the tail silently returns nothing forever.
            logger.info(f"log_watcher: truncation detected for {self.path}")
            self.fp.seek(self._resume_position(st.st_size))
        elif st.st_ino != self.inode:
            logger.info(f"log_watcher: rotation detected for {self.path}, reopening")
            try:
                new_fp = open(self.path, "rb")
            except OSError as exc:
                logger.warning(f"log_watcher: reopen failed for {self.path}: {exc}")
                return
            try:
                self.fp.close()
            except Exception:
                pass
            self.fp = new_fp
            self.inode = os.fstat(new_fp.fileno()).st_ino
            new_fp.seek(self._resume_position(os.fstat(new_fp.fileno()).st_size))

    def close(self) -> None:
        try:
            self.fp.close()
        except Exception:
            pass

# Import the canonical safe-IP gate. `_SAFE_NETWORKS` (RFC1918 + CGNAT/
# Tailscale, plus any CIDRs an operator added via AEGIS_SAFE_IPS or
# AEGIS_INTERNAL_IPS) and `_is_safe_ip` both live in attack_detector.py --
# this module must never keep its own copy of the private-range list, or the
# two would silently drift apart.
try:
    from app.core.attack_detector import (
        _is_safe_ip as _attack_detector_is_safe_ip,
        _SAFE_NETWORKS as _CORE_SAFE_NETWORKS,
    )
except Exception:  # pragma: no cover - defensive
    def _attack_detector_is_safe_ip(ip: str) -> bool:
        return False
    _CORE_SAFE_NETWORKS: list = []

_ATTACKER_IPS: set[str] = {
    ip.strip()
    for ip in (_settings.AEGIS_ATTACKER_IPS or "").split(",")
    if ip.strip()
}
if _ATTACKER_IPS:
    logger.info(f"Attacker allow-list loaded: {sorted(_ATTACKER_IPS)}")


def _is_private_ip(ip: str) -> bool:
    """Check if an IP is internal, private, Tailscale, or a known safe IP.

    Private/CGNAT ranges are read from the single copy owned by
    `app.core.attack_detector._SAFE_NETWORKS` (which also picks up any
    CIDRs added via AEGIS_SAFE_IPS/AEGIS_INTERNAL_IPS) -- this function
    never maintains its own duplicate range list. An IP in
    `AEGIS_ATTACKER_IPS` always returns False — the explicit allow-list
    wins over the network-range classification.
    """
    if ip in _ATTACKER_IPS:
        return False
    if ip in _KNOWN_SAFE_IPS:
        return True
    try:
        addr = _ipaddress.ip_address(ip)
        return addr.is_loopback or addr.is_private or any(addr in net for net in _CORE_SAFE_NETWORKS)
    except (ValueError, TypeError):
        return False


IP_PATTERN = re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')

# IPs that belong to AEGIS itself - used for the cheap literal-match fast
# path in `_is_internal_line` below (self-referential log-noise filtering).
# Extend via AEGIS_INTERNAL_IPS env var (comma-separated literal IPs only --
# CIDR entries here are silently ignored by this frozenset since it is a
# plain string-equality check). For CIDR ranges (e.g. an operator's
# residential /24), set AEGIS_INTERNAL_IPS or AEGIS_SAFE_IPS as usual: both
# are parsed CIDR-aware by `app.core.attack_detector` and every
# incident-creation path additionally calls `_attack_detector_is_safe_ip`
# (see below), which DOES honor CIDRs. This literal set is just a fast-path
# subset of that broader, canonical gate.
_internal_default = {"127.0.0.1", "::1", "localhost"}
_internal_extra = os.environ.get("AEGIS_INTERNAL_IPS", "")
if _internal_extra:
    _internal_default.update(ip.strip() for ip in _internal_extra.split(",") if ip.strip())
INTERNAL_IPS = frozenset(_internal_default)

# Substrings that indicate a log line was emitted by AEGIS itself.
# Stops the self-referential feedback loop where the watcher tails its own
# stderr / correlation_engine output and matches its own emissions.
INTERNAL_SOURCE_MARKERS = (
    "aegis.scheduled_scanner",
    "aegis.scanner",
    "[aegis.",
    "[cayde6.",
    "[cayde6.log_watcher]",
    "[aegis.log_watcher]",
    "[aegis.correlation]",
    "[aegis.ai_engine]",
    # Python traceback artifacts from AEGIS crashes
    "sqlalchemy.exc.",
    "ExceptionGroup:",
    "greenlet_spawn",
)


_UUID_SHAPE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

BEHAVIOURAL_ALERT_TTL_SECONDS = int(os.environ.get("AEGIS_BEHAVIOURAL_ALERT_TTL", "900"))


class _TTLKeySet:
    """Set of keys that forget themselves after ``ttl_seconds``.

    Supports the two operations the watcher uses (``in`` and ``append``) so it
    is a drop-in for the deque it replaces.
    """

    def __init__(self, ttl_seconds: float, max_keys: int = 5000):
        self.ttl = float(ttl_seconds)
        self.max_keys = max_keys
        self._seen: dict[str, float] = {}

    def _now(self) -> float:
        return time.monotonic()

    def __contains__(self, key) -> bool:
        ts = self._seen.get(key)
        if ts is None:
            return False
        if self._now() - ts >= self.ttl:
            self._seen.pop(key, None)
            return False
        return True

    def append(self, key) -> None:
        now = self._now()
        if len(self._seen) >= self.max_keys:
            cutoff = now - self.ttl
            self._seen = {k: t for k, t in self._seen.items() if t > cutoff}
            while len(self._seen) >= self.max_keys:       # still full: drop oldest
                self._seen.pop(min(self._seen, key=self._seen.get), None)
        self._seen[key] = now

    def __len__(self) -> int:
        return len(self._seen)


def _extract_ip(line: str) -> Optional[str]:
    match = IP_PATTERN.search(line)
    return match.group(1) if match else None


def _is_internal_line(line: str) -> bool:
    """Return True if the log line is from AEGIS's own infrastructure."""
    for marker in INTERNAL_SOURCE_MARKERS:
        if marker in line:
            return True
    ip = _extract_ip(line)
    if ip and (ip in INTERNAL_IPS or _is_private_ip(ip)):
        return True
    stripped = _LEADING_TWO_TOKENS_RE.sub('', line, count=1).strip()
    if not stripped or stripped in ("-", "--", "---"):
        return True
    # v1.6.4: lines whose User-Agent matches a known-good crawler/monitor.
    try:
        from app.core.attack_detector import _check_benign_ua
        m = _LAST_QUOTED_RE.search(line)
        if m and _check_benign_ua(m.group(1)):
            return True
    except Exception:  # pragma: no cover - defensive
        pass
    return False


_LEADING_TWO_TOKENS_RE = re.compile(r'^\S+\s+\S+\s+')
_LAST_QUOTED_RE = re.compile(r'"([^"]+)"\s*$')

# Request targets AEGIS's own agents and dashboard hit every few seconds. No
# rule keys on them when the caller is internal, and a request from an EXTERNAL
# address to the very same path is untouched by the check below (the source
# address is what decides, never the path alone).
_HOUSEKEEPING_PATHS = frozenset({
    "/health", "/api/v1/edr/events", "/api/v1/nodes/heartbeat", "/ws",
})
# uvicorn's websocket lifecycle lines carry no address at all.
_UVICORN_WS_LIFECYCLE = ("INFO:     connection open", "INFO:     connection closed")


def _is_housekeeping_line(line: str) -> bool:
    """True for uvicorn access lines of AEGIS's own routes from internal peers.

    Pure string slicing (no regex) so it can run before everything else.
    Expected shape: ``INFO:     <ip>:<port> - "<METHOD> <target> HTTP/x" <status> ...``
    (also ``"WebSocket /ws" [accepted]`` and a PM2 timestamp prefix). Anything
    that does not fit exactly returns False and takes the normal path.
    """
    if line.startswith(_UVICORN_WS_LIFECYCLE):
        return True
    marker = line.find(' - "')
    if marker < 1:
        return False
    req_start = marker + 4
    req_end = line.find('"', req_start)
    if req_end == -1:
        return False
    parts = line[req_start:req_end].split(" ")
    if len(parts) < 2:
        return False
    target = parts[1]
    qmark = target.find("?")
    if (target if qmark == -1 else target[:qmark]) not in _HOUSEKEEPING_PATHS:
        return False
    head = line[:marker].rsplit(None, 1)
    if not head:
        return False
    peer = head[-1]
    if peer.startswith("["):  # [::1]:51234
        end = peer.find("]")
        if end == -1:
            return False
        ip = peer[1:end]
    elif peer.count(":") == 1:  # 127.0.0.1:51234
        ip = peer.partition(":")[0]
    else:
        ip = peer
    return bool(ip) and (ip in INTERNAL_IPS or _is_private_ip(ip))


# Python log records of the HTTP client and the scheduler at DEBUG/INFO: AEGIS
# talking to its own switch/DB/jobs, never attacker-controlled text. Anchored
# on the record header so a request line that merely CONTAINS "[httpx]" in a
# path or user-agent does not qualify.
_OWN_QUIET_RECORD_RE = re.compile(
    r"^(?:\S+ )?\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} "
    r"\[(?:httpx|httpcore(?:\.[\w.]+)?|apscheduler(?:\.[\w.]+)?)\] (?:DEBUG|INFO): "
)


def _is_own_quiet_record(line: str) -> bool:
    if "[http" not in line and "[apscheduler" not in line:
        return False
    return _OWN_QUIET_RECORD_RE.match(line) is not None


# Opt back in to streaming AEGIS's own lines to the websocket "logs.stream"
# topic. Off by default: nothing in the shipped dashboard subscribes to it and
# every such line cost a bus event plus a broadcast per connected client.
_STREAM_INTERNAL_LINES = os.environ.get("AEGIS_LOG_STREAM_INTERNAL", "").strip() == "1"


# Paths that operator dashboards / Next.js assets hit at high frequency.
# Used to gate the inline behavioural detectors (brute_force_401, rate
# tracker, port-scan tracker) so legitimate browser polling cannot flip
# them into alert state.
_SAFE_PATHS = (
    "/dashboard/", "/api/v1/health", "/api/v1/dashboard/", "/ws",
    "/api/v1/nodes/heartbeat", "/api/v1/auth/logout",
    "/api/v1/auth/refresh", "/api/v1/auth/me", "/api/v1/auth/session",
    "/api/v1/me", "/api/v1/version",
    "/api/v1/threats/feed", "/favicon.ico", "/_next/",
)


def _is_safe_path(line: str, event_path: Optional[str] = None) -> bool:
    """True when the request targets an operator-dashboard / asset path.

    Prefers the normalized event's path when available; otherwise falls
    back to substring matching against the raw line.
    """
    if event_path:
        for p in _SAFE_PATHS:
            if p in event_path:
                return True
        return False
    return any(p in line for p in _SAFE_PATHS)


# Hard ceiling on distinct IP keys any per-IP tracker below will hold. Far
# above legitimate concurrent-scanner counts; caps worst-case heap growth if a
# scan storm outruns the periodic idle-key sweep.
_TRACKER_MAX_KEYS = 50_000


class PortScanTracker:
    """Track unique ports accessed per IP to detect port scanning."""

    def __init__(self, window_seconds: int = 60, threshold: int = 10):
        self.window = window_seconds
        self.threshold = threshold
        self._port_hits: dict = defaultdict(deque)  # ip -> deque of (timestamp, port)

    def record(self, ip: str, port: int) -> bool:
        now = datetime.utcnow()
        cutoff = now - timedelta(seconds=self.window)
        q = self._port_hits[ip]
        while q and q[0][0] < cutoff:
            q.popleft()
        q.append((now, port))
        unique_ports = len(set(p for _, p in q))
        return unique_ports >= self.threshold

    def prune(self, now: Optional[datetime] = None) -> int:
        """Evict IP keys whose deque is empty or whose newest hit is stale.
        Previously empty deques were never removed from the dict, leaking one
        entry per unique scanning IP. Only idle keys are dropped."""
        return _prune_dt_deque_map(
            self._port_hits, self.window, now, ts_getter=lambda item: item[0]
        )


class RateTracker:
    def __init__(self, window_seconds: int = 60, threshold: int = 100):
        self.window = window_seconds
        self.threshold = threshold
        self._requests: dict = defaultdict(deque)

    def record(self, ip: str) -> bool:
        now = datetime.utcnow()
        cutoff = now - timedelta(seconds=self.window)
        q = self._requests[ip]
        while q and q[0] < cutoff:
            q.popleft()
        q.append(now)
        return len(q) >= self.threshold

    def prune(self, now: Optional[datetime] = None) -> int:
        """Evict IP keys whose deque is empty or whose newest request is stale."""
        return _prune_dt_deque_map(self._requests, self.window, now)


def _prune_dt_deque_map(mapping, window_s, now=None, ts_getter=lambda item: item):
    """Evict keys from an `ip -> deque` map keyed by `datetime` timestamps when
    the deque is empty OR its newest entry is older than `now - window_s`.
    Also LRU-caps the map at `_TRACKER_MAX_KEYS` as a burst backstop.
    Returns the number of keys evicted. Only removes IDLE keys."""
    if now is None:
        now = datetime.utcnow()
    cutoff = now - timedelta(seconds=window_s)
    stale = []
    for key, dq in mapping.items():
        if not dq or ts_getter(dq[-1]) < cutoff:
            stale.append(key)
    for key in stale:
        mapping.pop(key, None)
    # Hard cap backstop: drop coldest keys by newest timestamp.
    over = len(mapping) - _TRACKER_MAX_KEYS
    if over > 0:
        _epoch = datetime.min
        victims = sorted(
            mapping.items(),
            key=lambda kv: (ts_getter(kv[1][-1]) if kv[1] else _epoch),
        )[:over]
        for key, _ in victims:
            mapping.pop(key, None)
    return len(stale)


# Fallback port extractor used only when the normalized event does not
# carry a target_port (e.g. raw scanner probe lines).
#
# MUST be anchored to a host. The previous pattern was a bare r':(\d{2,5})\b',
# which matches the colon-separated fields of any timestamp: a line beginning
# "2026-07-29 20:00:39: [AEGIS] ..." yields "00" and "39" as "ports". Over a
# 60-second window of ordinary traffic the minute and second components alone
# produce 20+ distinct values, so the port-scan tracker (threshold: 10 unique
# ports) fired on any IP that simply kept talking. It blocked an operator's own
# dashboard — 10,442 requests rejected — for "probing >10 unique ports" that
# were clock fields, and because port_scan counts as a confirmed exploit class
# the block was permanent rather than provisional.
#
# Requiring an IPv4 or bracketed-IPv6 host in front means only a genuine
# host:port reference counts. A timestamp has no host, so it no longer matches.
PORT_PATTERN = re.compile(
    r"(?:(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-fA-F:]+\]):(\d{2,5})\b"
)


def _normalized_event_to_dict(event) -> dict:
    """Best-effort serialization of a NormalizedEvent for the event bus.

    Tolerates both dataclass-style objects with `to_dict()` and plain
    dicts, so log_watcher doesn't have to import event_normalizer's
    types directly.
    """
    if event is None:
        return {}
    if isinstance(event, dict):
        return event
    if hasattr(event, "to_dict"):
        try:
            return event.to_dict()
        except Exception:
            pass
    # Last-resort attribute scrape.
    keys = (
        "event_type", "source_ip", "target_port", "status_code",
        "method", "path", "username", "raw_line", "severity",
        "threat_type", "pattern_name",
    )
    return {k: getattr(event, k, None) for k in keys}


def _event_attr(event, name, default=None):
    """Read an attribute from a NormalizedEvent or dict uniformly."""
    if event is None:
        return default
    if isinstance(event, dict):
        return event.get(name, default)
    return getattr(event, name, default)


class LogWatcher:
    """Watches PM2 logs, normalizes lines and publishes typed events.

    Responsibilities (single-purpose after the v1.6.4 refactor):
        1. Ingest raw lines from PM2 / journalctl / extra paths.
        2. Filter AEGIS-internal noise.
        3. Delegate pattern classification to `event_normalizer.normalize`.
        4. Gate ONCE on safe IPs (RFC1918, CGNAT, AEGIS_SAFE_IPS).
        5. Publish typed NormalizedEvent on the `log_event` topic so
           that correlation_engine.evaluate (the single source of
           truth for rule firing / incident creation) consumes it.
        6. Run inline behavioural detectors (brute-force / rate /
           port-scan / breadcrumb) — these still create their own
           incidents because they observe ACROSS events.

    Rule firing & incident creation for single-event patterns is owned
    exclusively by `correlation_engine.evaluate` downstream — this class
    no longer contains a PATTERNS list.
    """

    def __init__(self):
        self._task: Optional[asyncio.Task] = None
        self._sweep_task: Optional[asyncio.Task] = None
        self._running = False
        self._rate_tracker = RateTracker(window_seconds=60, threshold=500)
        self._brute_force_tracker: dict = defaultdict(deque)
        self._brute_force_window = 60  # seconds (matches inline prune below)
        self._port_scan_tracker = PortScanTracker(window_seconds=60, threshold=10)
        # Behavioural-alert dedupe. This was a deque(maxlen=500) with no notion
        # of time: an IP that tripped brute force / rate / port scan once was
        # suppressed until 500 OTHER keys pushed it out, which on a quiet install
        # is never. That defeats provisional blocks, whose premise is that a
        # hostile source re-offends and is blocked again.
        self._recent_alerts = _TTLKeySet(ttl_seconds=BEHAVIOURAL_ALERT_TTL_SECONDS, max_keys=5000)
        # Liveness counters (exposed via /health) so a silently dead tail or
        # pipeline is visible instead of looking like "no attacks".
        self._stats = {
            "lines_read": 0,
            "lines_processed": 0,
            "events_published": 0,
            "lines_skipped_own": 0,
            "tail_restarts": 0,
            "stall_warnings": 0,
            "last_line_at": None,
            "last_event_at": None,
        }
        self._tail_paths: list[str] = []
        self._tail_sizes: dict[str, int] = {}
        self._unserved_since: Optional[float] = None  # monotonic ts of unread growth
        self._lines_read_at_check = 0
        self._STALL_SECONDS = int(os.environ.get("AEGIS_TAIL_STALL_MINUTES", "5")) * 60
        self._liveness_task: Optional[asyncio.Task] = None

    async def start(self):
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._watch_loop(), name="log_watcher")
        # Periodic memory-bounding sweep for the per-IP tracker dicts and the
        # incident-cooldown map. These prune deque contents by age on the hot
        # path but never removed the (empty) dict keys, so each leaked one entry
        # per unique attacker IP forever. This sweep evicts idle keys every 60s.
        self._sweep_task = asyncio.create_task(
            self._sweep_loop(), name="log_watcher_sweep"
        )
        self._liveness_task = asyncio.create_task(
            self._liveness_loop(), name="log_watcher_liveness"
        )
        logger.info("Log watcher started")

    async def stop(self):
        self._running = False
        for t in (self._task, self._sweep_task, self._liveness_task):
            if t and not t.done():
                t.cancel()
                try:
                    await t
                except asyncio.CancelledError:
                    pass
        logger.info("Log watcher stopped")

    def liveness(self) -> dict:
        """Counters + last-activity timestamps for GET /health."""
        return {
            **self._stats,
            "running": self._running,
            "tail_task_alive": bool(self._task and not self._task.done()),
            "tailed_files": len(self._tail_paths),
            "stalled": self._unserved_since is not None
            and time.monotonic() - self._unserved_since >= self._STALL_SECONDS,
        }

    def check_liveness(self, now: Optional[float] = None) -> bool:
        """Return True when tailed files grew but no line was read for
        AEGIS_TAIL_STALL_MINUTES. Pure bookkeeping; the caller restarts."""
        now = time.monotonic() if now is None else now
        grew = False
        for path in self._tail_paths:
            try:
                size = os.stat(path).st_size
            except OSError:
                continue
            prev = self._tail_sizes.get(path)
            if prev is not None and size > prev:
                grew = True
            self._tail_sizes[path] = size
        read = self._stats["lines_read"]
        if read != self._lines_read_at_check:
            self._lines_read_at_check = read
            self._unserved_since = None
        elif grew and self._unserved_since is None:
            self._unserved_since = now
        return self._unserved_since is not None and now - self._unserved_since >= self._STALL_SECONDS

    async def _liveness_loop(self, interval_s: int = 60):
        """Warn and restart the tail task if files grow but nothing is read."""
        while self._running:
            try:
                await asyncio.sleep(interval_s)
                if self.check_liveness():
                    self._stats["stall_warnings"] += 1
                    logger.warning(
                        "log_watcher: tailed files are growing but no line was read for "
                        f">= {self._STALL_SECONDS // 60} min "
                        f"(lines_read={self._stats['lines_read']}); restarting tail task"
                    )
                    await self._restart_tail()
            except asyncio.CancelledError:
                break
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning(f"log_watcher liveness error: {exc}")

    async def _restart_tail(self):
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
        self._task = asyncio.create_task(self._watch_loop(), name="log_watcher")
        self._stats["tail_restarts"] += 1
        self._unserved_since = None
        self._tail_sizes.clear()

    async def _sweep_loop(self, interval_s: int = 60):
        """Background idle-key eviction for all per-IP tracker dicts."""
        while self._running:
            try:
                await asyncio.sleep(interval_s)
                self._sweep_trackers()
            except asyncio.CancelledError:
                break
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug(f"log_watcher sweep error: {exc}")

    def _sweep_trackers(self, now: Optional[datetime] = None) -> None:
        """Evict idle keys from every per-IP tracker.

        - _brute_force_tracker: `ip -> deque[datetime]`; empty deques (emptied by
          inline age-pruning or q.clear()) previously stayed as dict keys.
        - _rate_tracker / _port_scan_tracker: same empty-key retention pattern.
        Only IDLE keys are removed; active-IP windows are preserved.
        """
        if now is None:
            now = datetime.utcnow()
        # brute-force tracker (60s window, datetime deque of bare timestamps)
        _prune_dt_deque_map(self._brute_force_tracker, self._brute_force_window, now)
        self._rate_tracker.prune(now)
        self._port_scan_tracker.prune(now)

    async def _watch_loop(self):
        while self._running:
            try:
                await self._tail_pm2_logs()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Log watcher error: {e}. Restarting in 10s...")
                await asyncio.sleep(10)

    async def _tail_pm2_logs(self):
        # Broaden PATH so we find pm2 even when installed in user-local dirs
        # (e.g. ~/local/bin, ~/.local/bin, ~/.nvm/..., volta, etc.)
        home = os.path.expanduser("~")
        extra_paths = [
            "/usr/local/bin",
            os.path.join(home, "local", "bin"),
            os.path.join(home, ".local", "bin"),
            os.path.join(home, ".npm-global", "bin"),
        ]
        env = os.environ.copy()
        env["PATH"] = ":".join(extra_paths) + ":" + env.get("PATH", "")

        pm2_path = shutil.which("pm2", path=env["PATH"])
        journalctl_path = shutil.which("journalctl")

        # Fallback: if pm2 binary isn't found but ~/.pm2/logs/ exists, we can
        # still tail the log files directly (pm2 jlist will gracefully fail
        # inside _tail_pm2_files and we fall back to default path construction).
        pm2_logs_dir = os.path.expanduser(
            os.environ.get("AEGIS_PM2_LOGS_DIR", "~/.pm2/logs")
        )
        has_pm2_logs = os.path.isdir(pm2_logs_dir)

        from app.config import settings

        if pm2_path or has_pm2_logs:
            if not pm2_path:
                logger.warning(
                    "log_watcher: pm2 binary not found but %s exists — "
                    "tailing log files directly (pm2 jlist will be skipped)",
                    pm2_logs_dir,
                )
            await self._tail_pm2_files(settings)
        elif journalctl_path:
            cmd = [
                journalctl_path, "-f", "--no-pager", "-o", "short",
                "-u", "sshd",
                "-u", "aegis-api",
                "-u", "aegis-firewall",
                "-u", "nginx",
                "-u", "apache2",
            ]
            logger.info(f"Starting journalctl log tail (no PM2 found): {' '.join(cmd)}")
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                    env=env,
                )
            except FileNotFoundError:
                logger.error("journalctl not found. Log watcher disabled.")
                self._running = False
                return

            try:
                while self._running:
                    try:
                        line_bytes = await asyncio.wait_for(proc.stdout.readline(), timeout=30.0)
                    except asyncio.TimeoutError:
                        continue

                    if not line_bytes:
                        logger.warning("journalctl log stream ended")
                        break

                    line = line_bytes.decode("utf-8", errors="replace").strip()
                    if line:
                        await self._process_line(line)
            finally:
                try:
                    proc.terminate()
                    await proc.wait()
                except Exception:
                    pass
        else:
            logger.error("Neither PM2 nor journalctl found. Log watcher disabled.")
            self._running = False

    async def _resolve_pm2_log_paths(self, apps: list) -> dict:
        """Use 'pm2 jlist' to resolve actual log file paths for each app."""
        import json
        import subprocess
        result = {}
        try:
            # Find pm2 with broadened PATH (same dirs as _tail_pm2_logs)
            home = os.path.expanduser("~")
            search_path = ":".join([
                "/usr/local/bin",
                os.path.join(home, "local", "bin"),
                os.path.join(home, ".local", "bin"),
                os.environ.get("PATH", ""),
            ])
            pm2_bin = shutil.which("pm2", path=search_path)
            if not pm2_bin:
                logger.warning("log_watcher: pm2 binary not in PATH, skipping jlist")
                return result
            proc = subprocess.run(
                [pm2_bin, "jlist"],
                capture_output=True, text=True, timeout=10,
            )
            pm2_info = json.loads(proc.stdout)
            for entry in pm2_info:
                name = entry.get("name", "")
                if name not in apps:
                    continue
                pm2env = entry.get("pm2_env", {})
                out_path = pm2env.get("pm_out_log_path", "")
                err_path = pm2env.get("pm_err_log_path", "")
                result[name] = {"out": out_path, "error": err_path}
        except Exception as exc:
            logger.warning(f"log_watcher: pm2 jlist failed, will fall back to default paths: {exc}")
        return result

    async def _tail_pm2_files(self, settings):
        """File-tail multiplexer for PM2 log files (rotation-aware)."""
        pm2_logs_dir = os.path.expanduser(
            os.environ.get("AEGIS_PM2_LOGS_DIR", "~/.pm2/logs")
        )
        apps = [
            a.strip()
            for a in (settings.AEGIS_MONITORED_APPS or "").split(",")
            if a.strip()
        ]

        pm2_paths = await self._resolve_pm2_log_paths(apps)

        # handle: (_TailFile, app_name, stream_kind)
        handles = []
        for app in apps:
            app_paths = pm2_paths.get(app, {})
            for stream in ("out", "error"):
                stream_key = stream
                if app_paths.get(stream_key):
                    fpath = app_paths[stream_key]
                else:
                    suffix = "out" if stream == "out" else "error"
                    fpath = os.path.join(pm2_logs_dir, f"{app}-{suffix}.log")
                if not os.path.exists(fpath):
                    logger.warning(f"log_watcher: PM2 log file not found, skipping: {fpath}")
                    continue
                try:
                    # opens at EOF -> only tail new lines
                    handles.append((_TailFile(fpath), app, stream))
                except Exception as exc:
                    logger.warning(f"log_watcher: cannot open {fpath}: {exc}")

        extra_paths_raw = getattr(settings, "AEGIS_EXTRA_LOG_PATHS", "") or ""
        for extra_path in _resolve_extra_log_paths(extra_paths_raw):
            try:
                handles.append((_TailFile(extra_path), "extra", "out"))
                logger.info(f"log_watcher: tailing extra path: {extra_path}")
            except Exception as exc:
                logger.warning(f"log_watcher: cannot open extra path {extra_path}: {exc}")

        logger.info(
            f"log_watcher file-tail started: {len(handles)} files across {len(apps)} apps"
        )

        if not handles:
            logger.error("log_watcher: no PM2 log files opened — log watching disabled")
            self._running = False
            return

        rotation_check_interval = 30.0
        last_rotation_check = asyncio.get_event_loop().time()
        self._tail_paths = [h[0].path for h in handles]
        self._tail_sizes.clear()

        try:
            while self._running:
                for tail_file, app_name, stream_kind in handles:
                    for line in tail_file.iter_lines():
                        self._stats["lines_read"] += 1
                        self._stats["last_line_at"] = datetime.utcnow().isoformat()
                        await self._process_line(line, source=app_name)

                await asyncio.sleep(0.5)

                now = asyncio.get_event_loop().time()
                if now - last_rotation_check >= rotation_check_interval:
                    last_rotation_check = now
                    for tail_file, _app, _stream in handles:
                        tail_file.check_rotation()
        finally:
            self._tail_paths = []
            for tail_file, _app, _stream in handles:
                tail_file.close()

    # ---------------------------------------------------------------
    # Per-line pipeline
    # ---------------------------------------------------------------
    async def _publish_log_line(self, line: str) -> None:
        try:
            from app.core.events import event_bus
            await event_bus.publish("log_line", {
                "_event_type": "log_line",
                "line": line[:1000],
                "timestamp": datetime.utcnow().isoformat(),
            })
        except Exception:
            pass  # Never let stream publishing break log processing.

    async def _process_line(self, line: str, source: str = "cayde6-api"):
        """Ingest one raw log line.

        Pipeline order (single responsibility per stage):

            0. Drop AEGIS housekeeping traffic / own quiet log records (no regex).
            1. Drop AEGIS-internal lines (before any publish or normalization).
            2. Publish the raw line to the `log_line` topic (UI stream).
            3. Normalize via `event_normalizer.normalize(line, source=...)`
               which now owns ALL pattern → event-type classification.
            4. Gate ONCE on safe IPs (RFC1918, CGNAT, AEGIS_SAFE_IPS).
            5. Publish typed NormalizedEvent on the `log_event` topic so
               that correlation_engine.evaluate (the single source of
               truth for rule firing / incident creation) consumes it.
            6. Run inline behavioural detectors (brute-force / rate /
               port-scan / breadcrumb) — these still create their own
               incidents because they observe ACROSS events.
        """
        self._stats["lines_processed"] += 1

        # 0) Cheapest possible drops first: AEGIS's own housekeeping traffic
        #    and its own quiet logger records. No stream copy, no regex.
        if _is_housekeeping_line(line) or _is_own_quiet_record(line):
            self._stats["lines_skipped_own"] += 1
            return

        # 1) Drop internal/own infrastructure noise BEFORE it is copied into
        #    the event stream or normalized. (The raw `log_line` topic only
        #    feeds the websocket "logs.stream" topic; no rule consumes it.)
        internal = _is_internal_line(line)
        if internal:
            self._stats["lines_skipped_own"] += 1
            if _STREAM_INTERNAL_LINES:
                await self._publish_log_line(line)
            return

        # 2) Raw stream for the operator's "Live Log" widget.
        await self._publish_log_line(line)

        # 3) Delegate classification.
        event = None
        try:
            from app.services import event_normalizer
            event = event_normalizer.normalize(line, source=source)
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug(f"event_normalizer.normalize failed: {exc}")
            event = None

        # If normalizer returned nothing the line is structural (banner,
        # divider, unparseable noise). Nothing else to do.
        if event is None:
            return

        # 4) Single top-of-pipeline IP gate.  Pulls source_ip from the
        #    typed event first, falls back to the raw-line scrape.
        source_ip = _event_attr(event, "source_ip") or _extract_ip(line)

        if source_ip and (source_ip in INTERNAL_IPS or _is_private_ip(source_ip)):
            return
        if source_ip and _attack_detector_is_safe_ip(source_ip):
            logger.debug(f"log_watcher: skipping safe IP {source_ip} (AEGIS_SAFE_IPS)")
            return

        # 5) Publish typed event for correlation_engine to consume.
        try:
            from app.core.events import event_bus
            payload = _normalized_event_to_dict(event)
            payload.setdefault("_event_type", "log_event")
            payload.setdefault("source", source)
            payload.setdefault("timestamp", datetime.utcnow().isoformat())
            if source_ip and "source_ip" not in payload:
                payload["source_ip"] = source_ip
            await event_bus.publish("log_event", payload)
            self._stats["events_published"] += 1
            self._stats["last_event_at"] = datetime.utcnow().isoformat()
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug(f"event_bus.publish(log_event) failed: {exc}")

        # 6) Inline behavioural detectors that operate over multiple
        #    events.  They use typed event fields so they can distinguish
        #    SSH vs HTTP (event.target_port) and apply path gating.
        await self._scan_breadcrumbs(line)
        await self._run_behavioural_detectors(line, event, source_ip)

    async def _run_behavioural_detectors(
        self,
        line: str,
        event,
        source_ip: Optional[str],
    ):
        """Brute-force, rate and port-scan trackers — typed-event aware."""
        if not source_ip:
            return

        # NormalizedEvent names these request_path / response_status /
        # request_method. _event_attr is a plain dict.get with no alias
        # resolution, so reading "path" / "status_code" / "method" returned
        # None on EVERY event since the v1.6.4 refactor renamed them. The
        # fallbacks keep any other producer that still uses the short names
        # working.
        event_path = _event_attr(event, "request_path") or _event_attr(event, "path")
        event_port = _event_attr(event, "target_port")
        status_code = _event_attr(event, "response_status")
        if status_code is None:
            status_code = _event_attr(event, "status_code")
        event_type = _event_attr(event, "event_type")
        event_method = _event_attr(event, "request_method") or _event_attr(event, "method")
        is_dashboard_request = _is_safe_path(line, event_path)

        # Only a request that submits credentials to an auth endpoint can be a
        # guess. A 401 anywhere else is an expired session (a browser tab still
        # polling with a dead token), and several of those behind one office
        # NAT used to cross the threshold and get the whole office blocked.
        # Same helper as event_normalizer, so the two detectors cannot drift.
        is_credential_401 = is_credential_attempt(event_method, event_path)

        # ----- Port-scan tracker --------------------------------------
        # Prefer event.target_port (so we can tell port 22 / SSH from
        # port 80 / HTTP).  Fall back to extracting :PORT from raw line
        # when the event lacks one.
        port_for_scan: Optional[int] = None
        if isinstance(event_port, int):
            port_for_scan = event_port
        elif isinstance(event_port, str) and event_port.isdigit():
            port_for_scan = int(event_port)
        else:
            m = PORT_PATTERN.search(line)
            if m:
                try:
                    port_for_scan = int(m.group(1))
                except ValueError:
                    port_for_scan = None

        if port_for_scan is not None:
            if self._port_scan_tracker.record(source_ip, port_for_scan):
                alert_key = f"port_scan:{source_ip}"
                if alert_key not in self._recent_alerts:
                    self._recent_alerts.append(alert_key)
                    await self._create_incident_from_log(
                        line=line,
                        pattern_name="port_scan",
                        threat_type="port_scan",
                        severity="medium",
                        source_ip=source_ip,
                        description=f"Port scan detected: >10 unique ports probed by {source_ip} in 60s",
                    )

        # ----- Brute force (HTTP 401 or SSH auth fail) ----------------
        # v1.6.3.9: port-aware. Different thresholds + severities per surface:
        #   port 2222 (SSH honeypot) — every hit = CRITICAL, no threshold
        #   port 22   (real sshd)    — 5 in 60s   = CRITICAL
        #   port 8000 / 80 / 443     — 20 in 60s  = HIGH (HTTP API)
        #   dashboard paths          — skip entirely
        # SSH surfaces carry no HTTP method/path, so the credential-endpoint
        # gate applies to the HTTP branch only.
        is_401 = (status_code == 401) or (" 401 " in line)
        is_ssh_surface = port_for_scan in (22, 2222)
        if (
            is_401
            and not is_dashboard_request
            and (is_ssh_surface or is_credential_401)
        ):
            # Port-aware threshold + severity selection.
            if port_for_scan == 2222:
                threshold, severity_str, label = 1, "critical", "ssh_honeypot_brute"
            elif port_for_scan == 22:
                threshold, severity_str, label = 5, "critical", "ssh_real_brute"
            else:
                threshold, severity_str, label = 20, "high", "http_auth_brute"

            now = datetime.utcnow()
            cutoff = now - timedelta(seconds=60)
            q = self._brute_force_tracker[source_ip]
            while q and q[0] < cutoff:
                q.popleft()
            q.append(now)
            current_count = len(q)
            if current_count >= threshold:
                q.clear()
                # Emptied deque: drop the key so the tracker dict does not retain
                # one empty entry per unique brute-force source IP (leak fix).
                self._brute_force_tracker.pop(source_ip, None)
                alert_key = f"{label}:{source_ip}"
                if alert_key not in self._recent_alerts:
                    self._recent_alerts.append(alert_key)
                    await self._create_incident_from_log(
                        line=line,
                        pattern_name=label,
                        threat_type="brute_force",
                        severity=severity_str,
                        source_ip=source_ip,
                        description=(
                            f"Brute force detected: {current_count}+ failed auth "
                            f"attempts from {source_ip} in 60s on port {port_for_scan or 'unknown'}"
                        ),
                    )

        # ----- High request rate --------------------------------------
        if not is_dashboard_request and self._rate_tracker.record(source_ip):
            alert_key = f"rate:{source_ip}"
            if alert_key not in self._recent_alerts:
                self._recent_alerts.append(alert_key)
                await self._create_incident_from_log(
                    line=line,
                    pattern_name="high_request_rate",
                    threat_type="brute_force",
                    severity="high",
                    source_ip=source_ip,
                    description=(
                        f"High request rate detected from {source_ip} "
                        f"(>{self._rate_tracker.threshold} req/min)"
                    ),
                )

    async def _scan_breadcrumbs(self, line: str) -> None:
        """Scan a log line for Honey-AI breadcrumb UUIDs.

        A match proves an attacker consumed bait from a deception
        campaign and is now reusing the stolen value against a real
        service.  The tracker raises a CRITICAL incident via incident_cb.
        """
        if "hb" not in line and "-" not in line:
            return
        # Nearly every access-log line contains a hyphen, so the test above let
        # almost everything through to a fresh DB session. A breadcrumb is a
        # UUID (or an "hb"-tagged token): require that shape first.
        if "hb" not in line and not _UUID_SHAPE.search(line):
            return
        try:
            from app.services.honey_ai import breadcrumb_tracker
            from app.database import async_session
        except Exception:  # pragma: no cover
            return
        try:
            async with async_session() as db:
                await breadcrumb_tracker.scan_text(
                    db,
                    text=line,
                    source=f"log_watcher:{line[:200]}",
                    incident_cb=breadcrumb_tracker.raise_breadcrumb_incident,
                )
        except Exception:  # pragma: no cover - defensive
            pass

    async def _create_incident_from_log(
        self,
        line: str,
        pattern_name: str,
        threat_type: str,
        severity: str,
        source_ip: Optional[str],
        description: str,
    ):
        """Create an incident for the inline behavioural detectors only.

        Single-event pattern matches no longer come through here — they
        are produced by `correlation_engine.evaluate` from the typed
        NormalizedEvent we publish on the bus.
        """
        # Skip incidents without a real source IP.
        if not source_ip or source_ip in ('None', 'null', 'unknown', ''):
            logger.debug(f'Skipping incident without source IP: {pattern_name}')
            return

        # Skip private/Tailscale/internal IPs — NEVER attackers.
        if _is_private_ip(source_ip) or source_ip in INTERNAL_IPS:
            logger.debug(f'Skipping incident for internal IP {source_ip}: {pattern_name}')
            return

        # Honor AEGIS_SAFE_IPS CIDRs (Googlebot, Starlink, etc.).
        if _attack_detector_is_safe_ip(source_ip):
            logger.debug(
                f'Skipping incident for safe IP {source_ip} (AEGIS_SAFE_IPS): {pattern_name}'
            )
            return

        # Tor-exit recon/brute -> escalate + force-block.
        if threat_type in {"reconnaissance", "brute_force"}:
            try:
                from app.services.ip_intel import _load_tor_exits
                if source_ip in _load_tor_exits():
                    severity = "high"
                    description = f"[Tor exit] {description}"
                    try:
                        from app.core.ip_blocker import ip_blocker_service
                        ip_blocker_service.block_ip(source_ip)
                    except Exception as exc:
                        logger.debug(f"Tor exit auto-block failed for {source_ip}: {exc}")
            except Exception as exc:
                logger.debug(f"Tor exit lookup failed for {source_ip}: {exc}")

        # Dedup is the shared burst lookup (firewall_sync.find_mergeable_incident),
        # not a private in-memory cooldown. The old (ip, threat_type) 300 s
        # cooldown DROPPED the repeat outright, so a second pattern from the
        # same attacker left no trace; merging keeps every pattern on the one
        # incident. The per-attacker lock serialises find-then-create so a
        # burst's concurrent detections cannot each open their own.
        from app.services.incident_quality import burst_lock
        _burst_lock = burst_lock(source_ip, None)
        await _burst_lock.acquire()
        try:
            from app.database import async_session
            from app.models.client import Client
            from app.services.ai_engine import ai_engine
            from sqlalchemy import select

            async with async_session() as db:
                # Deterministic client lookup: AEGIS_CLIENT_ID env
                # override, then oldest by created_at.
                aegis_client_id = os.environ.get("AEGIS_CLIENT_ID", "").strip()
                client = None
                if aegis_client_id:
                    client = await db.get(Client, aegis_client_id)
                if not client:
                    result = await db.execute(
                        select(Client).order_by(Client.created_at.asc()).limit(1)
                    )
                    client = result.scalar_one_or_none()
                if not client:
                    logger.warning("No client found - cannot create incident")
                    return

                alert_data = {
                    "source": "log_watcher",
                    "source_ip": source_ip,
                    "threat_type": threat_type,
                    "severity": severity,
                    "pattern": pattern_name,
                    "log_line": line[:500],
                    "description": description,
                    "title": f"{severity.upper()}: {pattern_name.replace('_', ' ').title()} detected",
                }

                from app.services.firewall_sync import find_mergeable_incident
                from app.services.incident_quality import merge_into_incident

                existing = await find_mergeable_incident(
                    db,
                    client_id=client.id,
                    source_ip=source_ip,
                    source="log_watcher",
                    kind=pattern_name,
                )
                if existing is not None:
                    merge_into_incident(
                        existing,
                        rule_id=pattern_name,
                        rule_title=pattern_name.replace("_", " ").title(),
                        severity=severity,
                    )
                    await db.commit()
                    logger.debug(f"log_watcher: folded {pattern_name} from {source_ip} into incident {existing.id}")
                    return

                logger.warning(
                    f"Security pattern detected [{pattern_name}] from {source_ip}: {description[:100]}"
                )
                await ai_engine.process_alert(alert_data, client, db)

                if severity in ("critical", "high"):
                    try:
                        from app.services.notifier import notifier
                        await notifier.notify_critical_event(
                            event_type=pattern_name,
                            details={
                                "severity": severity,
                                "source_ip": source_ip or "unknown",
                                "message": description[:300],
                            }
                        )
                    except Exception as e:
                        logger.warning(f"Failed to send webhook for log event: {e}")

        except Exception as e:
            logger.error(f"Failed to create incident from log: {e}")
        finally:
            _burst_lock.release()


log_watcher = LogWatcher()
