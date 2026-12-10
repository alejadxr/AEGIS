"""
Sigma-like correlation engine for AEGIS.

Maintains a sliding window of incoming events (deque, max 10 000) and evaluates
each new event against a set of built-in and custom rules.  When a rule fires it
publishes a `correlation_triggered` event on the event bus so that the AI engine
can open an incident.
"""

import asyncio
import ipaddress
import logging
import re
import socket
import time
import uuid
from bisect import bisect_left
from collections import deque, defaultdict
from copy import deepcopy
from datetime import datetime, timezone
from difflib import get_close_matches
from functools import lru_cache, partial
from typing import Any, Optional

from app.core.mem_bounds import (
    DEFAULT_MAX_KEYS,
    cap_lru,
    prune_stale_keyed_maps,
    prune_stale_ts_map,
)

logger = logging.getLogger("aegis.correlation")

# Max timestamps retained per (rule_id, group_key) in _sigma_fire_log. Chain
# rules only need enough recent firings to satisfy their step counts; 200 is
# well above any chain requirement while capping per-key growth.
_SIGMA_FIRE_MAXLEN = 200
# Fallback host identity for EDR telemetry that arrives without one. Matches
# host_monitor.AGENT_ID's shape so the same host keys the same way whichever
# producer the event came from.
_LOCAL_HOSTNAME = f"aegis-{socket.gethostname().lower().replace('.local', '').replace(' ', '-')}"

# Retention window for a _sigma_fire_log key with no new firings (seconds).
# Matches the existing 7200s per-entry trim so stale (rule, ip) pairs are
# dropped wholesale rather than lingering as empty/cold lists forever.
_SIGMA_FIRE_TTL = 7200


# Attacker allow-list loaded once at module load from AEGIS_ATTACKER_IPS.
# IPs in this set bypass the internal-IP filter even if they would otherwise
# match the private/loopback/Tailscale classifier. Intended for pentest lab
# machines (e.g. a pentest box in the CGNAT range) that need to generate real incidents
# despite living inside the Tailscale CGNAT range.
from app.config import settings as _settings

_ATTACKER_IPS: set[str] = {
    ip.strip()
    for ip in (_settings.AEGIS_ATTACKER_IPS or "").split(",")
    if ip.strip()
}
if _ATTACKER_IPS:
    logger.info(f"Attacker allow-list loaded: {sorted(_ATTACKER_IPS)}")


def _is_internal_ip(ip: str) -> bool:
    """True if IP is private, loopback, link-local, or Tailscale (100.64.0.0/10).

    An IP listed in `AEGIS_ATTACKER_IPS` always returns False — the explicit
    allow-list wins over the network-range classification so that lab pentest
    machines on Tailscale CGNAT still generate real incidents.
    """
    if not ip:
        return True
    # Explicit allow-list wins — a pentest host in CGNAT would otherwise
    # be treated as internal Tailscale traffic and have its attacks silenced.
    if ip in _ATTACKER_IPS:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast:
        return True
    # Tailscale CGNAT range: 100.64.0.0/10
    try:
        ts_net = ipaddress.ip_network("100.64.0.0/10")
        if addr in ts_net:
            return True
    except ValueError:
        pass
    return False

# ---------------------------------------------------------------------------
# Log-line pattern matchers — translate raw PM2 log lines into typed events
# that Sigma rules can evaluate.  Mirrors log_watcher.PATTERNS but produces
# event dicts instead of incidents.
# ---------------------------------------------------------------------------

_LOG_PATTERNS = [
    {
        "event_type": "sql_injection",
        "severity": "high",
        # See log_watcher.PATTERNS[0] for rationale: the bare `--\s*$`
        # alternative was removed to stop matching traceback dividers
        # (40-dash banners and Python ExceptionGroup headers). Real SQL
        # comments always follow a SQL keyword, so we require one.
        "regex": re.compile(
            r"(?i)(union\s+select|or\s+1\s*=\s*1|;\s*select|drop\s+table"
            r"|information_schema|%27"
            r"|\b(?:SELECT|FROM|WHERE|OR|AND|UNION|ORDER|GROUP)\s+[^\n]*--\s*$"
            r"|'\s*OR\s*'|UNION\s+SELECT|OR\s+1=1)"
        ),
    },
    {
        "event_type": "xss",
        "severity": "medium",
        "regex": re.compile(
            r"(?i)(<script|alert\s*\(|onerror\s*=|onload\s*=|javascript:"
            r"|<img\s+src\s*=\s*x|<svg\s+onload|document\.cookie)"
        ),
    },
    {
        "event_type": "web_request",
        "severity": "high",
        "regex": re.compile(
            r"(\.\./|\.\.%2[fF]|%2[eE]%2[eE]|%252e%252e|\.\.[\\/]"
            r"|/etc/passwd|/etc/shadow|/proc/self|/windows/system32|/var/log)"
        ),
        "tag": "path_traversal",
    },
    {
        "event_type": "auth_failure",
        "severity": "medium",
        "regex": re.compile(r'"(?:GET|POST|PUT|DELETE)\s+\S+\s+HTTP/[\d.]+"\s+401\b'),
    },
    {
        "event_type": "http_request",
        "severity": "low",
        "regex": re.compile(
            r"(?i)(nmap|nikto|sqlmap|masscan|gobuster|dirbuster|wfuzz"
            r"|nuclei|zgrab|hydra|burpsuite|nmaplowercheck|/sdk|/evox|/HNAP1)"
        ),
        "tag": "scanner",
    },
    {
        "event_type": "priv_escalation",
        "severity": "critical",
        "regex": re.compile(
            r"(?i)(;\s*cat\s+/etc|\|\s*whoami|&&\s*id\b|`id`|\$\(id\)"
            r"|;\s*ls\s|\|\s*cat\s|\bexec\s*\()"
        ),
    },
]

_IP_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
_PORT_RE = re.compile(r":(\d{2,5})\b")
_PATH_RE = re.compile(r'"(?:GET|POST|PUT|DELETE)\s+(\S+)\s+HTTP/')

# EDR kind → correlation event_type mapping
# Topic on which the agent ingest routes hand a whole batch of endpoint events to
# the engine (see app/services/edr_transport.py). One bus message per batch, not
# one per event: the bus runs handlers serially on a single worker, so 5000
# per-event publishes would sit in front of every other event type.
_EDR_BATCH_TOPIC = "edr.event_batch"

# kind -> event_type lives with the payload translation, in edr_events.
from app.services.edr_events import EDR_EVENT_MAP as _EDR_EVENT_MAP  # noqa: E402
from app.services.edr_events import translate_edr_event  # noqa: E402
from app.services.edr_trusted_parents import TrustResolver, is_protected_rule  # noqa: E402

# ---------------------------------------------------------------------------
# Cooldown defaults per attack class (v1.6.4 protocol-aware tier)
# ---------------------------------------------------------------------------
# Auth-class attacks (brute force / lockouts) get long cooldowns to suppress
# noisy persistent attackers, recon gets medium, exploit-attempts short, and
# chain correlations never re-fire within the same window.
COOLDOWN_AUTH = 3600        # password/credential class
COOLDOWN_RECON = 600        # scans, enumeration
COOLDOWN_EXPLOIT = 300      # single-shot RCE / SQLi / web exploit
COOLDOWN_EXFIL = 600        # data movement
COOLDOWN_CHAIN = 0          # chain rules never silenced
COOLDOWN_HONEYPOT = 0       # every honeypot hit is a fresh signal
COOLDOWN_SUPPLY = 60        # IoC hits — let burst-deduper handle storms
# v1.6.4.0 — DoS Shield (L7 flood) class. dos_shield already applies its own
# per-(ip,reason) event cooldown (AEGIS_DOS_EVENT_COOLDOWN, default 30s) before
# publishing, so the correlation-side cooldown is kept short: it only needs to
# suppress duplicate *incidents* from the same offender, not the underlying
# dos.* event stream. Distributed/under-attack rules use 0 (every escalation of
# a confirmed flood is signal, mirroring COOLDOWN_CHAIN).
COOLDOWN_DOS = 120          # single-source L7 flood incidents
COOLDOWN_DOS_CRITICAL = 0   # distributed / under-attack — never silenced

# v1.6.4.0 — the complete set of dos.* topics dos_shield may publish. The
# correlation engine binds these to the safelist-gated _on_dos_event handler.
# dos.ip_blocked has no matching rule (it is an audit signal) but is bound so
# the whole DoS event surface flows through one gated path.
# Topic carrying IOC-peer connections from
# app.modules.network.connection_monitor. Kept separate from the bare
# "network_connection" rule type so the payload lands on a safelist-gated
# handler instead of the auto-subscribed ungated _on_event.
_CONNECTION_TOPIC = "network.connection"

_DOS_EVENT_TYPES: frozenset[str] = frozenset({
    "dos.http_flood",
    "dos.distributed",
    "dos.expensive_abuse",
    "dos.slowloris",
    "dos.under_attack",
    "dos.ip_blocked",
})

# ---------------------------------------------------------------------------
# Default confidence factor catalog
# ---------------------------------------------------------------------------
# Calling code (apply_confidence_factors) multiplies the base severity score
# by the product of all matching factor weights. A factor with weight 0 is a
# "drop" signal — the rule is suppressed entirely (used for safelist hits).
DEFAULT_CONFIDENCE_FACTORS: list[dict] = [
    {"factor": "scanner_ua",            "weight": 1.3},
    {"factor": "tor_exit",              "weight": 1.5},
    {"factor": "known_attacker_history","weight": 2.0},
    {"factor": "geo_high_risk",         "weight": 1.2},
    {"factor": "burst_rate",            "weight": 1.4},
    {"factor": "safelisted",            "weight": 0.0},  # drop
    {"factor": "internal_ip",           "weight": 0.0},  # drop
]

# Severity ladder used by apply_confidence_factors
_SEVERITY_SCORE = {"low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}
_SCORE_SEVERITY = [(4.0, "critical"), (2.75, "high"), (1.75, "medium"), (0.0, "low")]


def apply_confidence_factors(rule: dict, event_context: dict) -> tuple[str, float]:
    """Return (adjusted_severity, multiplier) for a triggered rule.

    `event_context` is a dict where keys are factor names (as listed in the
    rule's confidence_factors) and values are booleans indicating whether the
    factor applies. A True value with weight=0 drops the alert (severity is
    returned as 'suppressed').
    """
    base = rule.get("severity", "medium")
    factors = rule.get("confidence_factors") or DEFAULT_CONFIDENCE_FACTORS
    multiplier = 1.0
    for f in factors:
        name = f.get("factor")
        weight = f.get("weight", 1.0)
        if event_context.get(name):
            if weight == 0:
                return ("suppressed", 0.0)
            multiplier *= weight
    score = _SEVERITY_SCORE.get(base, 2.0) * multiplier
    for threshold, label in _SCORE_SEVERITY:
        if score >= threshold:
            return (label, multiplier)
    return ("low", multiplier)


# ---------------------------------------------------------------------------
# Built-in Sigma-style rules  (10+ covering common attack patterns)
# v1.6.4 — protocol-aware brute-force split, per-rule cooldowns,
# confidence_factors scoring, composite group_by support.
# ---------------------------------------------------------------------------

BUILT_IN_RULES: list[dict] = [
    # 1a — HTTP auth brute force (split from legacy brute_force_ssh)
    # Listens only on the dedicated http_auth_failure stream so we don't
    # conflate SSH protocol failures with web 401s anymore.
    {
        "id": "http_auth_brute_force",
        "title": "HTTP Authentication Brute Force",
        "description": "15+ HTTP 401 responses from the same source IP within 60s, excluding operator dashboard/login polling paths. Tagged scanner_ua/tor_exit/known_attacker_history factors boost severity.",
        "severity": "high",
        "enabled": True,
        "source": "builtin",
        "mitre": ["T1110"],
        "confidence_factors": [
            {"factor": "scanner_ua",             "weight": 1.3},
            {"factor": "tor_exit",               "weight": 1.5},
            {"factor": "known_attacker_history", "weight": 2.0},
            {"factor": "safelisted",             "weight": 0.0},
        ],
        "condition": {
            "event_type": "http_auth_failure",
            "count_threshold": 15,
            "time_window_seconds": 60,
            "group_by": ["source_ip"],
            "cooldown_seconds": COOLDOWN_AUTH,
            "filter": {
                # This list used to also exclude "/api/v1/auth/" and "/login".
                # path_excludes is a SUBSTRING match, so "/login" dropped every
                # login endpoint there is -- /api/auth/login, /wp-login.php,
                # /user/login -- and "/api/v1/auth/" dropped AEGIS's own
                # POST /api/v1/auth/login. The brute-force rules could not see
                # a brute force: 40 consecutive POST /api/v1/auth/login -> 401
                # fired nothing. The entries were redundant anyway: session
                # checks and stale-token GETs are turned back into plain
                # http_request by event_normalizer before they reach these
                # event types, so what arrives here is a credential attempt.
                "path_excludes": [
                    "/api/v1/auth/me",
                    "/api/v1/auth/refresh",
                    "/api/v1/auth/logout",
                    "/api/v1/auth/session",
                    "/api/v1/dashboard/",
                    "/dashboard/",
                    "/ws",
                    "/api/v1/health",
                    "/api/v1/me",
                    "/api/v1/version",
                ],
            },
        },
    },
    # 1b — SSH honeypot hit (split from legacy brute_force_ssh)
    # Any SSH attempt against the honeypot port is a high-signal event by
    # definition — no legitimate user should ever be on 2222. We fire on
    # every event (threshold=1) with no cooldown.
    {
        "id": "ssh_honeypot_attempt",
        "title": "SSH Honeypot Authentication Attempt",
        "description": "Single SSH login attempt against the honeypot (port 2222). No legitimate user should ever interact with this surface, so every event is alert-worthy. No cooldown — burst dedup is handled downstream.",
        "severity": "critical",
        "enabled": True,
        "source": "builtin",
        "mitre": ["T1110", "T1078"],
        "confidence_factors": [
            {"factor": "tor_exit",               "weight": 1.5},
            {"factor": "known_attacker_history", "weight": 2.0},
            {"factor": "internal_ip",            "weight": 0.0},
        ],
        "condition": {
            "event_type": "ssh_honeypot_failure",
            "count_threshold": 1,
            "time_window_seconds": 60,
            "group_by": ["source_ip"],
            "cooldown_seconds": COOLDOWN_HONEYPOT,
        },
    },
    # 1c — Generic credential attack (fallback aggregator)
    # Catches any auth_failure event type not covered by the protocol-specific
    # rules above. Behaves like the historical brute_force_ssh and is the
    # rule referenced by CHAIN_RULES + CampaignTracker for backward compat.
    {
        "id": "generic_credential_attack",
        "title": "Generic Credential Attack",
        "description": "Fallback rule: 25 generic auth_failure events from same source in 300s. Triggers when neither HTTP nor SSH honeypot specific rules match (e.g. FTP/SMTP/RDP without a service tag).",
        "severity": "medium",
        "enabled": True,
        "source": "builtin",
        "mitre": ["T1110"],
        "confidence_factors": [
            {"factor": "scanner_ua",             "weight": 1.3},
            {"factor": "tor_exit",               "weight": 1.5},
            {"factor": "known_attacker_history", "weight": 2.0},
            {"factor": "burst_rate",             "weight": 1.4},
            {"factor": "safelisted",             "weight": 0.0},
            {"factor": "internal_ip",            "weight": 0.0},
        ],
        "condition": {
            "event_type": "auth_failure",
            "count_threshold": 25,
            "time_window_seconds": 300,
            "group_by": ["source_ip"],
            "cooldown_seconds": COOLDOWN_AUTH,
            "filter": {
                # This list used to also exclude "/api/v1/auth/" and "/login".
                # path_excludes is a SUBSTRING match, so "/login" dropped every
                # login endpoint there is -- /api/auth/login, /wp-login.php,
                # /user/login -- and "/api/v1/auth/" dropped AEGIS's own
                # POST /api/v1/auth/login. The brute-force rules could not see
                # a brute force: 40 consecutive POST /api/v1/auth/login -> 401
                # fired nothing. The entries were redundant anyway: session
                # checks and stale-token GETs are turned back into plain
                # http_request by event_normalizer before they reach these
                # event types, so what arrives here is a credential attempt.
                "path_excludes": [
                    "/api/v1/auth/me",
                    "/api/v1/auth/refresh",
                    "/api/v1/auth/logout",
                    "/api/v1/auth/session",
                    "/api/v1/dashboard/",
                    "/dashboard/",
                    "/ws",
                    "/api/v1/health",
                    "/api/v1/me",
                    "/api/v1/version",
                ],
            },
        },
    },
    # 1d — Legacy alias preserved for chains / phase map (DISABLED, kept for ID lookup)
    # The historical brute_force_ssh rule is intentionally retained with
    # enabled=False so that CHAIN_RULES, _PHASE_MAP and any operator dashboards
    # referencing it by name don't break. New event handling routes through
    # the three rules above.
    {
        "id": "brute_force_ssh",
        "title": "[DEPRECATED] Auth Brute Force — replaced by http_auth_brute_force / ssh_honeypot_attempt / generic_credential_attack",
        "description": "v1.6.4: superseded by protocol-aware split. Disabled by default; only kept so chain rules and PHASE_MAP lookups continue to resolve. To re-enable for backwards compat, set enabled=True via /api/v1/correlation/rules.",
        "severity": "high",
        "enabled": False,
        "source": "builtin",
        "mitre": ["T1110"],
        "condition": {
            "event_type": "auth_failure",
            "count_threshold": 15,
            "time_window_seconds": 300,
            "group_by": ["source_ip"],
            "cooldown_seconds": COOLDOWN_AUTH,
        },
    },
    # 2 — Lateral movement
    {
        "id": "lateral_movement",
        "title": "Lateral Movement Detected",
        "description": "Internal host accessing multiple internal services rapidly.",
        "severity": "critical",
        "enabled": True,
        "source": "builtin",
        "mitre": ["T1021"],
        "condition": {
            "event_type": "connection",
            "count_threshold": 10,
            "time_window_seconds": 60,
            "group_by": "source_ip",
            "filter": {"target_type": "internal"},
        },
    },
    # 3 — Data exfiltration
    {
        "id": "data_exfiltration",
        "title": "Possible Data Exfiltration",
        "description": "Large outbound data transfer to external IP.",
        "severity": "critical",
        "enabled": True,
        "source": "builtin",
        "mitre": ["T1041"],
        "condition": {
            "event_type": "network",
            "filter": {"direction": "outbound", "bytes_gt": 104_857_600},
        },
    },
    # 4 — Credential stuffing
    {
        "id": "credential_stuffing",
        "title": "Credential Stuffing Attack",
        "description": "Multiple failed logins with different usernames from same IP.",
        "severity": "high",
        "enabled": True,
        "source": "builtin",
        "mitre": ["T1110.004"],
        "condition": {
            "event_type": "auth_failure",
            "count_threshold": 10,
            "time_window_seconds": 120,
            "group_by": "source_ip",
            "unique_field": "username",
        },
    },
    # 5 — Port scan
    {
        "id": "port_scan",
        "title": "Port Scan Detected",
        "description": "Single IP probing multiple ports.",
        "severity": "medium",
        "enabled": True,
        "source": "builtin",
        "mitre": ["T1046"],
        "condition": {
            "event_type": "connection",
            "count_threshold": 20,
            "time_window_seconds": 60,
            "group_by": "source_ip",
            "unique_field": "target_port",
        },
    },
    # 6 — SQL injection chain
    {
        "id": "sql_injection_chain",
        "title": "SQL Injection Attack Chain",
        "description": "Multiple SQLi patterns from the same source.",
        "severity": "critical",
        "enabled": True,
        "source": "builtin",
        "mitre": ["T1190"],
        "condition": {
            "event_type": "sql_injection",
            "count_threshold": 3,
            "time_window_seconds": 300,
            "group_by": "source_ip",
        },
    },
    # 7 — RDP brute-force
    {
        "id": "rdp_brute_force",
        "title": "RDP Brute Force Detected",
        "description": "Multiple failed RDP authentication attempts from same IP.",
        "severity": "high",
        "enabled": True,
        "source": "builtin",
        "mitre": ["T1110.003"],
        "condition": {
            "event_type": "auth_failure",
            "count_threshold": 8,
            "time_window_seconds": 180,
            "group_by": "source_ip",
            "filter": {"service": "rdp"},
        },
    },
    # 8 — DNS tunneling
    {
        "id": "dns_tunneling",
        "title": "Possible DNS Tunneling",
        "description": "Unusually high volume of DNS queries from a single host.",
        "severity": "high",
        "enabled": True,
        "source": "builtin",
        "mitre": ["T1071.004"],
        "condition": {
            "event_type": "dns_query",
            "count_threshold": 100,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 9 — C2 beacon (regular periodic connections)
    {
        "id": "c2_beacon",
        "title": "C2 Beacon Pattern Detected",
        "description": "Periodic outbound connections suggesting command-and-control beaconing.",
        "severity": "critical",
        "enabled": True,
        "source": "builtin",
        "mitre": ["T1071"],
        "condition": {
            "event_type": "connection",
            "count_threshold": 5,
            "time_window_seconds": 300,
            "group_by": "source_ip",
            "filter": {"direction": "outbound", "target_type": "external"},
            "unique_field": "destination_ip",
        },
    },
    # 10 — Web shell activity
    {
        "id": "web_shell_activity",
        # Title/description say what was OBSERVED (a request shape), not an
        # outcome: the rule reads no response status and no file evidence, so
        # it cannot know a shell exists. The id is unchanged on purpose —
        # playbooks, chains and incident history key on it.
        "title": "Repeated POSTs to Script Paths (Possible Web Shell Attempt)",
        "description": (
            "Three or more POST requests to .php/.asp/.jsp paths from one source "
            "within two minutes. This is a request-shape signature only: no "
            "response status or file evidence is checked, so it is an attempt "
            "pattern, not confirmed web shell activity."
        ),
        "severity": "critical",
        "enabled": True,
        "source": "builtin",
        "mitre": ["T1505.003"],
        "condition": {
            "event_type": "http_request",
            "count_threshold": 3,
            "time_window_seconds": 120,
            "group_by": "source_ip",
            "filter": {"method": "POST", "path_contains": [".php", ".asp", ".jsp"]},
        },
    },
    # 11 — Privilege escalation attempts
    {
        "id": "privilege_escalation",
        "title": "Privilege Escalation Attempt",
        "description": "Multiple privilege escalation attempts detected.",
        "severity": "critical",
        "enabled": True,
        "source": "builtin",
        "mitre": ["T1068"],
        "condition": {
            "event_type": "priv_escalation",
            "count_threshold": 2,
            "time_window_seconds": 300,
            "group_by": "source_ip",
        },
    },
    # 12 — XSS attack chain
    {
        "id": "xss_attack_chain",
        "title": "XSS Attack Chain",
        "description": "Multiple cross-site scripting attempts from same source.",
        "severity": "high",
        "enabled": True,
        "source": "builtin",
        "mitre": ["T1059.007"],
        "condition": {
            "event_type": "xss",
            "count_threshold": 5,
            "time_window_seconds": 300,
            "group_by": "source_ip",
        },
    },

    # ===================================================================
    # SIGMA RULES LIBRARY — 100+ rules organized by MITRE ATT&CK category
    # ===================================================================

    # -------------------------------------------------------------------
    # CATEGORY 1: AUTHENTICATION (15 rules)
    # -------------------------------------------------------------------

    # 13 — Account lockout detection
    # v1.6.4: DISABLED — duplicate of generic_credential_attack. The previous
    # group_by=username variant fired on a single user typing the wrong
    # password repeatedly (caps-lock, wrong keymap) and produced FP spam.
    # Kept for ID stability.
    {
        "id": "sigma_auth_account_lockout",
        "title": "[DEPRECATED] Account Lockout — deduped by generic_credential_attack",
        "description": "v1.6.4: Disabled. Username-grouped lockout detection was a duplicate of generic_credential_attack and fired on legitimate single-user mistype storms (keymap / caps-lock).",
        "severity": "medium",
        "enabled": False,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1110"],
        "condition": {
            "event_type": "auth_failure",
            "count_threshold": 10,
            "time_window_seconds": 300,
            "group_by": ["username", "source_ip"],
            "cooldown_seconds": COOLDOWN_AUTH,
        },
    },
    # 14 — Password spray attack
    {
        "id": "sigma_auth_password_spray",
        "title": "Password Spray Attack",
        "description": "Same password tried against many accounts from single source.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1110.003"],
        "condition": {
            "event_type": "auth_failure",
            "count_threshold": 15,
            "time_window_seconds": 600,
            "group_by": "source_ip",
            "unique_field": "username",
        },
    },
    # 15 — Kerberos ticket abuse (overpass-the-hash)
    {
        "id": "sigma_auth_kerberos_abuse",
        "title": "Kerberos Ticket Abuse",
        "description": "Suspicious Kerberos authentication patterns indicating ticket abuse.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1558.003"],
        "condition": {
            "event_type": "kerberos_auth",
            "count_threshold": 3,
            "time_window_seconds": 120,
            "group_by": "source_ip",
            "filter": {"encryption_type": "RC4"},
        },
    },
    # 16 — NTLM relay attack
    {
        "id": "sigma_auth_ntlm_relay",
        "title": "NTLM Relay Attack Detected",
        "description": "NTLM authentication from unexpected source suggesting relay.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1557.001"],
        "condition": {
            "event_type": "ntlm_auth",
            "count_threshold": 3,
            "time_window_seconds": 60,
            "group_by": "source_ip",
            "filter": {"target_type": "internal"},
        },
    },
    # 17 — Pass-the-hash
    {
        "id": "sigma_auth_pass_the_hash",
        "title": "Pass-the-Hash Attack",
        "description": "Authentication using NTLM hash without interactive login.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1550.002"],
        "condition": {
            "event_type": "ntlm_auth",
            "count_threshold": 2,
            "time_window_seconds": 60,
            "group_by": "source_ip",
            "filter": {"logon_type": "network"},
        },
    },
    # 18 — Default credentials (v1.6.2: failure-only, removed cloud-init users)
    {
        "id": "sigma_auth_default_credentials",
        "title": "Default Credentials Brute Force Attempt",
        "description": "Failed login attempt using known default credentials (auth_failure only — successful logins by 'pi'/'ubuntu' are legitimate on Pi/cloud-init hosts).",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1078.001", "T1110"],
        "condition": {
            "event_type": "auth_failure",  # v1.6.2: success → failure
            "filter": {"username": ["admin", "root", "test", "guest", "default", "oracle", "postgres", "redis"]},  # v1.6.2: removed pi, ubuntu
            "count_threshold": 3,
            "time_window_seconds": 300,
            "group_by": "source_ip",
        },
    },
    # 19 — SSH key brute force
    {
        "id": "sigma_auth_ssh_key_brute",
        "title": "SSH Key Brute Force",
        "description": "Multiple SSH key authentication failures from same IP.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1110.004"],
        "condition": {
            "event_type": "auth_failure",
            "count_threshold": 20,
            "time_window_seconds": 120,
            "group_by": "source_ip",
            "filter": {"service": "ssh", "auth_method": "publickey"},
        },
    },
    # 20 — FTP brute force
    {
        "id": "sigma_auth_ftp_brute",
        "title": "FTP Brute Force Detected",
        "description": "Multiple failed FTP login attempts from same source.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1110.001"],
        "condition": {
            "event_type": "auth_failure",
            "count_threshold": 10,
            "time_window_seconds": 300,
            "group_by": "source_ip",
            "filter": {"service": "ftp"},
        },
    },
    # 21 — Golden ticket usage
    {
        "id": "sigma_auth_golden_ticket",
        "title": "Golden Ticket Usage Suspected",
        "description": "Kerberos TGT with abnormally long lifetime detected.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1558.001"],
        "condition": {
            "event_type": "kerberos_auth",
            "filter": {"ticket_lifetime_gt": 36000},
        },
    },
    # 22 — Multi-factor authentication bypass attempt
    {
        "id": "sigma_auth_mfa_bypass",
        "title": "MFA Bypass Attempt",
        "description": "Successful auth without MFA after multiple MFA failures.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1556.006"],
        "condition": {
            "event_type": "mfa_failure",
            "count_threshold": 5,
            "time_window_seconds": 300,
            "group_by": "username",
        },
    },
    # 23 — After-hours authentication
    {
        "id": "sigma_auth_after_hours",
        "title": "After-Hours Authentication",
        "description": "Successful authentication outside normal business hours.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1078"],
        "condition": {
            "event_type": "auth_success",
            "filter": {"time_of_day": "off_hours"},
        },
    },
    # 24 — Concurrent sessions from different geolocations
    {
        "id": "sigma_auth_impossible_travel",
        "title": "Impossible Travel - Concurrent Sessions",
        "description": "Same user authenticated from geographically distant locations simultaneously.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1078"],
        "condition": {
            "event_type": "auth_success",
            "count_threshold": 2,
            "time_window_seconds": 300,
            "group_by": "username",
            "unique_field": "geo_country",
        },
    },
    # 25 — SMTP brute force
    {
        "id": "sigma_auth_smtp_brute",
        "title": "SMTP Authentication Brute Force",
        "description": "Multiple failed SMTP authentication attempts.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1110.001"],
        "condition": {
            "event_type": "auth_failure",
            "count_threshold": 10,
            "time_window_seconds": 600,
            "group_by": "source_ip",
            "filter": {"service": "smtp"},
        },
    },
    # 26 — VPN brute force
    {
        "id": "sigma_auth_vpn_brute",
        "title": "VPN Brute Force Detected",
        "description": "Multiple failed VPN authentication attempts from same source.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1110"],
        "condition": {
            "event_type": "auth_failure",
            "count_threshold": 8,
            "time_window_seconds": 300,
            "group_by": "source_ip",
            "filter": {"service": "vpn"},
        },
    },
    # 27 — Service account abuse
    {
        "id": "sigma_auth_service_account_interactive",
        "title": "Service Account Interactive Login",
        "description": "Service account used for interactive login unexpectedly.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "authentication",
        "mitre": ["T1078.003"],
        "condition": {
            "event_type": "auth_success",
            "filter": {"account_type": "service", "logon_type": "interactive"},
        },
    },

    # -------------------------------------------------------------------
    # CATEGORY 2: WEB ATTACKS (15 rules)
    # -------------------------------------------------------------------

    # 28 — SQL injection UNION SELECT
    {
        "id": "sigma_web_sqli_union",
        "title": "SQL Injection - UNION SELECT",
        "description": "Detects UNION SELECT SQL injection attempts in web requests.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1190"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["UNION", "SELECT", "union", "select"]},
            "count_threshold": 1,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 29 — Blind SQL injection
    {
        "id": "sigma_web_sqli_blind",
        "title": "Blind SQL Injection Attempt",
        "description": "Detects blind SQL injection attempts using boolean/time techniques.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1190"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["SLEEP(", "BENCHMARK(", "WAITFOR", "1=1", "1'='1", "OR 1=1"]},
            "count_threshold": 1,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 30 — Time-based SQL injection
    {
        "id": "sigma_web_sqli_time",
        "title": "Time-Based SQL Injection",
        "description": "Detects time-based blind SQL injection via slow response patterns.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1190"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["SLEEP", "pg_sleep", "DBMS_PIPE", "WAITFOR DELAY"]},
            "count_threshold": 2,
            "time_window_seconds": 120,
            "group_by": "source_ip",
        },
    },
    # 31 — Reflected XSS
    {
        "id": "sigma_web_xss_reflected",
        "title": "Reflected XSS Attempt",
        "description": "Detects reflected cross-site scripting payloads in URL parameters.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1059.007"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["<script", "javascript:", "onerror=", "onload=", "alert("]},
            "count_threshold": 1,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 32 — Stored XSS
    {
        "id": "sigma_web_xss_stored",
        "title": "Stored XSS Attempt",
        "description": "Detects stored XSS via POST requests with script payloads.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1059.007"],
        "condition": {
            "event_type": "web_request",
            "filter": {"method": "POST", "path_contains": ["<script", "<img", "<svg", "onmouseover="]},
            "count_threshold": 1,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 33 — CSRF attack
    {
        "id": "sigma_web_csrf",
        "title": "CSRF Attack Detected",
        "description": "Cross-site request forgery detected via missing/invalid CSRF token.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1189"],
        "condition": {
            "event_type": "web_request",
            "filter": {"csrf_valid": False, "method": "POST"},
            "count_threshold": 5,
            "time_window_seconds": 120,
            "group_by": "source_ip",
        },
    },
    # 34 — Path traversal
    {
        "id": "sigma_web_path_traversal",
        "title": "Path Traversal Attack",
        "description": "Directory traversal attempt to access files outside web root.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1083"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["../", "..\\", "%2e%2e", "%252e%252e", "..%2f", "..%5c", "..;/", "/proc/self/environ", "/etc/passwd", "/etc/shadow"]},
            "count_threshold": 1,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 35 — Command injection
    {
        "id": "sigma_web_command_injection",
        "title": "OS Command Injection",
        "description": "Detects OS command injection patterns in web requests.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1059"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["; ls", "| cat", "&& whoami", "`id`", "$(id)", "; curl"]},
            "count_threshold": 1,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 36 — SSRF
    {
        "id": "sigma_web_ssrf",
        "title": "Server-Side Request Forgery (SSRF)",
        "description": "Detects SSRF attempts targeting internal resources or cloud metadata.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1190"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["169.254.169.254", "://localhost", "=localhost", "://127.0.0.1", "=127.0.0.1", "://0.0.0.0", "metadata.google"]},
            "count_threshold": 1,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 37 — Malicious file upload
    {
        "id": "sigma_web_file_upload",
        "title": "Malicious File Upload Attempt",
        "description": "Upload of potentially malicious file types detected.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1505.003"],
        "condition": {
            "event_type": "web_request",
            "filter": {"method": "POST", "path_contains": [".php", ".jsp", ".aspx", ".sh", ".exe", ".phtml"], "path_excludes": ["xmlrpc.php"]},
            "count_threshold": 1,
            "time_window_seconds": 300,
            "group_by": "source_ip",
        },
    },
    # 38 — XXE injection (v1.6.2: multi-token markers, no bare "SYSTEM")
    {
        "id": "sigma_web_xxe",
        "title": "XML External Entity (XXE) Injection",
        "description": "Detects XXE injection in XML request bodies. v1.6.2: requires multi-token markers (not bare 'SYSTEM') eliminating FPs from legitimate paths like /admin/system-info.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1190"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["<!ENTITY SYSTEM", "<!DOCTYPE", "PUBLIC \"-//", "SYSTEM \"file:", "SYSTEM \"http:", "SYSTEM \"expect:"]},
            "count_threshold": 1,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 39 — Open redirect
    {
        "id": "sigma_web_open_redirect",
        "title": "Open Redirect Attempt",
        "description": "Detects open redirect abuse via URL parameters.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1189"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["redirect=http", "url=http", "next=http", "return_to=http"]},
            "count_threshold": 3,
            "time_window_seconds": 120,
            "group_by": "source_ip",
        },
    },
    # 40 — Insecure deserialization
    {
        "id": "sigma_web_deserialization",
        "title": "Insecure Deserialization Attack",
        "description": "Detects serialized object injection attempts.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1190"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["rO0AB", "O:4:", "a:2:{", "aced0005"]},
            "count_threshold": 1,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 41 — HTTP request smuggling
    # v1.6.4: threshold raised 1→3 in 60s, composite group_by, explicit
    # cooldown=COOLDOWN_EXPLOIT to suppress legitimate proxy double-headers.
    {
        "id": "sigma_web_request_smuggling",
        "title": "HTTP Request Smuggling (TE.CL desync)",
        "description": "Detects HTTP request smuggling via conflicting Transfer-Encoding/Content-Length headers. v1.6.4 raised threshold to 3 simultaneous offenders to suppress legitimate reverse-proxy normalisation.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1190"],
        "confidence_factors": [
            {"factor": "scanner_ua",             "weight": 1.5},
            {"factor": "known_attacker_history", "weight": 2.0},
            {"factor": "safelisted",             "weight": 0.0},
            {"factor": "internal_ip",            "weight": 0.0},
        ],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains_all": ["Transfer-Encoding:", "Content-Length:"]},
            "count_threshold": 3,
            "time_window_seconds": 60,
            "group_by": ["source_ip", "request_path"],
            "cooldown_seconds": COOLDOWN_EXPLOIT,
        },
    },
    # 42 — API abuse / enumeration
    # v1.6.4: threshold raised 50→120 unique paths; composite group_by so
    # an attacker who probes ANY API path is grouped per (ip,target_port),
    # not flooded per-endpoint. cooldown=COOLDOWN_RECON.
    {
        "id": "sigma_web_api_abuse",
        "title": "API Endpoint Enumeration",
        "description": "Rapid unique-path requests to /api/* suggesting enumeration. v1.6.4 raised threshold to 120 and excluded /health, /metrics, /version, /me probes to suppress legitimate SPA polling.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "web_attacks",
        "mitre": ["T1190"],
        "confidence_factors": [
            {"factor": "scanner_ua",             "weight": 1.5},
            {"factor": "known_attacker_history", "weight": 2.0},
            {"factor": "safelisted",             "weight": 0.0},
            {"factor": "internal_ip",            "weight": 0.0},
        ],
        "condition": {
            "event_type": "web_request",
            "filter": {
                "path_contains": ["/api/"],
                "path_excludes": ["/api/v1/health", "/api/v1/metrics", "/api/v1/version", "/api/v1/me"],
            },
            "count_threshold": 120,
            "time_window_seconds": 60,
            "group_by": ["source_ip", "target_port"],
            "unique_field": "path",
            "cooldown_seconds": COOLDOWN_RECON,
        },
    },
    # 43 — v1.6.2: Coordinated /29 campaign (3+ sibling IPs from same /29 hitting same threat_type)
    {
        "id": "sigma_campaign_cidr_cluster",
        "title": "Coordinated /29 Campaign Detected",
        "description": "v1.6.2: 3+ source IPs from the same /29 CIDR block firing the same threat_type within 1 hour. Indicates a coordinated infrastructure campaign (rented VPS cluster, botnet, or APT) rather than single-IP brute force. Auto-escalates to CRITICAL and triggers /29 CIDR blocking.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "campaign",
        "mitre": ["T1583.003", "T1090"],
        "condition": {
            "event_type": "incident_emitted",
            "count_threshold": 3,
            "time_window_seconds": 3600,
            "group_by": "source_cidr_29",
            "unique_field": "source_ip",
        },
    },

    # -------------------------------------------------------------------
    # CATEGORY 3: LATERAL MOVEMENT (10 rules)
    # -------------------------------------------------------------------

    # 43 — SMB enumeration
    {
        "id": "sigma_lateral_smb_enum",
        "title": "SMB Share Enumeration",
        "description": "Multiple SMB share access attempts suggesting network enumeration.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "lateral_movement",
        "mitre": ["T1021.002"],
        "condition": {
            "event_type": "smb_access",
            "count_threshold": 5,
            "time_window_seconds": 120,
            "group_by": "source_ip",
            "unique_field": "share_name",
        },
    },
    # 44 — WMI remote execution
    {
        "id": "sigma_lateral_wmi_exec",
        "title": "WMI Remote Execution",
        "description": "Remote process creation via WMI detected.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "lateral_movement",
        "mitre": ["T1047"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"parent_process": "wmiprvse.exe"},
        },
    },
    # 45 — PsExec usage
    {
        "id": "sigma_lateral_psexec",
        "title": "PsExec Remote Execution",
        "description": "PsExec service installation or usage detected on remote host.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "lateral_movement",
        "mitre": ["T1569.002"],
        "condition": {
            "event_type": "service_install",
            "filter": {"service_name": ["PSEXESVC", "psexec"]},
        },
    },
    # 46 — RDP pivoting
    {
        "id": "sigma_lateral_rdp_pivot",
        "title": "RDP Lateral Pivot",
        "description": "RDP connection from internal host to multiple internal targets.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "lateral_movement",
        "mitre": ["T1021.001"],
        "condition": {
            "event_type": "connection",
            "count_threshold": 3,
            "time_window_seconds": 300,
            "group_by": "source_ip",
            "unique_field": "destination_ip",
            "filter": {"destination_port": 3389, "target_type": "internal"},
        },
    },
    # 47 — SSH tunneling
    {
        "id": "sigma_lateral_ssh_tunnel",
        "title": "SSH Tunneling Detected",
        "description": "SSH connection with port forwarding flags detected.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "lateral_movement",
        "mitre": ["T1572"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["ssh", "-L", "-R", "-D"]},
        },
    },
    # 48 — Port forwarding
    {
        "id": "sigma_lateral_port_forward",
        "title": "Port Forwarding Detected",
        "description": "Local or remote port forwarding established.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "lateral_movement",
        "mitre": ["T1572"],
        "condition": {
            "event_type": "network",
            "filter": {"port_forward": True},
        },
    },
    # 49 — DCOM remote execution
    {
        "id": "sigma_lateral_dcom",
        "title": "DCOM Remote Execution",
        "description": "Process creation via DCOM lateral movement technique.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "lateral_movement",
        "mitre": ["T1021.003"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"parent_process": "mmc.exe", "path_contains": ["excel.exe", "powershell.exe"]},
        },
    },
    # 50 — WinRM lateral movement
    {
        "id": "sigma_lateral_winrm",
        "title": "WinRM Lateral Movement",
        "description": "Remote command execution via WinRM/PowerShell Remoting.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "lateral_movement",
        "mitre": ["T1021.006"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"parent_process": "wsmprovhost.exe"},
        },
    },
    # 51 — Internal port scan
    {
        "id": "sigma_lateral_internal_scan",
        "title": "Internal Network Port Scan",
        "description": "Internal host scanning other internal hosts on multiple ports.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "lateral_movement",
        "mitre": ["T1046"],
        "condition": {
            "event_type": "connection",
            "count_threshold": 15,
            "time_window_seconds": 60,
            "group_by": "source_ip",
            "unique_field": "destination_ip",
            "filter": {"target_type": "internal"},
        },
    },
    # 52 — ARP spoofing
    {
        "id": "sigma_lateral_arp_spoof",
        "title": "ARP Spoofing Detected",
        "description": "Gratuitous ARP packets suggesting ARP cache poisoning.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "lateral_movement",
        "mitre": ["T1557.002"],
        "condition": {
            "event_type": "arp_anomaly",
            "count_threshold": 5,
            "time_window_seconds": 30,
            "group_by": "source_mac",
        },
    },

    # -------------------------------------------------------------------
    # CATEGORY 4: PERSISTENCE (10 rules)
    # -------------------------------------------------------------------

    # 53 — Cron job creation
    {
        "id": "sigma_persist_cron",
        "title": "Suspicious Cron Job Created",
        "description": "New cron job created with potentially malicious command.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "persistence",
        "mitre": ["T1053.003"],
        "condition": {
            "event_type": "file_modification",
            "filter": {"path_contains": ["/etc/crontab", "/var/spool/cron", "/etc/cron.d"]},
        },
    },
    # 54 — Systemd service creation
    {
        "id": "sigma_persist_systemd",
        "title": "Suspicious Systemd Service Created",
        "description": "New systemd service unit file created or modified.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "persistence",
        "mitre": ["T1543.002"],
        "condition": {
            "event_type": "file_modification",
            "filter": {"path_contains": ["/etc/systemd/system/", "/lib/systemd/system/"]},
        },
    },
    # 55 — Registry Run key (Windows persistence)
    {
        "id": "sigma_persist_registry_run",
        "title": "Registry Run Key Persistence",
        "description": "Modification of Windows registry Run key for persistence.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "persistence",
        "mitre": ["T1547.001"],
        "condition": {
            "event_type": "registry_modification",
            "filter": {"path_contains": ["\\Run", "\\RunOnce"]},
        },
    },
    # 56 — Scheduled task creation (Windows)
    {
        "id": "sigma_persist_scheduled_task",
        "title": "Scheduled Task Created",
        "description": "New scheduled task created via schtasks or Task Scheduler.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "persistence",
        "mitre": ["T1053.005"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["schtasks", "/create"]},
        },
    },
    # 57 — SSH authorized_keys modification
    {
        "id": "sigma_persist_ssh_keys",
        "title": "SSH Authorized Keys Modified",
        "description": "Modification of SSH authorized_keys file for persistent access.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "persistence",
        "mitre": ["T1098.004"],
        "condition": {
            "event_type": "file_modification",
            "filter": {"path_contains": ["authorized_keys"]},
        },
    },
    # 58 — Web shell deployment
    {
        "id": "sigma_persist_webshell",
        "title": "Web Shell File Deployed",
        "description": "Suspicious script file created in web-accessible directory.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "persistence",
        "mitre": ["T1505.003"],
        "condition": {
            "event_type": "file_creation",
            "filter": {"path_contains": ["/var/www/", "/public_html/", "wwwroot", ".php", ".jsp", ".aspx"]},
        },
    },
    # 59 — Startup folder persistence (Windows)
    {
        "id": "sigma_persist_startup_folder",
        "title": "Startup Folder Persistence",
        "description": "File placed in Windows Startup folder for automatic execution.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "persistence",
        "mitre": ["T1547.001"],
        "condition": {
            "event_type": "file_creation",
            "filter": {"path_contains": ["\\Start Menu\\Programs\\Startup", "\\Startup\\"]},
        },
    },
    # 60 — Login hook (macOS)
    {
        "id": "sigma_persist_login_hook",
        "title": "macOS Login Hook Persistence",
        "description": "Login or logout hook configured for persistence on macOS.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "persistence",
        "mitre": ["T1037.002"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["defaults write", "LoginHook", "LogoutHook"]},
        },
    },
    # 61 — Launch Agent/Daemon (macOS)
    {
        "id": "sigma_persist_launch_agent",
        "title": "macOS Launch Agent/Daemon Created",
        "description": "New LaunchAgent or LaunchDaemon plist created on macOS.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "persistence",
        "mitre": ["T1543.001"],
        "condition": {
            "event_type": "file_creation",
            "filter": {"path_contains": ["/LaunchAgents/", "/LaunchDaemons/"]},
        },
    },
    # 62 — Init script modification
    {
        "id": "sigma_persist_init_script",
        "title": "Init Script Modified",
        "description": "System init script modified for persistence.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "persistence",
        "mitre": ["T1037.004"],
        "condition": {
            "event_type": "file_modification",
            "filter": {"path_contains": ["/etc/init.d/", "/etc/rc.local", "/etc/rc.d/"]},
        },
    },

    # -------------------------------------------------------------------
    # CATEGORY 5: PRIVILEGE ESCALATION (10 rules)
    # -------------------------------------------------------------------

    # 63 — SUID binary abuse
    {
        "id": "sigma_privesc_suid",
        "title": "SUID Binary Exploitation",
        "description": "Execution of uncommon SUID binary suggesting privilege escalation.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "privilege_escalation",
        "mitre": ["T1548.001"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"suid": True, "path_contains": ["find", "vim", "nmap", "python", "perl"]},
        },
    },
    # 64 — Sudo misconfiguration exploitation
    {
        "id": "sigma_privesc_sudo_abuse",
        "title": "Sudo Misconfiguration Exploitation",
        "description": "Exploitation of permissive sudo rules to gain root access.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "privilege_escalation",
        "mitre": ["T1548.003"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["sudo", "-u root", "NOPASSWD"]},
            "count_threshold": 3,
            "time_window_seconds": 60,
            "group_by": "username",
        },
    },
    # 65 — Kernel exploit attempt
    {
        "id": "sigma_privesc_kernel_exploit",
        "title": "Kernel Exploit Attempt",
        "description": "Suspicious binary execution patterns consistent with kernel exploitation.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "privilege_escalation",
        "mitre": ["T1068"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["/tmp/", "exploit", "pwn", "dirty"]},
        },
    },
    # 66 — Service account privilege abuse
    {
        "id": "sigma_privesc_service_account",
        "title": "Service Account Privilege Abuse",
        "description": "Service account performing actions beyond normal scope.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "privilege_escalation",
        "mitre": ["T1078.003"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"account_type": "service", "path_contains": ["cmd.exe", "powershell", "/bin/bash"]},
        },
    },
    # 67 — Token manipulation
    {
        "id": "sigma_privesc_token_manipulation",
        "title": "Access Token Manipulation",
        "description": "Token impersonation or theft for privilege escalation.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "privilege_escalation",
        "mitre": ["T1134"],
        "condition": {
            "event_type": "token_manipulation",
            "count_threshold": 1,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 68 — DLL hijacking
    {
        "id": "sigma_privesc_dll_hijack",
        "title": "DLL Hijacking Attempt",
        "description": "DLL loaded from unexpected path suggesting DLL hijacking.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "privilege_escalation",
        "mitre": ["T1574.001"],
        "condition": {
            "event_type": "dll_load",
            "filter": {"path_contains": ["\\Temp\\", "\\Downloads\\", "\\AppData\\"]},
        },
    },
    # 69 — Named pipe impersonation
    {
        "id": "sigma_privesc_named_pipe",
        "title": "Named Pipe Impersonation",
        "description": "Named pipe created for token impersonation.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "privilege_escalation",
        "mitre": ["T1134.001"],
        "condition": {
            "event_type": "pipe_creation",
            "filter": {"path_contains": ["\\\\.\\pipe\\", "ImpersonateNamedPipeClient"]},
        },
    },
    # 70 — Unquoted service path exploitation
    {
        "id": "sigma_privesc_unquoted_path",
        "title": "Unquoted Service Path Exploitation",
        "description": "Executable placed in path to exploit unquoted service path vulnerability.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "privilege_escalation",
        "mitre": ["T1574.009"],
        "condition": {
            "event_type": "file_creation",
            "filter": {"path_contains": ["Program.exe", "Common.exe"]},
        },
    },
    # 71 — Setuid/setgid bit modification
    {
        "id": "sigma_privesc_setuid_change",
        "title": "SUID/SGID Bit Modified",
        "description": "File permissions changed to add SUID or SGID bit.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "privilege_escalation",
        "mitre": ["T1548.001"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["chmod", "+s", "4755", "2755"]},
        },
    },
    # 72 — Capability abuse (Linux)
    {
        "id": "sigma_privesc_capabilities",
        "title": "Linux Capability Abuse",
        "description": "Binary with dangerous capabilities executed for privilege escalation.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "privilege_escalation",
        "mitre": ["T1548"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["cap_setuid", "cap_sys_admin", "setcap"]},
        },
    },

    # -------------------------------------------------------------------
    # CATEGORY 6: DATA EXFILTRATION (10 rules)
    # -------------------------------------------------------------------

    # 73 — Large outbound data transfer
    {
        "id": "sigma_exfil_large_transfer",
        "title": "Large Outbound Data Transfer",
        "description": "Unusually large data transfer to external destination.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "data_exfiltration",
        "mitre": ["T1048"],
        "condition": {
            "event_type": "network",
            "filter": {"direction": "outbound", "bytes_gt": 52_428_800, "target_type": "external"},
        },
    },
    # 74 — DNS data exfiltration
    # v1.6.4: query_length_gt raised 50→180 (matches real base64-encoded
    # exfil payloads, not legitimate long SaaS subdomains). Composite
    # group_by so legitimate resolver caching doesn't mask attacker host.
    {
        "id": "sigma_exfil_dns",
        "title": "DNS Data Exfiltration",
        "description": "Large/encoded DNS queries (>=180 chars) suggesting data exfiltration via DNS. v1.6.4 raised length threshold from 50 to 180 to eliminate FPs from legitimate long subdomain chains.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "data_exfiltration",
        "mitre": ["T1048.003"],
        "confidence_factors": [
            {"factor": "tor_exit",               "weight": 1.5},
            {"factor": "known_attacker_history", "weight": 2.0},
            {"factor": "safelisted",             "weight": 0.0},
        ],
        "condition": {
            "event_type": "dns_query",
            "count_threshold": 50,
            "time_window_seconds": 60,
            "group_by": ["source_ip"],
            "filter": {"query_length_gt": 180},
            "cooldown_seconds": COOLDOWN_EXFIL,
        },
    },
    # 75 — HTTPS to uncommon port
    {
        "id": "sigma_exfil_uncommon_port",
        "title": "HTTPS on Uncommon Port",
        "description": "TLS traffic on non-standard port suggesting covert channel.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "data_exfiltration",
        "mitre": ["T1571"],
        "condition": {
            "event_type": "connection",
            "filter": {"protocol": "tls", "target_type": "external"},
            "count_threshold": 5,
            "time_window_seconds": 300,
            "group_by": "source_ip",
        },
    },
    # 76 — Cloud storage upload
    {
        "id": "sigma_exfil_cloud_upload",
        "title": "Cloud Storage Upload Detected",
        "description": "Data upload to cloud storage services detected.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "data_exfiltration",
        "mitre": ["T1567.002"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["s3.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net", "dropbox.com", "drive.google.com"]},
            "count_threshold": 3,
            "time_window_seconds": 300,
            "group_by": "source_ip",
        },
    },
    # 77 — Email attachment spike
    {
        "id": "sigma_exfil_email_spike",
        "title": "Email Attachment Spike",
        "description": "Unusual volume of email with attachments from single user.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "data_exfiltration",
        "mitre": ["T1048.002"],
        "condition": {
            "event_type": "email_sent",
            "count_threshold": 20,
            "time_window_seconds": 300,
            "group_by": "sender",
            "filter": {"has_attachment": True},
        },
    },
    # 78 — USB storage mount
    {
        "id": "sigma_exfil_usb",
        "title": "USB Storage Device Mounted",
        "description": "USB mass storage device connected and mounted.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "data_exfiltration",
        "mitre": ["T1052.001"],
        "condition": {
            "event_type": "device_connect",
            "filter": {"device_type": "usb_storage"},
        },
    },
    # 79 — Archive creation before transfer
    {
        "id": "sigma_exfil_archive_creation",
        "title": "Archive Created Before Transfer",
        "description": "Archive file created shortly before outbound network activity.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "data_exfiltration",
        "mitre": ["T1560.001"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["tar", "zip", "7z", "rar", "gzip"]},
            "count_threshold": 2,
            "time_window_seconds": 120,
            "group_by": "source_ip",
        },
    },
    # 80 — Clipboard data exfiltration
    {
        "id": "sigma_exfil_clipboard",
        "title": "Clipboard Data Access",
        "description": "Process accessing clipboard data for potential exfiltration.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "data_exfiltration",
        "mitre": ["T1115"],
        "condition": {
            "event_type": "clipboard_access",
            "count_threshold": 10,
            "time_window_seconds": 60,
            "group_by": "process_name",
        },
    },
    # 81 — Encrypted channel exfiltration
    {
        "id": "sigma_exfil_encrypted_channel",
        "title": "Encrypted Channel Data Exfiltration",
        "description": "High-volume encrypted traffic to unusual destination.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "data_exfiltration",
        "mitre": ["T1041"],
        "condition": {
            "event_type": "connection",
            "filter": {"protocol": "tls", "direction": "outbound", "bytes_gt": 10_485_760},
        },
    },
    # 82 — Steganography tool usage
    {
        "id": "sigma_exfil_steganography",
        "title": "Steganography Tool Detected",
        "description": "Known steganography tool execution detected.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "data_exfiltration",
        "mitre": ["T1027.003"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["steghide", "openstego", "snow", "outguess"]},
        },
    },

    # -------------------------------------------------------------------
    # CATEGORY 7: COMMAND & CONTROL (10 rules)
    # -------------------------------------------------------------------

    # 83 — Beacon pattern (regular intervals)
    # v1.6.4: composite group_by, explicit cooldown=COOLDOWN_EXPLOIT.
    {
        "id": "sigma_c2_beacon_regular",
        "title": "C2 Beacon - Regular Interval",
        "description": "Outbound connections at regular intervals suggesting C2 beaconing. v1.6.4 groups by (source_ip, destination_ip) so multiple internal hosts beaconing to the same C2 each get their own incident.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "command_and_control",
        "mitre": ["T1071.001"],
        "confidence_factors": [
            {"factor": "tor_exit",               "weight": 1.5},
            {"factor": "known_attacker_history", "weight": 2.0},
            {"factor": "geo_high_risk",          "weight": 1.2},
            {"factor": "safelisted",             "weight": 0.0},
        ],
        "condition": {
            "event_type": "connection",
            "count_threshold": 10,
            "time_window_seconds": 600,
            "group_by": ["source_ip", "destination_ip"],
            "filter": {"direction": "outbound", "target_type": "external"},
            "cooldown_seconds": COOLDOWN_EXPLOIT,
        },
    },
    # 84 — DNS-based C2
    {
        "id": "sigma_c2_dns",
        "title": "DNS-Based Command and Control",
        "description": "Suspicious DNS query patterns indicating C2 via DNS protocol.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "command_and_control",
        "mitre": ["T1071.004"],
        "condition": {
            "event_type": "dns_query",
            "count_threshold": 200,
            "time_window_seconds": 300,
            "group_by": "source_ip",
        },
    },
    # 85 — HTTPS C2 to new domain
    {
        "id": "sigma_c2_https_new_domain",
        "title": "HTTPS C2 to Newly Registered Domain",
        "description": "HTTPS connection to recently registered or low-reputation domain.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "command_and_control",
        "mitre": ["T1071.001"],
        "condition": {
            "event_type": "connection",
            "filter": {"domain_age_days_lt": 30, "protocol": "tls", "direction": "outbound"},
        },
    },
    # 86 — IRC traffic
    {
        "id": "sigma_c2_irc",
        "title": "IRC C2 Traffic Detected",
        "description": "IRC protocol traffic detected suggesting botnet C2 channel.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "command_and_control",
        "mitre": ["T1071.001"],
        "condition": {
            "event_type": "connection",
            "filter": {"destination_port": [6667, 6668, 6669, 6697]},
        },
    },
    # 87 — Tor network usage
    {
        "id": "sigma_c2_tor",
        "title": "Tor Network Usage Detected",
        "description": "Connection to known Tor entry/exit nodes.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "command_and_control",
        "mitre": ["T1090.003"],
        "condition": {
            "event_type": "connection",
            "filter": {"destination_port": [9001, 9030, 9050, 9051]},
        },
    },
    # 88 — Reverse shell
    {
        "id": "sigma_c2_reverse_shell",
        "title": "Reverse Shell Connection",
        "description": "Outbound connection from shell process indicating reverse shell.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "command_and_control",
        "mitre": ["T1059"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["bash -i", "nc -e", "ncat", "/dev/tcp/", "mkfifo"]},
        },
    },
    # 89 — Encoded PowerShell
    {
        "id": "sigma_c2_encoded_powershell",
        "title": "Encoded PowerShell Execution",
        "description": "PowerShell execution with encoded command suggesting C2 stager.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "command_and_control",
        "mitre": ["T1059.001"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["powershell", "-enc", "-EncodedCommand", "FromBase64String"]},
        },
    },
    # 90 — LOLBin abuse for C2
    {
        "id": "sigma_c2_lolbin",
        "title": "LOLBin Abuse for C2",
        "description": "Legitimate binary abused for downloading or executing C2 payload.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "command_and_control",
        "mitre": ["T1218"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["certutil", "bitsadmin", "mshta", "regsvr32", "rundll32"]},
        },
    },
    # 91 — Domain fronting
    {
        "id": "sigma_c2_domain_fronting",
        "title": "Domain Fronting Detected",
        "description": "TLS SNI mismatch with HTTP Host header suggesting domain fronting.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "command_and_control",
        "mitre": ["T1090.004"],
        "condition": {
            "event_type": "web_request",
            "filter": {"sni_host_mismatch": True},
        },
    },
    # 92 — Cobalt Strike malleable C2 pattern
    {
        "id": "sigma_c2_cobalt_strike",
        "title": "Cobalt Strike C2 Pattern",
        "description": "HTTP traffic matching Cobalt Strike malleable C2 profile patterns.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "command_and_control",
        "mitre": ["T1071.001"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["/pixel", "/submit.php", "/updates", "__utm.gif", "/__session"]},
            "count_threshold": 5,
            "time_window_seconds": 300,
            "group_by": "source_ip",
        },
    },

    # -------------------------------------------------------------------
    # CATEGORY 8: DEFENSE EVASION (10 rules)
    # -------------------------------------------------------------------

    # 93 — Log deletion
    {
        "id": "sigma_evasion_log_deletion",
        "title": "Security Log Deletion",
        "description": "System or security log files deleted or cleared.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "defense_evasion",
        "mitre": ["T1070.001"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["wevtutil", "cl Security", "rm /var/log", "truncate", "> /var/log"]},
        },
    },
    # 94 — Timestomping
    {
        "id": "sigma_evasion_timestomping",
        "title": "File Timestomping Detected",
        "description": "File timestamps modified to evade forensic analysis.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "defense_evasion",
        "mitre": ["T1070.006"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["touch -t", "touch -d", "SetFileTime", "timestomp"]},
        },
    },
    # 95 — Process injection
    {
        "id": "sigma_evasion_process_injection",
        "title": "Process Injection Detected",
        "description": "Code injection into running process for defense evasion.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "defense_evasion",
        "mitre": ["T1055"],
        "condition": {
            "event_type": "process_injection",
            "count_threshold": 1,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 96 — Binary padding
    {
        "id": "sigma_evasion_binary_padding",
        "title": "Binary Padding Evasion",
        "description": "Executable modified with padding to evade hash-based detection.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "defense_evasion",
        "mitre": ["T1027.001"],
        "condition": {
            "event_type": "file_modification",
            "filter": {"size_change_gt": 1048576, "path_contains": [".exe", ".dll", ".bin"]},
        },
    },
    # 97 — Indicator removal on host
    {
        "id": "sigma_evasion_indicator_removal",
        "title": "Indicator Removal on Host",
        "description": "Removal of forensic artifacts from the host system.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "defense_evasion",
        "mitre": ["T1070"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["shred", "wipe", "srm", "sdelete", "cipher /w"]},
        },
    },
    # 98 — Rootkit behavior
    {
        "id": "sigma_evasion_rootkit",
        "title": "Rootkit Behavior Detected",
        "description": "Kernel module loading or syscall hooking detected.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "defense_evasion",
        "mitre": ["T1014"],
        "condition": {
            "event_type": "kernel_module_load",
            "filter": {"signed": False},
        },
    },
    # 99 — AV/EDR tampering
    {
        "id": "sigma_evasion_av_tamper",
        "title": "Antivirus/EDR Tampering",
        "description": "Attempt to disable or tamper with security tools.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "defense_evasion",
        "mitre": ["T1562.001"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["sc stop", "net stop", "taskkill", "Defender", "MsMpEng", "Set-MpPreference"]},
        },
    },
    # 100 — Firewall rule modification
    {
        "id": "sigma_evasion_firewall_mod",
        "title": "Firewall Rule Modification",
        "description": "Host firewall rules modified to allow unauthorized traffic.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "defense_evasion",
        "mitre": ["T1562.004"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["netsh advfirewall", "iptables -D", "iptables -F", "ufw disable"]},
        },
    },
    # 101 — Process hollowing
    {
        "id": "sigma_evasion_process_hollowing",
        "title": "Process Hollowing Detected",
        "description": "Legitimate process unmapped and replaced with malicious code.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "defense_evasion",
        "mitre": ["T1055.012"],
        "condition": {
            "event_type": "process_injection",
            "filter": {"technique": "hollowing"},
        },
    },
    # 102 — AMSI bypass
    {
        "id": "sigma_evasion_amsi_bypass",
        "title": "AMSI Bypass Attempt",
        "description": "Attempt to bypass Antimalware Scan Interface.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "defense_evasion",
        "mitre": ["T1562.001"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["AmsiUtils", "amsiInitFailed", "AmsiScanBuffer"]},
        },
    },

    # -------------------------------------------------------------------
    # CATEGORY 9: DISCOVERY / RECONNAISSANCE (10 rules)
    # -------------------------------------------------------------------

    # 103 — Fast port scan
    {
        "id": "sigma_recon_fast_scan",
        "title": "Fast Port Scan Detected",
        "description": "Rapid port scanning of single target (SYN scan pattern).",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "discovery",
        "mitre": ["T1046"],
        "condition": {
            "event_type": "connection",
            "count_threshold": 50,
            "time_window_seconds": 30,
            "group_by": "source_ip",
            "unique_field": "target_port",
        },
    },
    # 104 — Slow/stealth port scan
    {
        "id": "sigma_recon_slow_scan",
        "title": "Slow Stealth Port Scan",
        "description": "Low-and-slow port scanning to evade detection.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "discovery",
        "mitre": ["T1046"],
        "condition": {
            "event_type": "connection",
            "count_threshold": 20,
            "time_window_seconds": 3600,
            "group_by": "source_ip",
            "unique_field": "target_port",
        },
    },
    # 105 — OS fingerprinting
    {
        "id": "sigma_recon_os_fingerprint",
        "title": "OS Fingerprinting Detected",
        "description": "TCP/IP stack fingerprinting attempts (nmap -O style).",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "discovery",
        "mitre": ["T1046"],
        "condition": {
            "event_type": "connection",
            "filter": {"tcp_flags": ["SYN", "FIN", "URG", "PSH"]},
            "count_threshold": 10,
            "time_window_seconds": 30,
            "group_by": "source_ip",
        },
    },
    # 106 — Service version enumeration
    {
        "id": "sigma_recon_service_enum",
        "title": "Service Version Enumeration",
        "description": "Service banner grabbing from multiple ports.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "discovery",
        "mitre": ["T1046"],
        "condition": {
            "event_type": "connection",
            "count_threshold": 10,
            "time_window_seconds": 120,
            "group_by": "source_ip",
            "unique_field": "target_port",
            "filter": {"banner_grab": True},
        },
    },
    # 107 — Directory brute force
    # v1.6.4: threshold 100→250, excludes static asset trees, composite group_by.
    {
        "id": "sigma_recon_dir_bruteforce",
        "title": "Web Directory Brute Force",
        "description": "Rapid unique-path requests indicating directory enumeration. v1.6.4 raised threshold to 250 and excluded /static, /assets, /images, /_next to avoid FPs from large static sites.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "discovery",
        "mitre": ["T1083"],
        "confidence_factors": [
            {"factor": "scanner_ua",             "weight": 1.5},
            {"factor": "known_attacker_history", "weight": 2.0},
            {"factor": "safelisted",             "weight": 0.0},
            {"factor": "internal_ip",            "weight": 0.0},
        ],
        "condition": {
            "event_type": "web_request",
            "filter": {
                "path_excludes": ["/static/", "/assets/", "/images/", "/_next/", "/favicon"],
            },
            "count_threshold": 250,
            "time_window_seconds": 60,
            "group_by": ["source_ip", "target_port"],
            "unique_field": "path",
            "cooldown_seconds": COOLDOWN_RECON,
        },
    },
    # 108 — Subdomain enumeration
    {
        "id": "sigma_recon_subdomain_enum",
        "title": "Subdomain Enumeration",
        "description": "DNS queries for many subdomains of same domain.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "discovery",
        "mitre": ["T1590.002"],
        "condition": {
            "event_type": "dns_query",
            "count_threshold": 50,
            "time_window_seconds": 120,
            "group_by": "source_ip",
            "unique_field": "query_subdomain",
        },
    },
    # 109 — Network share discovery
    {
        "id": "sigma_recon_share_discovery",
        "title": "Network Share Discovery",
        "description": "Enumeration of network shares across multiple hosts.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "discovery",
        "mitre": ["T1135"],
        "condition": {
            "event_type": "smb_access",
            "count_threshold": 10,
            "time_window_seconds": 120,
            "group_by": "source_ip",
            "unique_field": "destination_ip",
        },
    },
    # 110 — Active Directory enumeration
    {
        "id": "sigma_recon_ad_enum",
        "title": "Active Directory Enumeration",
        "description": "LDAP queries suggesting Active Directory reconnaissance.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "discovery",
        "mitre": ["T1087.002"],
        "condition": {
            "event_type": "ldap_query",
            "count_threshold": 20,
            "time_window_seconds": 120,
            "group_by": "source_ip",
        },
    },
    # 111 — SNMP community string scan
    {
        "id": "sigma_recon_snmp_scan",
        "title": "SNMP Community String Scan",
        "description": "SNMP queries with common community strings to multiple hosts.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "discovery",
        "mitre": ["T1046"],
        "condition": {
            "event_type": "connection",
            "filter": {"destination_port": 161},
            "count_threshold": 10,
            "time_window_seconds": 60,
            "group_by": "source_ip",
            "unique_field": "destination_ip",
        },
    },
    # 112 — Vulnerability scanner detection
    {
        "id": "sigma_recon_vuln_scanner",
        "title": "Vulnerability Scanner Detected",
        "description": "Traffic patterns matching known vulnerability scanners (Nessus, OpenVAS).",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "discovery",
        "mitre": ["T1595.002"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["Nessus", "OpenVAS", "Nikto", "sqlmap", "w3af"]},
            "count_threshold": 5,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },

    # -------------------------------------------------------------------
    # CATEGORY 10: CONTAINER / CLOUD (10 rules)
    # -------------------------------------------------------------------

    # 113 — Container escape attempt
    {
        "id": "sigma_cloud_container_escape",
        "title": "Container Escape Attempt",
        "description": "Process attempting to escape container sandbox.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "container_cloud",
        "mitre": ["T1611"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["nsenter", "chroot", "/proc/1/root", "/.dockerenv"]},
        },
    },
    # 114 — Privileged container launched
    {
        "id": "sigma_cloud_privileged_container",
        "title": "Privileged Container Launched",
        "description": "Docker container started with --privileged flag.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "container_cloud",
        "mitre": ["T1610"],
        "condition": {
            "event_type": "container_start",
            "filter": {"privileged": True},
        },
    },
    # 115 — Exposed Docker socket
    {
        "id": "sigma_cloud_docker_socket",
        "title": "Docker Socket Exposed",
        "description": "Docker socket mounted inside container allowing host access.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "container_cloud",
        "mitre": ["T1611"],
        "condition": {
            "event_type": "container_start",
            "filter": {"path_contains": ["/var/run/docker.sock"]},
        },
    },
    # 116 — Kubernetes API abuse
    {
        "id": "sigma_cloud_k8s_api_abuse",
        "title": "Kubernetes API Abuse",
        "description": "Suspicious Kubernetes API requests from unexpected source.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "container_cloud",
        "mitre": ["T1609"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["/api/v1/pods", "/api/v1/secrets", "/api/v1/namespaces"]},
            "count_threshold": 5,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 117 — Cloud metadata SSRF
    {
        "id": "sigma_cloud_metadata_ssrf",
        "title": "Cloud Metadata Service SSRF",
        "description": "Request to cloud instance metadata endpoint from application.",
        "severity": "critical",
        "enabled": True,
        "source": "sigma",
        "category": "container_cloud",
        "mitre": ["T1552.005"],
        "condition": {
            "event_type": "web_request",
            "filter": {"path_contains": ["169.254.169.254", "metadata.google.internal", "100.100.100.200"]},
            "count_threshold": 1,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 118 — IAM enumeration
    {
        "id": "sigma_cloud_iam_enum",
        "title": "Cloud IAM Enumeration",
        "description": "Enumeration of IAM users, roles, or policies.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "container_cloud",
        "mitre": ["T1087.004"],
        "condition": {
            "event_type": "cloud_api",
            "filter": {"path_contains": ["ListUsers", "ListRoles", "ListPolicies", "GetAccountAuthorizationDetails"]},
            "count_threshold": 5,
            "time_window_seconds": 120,
            "group_by": "source_ip",
        },
    },
    # 119 — Cryptomining in container
    {
        "id": "sigma_cloud_cryptomining",
        "title": "Cryptomining in Container",
        "description": "Cryptocurrency mining process detected inside container.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "container_cloud",
        "mitre": ["T1496"],
        "condition": {
            "event_type": "process_creation",
            "filter": {"path_contains": ["xmrig", "minerd", "cpuminer", "stratum+tcp", "cryptonight"]},
        },
    },
    # 120 — Container image from untrusted registry
    {
        "id": "sigma_cloud_untrusted_image",
        "title": "Container Image from Untrusted Registry",
        "description": "Docker image pulled from non-approved registry.",
        "severity": "medium",
        "enabled": True,
        "source": "sigma",
        "category": "container_cloud",
        "mitre": ["T1610"],
        "condition": {
            "event_type": "container_pull",
            "filter": {"untrusted_registry": True},
        },
    },
    # 121 — Kubernetes secret access
    {
        "id": "sigma_cloud_k8s_secret_access",
        "title": "Kubernetes Secret Accessed",
        "description": "Kubernetes secrets accessed from unexpected pod or user.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "container_cloud",
        "mitre": ["T1552.007"],
        "condition": {
            "event_type": "cloud_api",
            "filter": {"path_contains": ["/api/v1/secrets", "get secrets"]},
            "count_threshold": 3,
            "time_window_seconds": 60,
            "group_by": "source_ip",
        },
    },
    # 122 — Cloud storage bucket misconfiguration
    {
        "id": "sigma_cloud_bucket_misconfig",
        "title": "Cloud Storage Bucket Public Access",
        "description": "Cloud storage bucket configured with public access.",
        "severity": "high",
        "enabled": True,
        "source": "sigma",
        "category": "container_cloud",
        "mitre": ["T1530"],
        "condition": {
            "event_type": "cloud_api",
            "filter": {"path_contains": ["PutBucketAcl", "PutBucketPolicy", "public-read"]},
        },
    },
    # v1.6.3: sigma_web_jce_joomla_rce
{
    "id": "sigma_web_jce_joomla_rce",
    "title": "Joomla JCE Editor Unauthenticated RCE (CVE-2026-48907)",
    "description": "Detects JCE exploit chain: profiles.import + plugin.rpc browser upload calls within a short window.",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "web_attacks",
    "mitre": ["T1190"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains": ["option=com_jce&task=profiles.import", "option=com_jce&task=plugin.rpc"]},
        "count_threshold": 2,
        "time_window_seconds": 10,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_web_mirasvit_cachewarmer_deser
{
    "id": "sigma_web_mirasvit_cachewarmer_deser",
    "title": "Magento Mirasvit CacheWarmer PHP Deserialization (CVE-2026-45247)",
    "description": "CacheWarmer cookie carrying base64-encoded PHP serialized object (Tz=O:, Qz=C:, YT=a:).",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "web_attacks",
    "mitre": ["T1190"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains": ["CacheWarmer=Tz", "CacheWarmer=Qz", "CacheWarmer=YT"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_web_ivanti_sentry_cmdinject
{
    "id": "sigma_web_ivanti_sentry_cmdinject",
    "title": "Ivanti Sentry MICS API Unauth Command Injection (CVE-2026-10520)",
    "description": "POST to /mics/api/v2/sentry/mics-config/handleMessage containing commandexec payload.",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "web_attacks",
    "mitre": ["T1190", "T1059"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains_all": ["/mics/api/v2/sentry/mics-config/handleMessage", "commandexec"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_ai_litellm_mcp_cmdinject
{
    "id": "sigma_ai_litellm_mcp_cmdinject",
    "title": "LiteLLM MCP REST stdio Command Injection (CVE-2026-42271)",
    "description": "POST to /mcp-rest/test/connection or /mcp-rest/test/tools/list with stdio transport + command/args fields.",
    "severity": "high",
    "enabled": True,
    "source": "sigma",
    "category": "ai_infra",
    "mitre": ["T1059", "T1190"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains_all": ["/mcp-rest/test/", "stdio", "\"command\""]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_web_splunk_postgres_recovery_rce
{
    "id": "sigma_web_splunk_postgres_recovery_rce",
    "title": "Splunk Postgres Sidecar Unauth File Op RCE (CVE-2026-20253)",
    "description": "POST to /splunkd/__raw/v1/postgres/recovery/* with empty Basic Auth header.",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "web_attacks",
    "mitre": ["T1190"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains": ["/splunkd/__raw/v1/postgres/recovery/"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_ai_marimo_terminal_rce
{
    "id": "sigma_ai_marimo_terminal_rce",
    "title": "Marimo Notebook Pre-Auth Terminal RCE (CVE-2026-39987)",
    "description": "WebSocket upgrade to /terminal/ws — pre-auth RCE in Marimo notebook server.",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "ai_infra",
    "mitre": ["T1190", "T1059"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains": ["/terminal/ws", "/marimo/terminal"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_ai_sglang_rerank_ssti
{
    "id": "sigma_ai_sglang_rerank_ssti",
    "title": "SGLang /v1/rerank Jinja2 SSTI RCE (CVE-2026-5760)",
    "description": "POST /v1/rerank with Jinja2 SSTI payloads (__import__, subprocess, {{ ... }}).",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "ai_infra",
    "mitre": ["T1190", "T1059"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains_all": ["/v1/rerank", "{{"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_supply_mastra_easyday_c2
{
    "id": "sigma_supply_mastra_easyday_c2",
    "title": "Mastra easy-day-js typosquat C2 IOC (npm jun17 2026)",
    "description": "Outbound to 23.254.164.92/123 /update/* — Mastra scope takeover dropper.",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "supply_chain",
    "mitre": ["T1195.002", "T1071.001"],
    "condition": {
        "event_type": "network_connection",
        "filter": {"destination_ip": ["23.254.164.92", "23.254.164.123"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_supply_nodeipc_azure_c2
{
    "id": "sigma_supply_nodeipc_azure_c2",
    "title": "node-ipc HMAC C2 to sh.azurestaticprovider.net (jun12 2026)",
    "description": "Outbound to sh.azurestaticprovider.net / 37.16.75.69 — node-ipc supply chain C2.",
    "severity": "high",
    "enabled": True,
    "source": "sigma",
    "category": "supply_chain",
    "mitre": ["T1195.002", "T1071.001"],
    "condition": {
        "event_type": "network_connection",
        "filter": {"destination_ip": ["37.16.75.69"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_supply_shai_hulud_miasma_anthropic_spoof
{
    "id": "sigma_supply_shai_hulud_miasma_anthropic_spoof",
    "title": "Shai-Hulud Miasma Anthropic API Path Spoof (jun01 2026)",
    "description": "HTTP POST to api.anthropic.com/v1/api (lookalike of /v1/messages) — Miasma C2 indicator.",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "supply_chain",
    "mitre": ["T1071.001", "T1036"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains_all": ["api.anthropic.com", "/v1/api"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_supply_solana_fakefix_telegram
{
    "id": "sigma_supply_solana_fakefix_telegram",
    "title": "Solana FakeFix PyPI Telegram Exfil (jun11 2026)",
    "description": "HTTP POST to api.telegram.org/bot* — Solana FakeFix PyPI exfil to attacker Telegram bot.",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "supply_chain",
    "mitre": ["T1567", "T1071.001"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains_all": ["api.telegram.org", "/bot"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_network_fortibleed_ioc
{
    "id": "sigma_network_fortibleed_ioc",
    "title": "FortiBleed Credential Exposure Campaign Source IP (jun13 2026)",
    "description": "Inbound traffic from 85.11.187.8 — FortiBleed campaign IOC.",
    "severity": "high",
    "enabled": True,
    "source": "sigma",
    "category": "network",
    "mitre": ["T1190"],
    "condition": {
        "event_type": "network_connection",
        "filter": {"source_ip": ["85.11.187.8"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_ai_litellm_bearer_sqli
{
    "id": "sigma_ai_litellm_bearer_sqli",
    "title": "LiteLLM Proxy Pre-Auth SQLi via Bearer Quote (CVE-2026-42208)",
    "description": "POST /chat/completions with single-quote in Bearer token — pre-auth SQL injection.",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "ai_infra",
    "mitre": ["T1190"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains_all": ["/chat/completions", "Bearer ", "'"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_web_nextjs_ws_ssrf
{
    "id": "sigma_web_nextjs_ws_ssrf",
    "title": "Next.js WebSocket Upgrade SSRF (CVE-2026-44578)",
    "description": "GET with Upgrade: websocket header AND absolute-form URI in request line (http(s)://...).",
    "severity": "high",
    "enabled": True,
    "source": "sigma",
    "category": "web_attacks",
    "mitre": ["T1190", "T1090"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains_all": ["Upgrade: websocket", "GET http"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_web_ghost_content_api_sqli
{
    "id": "sigma_web_ghost_content_api_sqli",
    "title": "Ghost CMS Content API Blind SQLi (CVE-2026-26980)",
    "description": "/ghost/api/* with filter=slug: or order=slug: containing SQL keywords (UNION SELECT, information_schema, etc.).",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "web_attacks",
    "mitre": ["T1190"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains_all": ["/ghost/api", "slug:"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_supply_shai_hulud_hades_firedalazer
{
    "id": "sigma_supply_shai_hulud_hades_firedalazer",
    "title": "Shai-Hulud Hades 'firedalazer' GitHub C2 Marker (jun08 2026)",
    "description": "Outbound GET to github.com/search/commits with 'firedalazer' query — Hades PyPI .pth persistence C2.",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "supply_chain",
    "mitre": ["T1071.001", "T1546"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains_all": ["github.com/search/commits", "firedalazer"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_ransomware_prinz_eugen_ext
{
    "id": "sigma_ransomware_prinz_eugen_ext",
    "title": "Prinz Eugen Ransomware Extension (.prinzeugen)",
    "description": "File creation with .prinzeugen extension — Prinz Eugen ransomware encryption marker.",
    "severity": "high",
    "enabled": True,
    "source": "sigma",
    "category": "ransomware",
    "mitre": ["T1486"],
    "condition": {
        "event_type": "file_create",
        "filter": {"path_contains": [".prinzeugen"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_ransomware_shinysp1d3r_ext
{
    "id": "sigma_ransomware_shinysp1d3r_ext",
    "title": "ShinySp1d3r Ransomware Extension (.shinysp1d3r)",
    "description": "File creation with .shinysp1d3r extension — ShinySp1d3r RaaS encryption marker (often ESXi/VMDK targets).",
    "severity": "high",
    "enabled": True,
    "source": "sigma",
    "category": "ransomware",
    "mitre": ["T1486"],
    "condition": {
        "event_type": "file_create",
        "filter": {"path_contains": [".shinysp1d3r"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_web_schneider_saitel_path_traversal
{
    "id": "sigma_web_schneider_saitel_path_traversal",
    "title": "Schneider EasyLogic T150 / Saitel DP Path Traversal (CVE-2026-6865)",
    "description": "Auth path traversal sequences targeting Schneider Saitel device. Narrow to user-agent or known Schneider IPs in higher tier.",
    "severity": "high",
    "enabled": True,
    "source": "sigma",
    "category": "web_attacks",
    "mitre": ["T1190", "T1083"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains_all": ["saitel", "../"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_web_aver_ptc_cgi_rce
{
    "id": "sigma_web_aver_ptc_cgi_rce",
    "title": "AVer PTC Camera cgi-bin RCE (CVE-2026-40624)",
    "description": "POST/GET to cgi-bin or upload endpoints with bash -i / eval / system( / null byte in body.",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "web_attacks",
    "mitre": ["T1190", "T1059"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains_all": ["cgi-bin", "bash -i"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_web_panos_globalprotect_bypass
{
    "id": "sigma_web_panos_globalprotect_bypass",
    "title": "Palo Alto PAN-OS GlobalProtect Auth Bypass (CVE-2026-0257)",
    "description": "POST to GlobalProtect /ssl-vpn/hipreport.esp or /ssl-vpn/getconfig.esp — cookie-forging auth bypass.",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "web_attacks",
    "mitre": ["T1190", "T1556"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains": ["/ssl-vpn/hipreport.esp", "/ssl-vpn/getconfig.esp"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_network_checkpoint_qilin_c2
{
    "id": "sigma_network_checkpoint_qilin_c2",
    "title": "Check Point IKEv1 Bypass + Qilin Payload IPs (CVE-2026-50751)",
    "description": "Inbound traffic from Qilin payload hosts (45.77.149.152, 209.182.225.136, 38.60.157.139).",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "network",
    "mitre": ["T1190", "T1105"],
    "condition": {
        "event_type": "network_connection",
        "filter": {"source_ip": ["45.77.149.152", "209.182.225.136", "38.60.157.139"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_network_ayysshush_asus_c2
{
    "id": "sigma_network_ayysshush_asus_c2",
    "title": "AyySSHush ASUS Botnet C2 IPs and SSH Port 53282 (CVE-2023-39780)",
    "description": "Inbound from AyySSHush C2 (101.99.91.151, 101.99.94.173, 79.141.163.179, 111.90.146.237) or SSH to non-standard port 53282.",
    "severity": "high",
    "enabled": True,
    "source": "sigma",
    "category": "network",
    "mitre": ["T1190", "T1571"],
    "condition": {
        "event_type": "network_connection",
        "filter": {"source_ip": ["101.99.91.151", "101.99.94.173", "79.141.163.179", "111.90.146.237"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_supply_axios_sfrclak_c2
{
    "id": "sigma_supply_axios_sfrclak_c2",
    "title": "Axios npm Typosquat C2 sfrclak.com (mar26 2026)",
    "description": "Outbound to sfrclak.com / 142.11.206.73:8000 — axios typosquat C2 IOC.",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "supply_chain",
    "mitre": ["T1195.002", "T1071.001"],
    "condition": {
        "event_type": "network_connection",
        "filter": {"destination_ip": ["142.11.206.73"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_web_cpanel_whm_crlf
{
    "id": "sigma_web_cpanel_whm_crlf",
    "title": "cPanel/WHM whostmgrsession CRLF Injection (CVE-2026-41940)",
    "description": "POST /login with whostmgrsession cookie containing CRLF (\\r\\n) sequences.",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "web_attacks",
    "mitre": ["T1190", "T1556"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains_all": ["whostmgrsession", "\\r\\n"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},
    # v1.6.3: sigma_web_drupal_jsonapi_sqli
{
    "id": "sigma_web_drupal_jsonapi_sqli",
    "title": "Drupal PostgreSQL JSON:API SQL Injection (CVE-2026-9082)",
    "description": "Drupal /jsonapi/* with SQL keywords (UNION SELECT, information_schema, pg_*) in body or params.",
    "severity": "critical",
    "enabled": True,
    "source": "sigma",
    "category": "web_attacks",
    "mitre": ["T1190"],
    "condition": {
        "event_type": "web_request",
        "filter": {"path_contains_all": ["/jsonapi/", "UNION"]},
        "count_threshold": 1,
        "time_window_seconds": 60,
        "group_by": "source_ip",
    },
},

    # -------------------------------------------------------------------
    # CATEGORY: DoS SHIELD (L7 flood) — v1.6.4.0
    # -------------------------------------------------------------------
    # These rules consume the dos.* events published by the dos_shield
    # singleton (app.services.dos_shield). The event payload already carries
    # event_type / source_ip / subnet / per_ip_rps / subnet_rps / global_rps /
    # concurrency / reason / mode / under_attack, so each event flows through
    # evaluate() unchanged and the engine auto-subscribes to these event_types
    # via _collect_subscribed_types().
    #
    # Severity policy (honest severities):
    #   single-source flood                        -> high
    #   distributed (subnet/global) / sustained    -> critical
    #   under-attack mode entered                  -> critical
    #
    # dos_shield NEVER blocks in monitor mode (the default posture); these
    # correlation rules only open incidents / surface on the threat map. Actual
    # blocking is delegated to dos_shield.escalate() (active mode only) which
    # reuses ip_blocker_service + firewall_client — no new mechanism here.

    # DoS-1 — single-source HTTP flood
    {
        "id": "dos_http_flood",
        "title": "HTTP Flood (single source)",
        "description": "A single source IP crossed the per-IP request-rate threshold (AEGIS_DOS_PER_IP_RPS) reported by dos_shield. Correlates 3+ dos.http_flood events (each already event-cooldown deduped by dos_shield) from the same IP within 5 min into one incident. High severity — a lone flooder against AEGIS's single-worker event loop.",
        "severity": "high",
        "enabled": True,
        "source": "builtin",
        "category": "dos",
        "mitre": ["T1498.001", "T1499.002"],
        "confidence_factors": [
            {"factor": "scanner_ua",             "weight": 1.3},
            {"factor": "tor_exit",               "weight": 1.5},
            {"factor": "known_attacker_history", "weight": 2.0},
            {"factor": "burst_rate",             "weight": 1.4},
            {"factor": "safelisted",             "weight": 0.0},
            {"factor": "internal_ip",            "weight": 0.0},
        ],
        "condition": {
            "event_type": "dos.http_flood",
            "count_threshold": 3,
            "time_window_seconds": 300,
            "group_by": ["source_ip"],
            "cooldown_seconds": COOLDOWN_DOS,
        },
    },
    # DoS-2 — distributed flood (subnet / global). Grouped by `subnet`
    # (a.b.c.0/24, present on the dos_shield payload) so a botnet clustered in
    # one address block correlates even when each member IP stays under the
    # per-IP limit. dos.distributed is emitted for BOTH subnet and global
    # floods; grouping on subnet keeps global floods (subnet varies) firing
    # per-block while still catching the clustered case. Critical.
    {
        "id": "dos_distributed",
        "title": "Distributed DoS Flood (subnet/global)",
        "description": "dos_shield reported an aggregate flood: either a /24 subnet crossed AEGIS_DOS_SUBNET_RPS or the global request rate crossed AEGIS_DOS_GLOBAL_RPS. Grouped by /24 subnet so botnets clustered in one address block correlate even when every member IP stays below the per-IP threshold. Critical — distributed floods are DDoS-blind to the legacy per-IP detectors.",
        "severity": "critical",
        "enabled": True,
        "source": "builtin",
        "category": "dos",
        "mitre": ["T1498", "T1499"],
        "confidence_factors": [
            {"factor": "tor_exit",               "weight": 1.5},
            {"factor": "known_attacker_history", "weight": 2.0},
            {"factor": "burst_rate",             "weight": 1.4},
            {"factor": "safelisted",             "weight": 0.0},
        ],
        "condition": {
            "event_type": "dos.distributed",
            "count_threshold": 2,
            "time_window_seconds": 120,
            "group_by": ["subnet"],
            "cooldown_seconds": COOLDOWN_DOS_CRITICAL,
        },
    },
    # DoS-3 — expensive-endpoint hammering (/api/v1/ask, /surface/scan). These
    # spend OpenRouter tokens / spawn subprocesses, so a much lower budget trips
    # (AEGIS_DOS_EXPENSIVE_RPM). High severity — resource/quota exhaustion.
    {
        "id": "dos_expensive_abuse",
        "title": "Expensive Endpoint Abuse",
        "description": "A source IP hammered an EXPENSIVE_PATHS endpoint (AI inference / scan trigger) above the dedicated per-IP budget (AEGIS_DOS_EXPENSIVE_RPM). Correlates 2+ dos.expensive_abuse events from the same IP within 5 min. High — drives OpenRouter token spend and subprocess/DB-pool exhaustion.",
        "severity": "high",
        "enabled": True,
        "source": "builtin",
        "category": "dos",
        "mitre": ["T1499.003"],
        "confidence_factors": [
            {"factor": "scanner_ua",             "weight": 1.3},
            {"factor": "known_attacker_history", "weight": 2.0},
            {"factor": "burst_rate",             "weight": 1.4},
            {"factor": "safelisted",             "weight": 0.0},
            {"factor": "internal_ip",            "weight": 0.0},
        ],
        "condition": {
            "event_type": "dos.expensive_abuse",
            "count_threshold": 2,
            "time_window_seconds": 300,
            "group_by": ["source_ip"],
            "cooldown_seconds": COOLDOWN_DOS,
        },
    },
    # DoS-4 — slow-loris / slow-POST / slow-read heuristic (per-IP concurrency
    # or long-lived request signal from dos_shield). High severity.
    {
        "id": "dos_slowloris",
        "title": "Slow-Loris / Connection Exhaustion",
        "description": "dos_shield flagged excessive concurrent in-flight requests (AEGIS_DOS_CONCURRENCY_PER_IP) or long-lived requests (AEGIS_DOS_SLOW_REQUEST_SECONDS) from a single IP — a slow-loris / slow-POST / slow-read signature that holds connections open to exhaust the single uvicorn worker. Correlates 2+ dos.slowloris events from the same IP within 5 min. High.",
        "severity": "high",
        "enabled": True,
        "source": "builtin",
        "category": "dos",
        "mitre": ["T1499.002"],
        "confidence_factors": [
            {"factor": "known_attacker_history", "weight": 2.0},
            {"factor": "safelisted",             "weight": 0.0},
            {"factor": "internal_ip",            "weight": 0.0},
        ],
        "condition": {
            "event_type": "dos.slowloris",
            "count_threshold": 2,
            "time_window_seconds": 300,
            "group_by": ["source_ip"],
            "cooldown_seconds": COOLDOWN_DOS,
        },
    },
    # DoS-5 — global under-attack mode entered. dos_shield sets this adaptive
    # flag when the global request rate crosses AEGIS_DOS_GLOBAL_RPS. This is a
    # system-wide condition (not attributable to one IP), so it is single-shot
    # (no count_threshold) and critical. group_by is a constant so the whole
    # platform shares one cooldown window and we don't storm incidents.
    {
        "id": "dos_under_attack",
        "title": "AEGIS Under Active DoS (global)",
        "description": "dos_shield entered adaptive under-attack mode — the GLOBAL request rate crossed AEGIS_DOS_GLOBAL_RPS (~70x headroom over real API baseline). A platform-wide condition; fires once per event (dos_shield emits enter/clear transitions). Critical — the whole service is degrading, not a single offender.",
        "severity": "critical",
        "enabled": True,
        "source": "builtin",
        "category": "dos",
        "mitre": ["T1498", "T1499"],
        "condition": {
            "event_type": "dos.under_attack",
            # Only the "entered" transition (under_attack=True) opens an
            # incident; the matching "cleared" event (under_attack=False) is
            # ignored so we don't raise a critical alert when the flood subsides.
            "filter": {"under_attack": True},
            "group_by": ["detector"],
            "cooldown_seconds": COOLDOWN_DOS,
        },
    },
    # DoS-6 — Sustained DoS Campaign. Escalates a *persistent* single-source
    # flooder to CRITICAL: 6+ dos.http_flood events (dos_shield emits at most
    # one per AEGIS_DOS_EVENT_COOLDOWN=30s per ip, so 6 ≈ 3+ minutes of
    # unrelenting flooding) from the same IP within 10 min. This is the
    # long-horizon companion to dos_http_flood — a brief burst stays high, but
    # sustained hammering becomes a critical campaign incident.
    {
        "id": "dos_sustained_campaign",
        "title": "Sustained DoS Campaign",
        "description": "A single source produced 6+ dos.http_flood events over 10 min (dos_shield event-cooldown = 30s, so this represents several minutes of unrelenting flooding). Promotes a persistent flooder from a high single-source alert to a CRITICAL sustained-campaign incident. Never silenced (cooldown 0) so ongoing campaigns keep surfacing on the threat map.",
        "severity": "critical",
        "enabled": True,
        "source": "builtin",
        "category": "dos",
        "mitre": ["T1498", "T1499.002"],
        "confidence_factors": [
            {"factor": "tor_exit",               "weight": 1.5},
            {"factor": "known_attacker_history", "weight": 2.0},
            {"factor": "burst_rate",             "weight": 1.4},
            {"factor": "safelisted",             "weight": 0.0},
            {"factor": "internal_ip",            "weight": 0.0},
        ],
        "condition": {
            "event_type": "dos.http_flood",
            "count_threshold": 6,
            "time_window_seconds": 600,
            "group_by": ["source_ip"],
            "cooldown_seconds": COOLDOWN_DOS_CRITICAL,
        },
    },
]


# ---------------------------------------------------------------------------
# Multi-event temporal chain rules
# ---------------------------------------------------------------------------

# v1.7.0 — the five chains that used to live here (advanced_intrusion_chain,
# credential_theft_chain, web_attack_escalation, c2_establishment_chain,
# priv_esc_exfil_chain) were deleted, not moved. Every one of them named at
# least one leg whose event_type no producer in this codebase emits:
#
#   port_scan, c2_beacon, lateral_movement -> "connection"    (0 producers)
#   data_exfiltration                      -> "network"       (0 producers)
#   ransomware_extension_mass_change       -> "file_extension_change" (0 producers)
#
# Verified by driving the real engine through the complete attack story using
# only event types the real producers emit (152 events, 14 sigma rules fired,
# zero chains). `connection`/`network` appear in this file only as rule
# conditions; the sole mapping that could produce `connection` is
# _EDR_EVENT_MAP["network_anomaly"], and host_monitor publishes that kind on
# `edr.suspicious_process`, a topic start() does not subscribe to. Keeping the
# chains as in-code fallbacks would have resurrected them the moment the YAML
# files were removed, since __init__ merges CHAIN_RULES on id miss.
#
# The replacements live in app/rules/chains/*.yaml, where an operator can read
# and edit them. Each leg there was confirmed reachable from a real producer
# before the chain was written.
CHAIN_RULES: list[dict] = []


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _now_ts() -> float:
    return datetime.utcnow().timestamp()


# Event-type spellings that mean the same thing to a rule author. The log
# normalizer emits "http_request" for generic web traffic and "web_request"
# only from a couple of attack-specific patterns, so a rule filed under either
# must see both. Keep this bidirectional: rules exist under both names.
_EVENT_TYPE_ALIASES: dict[str, tuple[str, ...]] = {
    "http_request": ("web_request",),
    "web_request": ("http_request",),
    # The normalizer promotes a request to a MORE SPECIFIC type when a pattern
    # recognises the payload: an XSS probe arrives as "xss", not "http_request".
    # A rule filed under the generic name must still see it — otherwise
    # sigma_web_xss_stored, written precisely for that traffic, never fires
    # because the traffic was classified too well.
    "xss": ("web_request", "http_request"),
    "sql_injection": ("web_request", "http_request"),
    "supply_chain": ("web_request", "http_request"),
    "path_traversal": ("web_request", "http_request"),
    # Creating /etc/cron.d/x or ~/.ssh/authorized_keys is the canonical way to
    # install what sigma_persist_cron / _ssh_keys / _systemd / _init_script are
    # filed under (file_modification). Endpoint agents report the two as distinct
    # events, so without this the very act those rules describe was invisible and
    # only a later edit of an existing file could fire them.
    "file_creation": ("file_modification",),
}


def _event_type_satisfies(event_type: str, rule_event_type: str) -> bool:
    """True when an event of `event_type` should be evaluated against a rule
    filed under `rule_event_type`.

    This is the other half of the aliasing added in 3bfb64a, and without it that
    commit was dead code for its entire life. `evaluate()` widens the candidate
    list via _EVENT_TYPE_ALIASES, but `_check_rule` then re-read the rule's own
    declared type and compared it for strict equality against the incoming
    event. A candidate present ONLY because of widening has, by definition, a
    different literal type -- so every alias-reached rule was rejected on the
    very next line. The widening ran, allocated, and changed nothing.

    The measurable consequence: production emits `http_request`, 48 rules are
    filed under `web_request`, and none of them could fire. Verified by feeding
    sigma_ai_marimo_terminal_rce a matching `http_request` event (no fire) and
    the same event typed `web_request` (fires).

    Both comparison sites in _check_rule -- the immediate-fire branch and the
    sliding-window count filter -- now route through here, so they cannot drift
    apart again.
    """
    if event_type == rule_event_type:
        return True
    return rule_event_type in _EVENT_TYPE_ALIASES.get(event_type, ())


# Field spellings a rule may use vs what the normalized event actually carries.
# The normalizer produces request_method / request_path / response_status /
# user_agent, but rules (and the unit tests) were written against the shorter
# names. path_contains already coped because it explicitly tries three
# spellings; a plain `method: POST` did not — it compared None to "POST", so
# the rule never matched. Four rules were dead for exactly this reason,
# web_shell_activity and file-upload detection among them.
_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "method": ("request_method",),
    "request_method": ("method",),
    "path": ("request_path", "url"),
    "request_path": ("path", "url"),
    "status": ("response_status",),
    "response_status": ("status",),
    "ua": ("user_agent",),
    "user_agent": ("ua",),
    # The EDR pipeline publishes the process command line as `cmdline`
    # (see _on_edr_event), but six ransomware rules filter on
    # `command_line_regex`. Without this pair _event_get returned None and the
    # regex never ran, so every LOLBin detection built on it -- certutil,
    # rundll32, vssadmin, wbadmin, bcdedit, shadow-copy deletion -- was inert
    # on a reachable event type. The rules were correct; the field name was not.
    "command_line": ("cmdline",),
    "cmdline": ("command_line",),
    # The FIM half of host_monitor publishes only `path`; no producer emits a
    # separate basename. sigma_ransomware_note_dropped filters on
    # `file_name_regex`, so it read None and never fired -- ransom-note
    # detection, one of the few ransomware signals this estate can actually
    # observe, was inert. Matching the regex against the full path is correct
    # here because these patterns are `re.search`, not anchored.
    "file_name": ("path", "file_path"),
}


def _resolve_chain_group(event: dict, field: str):
    """Value of a chain's `group_by` field on `event`, or "__all__".

    `dict.get(field, default)` was not enough: a producer that emits the key
    with an explicit ``None`` (log lines with no extractable IP, EDR events with
    no hostname) returned None rather than the default, so every such event
    shared one group and polluted each other's chain state.
    """
    value = event.get(field)
    if value is None or value == "":
        return "__all__"
    return value


def _event_get(event: dict, key: str):
    """Read `key` from the event, falling back to known alternate spellings."""
    if key in event:
        return event[key]
    for _alt in _FIELD_ALIASES.get(key, ()):
        if _alt in event:
            return event[_alt]
    return None


# ---------------------------------------------------------------------------
# Filter vocabulary
#
# A rule's `condition.filter` is a mapping of `<field><operator>: value`. The
# operator is a key suffix; a key with no recognised suffix is a plain equality
# (or list-membership) test on that field. One table drives BOTH the per-event
# interpreter (_matches_filter) and the load-time validator (validate_filter),
# so the two cannot drift: anything the interpreter understands, the validator
# accepts, and vice versa.
#
# Until v1.6.4.x the substring operators existed for `path` only, and a key the
# interpreter did not recognise — `ua_contains`, `domain_age_days_lt` — fell
# through to the equality branch, compared the value against a field literally
# named `ua_contains`, and never matched. The rule loaded, validated, counted
# toward the rule total and was dead. Rules shipped with that bug. The suffix
# family below is now generic (any field, alias-aware) and validate_filter
# reports what it cannot honour at load, so a dead clause is loud, not silent.
# ---------------------------------------------------------------------------

_OP_EQ = "eq"
_OP_GT = "gt"
_OP_REGEX = "regex"
_OP_CONTAINS = "contains"
_OP_CONTAINS_ALL = "contains_all"
_OP_EXCLUDES = "excludes"

# Longest suffix first, so `path_contains_all` is never read as
# `<path_contains>_all`.
_FILTER_OPERATORS: tuple[tuple[str, str], ...] = (
    ("_contains_all", _OP_CONTAINS_ALL),
    ("_contains", _OP_CONTAINS),
    ("_excludes", _OP_EXCLUDES),
    ("_regex", _OP_REGEX),
    ("_gt", _OP_GT),
)

# Operator-looking suffixes rule authors reach for that the interpreter does
# NOT implement. A key ending in one of these is evaluated as a plain equality
# on a field literally named e.g. `domain_age_days_lt`, which no producer
# emits — the clause can never match. validate_filter reports them.
_UNSUPPORTED_FILTER_SUFFIXES: tuple[str, ...] = (
    "_lt", "_lte", "_le", "_gte", "_ge", "_ne", "_neq", "_eq", "_not",
    "_in", "_not_in", "_nin", "_startswith", "_starts_with", "_endswith",
    "_ends_with", "_matches", "_match", "_like", "_between", "_contains_any",
    "_contains_none", "_not_contains", "_icontains", "_iregex", "_not_regex",
    "_exists", "_is_null", "_isnull", "_contain", "_include", "_includes",
    "_exclude", "_excludes_all",
)
_OPERATOR_WORDS: tuple[str, ...] = ("contains", "excludes", "regex")

# key -> (operator, field), filled on first sight. Filter keys come from rule
# authors, not from events, so the vocabulary is small (~40 distinct keys in the
# shipped corpus); the cap only guards against a runaway custom-rule API.
_PARSED_FILTER_KEYS: dict[str, tuple[str, str]] = {}
_PARSED_FILTER_KEYS_MAX = 4096


def _parse_filter_key(key: str) -> tuple[str, str]:
    """Split a filter key into (operator, field); cached per distinct key."""
    parsed = _PARSED_FILTER_KEYS.get(key)
    if parsed is None:
        parsed = (_OP_EQ, key)
        for suffix, op in _FILTER_OPERATORS:
            if key.endswith(suffix):
                parsed = (op, key[: -len(suffix)])
                break
        if len(_PARSED_FILTER_KEYS) < _PARSED_FILTER_KEYS_MAX:
            _PARSED_FILTER_KEYS[key] = parsed
    return parsed


@lru_cache(maxsize=512)
def _compile_filter_regex(pattern: str) -> "re.Pattern[str]":
    """Compile once per distinct pattern; the hot path is then a dict hit."""
    return re.compile(pattern)


def _filter_haystack(event: dict, field: str):
    """Resolve the text a `<field>_contains/_contains_all/_excludes` clause
    searches. Returns a lower-cased str, a tuple of lower-cased strs for a
    list-valued field (`tags`), or None when the field is absent or not text.

    `path` keeps its historical resolution verbatim: an empty/None `path`
    falls through to `request_path`, then `url`, then "" — the alias table in
    _event_get would stop at the first key PRESENT, even if it holds None, so
    it is deliberately not used here. Every other field is alias-aware via
    _event_get, which is what lets `ua_contains` read `user_agent`.
    """
    if field == "path":
        value = event.get("path", "") or event.get("request_path", "") or event.get("url", "") or ""
    else:
        value = _event_get(event, field)
    if isinstance(value, str):
        return value.lower()
    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(v.lower() for v in value if isinstance(v, str))
    return None


def _any_fragment_in(hay, fragments) -> bool:
    if isinstance(hay, str):
        for fragment in fragments:
            if str(fragment).lower() in hay:
                return True
        return False
    for fragment in fragments:
        needle = str(fragment).lower()
        for part in hay:
            if needle in part:
                return True
    return False


def _all_fragments_in(hay, fragments) -> bool:
    if isinstance(hay, str):
        for fragment in fragments:
            if str(fragment).lower() not in hay:
                return False
        return True
    for fragment in fragments:
        needle = str(fragment).lower()
        for part in hay:
            if needle in part:
                break
        else:
            return False
    return True


def _matches_filter(event: dict, filt: dict) -> bool:
    """Return True when every clause of `filt` holds for `event`.

    Clause vocabulary (operator = key suffix; `<f>` is any event field, read
    through _event_get so alias spellings work — `ua` reads `user_agent`,
    `method` reads `request_method`):

      <f>: value            equality; a list value means membership
      <f>_gt: number        numeric greater-than
      <f>_regex: pattern    re.search over str(field)
      <f>_contains: [..]    case-insensitive substring, ANY fragment (a bare
                            string is a single fragment)
      <f>_contains_all: [..] every fragment
      <f>_excludes: [..]    fails when ANY fragment is present

    Substring clauses never raise: an absent or non-text field fails a
    `_contains`/`_contains_all` and passes an `_excludes`; a list-valued field
    (`tags`) matches when any element contains the fragment. `path_*` keeps its
    exact legacy resolution (path → request_path → url → ""), see
    _filter_haystack. A `_gt` against a non-comparable value and a `_regex`
    with an invalid pattern also fail closed instead of aborting evaluation of
    every remaining candidate rule for the event.

    Runs on every event against every candidate rule: key parsing is cached
    per distinct key, regexes are compiled once, and nothing is allocated on
    the common path beyond the lowered haystack.
    """
    for key, expected in filt.items():
        op, field = _parse_filter_key(key)

        if op == _OP_EQ:
            actual = _event_get(event, key)
            if isinstance(expected, list):
                if actual not in expected:
                    return False
            elif actual != expected:
                return False
            continue

        if op == _OP_GT:
            actual = _event_get(event, field)
            try:
                if actual is None or actual <= expected:
                    return False
            except TypeError:
                return False
            continue

        if op == _OP_REGEX:
            actual = _event_get(event, field)
            if actual is None:
                return False
            try:
                pattern = _compile_filter_regex(str(expected))
            except re.error:
                return False
            if not pattern.search(str(actual)):
                return False
            continue

        # Substring family.
        if isinstance(expected, (list, tuple)):
            fragments = expected
        elif isinstance(expected, str):
            fragments = (expected,)
        else:
            return False  # malformed clause — reported by validate_filter
        hay = _filter_haystack(event, field)
        if op == _OP_EXCLUDES:
            if hay is not None and _any_fragment_in(hay, fragments):
                return False
        elif hay is None:
            return False
        elif op == _OP_CONTAINS:
            if not _any_fragment_in(hay, fragments):
                return False
        elif not _all_fragments_in(hay, fragments):
            return False
    return True


def validate_filter(filt: Any) -> list[tuple[str, str]]:
    """Report the clauses of a rule filter that _matches_filter cannot honour.

    Returns a list of (key, reason) pairs — empty when every clause is one the
    interpreter implements with a value of the right shape. Meant to run once
    per rule at load time (rules_loader, BUILT_IN_RULES merge, add_rule), never
    per event. It only judges syntax and value shape; it cannot know which
    fields a given event producer populates.
    """
    problems: list[tuple[str, str]] = []
    if not isinstance(filt, dict):
        return [("<filter>", f"filter must be a mapping, got {type(filt).__name__}")]
    for key, expected in filt.items():
        if not isinstance(key, str):
            problems.append((str(key), "filter keys must be strings"))
            continue
        op, field = _parse_filter_key(key)
        if op != _OP_EQ and not field:
            problems.append((key, "operator has no field name in front of it"))
            continue
        if op == _OP_EQ:
            for suffix in _UNSUPPORTED_FILTER_SUFFIXES:
                if key.endswith(suffix):
                    problems.append((
                        key,
                        f"operator '{suffix}' is not implemented (supported: "
                        + ", ".join(s for s, _ in _FILTER_OPERATORS)
                        + "); it is being evaluated as an equality on a field "
                        f"literally named '{key}'",
                    ))
                    break
            else:
                # Catch misspelled operators (`ua_contins`) that would
                # otherwise degrade into an equality on a nonsense field.
                tail = key.rpartition("_")[2] if "_" in key else ""
                close = get_close_matches(tail, _OPERATOR_WORDS, n=1, cutoff=0.8) if tail else []
                if close and tail not in _OPERATOR_WORDS:
                    problems.append((key, f"unknown operator '_{tail}' — did you mean '_{close[0]}'?"))
                elif isinstance(expected, dict):
                    problems.append((key, "mapping values are not comparable to event fields"))
            continue
        if op == _OP_GT:
            if isinstance(expected, bool) or not isinstance(expected, (int, float)):
                problems.append((key, f"_gt needs a numeric threshold, got {type(expected).__name__}"))
            continue
        if op == _OP_REGEX:
            if not isinstance(expected, str):
                problems.append((key, f"_regex needs a pattern string, got {type(expected).__name__}"))
                continue
            try:
                _compile_filter_regex(expected)
            except re.error as exc:
                problems.append((key, f"invalid regex: {exc}"))
            continue
        # Substring family.
        if isinstance(expected, str):
            continue
        if not isinstance(expected, (list, tuple)):
            problems.append((key, f"substring operators need a list of fragments (or one string), got {type(expected).__name__}"))
            continue
        if op == _OP_CONTAINS and not expected:
            problems.append((key, "empty fragment list can never match"))
            continue
        for fragment in expected:
            if isinstance(fragment, (dict, list, tuple, set)) or fragment is None:
                problems.append((key, f"fragment {fragment!r} is not text"))
                break
    return problems


def _log_filter_problems(rule: Any, origin: str) -> int:
    """Warn once per unsupported clause of an in-process rule; return count."""
    cond = rule.get("condition") if hasattr(rule, "get") else None
    filt = cond.get("filter") if cond is not None and hasattr(cond, "get") else None
    if not filt:
        return 0
    problems = validate_filter(filt)
    for key, reason in problems:
        logger.warning(
            f"Rule '{rule.get('id')}' ({origin}): filter key '{key}' cannot be "
            f"honoured — {reason}. The rule is loaded but this clause will not "
            f"match as intended."
        )
    return len(problems)


async def _escalate_incident(db: Any, incident: Any, rule: dict, alert_data: dict) -> None:
    """Fold a duplicate correlation trigger into an existing incident instead
    of creating a new row (v1.6.4.x, Fix 5 — see find_mergeable_incident() in
    firewall_sync.py, which locates `incident`).

    Since v1.7.29 `incident` may belong to a DIFFERENT rule of the same
    attacker's burst, not only a repeat of this one. The merge itself lives in
    incident_quality.merge_into_incident: it accumulates the matched rule
    ids/titles, bumps the occurrence counter and only ever raises severity.
    """
    from app.services.incident_quality import apply_probe_evidence, merge_into_incident

    new_severity = alert_data.get("severity") or rule.get("severity")
    # A 404 on this match lowers what it contributes; it can still not lower
    # what the incident already is (merge_into_incident only raises).
    new_severity, _ = apply_probe_evidence(alert_data, new_severity or "", "")
    before = incident.severity
    merge_into_incident(
        incident,
        rule_id=rule.get("id"),
        rule_title=rule.get("title"),
        severity=new_severity or None,
        alert=alert_data,
        authored=rule.get("severity"),
    )
    if incident.severity != before:
        logger.info(
            f"correlation_engine dedup: escalating incident {incident.id} "
            f"severity {before} -> {incident.severity} "
            f"(rule={rule.get('id')}, source_ip={incident.source_ip})"
        )

    await db.commit()
    count = ((incident.ai_analysis or {}).get("dedup") or {}).get("count")
    logger.info(
        f"correlation_engine dedup: folded trigger into incident "
        f"{incident.id} (rule={rule.get('id')}, source_ip={incident.source_ip}, "
        f"occurrences={count})"
    )


# ---------------------------------------------------------------------------
# Sliding-window count index
# ---------------------------------------------------------------------------
#
# A `count_threshold` rule asks "how many events in the window, of my type,
# passing my filter, in the triggering event's group, are newer than
# now - time_window_seconds?". Answering that by walking the whole 10k-event
# window cost ~7 ms per walk and ran once per count rule whose filter the
# current event passed; it was ~85% of the engine's CPU under ordinary traffic
# (measured with scripts/bench_correlation.py).
#
# The index below keeps, per count rule and group key, the timestamps of the
# window events that rule would have matched, in arrival order. It is a pure
# function of (window contents, rule): events enter when they enter the window
# and leave exactly when the window's maxlen drops them, so a bisect over the
# timestamps gives the same count the scan did, in O(log n). Nothing is pruned
# by time — only by window eviction — so a check made with an older `now`
# (interleaved evaluate() calls across an await) sees what the scan saw.

# Bucket key for rules with no group_by: the scan counted every event for
# those, whatever the triggering event's own group key (host_only events).
_ALL_GROUPS = object()


class _CountBucket:
    """Timestamps (+ optional unique_field values) of one (rule, group) in
    window order. `head` skips entries already evicted from the window."""

    __slots__ = ("tss", "uvals", "head", "ordered", "owner", "key")

    def __init__(self, owner: dict, key: Any, track_unique: bool):
        self.tss: list[float] = []
        self.uvals: Optional[list] = [] if track_unique else None
        self.head = 0
        # False once a timestamp arrived out of order (wall clock stepped
        # back): bisect is then invalid and counting falls back to a scan of
        # this bucket only.
        self.ordered = True
        self.owner = owner
        self.key = key

    def add(self, ts: float, uval: Any) -> None:
        tss = self.tss
        if self.ordered and len(tss) > self.head and ts < tss[-1]:
            self.ordered = False
        tss.append(ts)
        if self.uvals is not None:
            self.uvals.append(uval)

    def evict_oldest(self) -> None:
        self.head += 1
        n = len(self.tss)
        if self.head >= n:
            if self.owner.get(self.key) is self:
                del self.owner[self.key]
            return
        if self.head >= 256 and self.head * 2 >= n:
            del self.tss[:self.head]
            if self.uvals is not None:
                del self.uvals[:self.head]
            self.head = 0
            if not self.ordered:
                tss = self.tss
                self.ordered = all(tss[i] <= tss[i + 1] for i in range(len(tss) - 1))

    def _start(self, cutoff: float) -> int:
        return bisect_left(self.tss, cutoff, self.head)

    def count(self, cutoff: float) -> int:
        tss = self.tss
        if self.ordered:
            return len(tss) - self._start(cutoff)
        return sum(1 for i in range(self.head, len(tss)) if tss[i] >= cutoff)

    def distinct(self, cutoff: float) -> int:
        tss, uvals = self.tss, self.uvals
        start = self._start(cutoff) if self.ordered else self.head
        values = set()
        for i in range(start, len(tss)):
            if tss[i] >= cutoff:
                v = uvals[i]
                if v is not None:
                    values.add(v)
        return len(values)


class _RuleCountIndex:
    """Per count-rule state: group key -> _CountBucket."""

    __slots__ = (
        "rule", "cond", "event_type", "filter", "group_by", "unique_field",
        "buckets", "last_tick", "last_event", "last_key",
    )

    def __init__(self, rule: Any, cond: Any):
        self.rule = rule  # strong ref: keeps id(rule) from being reused
        self.cond = cond
        self.event_type = cond.get("event_type")
        self.filter = cond.get("filter", {})
        self.group_by = cond.get("group_by")
        self.unique_field = cond.get("unique_field")
        self.buckets: dict = {}
        # Cache of the most recent ingest, so _check_rule does not evaluate
        # the same filter on the same event a second time.
        self.last_tick = -1
        self.last_event: Any = None
        self.last_key: Any = None

    def key_for(self, event: dict) -> Any:
        """Bucket key for `event`, or None when the rule's filter rejects it."""
        if self.filter and not _matches_filter(event, self.filter):
            return None
        if self.group_by is None:
            return _ALL_GROUPS
        return CorrelationEngine._resolve_group_key(event, self.group_by)

    def add(self, key: Any, ts: float, event: dict, members: list) -> None:
        bucket = self.buckets.get(key)
        if bucket is None:
            bucket = _CountBucket(self.buckets, key, self.unique_field is not None)
            self.buckets[key] = bucket
        bucket.add(ts, event.get(self.unique_field) if self.unique_field is not None else None)
        members.append(bucket)


# ---------------------------------------------------------------------------
# CorrelationEngine
# ---------------------------------------------------------------------------

class CorrelationEngine:
    """
    Sliding-window, in-memory Sigma-like rule evaluator.

    Architecture
    ~~~~~~~~~~~~
    - _window  : deque of (timestamp, event_dict) capped at MAX_EVENTS
    - _rules   : list of rule dicts (built-in + custom)
    - evaluate : called per-event; returns list of triggered rule dicts
    - _fired   : set of (rule_id, group_key) tuples that recently fired,
                 used for basic suppression (cooldown per group/rule).
    """

    MAX_EVENTS = 10_000
    # Minimum seconds between re-firing the same rule for the same group key.
    COOLDOWN_SECONDS = 60
    _FIRED_PRUNE_MIN = 2048
    _fired_prune_at = _FIRED_PRUNE_MIN  # instance value set in __init__

    def __init__(self):
        self._window: deque[tuple[float, dict]] = deque(maxlen=self.MAX_EVENTS)

        # Hybrid rule-pack loading (v1.6.4+):
        # 1. Load YAML pack from app/rules/ — operator-curated Sigma + chain rules.
        # 2. MERGE BUILT_IN_RULES / CHAIN_RULES in-code definitions on top, with
        #    YAML rules winning on `id` collision (operator override).
        # 3. If YAML loading fails entirely, fall back to deepcopy(BUILT_IN_RULES)
        #    and deepcopy(CHAIN_RULES) so the engine still has a working baseline.
        # The merge guarantees that in-code rules like http_auth_brute_force,
        # ssh_honeypot_attempt, and generic_credential_attack are always present
        # (CHAIN_RULES reference generic_credential_attack), even when a YAML pack
        # is installed but partial.
        try:
            from app.services.rules_loader import load_rules, start_watcher
            from pathlib import Path
            _rules_path = Path(__file__).parent.parent / "rules"
            self._rule_pack = load_rules(_rules_path)
            # Flatten YAML rules across event types into a single list for
            # CRUD / stats / list_rules compatibility.
            self._rules: list = [r for rules in self._rule_pack.rules.values() for r in rules]
            self._chain_rules: list = list(self._rule_pack.chains)

            yaml_sigma_count = len(self._rules)
            yaml_chain_count = len(self._chain_rules)

            # ---- MERGE in-code BUILT_IN_RULES (YAML wins on id collision) ----
            yaml_rule_ids = {r["id"] for r in self._rules}
            yaml_chain_ids = {c["id"] for c in self._chain_rules}

            builtin_added_ids: list[str] = []
            builtin_dedup = 0
            for builtin in BUILT_IN_RULES:
                rid = builtin.get("id")
                if not rid:
                    continue
                if rid in yaml_rule_ids:
                    builtin_dedup += 1
                    continue
                self._rules.append(deepcopy(builtin))
                yaml_rule_ids.add(rid)
                builtin_added_ids.append(rid)
                # YAML rules were checked by rules_loader; an in-code rule
                # that reaches the engine gets the same load-time check.
                _log_filter_problems(builtin, "BUILT_IN_RULES")
            builtin_added = len(builtin_added_ids)

            chain_added_ids: list[str] = []
            chain_dedup = 0
            for builtin_chain in CHAIN_RULES:
                cid = builtin_chain.get("id")
                if not cid:
                    continue
                if cid in yaml_chain_ids:
                    chain_dedup += 1
                    continue
                self._chain_rules.append(deepcopy(builtin_chain))
                yaml_chain_ids.add(cid)
                chain_added_ids.append(cid)
            chain_added = len(chain_added_ids)

            # Start hot-reload watcher (no-op if watchdog not installed)
            self._watcher = start_watcher(self._rule_pack, _rules_path)

            logger.info(
                f"rules loaded: {len(self._rules)} sigma + {len(self._chain_rules)} chain "
                f"(yaml={yaml_sigma_count}, builtin={builtin_added}, dedup={builtin_dedup}) "
                f"| chains (yaml={yaml_chain_count}, builtin={chain_added}, dedup={chain_dedup})"
            )
            if builtin_added_ids:
                logger.info(
                    f"In-code rules merged into YAML pack: {builtin_added_ids}"
                )
            if chain_added_ids:
                logger.info(
                    f"In-code chain rules merged into YAML pack: {chain_added_ids}"
                )
        except Exception as _load_err:
            logger.warning(
                f"YAML rule load failed ({_load_err}); "
                f"falling back to in-code BUILT_IN_RULES only"
            )
            self._rules = deepcopy(BUILT_IN_RULES)
            self._chain_rules = deepcopy(CHAIN_RULES)
            self._rule_pack = None
            self._watcher = None
            for builtin in self._rules:
                _log_filter_problems(builtin, "BUILT_IN_RULES")
            logger.info(
                f"rules loaded: {len(self._rules)} sigma + {len(self._chain_rules)} chain "
                f"(yaml=0, builtin={len(self._rules)}, dedup=0) [fallback path]"
            )

        # O(1) event-type dispatch index — rebuilt AFTER the YAML+builtin merge
        # so newly-merged in-code rules (http_auth_brute_force, ssh_honeypot_attempt,
        # generic_credential_attack) are routable from the first event onward.
        self._rules_by_type: dict[str, list] = self._build_type_index(self._rules)

        # A chain leg naming a rule id that does not exist can never be
        # satisfied, and the chain containing it is dead with no trace. That is
        # how all six chains shipped before v1.7.0 came to be unfireable, so
        # the condition is now reported at load rather than discovered by audit.
        self._report_unknown_chain_legs()

        self._fired: dict[tuple[str, str], float] = {}  # (rule_id, group_key) → last_fired_ts
        # Size at which _check_rule next rebuilds _fired. It used to be a fixed
        # 2048, so once more than 2048 entries survived a rebuild (a storm of
        # distinct attacker IPs) EVERY count-rule check rebuilt the whole dict.
        # After each rebuild the mark moves to twice what survived: amortised
        # O(1) per check instead of O(len(_fired)).
        self._fired_prune_at = self._FIRED_PRUNE_MIN
        # Sliding-window count index (see _RuleCountIndex). Built lazily.
        self._ci_reset()
        self._chain_fired: dict[tuple[str, str], float] = {}  # chain cooldowns
        # Track sigma rule firings per group key for chain evaluation.
        # key: (rule_id, group_key) -> deque of timestamps when rule fired.
        # Bounded deque (maxlen) caps per-key growth; a periodic sweep
        # (_prune_state) evicts whole keys once they go stale so the dict can't
        # grow one entry per unique (rule, attacker_IP) pair forever (rank-1 leak).
        self._sigma_fire_log: dict[tuple[str, str], deque] = defaultdict(
            partial(deque, maxlen=_SIGMA_FIRE_MAXLEN)
        )
        # Evidence trail for the most recent fire of each (chain_id, group) —
        # the ordered stage timestamps _evaluate_chains matched. Read once by
        # _on_chain_triggered and bounded by the same sweep as _chain_fired
        # (one entry per _chain_fired entry, never more).
        self._chain_evidence: dict[tuple[str, str], dict] = {}
        # Group fields any chain rule keys on (`source_ip` plus e.g. `hostname`).
        # evaluate() records each sigma firing under every one of these that the
        # event carries, so a chain grouped by hostname can find a leg whose own
        # `group_by` is source_ip. Previously the fire-log was keyed ONLY by
        # source_ip, which made every chain grouped by anything else structurally
        # unfireable — ransomware_chain declared `group_by: source_ip` while its
        # legs grouped by hostname, and nothing ever lined up.
        self._chain_group_fields: tuple[str, ...] = self._collect_chain_group_fields()
        # Strong refs to in-flight EDR batch drains (see _on_edr_batch).
        self._edr_batch_tasks: set = set()
        self._trust = TrustResolver()
        # Background memory-bounding sweep task (started in start()).
        self._prune_task: Optional["asyncio.Task"] = None
        self._stats = {
            "events_processed": 0,
            "rules_triggered": 0,
            "chains_triggered": 0,
            "custom_rules": 0,
            "started_at": datetime.utcnow().isoformat(),
            # Liveness: when the engine last saw an event / last fired a rule.
            "last_event_at": None,
            "last_rule_fired_at": None,
        }
        # Lazily imported to avoid circular dependency at module load time
        self._event_bus = None

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def register_event_bus(self, bus: Any) -> None:
        self._event_bus = bus

    def _report_unknown_chain_legs(self) -> list[tuple[str, str]]:
        """Warn about chain legs that can never be satisfied.

        Returns the (chain_id, rule_id) pairs found, so a test can assert the
        shipped pack has none. A leg naming a rule that is not loaded, or one
        that is loaded but DISABLED, does not degrade a chain — it kills it,
        because evaluate() skips a disabled rule before _check_rule, so that leg
        never reaches the fire-log and its stage never becomes satisfiable.
        """
        enabled_by_id = {r["id"]: r.get("enabled", True) for r in self._rules}
        missing: list[tuple[str, str]] = []
        disabled: list[tuple[str, str]] = []
        for chain in self._chain_rules:
            for step in chain.get("chain", []):
                ids = step.get("rule_ids")
                if not ids:
                    ids = [step["sigma_rule"]] if step.get("sigma_rule") else list(step.get("any_of") or ())
                for rid in ids:
                    if not rid:
                        continue
                    if rid not in enabled_by_id:
                        missing.append((chain["id"], rid))
                    elif not enabled_by_id[rid]:
                        disabled.append((chain["id"], rid))
        for chain_id, rid in missing:
            logger.warning(
                f"Chain '{chain_id}' references sigma rule '{rid}', which is not "
                f"loaded — that stage can never be satisfied and the chain is dead."
            )
        for chain_id, rid in disabled:
            logger.warning(
                f"Chain '{chain_id}' references sigma rule '{rid}', which is loaded "
                f"but DISABLED — evaluate() skips it, so that stage can never be "
                f"satisfied. Enable the rule or drop the leg."
            )
        missing.extend(disabled)
        return missing

    def _collect_chain_group_fields(self) -> tuple[str, ...]:
        """Distinct `group_by` fields across all chain rules (source_ip first)."""
        fields = {"source_ip"}
        for chain in getattr(self, "_chain_rules", ()):  # pragma: no branch
            gb = chain.get("group_by", "source_ip")
            if isinstance(gb, str) and gb:
                fields.add(gb)
        return ("source_ip",) + tuple(sorted(fields - {"source_ip"}))

    async def start(self) -> None:
        """Subscribe to all relevant event types on the event bus."""
        if self._event_bus is None:
            logger.warning("No event bus registered; correlation subscriptions skipped")
            return

        event_types = self._collect_subscribed_types()
        for et in event_types:
            # v1.6.4.0: dos.* topics are routed through the safelist-gated
            # _on_dos_event handler below (mirrors _on_normalized_event), NOT
            # the generic _on_event — otherwise a safelisted crawler/Tailscale
            # peer that somehow reached dos_shield would open a DoS incident.
            # They are still collected here from the DoS rule conditions so we
            # know which dos.* topics to bind, but we skip the generic bind to
            # avoid double-processing the same event.
            if et in _DOS_EVENT_TYPES:
                continue
            self._event_bus.subscribe(et, self._on_event)

        # v1.6.4.0: bind every dos.* topic dos_shield can publish (including
        # dos.ip_blocked, which has no matching correlation rule but is part of
        # the shared contract) to the gated DoS handler. Subscribing all six
        # keeps the DoS event surface flowing into the incident/threat-map
        # pipeline without a parallel path.
        for et in _DOS_EVENT_TYPES:
            self._event_bus.subscribe(et, self._on_dos_event)

        # v1.6.3.8: ONLY subscribe to the typed `log_event` channel emitted by
        # log_watcher AFTER event_normalizer translation + safelist gate.
        # The legacy `log_line` topic still fires for the "Live Log" UI widget
        # but is no longer consumed here — subscribing to both was causing
        # exact 1:1 double-counting (226 correlation_engine + 226 fast_triage
        # for the same event burst).  _on_log_line remains as a manually
        # callable fallback used by tests.
        self._event_bus.subscribe("log_event", self._on_normalized_event)
        self._event_bus.subscribe("edr.event", self._on_edr_event)
        self._event_bus.subscribe("edr.process_start", self._on_edr_event)
        self._event_bus.subscribe(_EDR_BATCH_TOPIC, self._on_edr_batch)
        self._event_bus.subscribe("honeypot_interaction", self._on_honeypot_event)
        # connection_monitor's IOC-peer topic. Bound to its own gated handler
        # rather than left to the auto-subscribed bare "network_connection"
        # rule type, which routes to the UNGATED _on_event — same reasoning as
        # the dos.* binding above. Only publishes when the collector is enabled
        # (AEGIS_CONNECTION_MONITOR, default off), so subscribing costs nothing.
        self._event_bus.subscribe(_CONNECTION_TOPIC, self._on_connection_event)
        # Start the background memory-bounding sweep (evicts stale per-key state
        # from _sigma_fire_log / _fired / _chain_fired and the campaign tracker).
        if self._prune_task is None or self._prune_task.done():
            try:
                self._prune_task = asyncio.create_task(
                    self._prune_loop(), name="correlation_prune"
                )
            except RuntimeError:
                self._prune_task = None  # no running loop (sync unit test)
        logger.info(
            f"Correlation engine subscribed to {len(event_types)} rule types "
            f"({len(_DOS_EVENT_TYPES)} dos.* via gated handler) "
            f"+ log_line, log_event, edr.event, edr.process_start, {_EDR_BATCH_TOPIC}, "
            f"honeypot_interaction, {_CONNECTION_TOPIC}"
        )

    async def stop(self) -> None:
        """Cancel the background prune task. Idempotent."""
        if self._prune_task is not None:
            self._prune_task.cancel()
            try:
                await self._prune_task
            except (asyncio.CancelledError, Exception):
                pass
            self._prune_task = None

    async def _prune_loop(self, interval_s: int = 300) -> None:
        """Every ~5 min, evict stale per-key state so the correlation engine's
        in-memory maps can't grow one entry per unique (rule, IP) / IP forever."""
        while True:
            try:
                await asyncio.sleep(interval_s)
                self._prune_state()
            except asyncio.CancelledError:
                break
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug(f"correlation prune error: {exc}")

    def _prune_state(self, now: Optional[float] = None) -> int:
        """Drop cold keys from every unbounded per-key map. Returns total evicted.

        - _sigma_fire_log: (rule_id, group_key) -> deque[ts]. Evict keys whose
          newest firing is older than _SIGMA_FIRE_TTL (or that emptied out).
        - _fired / _chain_fired: (rule_id, group_key) -> last_fired_ts. Evict
          entries older than the relevant cooldown; these previously only
          shrank via a size-threshold rebuild on the hot path.
        - _campaign_tracker: per-IP phase sets + alert timestamps.
        Each is bounded further by an LRU cap as a burst backstop.
        """
        if now is None:
            now = _now_ts()
        evicted = 0
        # _sigma_fire_log — deque values
        stale = [
            k for k, dq in self._sigma_fire_log.items()
            if not dq or now - dq[-1] >= _SIGMA_FIRE_TTL
        ]
        for k in stale:
            self._sigma_fire_log.pop(k, None)
        evicted += len(stale)
        evicted += cap_lru(
            self._sigma_fire_log, DEFAULT_MAX_KEYS,
            lambda dq: dq[-1] if dq else 0.0,
        )
        # _fired / _chain_fired — float-ts values. Keep 2x the base cooldown.
        evicted += prune_stale_ts_map(self._fired, self.COOLDOWN_SECONDS * 2, now)
        self._fired_prune_at = max(self._FIRED_PRUNE_MIN, 2 * len(self._fired))
        # Count-index states for rules that are no longer loaded.
        self._ci_check_window()
        self._ci_sync_registry()
        evicted += prune_stale_ts_map(
            self._chain_fired, self.COOLDOWN_SECONDS * 10, now
        )
        # _chain_evidence mirrors _chain_fired one-for-one; drop any entry whose
        # cooldown key has been evicted so it cannot outlive it.
        for _k in [k for k in self._chain_evidence if k not in self._chain_fired]:
            self._chain_evidence.pop(_k, None)
            evicted += 1
        # Campaign tracker per-IP maps.
        evicted += _campaign_tracker.prune(now)
        return evicted

    async def _on_normalized_event(self, data: dict) -> None:
        """Handle pre-normalized events from log_watcher (v1.6.4+).

        These events already carry typed event_type, source_ip, target_port,
        protocol, request_path, request_method, response_status, user_agent.
        No regex re-matching needed — feed straight into evaluate().
        """
        if not isinstance(data, dict):
            return
        if not data.get("event_type") or not data.get("source_ip"):
            return
        # Safelist gate (defence in depth — log_watcher should already have gated)
        try:
            from app.core.attack_detector import _is_safe_ip
            if _is_safe_ip(data["source_ip"]):
                return
        except Exception as exc:
            logger.warning(f"correlation_engine _on_normalized_event safelist check failed: {exc}")
        await self.evaluate(data)

    async def evaluate(self, event: dict) -> list[dict]:
        """
        Ingest one event and return a list of rule dicts that fired.
        Side-effects: appends to the sliding window, publishes correlation alerts,
        evaluates chain rules, and triggers fast_triage pipeline.
        """
        ts = _now_ts()
        members = self._window_append(ts, event)
        self._stats["events_processed"] += 1
        self._stats["last_event_at"] = datetime.utcnow().isoformat()

        triggered = []
        # O(1) dispatch: _rules_by_type covers both YAML pack rules and any
        # custom rules added at runtime via add_rule().
        _t0 = time.perf_counter_ns()
        event_type = event.get("event_type", "")
        candidates = self._rules_by_type.get(event_type, [])
        # An event only reaches the rules filed under its EXACT event_type
        # string, and the producers do not agree on that string: the log
        # pipeline emits "http_request" for ordinary web traffic while 48 rules
        # are filed under "web_request" (and the unit tests feed "web_request"
        # too). Measured on the real normalizer, 43 of those 48 rules could
        # never receive an event — Cobalt Strike C2, vuln-scanner recon,
        # directory brute force, Ivanti command injection, XXE and Next.js RSC
        # RCE among them. They loaded, counted toward the rule total, and were
        # unreachable.
        #
        # Widening the candidate set is safe: event_type only selects WHICH
        # rules are considered, and each rule still applies its own filter to
        # decide. This mirrors path_contains, which already tolerates
        # path/request_path/url rather than demanding one spelling.
        for _alias in _EVENT_TYPE_ALIASES.get(event_type, ()):
            extra = self._rules_by_type.get(_alias)
            if extra:
                candidates = candidates + extra
        # Feed the count index BEFORE any rule is checked, and for every
        # candidate regardless of enabled/trusted: the window scan this
        # replaces counted every event in the window, including ones a
        # disabled rule or a trusted-process skip never looked at.
        self._ci_ingest(candidates, ts, event, members)
        trusted = bool(event.get("trusted_by"))
        for rule in candidates:
            if not rule.get("enabled", True):
                continue
            # A trusted process (management agent subtree, provisioning window)
            # is judged by the protected rules only.
            if trusted and not is_protected_rule(rule):
                continue
            if self._check_rule(rule, event, ts):
                # A chain-only rule feeds chains but never alerts on its own, so
                # a stage that is benign in isolation (a successful login, an
                # upload POST) can be a chain leg without becoming an incident —
                # and without reaching fast_triage or the campaign tracker —
                # every time it happens. It is deliberately NOT added to
                # `triggered` for that reason; only the fire-log sees it.
                if not rule.get("chain_only", False):
                    triggered.append(rule)
                    self._stats["rules_triggered"] += 1
                    self._stats["last_rule_fired_at"] = datetime.utcnow().isoformat()

                # Record sigma fire for chain rule evaluation, once per group
                # field any chain keys on (source_ip, plus e.g. hostname). A
                # chain grouped by hostname needs its legs findable under the
                # hostname key even when the leg rule itself groups by IP.
                for _field in self._chain_group_fields:
                    group_key = _resolve_chain_group(event, _field)
                    if _field != "source_ip" and group_key == "__all__":
                        continue  # nothing to key on for this field
                    fire_dq = self._sigma_fire_log[(rule["id"], group_key)]
                    fire_dq.append(ts)
                    # Trim old entries in place (keep last 2h). Bounded deque
                    # already caps length at _SIGMA_FIRE_MAXLEN; this drops
                    # age-stale heads.
                    while fire_dq and ts - fire_dq[0] >= _SIGMA_FIRE_TTL:
                        fire_dq.popleft()

                if rule.get("chain_only", False):
                    continue

                await self._on_rule_triggered(rule, event)

        _eval_ns = time.perf_counter_ns() - _t0
        logger.debug(
            f"Rule eval: event_type={event_type!r} candidates={len(candidates)} "
            f"triggered={len(triggered)} elapsed_us={_eval_ns // 1000}"
        )

        # Evaluate chain rules
        chain_triggered = self._evaluate_chains(event, ts)
        for chain_rule in chain_triggered:
            self._stats["chains_triggered"] += 1
            await self._on_chain_triggered(chain_rule, event)

        # Campaign tracking — check for multi-phase attack campaigns. A
        # host-only EDR event carries a placeholder address, not an attacker, so
        # it must not accumulate kill-chain phases under 127.0.0.1 across hosts.
        source_ip = None if event.get("host_only") else event.get("source_ip")
        for rule in triggered:
            campaign_alert = _campaign_tracker.track(rule["id"], source_ip, ts)
            if campaign_alert:
                logger.critical(
                    f"[CAMPAIGN] Multi-phase campaign from {source_ip} | "
                    f"phases={campaign_alert['phases']}"
                )
                if self._event_bus:
                    await self._event_bus.publish_critical(
                        "correlation_triggered", campaign_alert
                    )
                asyncio.create_task(
                    self._create_incident(
                        {"id": "campaign_multi_phase", "severity": "critical"},
                        campaign_alert,
                    )
                )

        # Also track event_type directly (for attack_detector detections)
        event_type = event.get("event_type", "")
        if event_type and source_ip:
            campaign_alert = _campaign_tracker.track(event_type, source_ip, ts)
            if campaign_alert:
                logger.critical(
                    f"[CAMPAIGN] Multi-phase campaign from {source_ip} | "
                    f"phases={campaign_alert['phases']}"
                )
                if self._event_bus:
                    await self._event_bus.publish_critical(
                        "correlation_triggered", campaign_alert
                    )

        # Trigger fast_triage if we have sigma matches
        if triggered:
            asyncio.create_task(self._run_fast_triage(event, triggered))

        return triggered

    # ------------------------------------------------------------------
    # Rule CRUD
    # ------------------------------------------------------------------

    def list_rules(self) -> list[dict]:
        return deepcopy(self._rules)

    def add_rule(self, rule: dict) -> dict:
        # Validate required fields
        for field in ("id", "title", "severity", "condition"):
            if field not in rule:
                raise ValueError(f"Rule missing required field: '{field}'")
        if rule["severity"] not in ("low", "medium", "high", "critical"):
            raise ValueError("severity must be one of: low, medium, high, critical")
        if "event_type" not in rule["condition"]:
            raise ValueError("condition must include 'event_type'")

        # Prevent duplicate IDs
        existing_ids = {r["id"] for r in self._rules}
        if rule["id"] in existing_ids:
            raise ValueError(f"Rule id '{rule['id']}' already exists")

        new_rule = deepcopy(rule)
        new_rule.setdefault("enabled", True)
        new_rule.setdefault("source", "custom")
        new_rule.setdefault("mitre", [])
        new_rule.setdefault("description", "")
        # Warn (never reject): a custom rule with a clause the interpreter
        # cannot honour must not be silently dead.
        _log_filter_problems(new_rule, "add_rule")
        self._rules.append(new_rule)
        # Keep the O(1) dispatch index in sync.
        et = new_rule["condition"]["event_type"]
        self._rules_by_type.setdefault(et, []).append(new_rule)
        self._ci_dirty = True  # index mutated in place: refresh registry
        self._stats["custom_rules"] += 1
        logger.info(f"Correlation rule added: {new_rule['id']}")
        return deepcopy(new_rule)

    def remove_rule(self, rule_id: str) -> bool:
        before = len(self._rules)
        self._rules = [r for r in self._rules if r["id"] != rule_id]
        removed = len(self._rules) < before
        if removed:
            # Rebuild the dispatch index to avoid stale references.
            self._rules_by_type = self._build_type_index(self._rules)
            logger.info(f"Correlation rule removed: {rule_id}")
        return removed

    # ------------------------------------------------------------------
    # Stats
    # ------------------------------------------------------------------

    def stats(self) -> dict:
        return {
            **self._stats,
            "rules_total": len(self._rules),
            "rules_enabled": sum(1 for r in self._rules if r.get("enabled", True)),
            "chain_rules_total": len(self._chain_rules),
            "window_size": len(self._window),
            "sigma_fire_log_size": len(self._sigma_fire_log),
            "chain_evidence_size": len(self._chain_evidence),
        }

    def list_chain_rules(self) -> list[dict]:
        return deepcopy(self._chain_rules)

    # ------------------------------------------------------------------
    # Sliding-window count index maintenance
    # ------------------------------------------------------------------

    def _ci_reset(self) -> None:
        """Drop every count-index state; they are rebuilt from the window on
        demand. Also the recovery path when the window was touched directly."""
        self._ci_rules: dict[int, _RuleCountIndex] = {}
        # One list per window entry (same order): the buckets that entry was
        # added to, so eviction from the window evicts it from them.
        self._ci_members: deque[list] = deque([] for _ in self._window)
        self._ci_window_ref = self._window
        self._ci_last_entry = self._window[-1] if self._window else None
        self._ci_tick = 0
        self._ci_index_ref: Any = None
        self._ci_registered: set[int] = set()
        self._ci_dirty = True

    def _ci_check_window(self) -> None:
        w = self._window
        # getattr: some callers build the engine with __new__ and set only the
        # attributes they need, skipping __init__.
        if (w is not getattr(self, "_ci_window_ref", None)
                or len(w) != len(self._ci_members)
                or (w[-1] is not self._ci_last_entry if w else self._ci_last_entry is not None)):
            self._ci_reset()

    def _ci_sync_registry(self) -> None:
        """Track which loaded rules are count rules; forget states of rules
        that left the dispatch index (remove_rule, rule authoring, reload)."""
        if self._rules_by_type is self._ci_index_ref and not self._ci_dirty:
            return
        registered: set[int] = set()
        for filed_under, lst in self._rules_by_type.items():
            for rule in lst:
                try:
                    cond = rule["condition"]
                    # Only a rule filed under its own event_type receives, as a
                    # candidate, every event the scan would have counted for
                    # it. Anything else keeps the scan.
                    if (cond is not None and "count_threshold" in cond
                            and cond.get("event_type") == filed_under):
                        registered.add(id(rule))
                except Exception:
                    continue
        for rid in [k for k in self._ci_rules if k not in registered]:
            del self._ci_rules[rid]
        self._ci_registered = registered
        self._ci_index_ref = self._rules_by_type
        self._ci_dirty = False

    def _window_append(self, ts: float, event: dict) -> list:
        """Append to the window, evicting the oldest entry from the count
        index exactly when the deque's maxlen drops it. Returns the entry's
        bucket-membership list."""
        self._ci_check_window()
        w = self._window
        members = self._ci_members
        if w.maxlen is not None and len(w) >= w.maxlen:
            for bucket in members.popleft():
                bucket.evict_oldest()
        entry = (ts, event)
        w.append(entry)
        self._ci_last_entry = entry
        mine: list = []
        members.append(mine)
        self._ci_tick += 1
        return mine

    def _ci_index_for(self, rule: Any, cond: Any) -> _RuleCountIndex:
        idx = self._ci_rules.get(id(rule))
        if idx is not None and idx.rule is rule and idx.cond is cond:
            return idx
        # New (or replaced) rule: build its buckets from the whole window,
        # which is what the scan would have counted.
        idx = _RuleCountIndex(rule, cond)
        et = idx.event_type
        for (ts, ev), mine in zip(self._window, self._ci_members):
            if not _event_type_satisfies(ev.get("event_type", ""), et):
                continue
            key = idx.key_for(ev)
            if key is not None:
                idx.add(key, ts, ev, mine)
        if self._window:
            last_ev = self._window[-1][1]
            idx.last_tick = self._ci_tick
            idx.last_event = last_ev
            idx.last_key = (
                idx.key_for(last_ev)
                if _event_type_satisfies(last_ev.get("event_type", ""), et) else None
            )
        self._ci_rules[id(rule)] = idx
        return idx

    def _ci_ingest(self, candidates: list, ts: float, event: dict, members: list) -> None:
        self._ci_sync_registry()
        registered = self._ci_registered
        tick = self._ci_tick
        for rule in candidates:
            if id(rule) not in registered:
                continue
            idx = self._ci_index_for(rule, rule["condition"])
            if idx.last_tick == tick and idx.last_event is event:
                continue  # already counted (fresh backfill / duplicate candidate)
            key = (
                idx.key_for(event)
                if _event_type_satisfies(event.get("event_type", ""), idx.event_type)
                else None
            )
            idx.last_tick = tick
            idx.last_event = event
            idx.last_key = key
            if key is not None:
                idx.add(key, ts, event, members)

    def _count_index(self, rule: Any, cond: Any) -> Optional[_RuleCountIndex]:
        """The live count index for `rule`, or None when the rule is not in
        the dispatch index (then nothing keeps an index current for it and the
        caller scans the window instead)."""
        self._ci_check_window()
        self._ci_sync_registry()
        if id(rule) not in self._ci_registered:
            return None
        return self._ci_index_for(rule, cond)

    # ------------------------------------------------------------------
    # Internal evaluation logic
    # ------------------------------------------------------------------

    @staticmethod
    def _build_type_index(rules: list) -> dict[str, list]:
        """Build event_type → [rule, ...] dict for O(1) dispatch in evaluate()."""
        index: dict[str, list] = {}
        for rule in rules:
            cond = rule.get("condition") or {}
            et = cond.get("event_type") if hasattr(cond, "get") else None
            if et:
                index.setdefault(et, []).append(rule)
        return index

    @staticmethod
    def _resolve_group_key(event: dict, group_by) -> str:
        """Resolve group key from an event for a scalar or composite group_by.

        v1.6.4: `group_by` may be a string (legacy) or a list of field names
        (composite). When a list is supplied the values are joined with ``|``
        producing a stable composite key, so a single attacker IP probing
        many endpoints fires once per (ip,port) tuple rather than per-path.
        """
        if event.get("host_only"):
            # Endpoint telemetry carries the 127.0.0.1 placeholder as source_ip,
            # so a rule grouped by source_ip -- or by nothing -- would share one
            # cooldown and one sliding window across EVERY host: the first host
            # to trip a rule would silence it for all the others. The host is
            # the entity that matters here, so it is the group.
            host = str(event.get("hostname") or event.get("agent_id") or "__all__")
            if group_by is None or group_by == "source_ip":
                return host
            if isinstance(group_by, (list, tuple)):
                return "|".join(
                    host if field == "source_ip" else str(event.get(field, "__all__"))
                    for field in group_by
                )
        if group_by is None:
            return "__all__"
        if isinstance(group_by, str):
            return str(event.get(group_by, "__all__"))
        if isinstance(group_by, (list, tuple)):
            parts = [str(event.get(field, "__all__")) for field in group_by]
            return "|".join(parts)
        return "__all__"

    @staticmethod
    def _group_matches(event: dict, group_by, expected_key: str) -> bool:
        """True when `event`'s resolved group key equals `expected_key`."""
        if group_by is None:
            return True
        return CorrelationEngine._resolve_group_key(event, group_by) == expected_key

    def _check_rule(self, rule: dict, event: dict, now: float) -> bool:
        cond = rule["condition"]
        event_type = cond.get("event_type")

        # Must match the event type declared in the rule, OR be reachable from
        # it through _EVENT_TYPE_ALIASES. A strict equality here silently
        # undid the candidate widening evaluate() performs -- see
        # _event_type_satisfies.
        if not _event_type_satisfies(event.get("event_type", ""), event_type):
            return False

        # Apply top-level field filter (if present)
        top_filter = cond.get("filter", {})
        has_threshold = "count_threshold" in cond
        idx = self._count_index(rule, cond) if has_threshold else None
        if top_filter:
            if (idx is not None and idx.last_tick == self._ci_tick
                    and idx.last_event is event):
                # evaluate() just ran this filter on this event to index it.
                if idx.last_key is None:
                    return False
            elif not _matches_filter(event, top_filter):
                return False

        # v1.6.4: per-rule cooldown matched to attack class. Falls back to the
        # legacy class-level COOLDOWN_SECONDS only when the rule omits one.
        rule_cooldown = cond.get("cooldown_seconds", self.COOLDOWN_SECONDS)

        # Rules with no count_threshold fire immediately (single-event match)
        if not has_threshold:
            # Even single-shot rules respect cooldown to avoid duplicate
            # incidents from a burst of identical events.
            group_by = cond.get("group_by")
            group_key = self._resolve_group_key(event, group_by)
            cooldown_key = (rule["id"], group_key)
            last_fired = self._fired.get(cooldown_key, 0)
            if rule_cooldown > 0 and now - last_fired < rule_cooldown:
                return False
            self._fired[cooldown_key] = now
            return True

        # Sliding-window count evaluation
        threshold: int = cond["count_threshold"]
        window_secs: int = cond.get("time_window_seconds", 60)
        group_by = cond.get("group_by")
        unique_field: str | None = cond.get("unique_field")

        # Determine group key from the triggering event — supports list group_by
        group_key = self._resolve_group_key(event, group_by)

        # Cooldown check: avoid re-firing the same rule for the same group too rapidly
        cooldown_key = (rule["id"], group_key)
        # v1.6.3.2: TTL eviction so _fired can't grow unbounded under storms.
        if len(self._fired) > self._fired_prune_at:
            stale_cutoff = now - max(rule_cooldown, self.COOLDOWN_SECONDS) * 4
            self._fired = {k: v for k, v in self._fired.items() if v >= stale_cutoff}
            self._fired_prune_at = max(self._FIRED_PRUNE_MIN, 2 * len(self._fired))
        last_fired = self._fired.get(cooldown_key, 0)
        # v1.6.4: cooldown=0 means "always fire" (used by ssh_honeypot_attempt
        # and chain rules where every event is signal).
        if rule_cooldown > 0 and now - last_fired < rule_cooldown:
            return False

        # Count matching events within the time window
        cutoff = now - window_secs
        if idx is not None:
            # Same answer as the scan below, read from the count index.
            bucket = idx.buckets.get(_ALL_GROUPS if group_by is None else group_key)
            if bucket is None:
                count = 0
            elif unique_field:
                count = bucket.distinct(cutoff)
            else:
                count = bucket.count(cutoff)
        else:
            matching_events = [
                ev for ts, ev in self._window
                if ts >= cutoff
                and _event_type_satisfies(ev.get("event_type", ""), event_type)
                and self._group_matches(ev, group_by, group_key)
                and (not top_filter or _matches_filter(ev, top_filter))
            ]

            if unique_field:
                # Count distinct values of unique_field
                unique_values = {ev.get(unique_field) for ev in matching_events if ev.get(unique_field) is not None}
                count = len(unique_values)
            else:
                count = len(matching_events)

        if count >= threshold:
            self._fired[cooldown_key] = now
            return True

        return False

    def _step_firings(self, step, group_val, chain_group: str) -> list[float]:
        """Sorted timestamps at which `step` was satisfied for `group_val`.

        A `sigma_rule` / `any_of` step reads the chain fire-log; an `event_type`
        step scans the raw window. Both are resolved against the CHAIN's group
        field, not the leg rule's own `group_by` — see the dual-keying in
        evaluate().
        """
        rule_ids = step.get("rule_ids")
        if not rule_ids:
            # Plain-dict step (in-code CHAIN_RULES) — no `rule_ids` property.
            rule_ids = [step["sigma_rule"]] if step.get("sigma_rule") else list(step.get("any_of") or ())
        if rule_ids:
            # This runs on every event for the first step of every chain, and the
            # overwhelming majority of events have no attack in progress, so the
            # empty and single-source cases must not allocate or sort. A single
            # key's deque is appended in time order, so it is already ascending.
            fire_log = self._sigma_fire_log
            if len(rule_ids) == 1:
                found = fire_log.get((rule_ids[0], group_val))
                return list(found) if found else []
            times: list[float] = []
            for rid in rule_ids:
                found = fire_log.get((rid, group_val))
                if found:
                    times.extend(found)
            if len(times) > 1:
                times.sort()
            return times
        times = []
        step_event_type = step.get("event_type")
        if step_event_type:
            # Through _event_type_satisfies, never a raw ==. A strict equality
            # here would defeat _EVENT_TYPE_ALIASES exactly as it did in
            # _check_rule: a step declaring `web_request` would never see the
            # `http_request` events production actually emits, and the step
            # would be dead with no trace. Both comparison sites in _check_rule
            # were repaired for that reason; this is the third.
            for ts, ev in self._window:
                if (_event_type_satisfies(ev.get("event_type", ""), step_event_type)
                        and _resolve_chain_group(ev, chain_group) == group_val):
                    times.append(ts)
        return sorted(times)

    def _evaluate_chains(self, event: dict, now: float) -> list[dict]:
        """Evaluate multi-event temporal chain rules — ORDERED, latched.

        v1.7.0. The previous implementation asked, for every step
        independently, "did this fire at any point in the last `within`
        seconds?". That is an unordered AND, not a chain:

        * order was never checked — the exact reverse of a chain fired it
          (verified: honeypot -> brute force -> port scan fired
          `advanced_intrusion_chain`);
        * `within` was measured from the triggering event rather than from the
          previous stage, so the declared per-stage windows described nothing
          about the sequence;
        * `max_window_seconds` was declared on every chain and read by nobody,
          so a chain's total span was unbounded (capped only by the fire-log's
          2h retention);
        * once the evidence was in the log ANY later event from that group
          re-fired the chain, so a single attack produced one critical incident
          per cooldown period for two hours (verified: 25 incidents), and the
          `triggering_event` attached as evidence was whatever arrived last —
          typically a benign `GET /favicon.ico`.

        The rewrite walks the steps in order, requiring each stage to have
        occurred strictly after the previous one and within its own `within`
        seconds OF THAT STAGE, bounds the whole sequence by
        `max_window_seconds`, and latches on the final stage: the chain only
        fires when the final stage's evidence is newer than the last fire for
        that group. That makes a re-fire mean "the attack progressed again",
        not "another packet arrived".
        """
        triggered: list[dict] = []

        for chain_rule in self._chain_rules:
            # This loop body runs on EVERY event, so it is ordered by how cheaply
            # each check can reject. The first stage having never fired for this
            # group is far and away the common case — no attack is in progress —
            # and testing it costs one dict lookup per leg, so it goes first.
            # Reading the chain's scalar config (cooldown, span, enabled) means a
            # getattr apiece on a pydantic model, which is the expensive part;
            # none of it is touched until stage 1 has actually matched.
            chain = chain_rule.get("chain")
            if not chain:
                continue
            chain_group = chain_rule.get("group_by", "source_ip")
            group_val = _resolve_chain_group(event, chain_group)
            first_firings = self._step_firings(chain[0], group_val, chain_group)
            if not first_firings:
                continue

            if not chain_rule.get("enabled", True):
                continue
            chain_id = chain_rule["id"]

            # Cooldown check (per-chain override, else 5x the base cooldown).
            cooldown = chain_rule.get("cooldown_seconds")
            if cooldown is None:
                cooldown = self.COOLDOWN_SECONDS * 5
            cooldown_key = (chain_id, str(group_val))
            last_fired = self._chain_fired.get(cooldown_key, 0)
            if cooldown > 0 and now - last_fired < cooldown:
                continue

            max_span = chain_rule.get("max_window_seconds", 7200)

            # Walk the stages in declared order. `cursor` is the timestamp of
            # the stage matched so far; the next stage must have a firing
            # strictly after it and no more than `within` seconds later.
            cursor: Optional[float] = None
            first_ts: Optional[float] = None
            evidence: list[dict] = []
            ordered = True
            last_idx = len(chain) - 1
            for idx, step in enumerate(chain):
                within = step.get("within", 3600)
                firings = (
                    first_firings if idx == 0
                    else self._step_firings(step, group_val, chain_group)
                )
                if not firings:
                    ordered = False
                    break
                if cursor is None:
                    # First stage: anchor on the oldest firing still inside its
                    # own window, so the longest possible sequence is available
                    # to the stages that follow.
                    candidates = [t for t in firings if now - t <= within]
                else:
                    candidates = [t for t in firings if cursor < t <= cursor + within]
                if first_ts is not None:
                    candidates = [t for t in candidates if t - first_ts <= max_span]
                if not candidates:
                    ordered = False
                    break
                # Intermediate stages take the EARLIEST valid firing (greedy
                # left-to-right match, which leaves the most room for the stages
                # still to come). The FINAL stage takes the LATEST, because that
                # is what the progress latch below measures: with the earliest
                # pick, a chain that had already fired kept re-reading its own
                # original final-stage firing and could never report that the
                # attack had advanced.
                matched = candidates[-1] if idx == last_idx else candidates[0]
                if first_ts is None:
                    first_ts = matched
                evidence.append({
                    "stage": step.get("describe") or step.get("sigma_rule") or step.get("event_type"),
                    "at": matched,
                    "age_seconds": round(now - matched, 1),
                })
                cursor = matched

            if not ordered or cursor is None:
                continue

            # Latch: the final stage must be NEW since the last fire for this
            # group. Without this a chain re-fires off stale evidence on every
            # unrelated event once its cooldown lapses.
            if cursor <= last_fired:
                continue

            self._chain_fired[cooldown_key] = now
            self._chain_evidence[cooldown_key] = {
                "group_by": chain_group,
                "group_value": None if group_val == "__all__" else group_val,
                "stages": evidence,
                "span_seconds": round(cursor - (first_ts or cursor), 1),
            }
            triggered.append(chain_rule)

        return triggered

    async def _on_chain_triggered(self, chain_rule: dict, triggering_event: dict) -> None:
        """Handle a triggered chain rule — always critical."""
        chain_group = chain_rule.get("group_by", "source_ip")
        group_val = _resolve_chain_group(triggering_event, chain_group)
        evidence = self._chain_evidence.get((chain_rule["id"], str(group_val)))
        source_ip = triggering_event.get("source_ip")

        if chain_group == "source_ip":
            # Drop events with no attributable source (null IP) AND events from
            # internal/private/Tailscale IPs. A correlation rule with no attacker
            # identity cannot produce an actionable incident, and null-IP events
            # from self-referential log processing historically grouped together
            # under `source_ip=None` and caused feedback-loop SQLi chain fires.
            if not source_ip or _is_internal_ip(source_ip):
                logger.debug(
                    f"Skipping chain correlation (source_ip={source_ip!r}): "
                    f"rule={chain_rule.get('id', 'chain')}"
                )
                return

            # v1.6.4.1: gate AEGIS_SAFE_IPS (crawlers/CDNs/monitors) BEFORE the
            # event-bus publish. Previously this check lived only in the async
            # _create_incident() at line ~3716, which ran ~100ms AFTER
            # publish_critical() below. That race meant a safelisted crawler
            # (e.g. Twitterbot from 199.16.156.0/22 hitting a URL that matched the
            # SQLi mega-regex) would flash a "SQL Injection Attack Chain" alert on
            # the dashboard even though the incident was correctly dropped in DB.
            # Gating here suppresses both the dashboard alert and the incident.
            try:
                from app.core.attack_detector import _is_safe_ip
                if _is_safe_ip(source_ip):
                    logger.debug(
                        f"Skipping chain correlation for safe IP {source_ip} "
                        f"(rule={chain_rule.get('id', 'chain')})"
                    )
                    return
            except Exception as exc:
                logger.warning(f"correlation_engine chain safelist import failed: {exc}")
            alert_source_ip = source_ip
        else:
            # Host-identity chain (group_by: hostname). Host telemetry carries no
            # attacker IP at all — _on_edr_event stamps every EDR event with
            # source_ip=127.0.0.1, which is both internal AND safelisted, so the
            # IP gates above silently discarded every host-based chain. A
            # ransomware kill-chain on the Mac Pro could not produce an incident
            # no matter how complete the evidence.
            #
            # Such a chain is reported with source_ip=None on purpose: there is
            # no attacker address, so the responder has nothing to block and the
            # self-lockout failure mode that the IP gates exist to prevent cannot
            # occur. The host identity travels in `host` instead.
            alert_source_ip = None

        alert_data = {
            "event_type": "chain_correlation_triggered",
            "chain_id": chain_rule["id"],
            "chain_title": chain_rule["title"],
            "severity": chain_rule.get("severity", "critical"),
            "mitre": chain_rule.get("mitre", []),
            "description": chain_rule.get("description", ""),
            "chain_steps": [
                s.get("describe") or s.get("sigma_rule") or s.get("event_type")
                for s in chain_rule.get("chain", [])
            ],
            # The ordered stage timestamps _evaluate_chains actually matched.
            # Without these an analyst saw only the chain's title and whichever
            # event happened to arrive last, which is not evidence of a sequence.
            "chain_evidence": evidence,
            "group_by": chain_group,
            "group_value": None if group_val == "__all__" else group_val,
            "triggering_event": triggering_event,
            "source_ip": alert_source_ip,
            "source": "correlation_engine_chain",
            "timestamp": datetime.utcnow().isoformat(),
        }
        if chain_group != "source_ip":
            alert_data["host"] = None if group_val == "__all__" else group_val

        logger.critical(
            f"[CHAIN CORRELATION] Chain '{chain_rule['id']}' fired | "
            f"severity=CRITICAL | {chain_group}={group_val} | "
            f"steps={len(chain_rule.get('chain', []))} | "
            f"span={(evidence or {}).get('span_seconds')}s"
        )

        if self._event_bus:
            await self._event_bus.publish_critical("correlation_triggered", alert_data)

        # Create incident via AI engine (fire-and-forget)
        asyncio.create_task(self._create_incident(chain_rule, alert_data))

    async def _run_fast_triage(self, event: dict, sigma_matches: list[dict]) -> None:
        """Run the fast triage pipeline when sigma rules fire."""
        try:
            from app.services.ai_engine import ai_engine
            from app.services.threat_feeds import threat_feed_manager

            # Quick IOC cache check (<5ms for cached blocklists)
            source_ip = event.get("source_ip")
            ioc_check = None
            if source_ip:
                ioc_check = await threat_feed_manager.check_ip_reputation(source_ip)

            # Run fast triage (<300ms total)
            await ai_engine.fast_triage(event, sigma_matches, ioc_check)

        except Exception as e:
            logger.error(f"Fast triage pipeline error: {e}")

    def _build_event_context(self, event: dict) -> dict:
        """Assemble the confidence-factor context dict for an event.

        v1.6.4: feeds apply_confidence_factors() so each rule can boost or
        drop its severity based on per-event signals (Tor exit, scanner UA,
        known-attacker history, safelist hit, internal IP, burst rate).
        """
        source_ip = event.get("source_ip")
        ctx = {
            "scanner_ua": bool(event.get("scanner_ua") or event.get("tag") == "scanner"),
            "tor_exit": bool(event.get("tor_exit")),
            "known_attacker_history": bool(event.get("known_attacker")),
            "geo_high_risk": bool(event.get("geo_high_risk")),
            "burst_rate": bool(event.get("burst_rate")),
            "safelisted": False,
            "internal_ip": _is_internal_ip(source_ip) if source_ip else False,
        }
        if source_ip:
            try:
                from app.core.attack_detector import _is_safe_ip
                ctx["safelisted"] = bool(_is_safe_ip(source_ip))
            except Exception:
                pass
            try:
                from app.services.threat_feeds import threat_feed_manager  # type: ignore
                if hasattr(threat_feed_manager, "is_tor_exit"):
                    ctx["tor_exit"] = ctx["tor_exit"] or bool(threat_feed_manager.is_tor_exit(source_ip))
            except Exception:
                pass
        return ctx

    async def _on_rule_triggered(self, rule: dict, triggering_event: dict) -> None:
        """Publish correlation alert and optionally create an AI incident."""
        # Drop events with no attributable source (null IP) AND internal IPs.
        # See _on_chain_triggered for full rationale.
        host_only = bool(triggering_event.get("host_only"))
        source_ip = triggering_event.get("source_ip")
        if host_only:
            # Endpoint (EDR) detection: the subject is the host, and there is no
            # attacker address to gate on. The IP gate below exists to stop
            # AEGIS blocking its own infrastructure; that cannot happen here
            # because the alert is emitted with source_ip=None, so nothing
            # downstream has an address to block (see _on_chain_triggered for
            # the same reasoning applied to host-grouped chains).
            host = triggering_event.get("hostname") or triggering_event.get("agent_id")
            if not host:
                logger.debug(
                    f"Skipping EDR correlation with no host identity: "
                    f"rule={rule.get('id')}"
                )
                return
            source_ip = None
        elif not source_ip or _is_internal_ip(source_ip):
            logger.debug(
                f"Skipping correlation (source_ip={source_ip!r}): "
                f"rule={rule.get('id', 'chain')}"
            )
            return

        # v1.6.4: apply per-event confidence factors to adjust severity.
        # A safelisted/internal source returns ('suppressed', 0) and we drop.
        # For a host-only event the placeholder address must not feed the
        # internal/safelisted factors, or every endpoint firing is suppressed.
        event_ctx = self._build_event_context(
            {**triggering_event, "source_ip": None} if host_only else triggering_event
        )
        adjusted_severity, multiplier = apply_confidence_factors(rule, event_ctx)
        if adjusted_severity == "suppressed":
            logger.debug(
                f"Correlation rule '{rule['id']}' suppressed by confidence "
                f"factor (source_ip={source_ip})"
            )
            return

        alert_data = {
            "event_type": "correlation_triggered",
            "rule_id": rule["id"],
            "rule_title": rule["title"],
            "severity": adjusted_severity,
            "base_severity": rule["severity"],
            "confidence_multiplier": multiplier,
            "incident_title": f"{adjusted_severity.upper()}: {rule['title']}",
            "incident_severity": adjusted_severity,
            "mitre": rule.get("mitre", []),
            "description": rule.get("description", ""),
            "triggering_event": triggering_event,
            "source_ip": source_ip,
            "source": "correlation_engine",
            "pattern": rule["id"],
            "timestamp": datetime.utcnow().isoformat(),
        }
        if host_only:
            alert_data["host"] = host
        elif triggering_event.get("source") == "edr" and triggering_event.get("hostname"):
            # An endpoint network detection is about a remote peer (source_ip),
            # but the incident must still say WHICH endpoint saw it.
            alert_data["host"] = triggering_event["hostname"]

        logger.warning(
            f"[CORRELATION] Rule '{rule['id']}' fired | severity={rule['severity']} "
            f"| source_ip={source_ip} "
            + (f"| host={host} " if host_only else "")
            + f"| event_type={triggering_event.get('event_type')}"
        )

        if self._event_bus:
            await self._event_bus.publish("correlation_triggered", alert_data)

        # Create an AI-engine incident asynchronously (fire-and-forget) so we
        # never block the event processing loop.
        asyncio.create_task(self._create_incident(rule, alert_data))

    async def _create_incident(self, rule: dict, alert_data: dict) -> None:
        """Open a new incident — tries AI engine first, falls back to direct DB insert."""
        source_ip = alert_data.get("source_ip")
        if source_ip:
            try:
                from app.core.attack_detector import _is_safe_ip
                if _is_safe_ip(source_ip):
                    logger.debug(f"correlation_engine: skipping incident for safe IP {source_ip} (rule={rule.get('id')})")
                    return
            except Exception as exc:
                logger.warning(f"correlation_engine safelist import failed: {exc}")
        # The rules of one burst fire in separate tasks within milliseconds of
        # each other. Holding a per-attacker lock across find-then-create makes
        # the second task see the first one's incident instead of racing it
        # and opening its own.
        from app.services.incident_quality import burst_lock
        async with burst_lock(source_ip, alert_data.get("host")):
            await self._create_incident_locked(rule, alert_data, source_ip)

    async def _create_incident_locked(self, rule: dict, alert_data: dict, source_ip: Optional[str]) -> None:
        try:
            from app.database import async_session
            from app.services.ai_engine import ai_engine
            from sqlalchemy import select
            from app.models.client import Client

            async with async_session() as db:
                result = await db.execute(select(Client).order_by(Client.created_at.asc()).limit(1))
                client = result.scalar_one_or_none()
                if client is None:
                    logger.error("Correlation engine: no client found, cannot create incident")
                    return

                # Dedup (v1.6.4.x Fix 5, widened in v1.7.29). A trigger folds into
                # an existing incident when it is (a) the same attacker's burst —
                # same source_ip (or host) and target within the burst window,
                # whatever rule fired — or (b) a repeat of the same rule inside
                # 24h. The burst is keyed on the source and not on the rule id
                # because one scanner run trips many rules within seconds and
                # opening one incident per rule buried the operator in 5-15
                # rows for a single attack; the rule ids stay on the incident
                # (matched_rules) so nothing probed is hidden.
                #
                # alert_data["source"] is "correlation_engine" for sigma rules
                # (_on_rule_triggered) and "correlation_engine_chain" for chain
                # rules (_on_chain_triggered) — this is what ai_engine._create_incident
                # actually writes to Incident.source on the (predominant) AI path.
                from app.services.firewall_sync import find_mergeable_incident
                from app.services.incident_quality import (
                    apply_probe_evidence, describe_without_overclaim, incident_target,
                )

                existing = await find_mergeable_incident(
                    db,
                    client_id=client.id,
                    source_ip=source_ip,
                    source=alert_data.get("source", "correlation_engine"),
                    kind=rule["id"],
                    host=alert_data.get("host"),
                    target=incident_target(alert_data),
                )
                if existing is not None:
                    await _escalate_incident(db, existing, rule, alert_data)
                    return

                try:
                    await ai_engine.process_alert(alert_data, client, db)
                except Exception as ai_err:
                    # AI failed (rate limit, network, etc.) — create incident directly
                    logger.warning(f"AI engine failed, creating incident directly: {ai_err}")
                    from app.models.incident import Incident
                    mitre_list = rule.get("mitre", [])
                    if mitre_list:
                        first = mitre_list[0]
                        mitre_technique = first.get("technique") if isinstance(first, dict) else str(first)
                        mitre_tactic = first.get("tactic") if isinstance(first, dict) else None
                    else:
                        mitre_technique = None
                        mitre_tactic = None
                    from datetime import datetime as _dt
                    # Same evidence gates as the AI path (ai_engine._create_incident):
                    # a 404 lowers the rating, and the rule text never claims
                    # more than the response status supports.
                    fb_severity, fb_description = apply_probe_evidence(
                        alert_data,
                        rule["severity"],
                        describe_without_overclaim(
                            rule.get("description", "") or alert_data.get("description", ""),
                            alert_data,
                        ) or "",
                    )
                    incident = Incident(
                        client_id=client.id,
                        title=f"{fb_severity.upper()}: {rule['title']}",
                        description=fb_description,
                        severity=fb_severity,
                        status="investigating",
                        source="correlation_engine",
                        mitre_technique=mitre_technique,
                        mitre_tactic=mitre_tactic,
                        source_ip=alert_data.get("source_ip"),
                        ai_analysis={
                            "rule_id": rule["id"],
                            "ai_fallback": True,
                            "_origin": {
                                "kind": "algorithm",
                                "source": "correlation_engine",
                                "rule": rule["id"],
                                "ts": _dt.utcnow().isoformat(),
                            },
                        },
                        raw_alert=alert_data.get("triggering_event"),
                    )
                    db.add(incident)
                    await db.commit()
                    logger.info(f"Correlation incident created (no AI): {incident.id}")

        except Exception as exc:
            logger.error(f"Correlation engine failed to create incident for rule '{rule['id']}': {exc}")

    # ------------------------------------------------------------------
    # Event bus subscription callback
    # ------------------------------------------------------------------

    async def _on_event(self, data: dict) -> None:
        """Handler registered with the event bus; called for every subscribed event."""
        if isinstance(data, dict):
            await self.evaluate(data)

    async def _on_dos_event(self, data: dict) -> None:
        """Handle dos.* events emitted by the dos_shield singleton (v1.6.4.0).

        dos_shield's middleware already short-circuits on _is_safe_ip() before
        ever calling record_request(), so a safelisted peer normally never
        produces a dos.* event. This handler re-applies the same safelist gate
        as defence-in-depth (mirrors _on_normalized_event) so a safelisted
        source_ip can never open a DoS incident, then feeds the payload — which
        already carries event_type/source_ip/subnet/*_rps — straight into
        evaluate() with no re-normalisation.
        """
        if not isinstance(data, dict):
            return
        if not data.get("event_type"):
            return
        source_ip = data.get("source_ip")
        # under_attack / ip_blocked payloads are system-wide and may carry a
        # placeholder or empty source_ip; only gate when a real IP is present.
        if source_ip:
            try:
                from app.core.attack_detector import _is_safe_ip
                if _is_safe_ip(source_ip):
                    return
            except Exception as exc:
                logger.warning(
                    f"correlation_engine _on_dos_event safelist check failed: {exc}"
                )
        await self.evaluate(data)

    async def _on_connection_event(self, data: dict) -> None:
        """Handle IOC-peer connections from connection_monitor.

        The collector already publishes rule-shaped payloads (event_type,
        source_ip, destination_ip, destination_port, direction, protocol), so
        there is no field translation to do here — see
        connection_monitor.build_event for why source_ip carries the peer and
        why target_type is deliberately absent.

        The safelist gate is re-applied as defence in depth, matching
        _on_normalized_event and _on_dos_event. It should never fire in
        practice: an IOC that is also safelisted means the two lists disagree,
        and in that case the operator's safelist wins — an explicitly trusted
        peer is not blocked on the strength of a rule's indicator list.
        """
        if not isinstance(data, dict):
            return
        if not data.get("event_type") or not data.get("source_ip"):
            return
        try:
            from app.core.attack_detector import _is_safe_ip
            if _is_safe_ip(data["source_ip"]):
                logger.info(
                    "connection_monitor IOC peer %s is safelisted — dropped; "
                    "the indicator list and AEGIS_SAFE_IPS disagree",
                    data["source_ip"],
                )
                return
        except Exception as exc:
            logger.warning(
                f"correlation_engine _on_connection_event safelist check failed: {exc}"
            )
        await self.evaluate(data)

    # ------------------------------------------------------------------
    # Raw-source event translators
    # ------------------------------------------------------------------

    async def _on_log_line(self, data: dict) -> None:
        """Translate raw log_line events into typed security events for Sigma rules."""
        if not isinstance(data, dict):
            return
        line = data.get("line", "")
        if not line:
            return

        # Extract IP and request path from the log line
        ip_match = _IP_RE.search(line)
        source_ip = ip_match.group(1) if ip_match else None

        # Drop events with no attributable source (null IP) AND internal IPs.
        # A log line with no extractable IP cannot be an attack we can
        # attribute to an attacker — previously these leaked through and
        # grouped under source_ip=None in sigma rules like `sql_injection_chain`,
        # producing the feedback-loop false positives from traceback dividers.
        if not source_ip or _is_internal_ip(source_ip):
            return
        # v1.6.3.5: also gate AEGIS_SAFE_IPS here — safelisted IPs (operator's
        # a residential ISP residential, Twitter/X, Bingbot, etc) should never feed
        # auth_failure / sql_injection / scanner events into the rule window.
        try:
            from app.core.attack_detector import _is_safe_ip
            if _is_safe_ip(source_ip):
                return
        except Exception as exc:
            logger.warning(f"correlation_engine _on_log_line safelist import failed: {exc}")
        path_match = _PATH_RE.search(line)
        request_path = path_match.group(1) if path_match else ""
        port_match = _PORT_RE.search(line)
        target_port = int(port_match.group(1)) if port_match else None

        ts = data.get("timestamp", datetime.utcnow().isoformat())

        for pat in _LOG_PATTERNS:
            if pat["regex"].search(line):
                event = {
                    "event_type": pat["event_type"],
                    "source_ip": source_ip,
                    "severity": pat["severity"],
                    "timestamp": ts,
                    "log_line": line[:500],
                    "path": request_path,
                    "source": "log_watcher",
                }
                if target_port:
                    event["target_port"] = target_port
                if pat.get("tag"):
                    event["tag"] = pat["tag"]
                await self.evaluate(event)

    async def _on_edr_event(self, data: dict) -> None:
        """Translate an endpoint event (see edr_events) and evaluate the result."""
        for event in translate_edr_event(data, default_host=_LOCAL_HOSTNAME):
            # The translator marks events whose subject is a remote address with
            # `_gate_ip`. That address is what a response would act on, so it
            # gets the same gates as connection_monitor's peers: an internal
            # address is not an attacker, and an operator-safelisted one is
            # never blocked on a rule's say-so.
            gate_ip = event.pop("_gate_ip", None)
            if gate_ip is not None:
                if _is_internal_ip(gate_ip):
                    continue
                try:
                    from app.core.attack_detector import _is_safe_ip
                    if _is_safe_ip(gate_ip):
                        continue
                except Exception as exc:
                    logger.warning(f"correlation_engine EDR safelist check failed: {exc}")
            self._apply_edr_trust(event)
            await self.evaluate(event)

    def _apply_edr_trust(self, event: dict) -> None:
        """Track the process tree and apply AEGIS_EDR_TRUSTED_PARENTS.

        A trusted event is NOT dropped: it is stamped `trusted_by` and evaluate()
        then runs only the protected rules (ransomware, credential dumping,
        canaries) on it. The verdict is the ingest route's when it made one
        (it knows the node's enrollment time and can read the stored history);
        otherwise this engine's own ancestry walk decides. An unresolvable
        parent is never trusted.
        """
        etype = event.get("event_type")
        agent_id = event.get("agent_id")
        if etype == "process_termination":
            self._trust.forget(agent_id, event.get("pid"))
            return
        if etype != "process_creation":
            return
        verdict = self._trust.observe(
            agent_id, event.get("pid"), event.get("ppid"),
            event.get("process_path"), event.get("cmdline"),
            parent_path=event.get("parent_path"),
        )
        if event.get("trusted_by"):
            return
        if verdict is not None:
            event["trusted_by"] = verdict.by
            event["trust_reason"] = verdict.reason

    async def _on_edr_batch(self, data: dict) -> None:
        """Fan an agent batch out to _on_edr_event without holding the bus.

        The bus awaits handlers one at a time on a single worker, so evaluating
        a 5000-event batch inline would stall delivery of every other event
        type. Hand the batch to a background task and return; the task yields to
        the loop after every event so API requests keep being served.
        """
        if not isinstance(data, dict):
            return
        events = data.get("events")
        if not events:
            return
        from app.core.bg_tasks import fire_and_forget
        task = fire_and_forget(self._drain_edr_batch(events), label="edr_batch")
        if task is not None:
            self._edr_batch_tasks.add(task)
            task.add_done_callback(self._edr_batch_tasks.discard)

    async def _drain_edr_batch(self, events: list) -> None:
        for ev in events:
            try:
                await self._on_edr_event(ev)
            except Exception as exc:
                logger.error(f"correlation_engine: EDR batch event failed: {exc}")
            await asyncio.sleep(0)

    async def _on_honeypot_event(self, data: dict) -> None:
        """Forward honeypot interactions with the correct event_type for chain rules."""
        if not isinstance(data, dict):
            return
        event = {
            **data,
            "event_type": "honeypot_interaction",
        }
        await self.evaluate(event)

    # ------------------------------------------------------------------
    # Helper: collect all event_types from rules
    # ------------------------------------------------------------------

    def _collect_subscribed_types(self) -> set[str]:
        types: set[str] = set()
        for rule in self._rules:
            et = rule.get("condition", {}).get("event_type")
            if et:
                types.add(et)
        # Also collect event types referenced in chain rule steps
        for chain in self._chain_rules:
            for step in chain.get("chain", []):
                et = step.get("event_type")
                if et:
                    types.add(et)
        return types


# ---------------------------------------------------------------------------
# CampaignTracker — multi-phase attack campaign detection
# ---------------------------------------------------------------------------

# Map rule IDs (and event types) to kill-chain phases
_PHASE_MAP: dict[str, str] = {
    # Recon
    "port_scan": "recon",
    "scanner": "recon",
    "sigma_recon_port_sweep": "recon",
    "sigma_recon_service_enum": "recon",
    # Exploit / Initial Access
    "brute_force_ssh": "exploit",          # legacy alias (rule disabled but ID still resolves)
    "brute_force": "exploit",
    "http_auth_brute_force": "exploit",    # v1.6.4 split — HTTP 401 brute force
    "ssh_honeypot_attempt": "exploit",     # v1.6.4 split — honeypot SSH hit
    "generic_credential_attack": "exploit",# v1.6.4 split — fallback auth_failure
    "sql_injection": "exploit",
    "sql_injection_chain": "exploit",
    "xss": "exploit",
    "xss_attack_chain": "exploit",
    "command_injection": "exploit",
    "credential_stuffing": "exploit",
    "path_traversal": "exploit",
    "ssrf": "exploit",
    "sigma_auth_password_spray": "exploit",
    "sigma_auth_default_credentials": "exploit",
    # Persistence
    "web_shell_activity": "persist",
    "c2_beacon": "persist",
    "sigma_persist_backdoor": "persist",
    "sigma_persist_cron": "persist",
    # Exfiltration
    "data_exfiltration": "exfil",
    "dns_tunneling": "exfil",
    "sigma_exfil_dns_tunnel": "exfil",
    "sigma_exfil_large_upload": "exfil",
    # Lateral Movement
    "lateral_movement": "lateral",
    "sigma_lateral_smb_spread": "lateral",
    "sigma_lateral_wmi_exec": "lateral",
    # Breadcrumb (immediate critical)
    "breadcrumb_credential_used": "persist",
}


class CampaignTracker:
    """
    Tracks attack phases per source IP.  When a single IP triggers
    rules from 3+ distinct kill-chain phases, it emits a critical
    campaign alert.
    """

    CAMPAIGN_THRESHOLD = 3  # distinct phases needed

    # Idle TTL for per-IP phase state. An IP that has not contributed a new
    # kill-chain phase within this window is cold and its accumulated set is
    # dropped by prune(). Comfortably longer than the alert cooldown so an
    # in-progress slow campaign is never forgotten mid-flight.
    _IDLE_TTL = 3600  # 1 hour

    def __init__(self):
        # source_ip -> set of phases observed
        self._ip_phases: dict[str, set[str]] = defaultdict(set)
        # Cooldown: source_ip -> last campaign alert timestamp
        self._alerted: dict[str, float] = {}
        # source_ip -> last time this IP contributed a phase (drives eviction)
        self._last_seen: dict[str, float] = {}
        self._cooldown = 600  # 10 min cooldown per IP

    def track(self, rule_id: str, source_ip: str, now: float) -> dict | None:
        """
        Record a rule firing.  Returns a campaign alert dict if
        the IP has hit 3+ distinct phases, else None.
        """
        if not source_ip or source_ip == "__all__":
            return None

        phase = _PHASE_MAP.get(rule_id)
        if not phase:
            return None

        self._ip_phases[source_ip].add(phase)
        self._last_seen[source_ip] = now

        if len(self._ip_phases[source_ip]) >= self.CAMPAIGN_THRESHOLD:
            last = self._alerted.get(source_ip, 0)
            if now - last < self._cooldown:
                return None
            self._alerted[source_ip] = now
            phases = sorted(self._ip_phases[source_ip])
            return {
                "event_type": "campaign_detected",
                "rule_id": "campaign_multi_phase",
                "rule_title": f"Multi-Phase Attack Campaign from {source_ip}",
                "severity": "critical",
                "mitre": ["TA0043", "TA0001", "TA0003", "TA0010"],
                "description": (
                    f"IP {source_ip} has triggered rules across {len(phases)} "
                    f"kill-chain phases: {', '.join(phases)}. "
                    f"This indicates a coordinated attack campaign."
                ),
                "source_ip": source_ip,
                "phases": phases,
                "source": "campaign_tracker",
                "timestamp": datetime.utcnow().isoformat(),
            }
        return None

    def prune(self, now: float | None = None) -> int:
        """Evict per-IP phase state for IPs idle longer than _IDLE_TTL.

        Drives all three parallel maps (_ip_phases, _alerted, _last_seen) off
        the _last_seen timestamp so none can grow one entry per unique IP
        forever. Only cold IPs are dropped — an IP still adding phases keeps a
        fresh _last_seen and is retained. LRU-capped as a burst backstop."""
        if now is None:
            now = _now_ts()
        evicted = prune_stale_keyed_maps(
            self._last_seen, self._IDLE_TTL, now,
            self._ip_phases, self._alerted,
        )
        evicted += cap_lru(
            self._last_seen, DEFAULT_MAX_KEYS, lambda ts: ts,
        )
        # Keep companion maps aligned after any LRU eviction from _last_seen.
        live = set(self._last_seen)
        for stale_key in [k for k in self._ip_phases if k not in live]:
            self._ip_phases.pop(stale_key, None)
        for stale_key in [k for k in self._alerted if k not in live]:
            self._alerted.pop(stale_key, None)
        return evicted


_campaign_tracker = CampaignTracker()


# Singleton
correlation_engine = CorrelationEngine()
