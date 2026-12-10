"""
Unified log-line -> typed-event normalizer for AEGIS.

This module is the SINGLE source of truth for translating raw log lines
(PM2 stdout, journalctl entries, honeypot transcripts, EDR JSON, etc.) into
typed `NormalizedEvent` dicts that downstream consumers (correlation engine,
log watcher, AI engine) can evaluate.

Before this module existed, two parallel pattern tables lived in the codebase:

* `log_watcher.PATTERNS` -- used to raise individual incidents.
* `correlation_engine._LOG_PATTERNS` -- used to advance Sigma counters.

The two tables drifted over time (different regexes, different severities,
different naming), which produced silent detection gaps -- a pattern present
only in log_watcher would create incidents but never advance the correlation
sliding window, and vice versa. This module is the new shared definition.

Design contract (per the v1.6.x integration plan):

1. Every pattern is declared EXACTLY ONCE as a `LogPattern` dataclass.
2. `normalize(log_line, source)` is a PURE FUNCTION:
   * no database access, no event-bus publishing, no logging at WARN+;
   * no global mutable state;
   * deterministic for a given (log_line, source) pair.
3. Structural noise (PM2 dividers, ExceptionGroup headers, internal logger
   markers) returns `None` so that no counter is advanced by AEGIS's own
   diagnostic output -- this was the root cause of the v1.5 self-feedback
   loops.
4. The same HTTP 401 line is tagged differently depending on which surface
   produced it (operator dashboard vs. external API vs. honeypot SSH vs.
   real sshd). Callers decide whether to suppress dashboard 401s.

v1.6.3.7 update -- PROTOCOL-DISCRIMINATED AUTH EVENTS
-----------------------------------------------------
The single `auth_failure` event type produced by previous versions was too
coarse for the new Sigma rules (`http_auth_brute_force`,
`ssh_honeypot_attempt`, `generic_credential_attack`). The rules listen for
typed events keyed on the surface (`http_auth_failure`,
`ssh_honeypot_failure`, `ssh_real_failure`) and never fired because the
normalizer emitted a single generic name. This module now splits the
classification using `source`, `target_port`, and `request_path` so the new
rules match while the legacy `auth_failure` name is preserved as a
backwards-compatible fallback for any rule still subscribed to the old name.

The module deliberately does NOT decide what to DO with an event. It only
classifies. Action policy (block / open incident / advance Sigma counter)
lives in the callers.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import unquote

from app.core.auth_endpoints import is_credential_attempt


# ---------------------------------------------------------------------------
# Pattern table -- ONE definition per detection signature.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LogPattern:
    """A single log-line signature.

    Fields
    ------
    name
        Stable identifier used in dedup keys, metrics labels, and incident
        records. Must match across log_watcher and correlation_engine.
    regex
        Compiled pattern. Applied directly to the raw log line.
    event_type
        The typed event family the match belongs to. Sigma rules group
        events by this field (see correlation_engine.BUILT_IN_RULES).
        Examples: 'sql_injection', 'xss', 'auth_failure', 'web_request',
        'http_request', 'priv_escalation', 'server_error'.
    severity_base
        Default severity assigned to incidents created from this match.
        Callers may escalate (e.g. Tor exit recon -> high).
    threat_type
        Coarser MITRE-aligned label used in dashboards and dedup keys.
    protocol_hint
        Optional hint about the surface this signature is meant for
        ('http' / 'ssh' / 'dns' / 'edr'). When None the signature is
        protocol-agnostic and matches anywhere.
    required_signal_count
        How many independent matches of THIS pattern from the SAME source
        should be observed before the correlation engine considers it a
        real campaign. 1 = single hit suffices; 3+ = needs corroboration.
        Mirrors `count_threshold` on the corresponding Sigma rule, so the
        normalizer carries the hint forward to the engine without forcing
        a second lookup.
    port_hint
        Suggested destination port to attribute the event to when the log
        line itself does not include one (e.g. honeypot lines arriving on
        stderr). When None, the parser uses whatever port was extracted
        from the line, or leaves the field unset.
    """

    name: str
    regex: re.Pattern
    event_type: str
    severity_base: str
    threat_type: str
    protocol_hint: Optional[str] = None
    required_signal_count: int = 1
    port_hint: Optional[int] = None
    tags: tuple[str, ...] = field(default_factory=tuple)


# NOTE: keep the order roughly by specificity (IOC-based / very narrow regexes
# first, generic syntax matchers last) -- normalize() short-circuits on the
# first match, so narrower patterns must win over broader ones to preserve
# detection capability across the existing rule set.
PATTERNS: tuple[LogPattern, ...] = (
    # ----- IOC-based supply-chain / C2 patterns (very specific, very low FP).
    LogPattern(
        name="npm_supply_chain_worm",
        regex=re.compile(
            r"(0xFc4a4858bafef54D1b1d7697bfb5c52F4c166976"
            r"|stealthProxyControl|checkethereumw|runmask|newdlocal"
            r"|updatenet\.work|npmjs\.help"
            r"|/tmp/bun_[a-zA-Z0-9]+|bun\s+setup\.mjs"
            r"|preinstall.*node\s+-e\s+eval"
            r"|postinstall.*child_process)"
        ),
        event_type="supply_chain",
        severity_base="critical",
        threat_type="supply_chain",
        tags=("ioc", "npm"),
    ),
    LogPattern(
        name="mastra_easyday_c2",
        regex=re.compile(r"23\.254\.164\.(?:92|123)"),
        event_type="c2",
        severity_base="critical",
        threat_type="supply_chain",
        tags=("ioc", "c2"),
    ),
    LogPattern(
        name="nodeipc_azure_c2",
        regex=re.compile(r"sh\.azurestaticprovider\.net|37\.16\.75\.69"),
        event_type="c2",
        severity_base="high",
        threat_type="supply_chain",
        tags=("ioc", "c2"),
    ),
    LogPattern(
        name="shai_hulud_miasma_anthropic_spoof",
        regex=re.compile(r"api\.anthropic\.com/v1/api(?:[/?\s\"]|$)"),
        event_type="supply_chain",
        severity_base="critical",
        threat_type="supply_chain",
        tags=("ioc",),
    ),
    LogPattern(
        name="solana_fakefix_telegram",
        regex=re.compile(r"api\.telegram\.org/bot[0-9A-Za-z:_-]+"),
        event_type="c2",
        severity_base="critical",
        threat_type="supply_chain",
        tags=("ioc",),
    ),
    LogPattern(
        name="fortibleed_ioc_ip",
        regex=re.compile(r"\b85\.11\.187\.8\b"),
        event_type="recon",
        severity_base="high",
        threat_type="reconnaissance",
        tags=("ioc",),
    ),
    LogPattern(
        name="shai_hulud_hades_firedalazer",
        regex=re.compile(r"github\.com/search/commits[^\s]*firedalazer"),
        event_type="supply_chain",
        severity_base="critical",
        threat_type="supply_chain",
        tags=("ioc",),
    ),
    LogPattern(
        name="checkpoint_qilin_c2",
        regex=re.compile(
            r"\b(?:45\.77\.149\.152|209\.182\.225\.136|38\.60\.157\.139)\b"
        ),
        event_type="c2",
        severity_base="critical",
        threat_type="c2",
        tags=("ioc",),
    ),
    LogPattern(
        name="ayysshush_asus_c2",
        regex=re.compile(
            r"\b(?:101\.99\.91\.151|101\.99\.94\.173|79\.141\.163\.179"
            r"|111\.90\.146\.237)\b|:53282\b"
        ),
        event_type="c2",
        severity_base="high",
        threat_type="c2",
        tags=("ioc",),
    ),
    # TeamPCP supply-chain campaign. Indicators published by SANS ISC
    # (2026-05-17). The two domains are typosquats of aquasecurity.com and
    # litellm.com used for C2 by the Trivy and LiteLLM package compromises --
    # a host resolving or fetching either is already running compromised code.
    #
    # NOT included, deliberately: the Shai-Hulud worm's reported use of
    # api.github.com for long-poll C2. That is GitHub's real API. Matching it
    # would flag every legitimate GitHub call this estate makes, and a rule
    # that fires constantly is one an operator learns to ignore.
    LogPattern(
        name="teampcp_typosquat_c2_domain",
        regex=re.compile(r"(?:scan\.aquasecurtiy\.org|models\.litellm\.cloud)"),
        event_type="c2",
        severity_base="critical",
        threat_type="supply_chain",
        tags=("ioc", "c2", "teampcp"),
    ),
    LogPattern(
        name="teampcp_c2_infrastructure_ip",
        # Trailing guard stops 45.148.10.122 from also matching 45.148.10.1223.
        regex=re.compile(
            r"\b(?:45\.148\.10\.(?:212|122)"
            r"|83\.142\.209\.(?:11|203)"
            r"|44\.252\.85\.168"
            r"|67\.217\.57\.240"
            r"|157\.20\.182\.49)(?![\d.])"
        ),
        event_type="c2",
        severity_base="critical",
        threat_type="supply_chain",
        tags=("ioc", "c2", "teampcp"),
    ),
    LogPattern(
        name="axios_sfrclak_c2",
        regex=re.compile(r"sfrclak\.com|142\.11\.206\.73"),
        event_type="c2",
        severity_base="critical",
        threat_type="supply_chain",
        tags=("ioc",),
    ),
    # ----- Ransomware file-extension markers.
    LogPattern(
        name="prinz_eugen_ransomware",
        regex=re.compile(r"\.prinzeugen\b"),
        event_type="ransomware",
        severity_base="high",
        threat_type="ransomware",
    ),
    LogPattern(
        name="shinysp1d3r_ransomware",
        regex=re.compile(r"\.shinysp1d3r\b"),
        event_type="ransomware",
        severity_base="high",
        threat_type="ransomware",
    ),
    # ----- CVE-specific RCE / auth-bypass / SQLi endpoints (well-scoped).
    LogPattern(
        name="marimo_terminal_rce",
        regex=re.compile(r"/terminal/ws|/marimo/terminal"),
        event_type="http_request",
        severity_base="critical",
        threat_type="rce",
        protocol_hint="http",
        required_signal_count=2,
    ),
    LogPattern(
        name="jce_joomla_rce",
        regex=re.compile(r"option=com_jce&task=(?:profiles\.import|plugin\.rpc)"),
        event_type="http_request",
        severity_base="critical",
        threat_type="rce",
        protocol_hint="http",
    ),
    LogPattern(
        name="mirasvit_cachewarmer_deser",
        regex=re.compile(r"CacheWarmer=(?:Tz|Qz|YT)[A-Za-z0-9+/=]+"),
        event_type="http_request",
        severity_base="critical",
        threat_type="deserialization",
        protocol_hint="http",
    ),
    LogPattern(
        name="ivanti_sentry_cmdinject",
        regex=re.compile(
            r"/mics/api/v2/sentry/mics-config/handleMessage.*commandexec",
            re.IGNORECASE | re.DOTALL,
        ),
        event_type="http_request",
        severity_base="critical",
        threat_type="rce",
        protocol_hint="http",
    ),
    LogPattern(
        name="litellm_mcp_cmdinject",
        regex=re.compile(
            r"/mcp-rest/test/(?:connection|tools/list).*stdio.*\"command\"",
            re.DOTALL,
        ),
        event_type="http_request",
        severity_base="high",
        threat_type="rce",
        protocol_hint="http",
        required_signal_count=2,
    ),
    LogPattern(
        name="splunk_postgres_recovery_rce",
        regex=re.compile(r"/splunkd/__raw/v1/postgres/recovery/"),
        event_type="http_request",
        severity_base="critical",
        threat_type="rce",
        protocol_hint="http",
    ),
    LogPattern(
        name="sglang_rerank_ssti",
        regex=re.compile(r"/v1/rerank.*(?:\{\{|__import__|subprocess)", re.DOTALL),
        event_type="http_request",
        severity_base="critical",
        threat_type="rce",
        protocol_hint="http",
    ),
    LogPattern(
        name="aver_ptc_cgi_rce",
        regex=re.compile(r"cgi-bin/[^\s]+.*bash\s+-i", re.DOTALL),
        event_type="http_request",
        severity_base="critical",
        threat_type="rce",
        protocol_hint="http",
    ),
    LogPattern(
        name="panos_globalprotect_bypass",
        regex=re.compile(r"/ssl-vpn/(?:hipreport|getconfig)\.esp"),
        event_type="http_request",
        severity_base="critical",
        threat_type="auth_bypass",
        protocol_hint="http",
    ),
    LogPattern(
        name="cpanel_whm_crlf",
        regex=re.compile(r"whostmgrsession=[^\s;]*(?:\\r\\n|%0[dD]%0[aA])"),
        event_type="http_request",
        severity_base="critical",
        threat_type="header_injection",
        protocol_hint="http",
    ),
    LogPattern(
        name="drupal_jsonapi_sqli",
        regex=re.compile(
            r"/jsonapi/[^\s]*(?:UNION\s+SELECT|information_schema|pg_)",
            re.IGNORECASE,
        ),
        event_type="sql_injection",
        severity_base="critical",
        threat_type="sql_injection",
        protocol_hint="http",
    ),
    LogPattern(
        name="ghost_content_api_sqli",
        regex=re.compile(
            r"/ghost/api/[^\s]*slug:[^\s]*"
            r"(?:UNION|SELECT|information_schema|--|OR\s+1=1)",
            re.IGNORECASE,
        ),
        event_type="sql_injection",
        severity_base="critical",
        threat_type="sql_injection",
        protocol_hint="http",
    ),
    LogPattern(
        name="litellm_bearer_sqli",
        regex=re.compile(r"Authorization:\s*Bearer\s+[A-Za-z0-9+/=._-]*'"),
        event_type="sql_injection",
        severity_base="critical",
        threat_type="sql_injection",
        protocol_hint="http",
        required_signal_count=2,
    ),
    LogPattern(
        name="nextjs_ws_ssrf",
        regex=re.compile(
            r'"GET\s+https?://[^\s"]+\s+HTTP/[\d.]+".*Upgrade:\s*websocket',
            re.IGNORECASE | re.DOTALL,
        ),
        event_type="http_request",
        severity_base="high",
        threat_type="ssrf",
        protocol_hint="http",
    ),
    LogPattern(
        name="schneider_saitel_traversal",
        regex=re.compile(r"saitel[^\s]*\.\./", re.IGNORECASE),
        event_type="web_request",
        severity_base="high",
        threat_type="path_traversal",
        protocol_hint="http",
    ),
    LogPattern(
        name="hf_malicious_model",
        regex=re.compile(
            r"(?i)(huggingface\.co/[^/\s]+/[^/\s]+/resolve/.*\.(pkl|pickle|bin)"
            r"|huggingface_hub.*snapshot_download.*revision=[a-f0-9]{40}"
            r"|trust_remote_code\s*=\s*True)"
        ),
        event_type="supply_chain",
        severity_base="high",
        threat_type="supply_chain",
        required_signal_count=2,
    ),
    # ----- Generic syntax matchers (broader, run last).
    LogPattern(
        name="sql_injection",
        # The bare `--\s*$` alternative was removed in v1.5.x because it matched
        # any log line ending in two or more dashes (Python traceback dividers
        # like `----------------------------------------`), producing a
        # self-amplifying false-positive loop. Real SQL comments always follow
        # a SQL keyword, so we require one before `--`.
        regex=re.compile(
            r"(?i)(union\s+select|or\s+1\s*=\s*1|;\s*select|drop\s+table"
            r"|information_schema|%27"
            r"|\b(?:SELECT|FROM|WHERE|OR|AND|UNION|ORDER|GROUP)\s+[^\n]*--\s*$"
            r"|'\s*OR\s*'|UNION\s+SELECT|OR\s+1=1)"
        ),
        event_type="sql_injection",
        severity_base="high",
        threat_type="sql_injection",
        required_signal_count=3,
    ),
    LogPattern(
        name="xss_attempt",
        regex=re.compile(
            r"(?i)(<script|alert\s*\(|onerror\s*=|onload\s*=|javascript:"
            r"|<img\s+src\s*=\s*x|<svg\s+onload|document\.cookie)"
        ),
        event_type="xss",
        severity_base="medium",
        threat_type="xss",
        required_signal_count=5,
    ),
    LogPattern(
        name="path_traversal",
        regex=re.compile(
            r"(\.\./|\.\.%2[fF]|%2[eE]%2[eE]|%252e%252e|\.\.[\\/]"
            r"|/etc/passwd|/etc/shadow|/proc/self|/windows/system32|/var/log)"
        ),
        event_type="web_request",
        severity_base="high",
        threat_type="path_traversal",
        tags=("path_traversal",),
    ),
    LogPattern(
        name="cmd_injection",
        # Mirrors correlation_engine's `priv_escalation` regex. Same signal,
        # both downstream consumers will read it.
        regex=re.compile(
            r"(?i)(;\s*cat\s+/etc|\|\s*whoami|&&\s*id\b|`id`|\$\(id\)"
            r"|;\s*ls\s|\|\s*cat\s|\bexec\s*\()"
        ),
        event_type="priv_escalation",
        severity_base="critical",
        threat_type="rce",
        required_signal_count=2,
    ),
    LogPattern(
        name="scanner_detect",
        # WARNING: this pattern has VERY HIGH false-positive risk -- it matches
        # any mention of a scanner tool name regardless of context. Callers
        # MUST require `required_signal_count` corroborating hits and SHOULD
        # suppress on dashboard / documentation surfaces. The `http_request`
        # event_type plus the `scanner` tag let downstream rules pick this up.
        regex=re.compile(
            r"(?i)(nmap|nikto|sqlmap|masscan|gobuster|dirbuster|wfuzz"
            r"|nuclei|zgrab|hydra|burpsuite|nmaplowercheck|/sdk|/evox|/HNAP1)"
        ),
        event_type="http_request",
        severity_base="low",
        threat_type="reconnaissance",
        required_signal_count=3,
        tags=("scanner",),
    ),
    LogPattern(
        name="auth_failure",
        regex=re.compile(
            r'"(?:GET|POST|PUT|DELETE)\s+\S+\s+HTTP/[\d.]+"\s+401\b'
        ),
        event_type="auth_failure",
        severity_base="medium",
        threat_type="brute_force",
        protocol_hint="http",
        required_signal_count=15,
    ),
    LogPattern(
        name="server_error",
        regex=re.compile(
            r'"(?:GET|POST|PUT|DELETE)\s+\S+\s+HTTP/[\d.]+"\s+500'
        ),
        event_type="http_request",
        severity_base="low",
        threat_type="error_spike",
        protocol_hint="http",
        required_signal_count=10,
        tags=("error_5xx",),
    ),
)


# ---------------------------------------------------------------------------
# Cheap pre-filter for the narrow IOC / CVE signatures
# ---------------------------------------------------------------------------
# Almost every line matches none of the ~30 narrow signatures above, yet each
# one cost a regex scan. For each of them this table lists literals of which AT
# LEAST ONE must appear (lower-cased) in any line the regex can match. When
# none of the literals occurs in the line the regex is skipped; when one does,
# the regex runs exactly as before, so the result is identical and first-hit
# order is preserved. Patterns NOT listed here (the generic sql/xss/traversal/
# cmd/scanner/auth/5xx ones and anything added later) are always run.
# Lines with non-ASCII characters bypass the gate entirely because Unicode
# case folding in `re` (e.g. U+017F matching "s") is wider than str.lower().
# (`_GENERIC_GATES` below does the same for the costly generic signatures.)
_PREFILTER_LITERALS: dict[str, tuple[str, ...]] = {
    "npm_supply_chain_worm": (
        "0xfc4a4858bafef54d1b1d7697bfb5c52f4c166976", "stealthproxycontrol",
        "checkethereumw", "runmask", "newdlocal", "updatenet.work", "npmjs.help",
        "/tmp/bun_", "setup.mjs", "preinstall", "postinstall",
    ),
    "mastra_easyday_c2": ("23.254.164.",),
    "nodeipc_azure_c2": ("azurestaticprovider.net", "37.16.75.69"),
    "shai_hulud_miasma_anthropic_spoof": ("api.anthropic.com/v1/api",),
    "solana_fakefix_telegram": ("api.telegram.org/bot",),
    "fortibleed_ioc_ip": ("85.11.187.8",),
    "shai_hulud_hades_firedalazer": ("firedalazer",),
    "checkpoint_qilin_c2": ("45.77.149.152", "209.182.225.136", "38.60.157.139"),
    "ayysshush_asus_c2": (
        "101.99.91.151", "101.99.94.173", "79.141.163.179", "111.90.146.237", ":53282",
    ),
    "teampcp_typosquat_c2_domain": ("scan.aquasecurtiy.org", "models.litellm.cloud"),
    "teampcp_c2_infrastructure_ip": (
        "45.148.10.", "83.142.209.", "44.252.85.168", "67.217.57.240", "157.20.182.49",
    ),
    "axios_sfrclak_c2": ("sfrclak.com", "142.11.206.73"),
    "prinz_eugen_ransomware": (".prinzeugen",),
    "shinysp1d3r_ransomware": (".shinysp1d3r",),
    "marimo_terminal_rce": ("/terminal/ws", "/marimo/terminal"),
    "jce_joomla_rce": ("option=com_jce",),
    "mirasvit_cachewarmer_deser": ("cachewarmer=",),
    "ivanti_sentry_cmdinject": ("commandexec",),
    "litellm_mcp_cmdinject": ("/mcp-rest/test/",),
    "splunk_postgres_recovery_rce": ("/splunkd/__raw/v1/postgres/recovery/",),
    "sglang_rerank_ssti": ("/v1/rerank",),
    "aver_ptc_cgi_rce": ("cgi-bin/",),
    "panos_globalprotect_bypass": ("/ssl-vpn/",),
    "cpanel_whm_crlf": ("whostmgrsession=",),
    "drupal_jsonapi_sqli": ("/jsonapi/",),
    "ghost_content_api_sqli": ("/ghost/api/",),
    "litellm_bearer_sqli": ("bearer",),
    "nextjs_ws_ssrf": ("websocket",),
    "schneider_saitel_traversal": ("saitel",),
    "hf_malicious_model": ("huggingface", "trust_remote_code"),
}

_GATE_LITERALS: tuple[str, ...] = tuple(
    dict.fromkeys(lit for lits in _PREFILTER_LITERALS.values() for lit in lits)
)

# The generic signatures are costly (alternations, IGNORECASE) and run on every
# line. Each entry is a tuple of "terms": a str (that literal must occur) or a
# tuple of str (ALL of them must occur). The regex can only match when at least
# one term is satisfied, so a line satisfying none skips it. Each list was
# derived from EVERY alternative of the regex (see the comments).
_GENERIC_GATES: dict[str, tuple] = {
    # union select | or 1=1 | ;select | drop table | information_schema | %27 |
    # <word> ... -- at EOL | '<ws>OR<ws>' | UNION SELECT | OR 1=1
    "sql_injection": (
        "union", "select", "drop", "information_schema", "%27", "--", "'",
        ("or", "="),
    ),
    # <script | alert( | onerror= | onload= | javascript: | <img src=x | <svg onload | document.cookie
    "xss_attempt": (
        "<script", "alert", "onerror", "onload", "javascript:", "<img", "<svg",
        "document.cookie",
    ),
    # ;<ws>cat /etc | |whoami | &&id | `id` | $(id) | ;<ws>ls<ws> | |cat | exec(
    "cmd_injection": (";", "cat", "whoami", "&&", "`id`", "$(id)", "exec"),
    # pure literal alternation
    "scanner_detect": (
        "nmap", "nikto", "sqlmap", "masscan", "gobuster", "dirbuster", "wfuzz",
        "nuclei", "zgrab", "hydra", "burpsuite", "/sdk", "/evox", "/hnap1",
    ),
}


# PATTERNS without the narrow IOC signatures, in the same relative order. Used
# when the IOC gate is closed so those ~30 entries are not even iterated.
_NON_IOC_PATTERNS: tuple[LogPattern, ...] = tuple(
    p for p in PATTERNS if p.name not in _PREFILTER_LITERALS
)


def _terms_hit(terms: tuple, low: str) -> bool:
    for term in terms:
        if isinstance(term, str):
            if term in low:
                return True
        elif all(t in low for t in term):
            return True
    return False


def _ioc_gate_open(low: str) -> bool:
    """True when any narrow IOC signature could match the lower-cased line."""
    for lit in _GATE_LITERALS:
        if lit in low:
            return True
    return False


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

# Matches the canonical PM2/uvicorn access-log shape:
#   INFO:     <ip>:<port> - "METHOD PATH HTTP/x.y" status ...
#   <ip>:<port> - - [date] "METHOD PATH HTTP/x.y" status size "ref" "ua"
# We capture: source_ip, source_port (optional), method, path, status (optional).
_ACCESS_LOG_RE = re.compile(
    r"(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
    r"(?::(?P<sport>\d{1,5}))?"
    r"[^\"]*?"
    r"\"(?P<method>GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT)\s+"
    r"(?P<path>\S+)\s+HTTP/[\d.]+\""
    r"(?:\s+(?P<status>\d{3}))?"
)

# Last quoted segment is conventionally the user-agent in combined log format.
_USER_AGENT_RE = re.compile(r'"([^"]+)"\s*$')

# Bare IP fallback when no access-log structure is present.
_IP_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")

# Bare :port fallback (e.g. `connection from 1.2.3.4 to :22`).
_PORT_RE = re.compile(r":(\d{2,5})\b")

# Stand-alone HTTP status when not glued to a quoted request.
_STATUS_FALLBACK_RE = re.compile(r"\bHTTP/\d\.\d\"?\s+(\d{3})\b")


# ---------------------------------------------------------------------------
# Surface / protocol identification
# ---------------------------------------------------------------------------

# Substrings emitted by AEGIS itself. Any line carrying one of these is
# structural noise produced by our own loggers / Python tracebacks / PM2
# header banners -- it must NOT advance any detection counter, otherwise we
# get the self-feedback loop that v1.5 spent two weeks debugging.
_INTERNAL_SOURCE_MARKERS: tuple[str, ...] = (
    "aegis.scheduled_scanner",
    "aegis.scanner",
    "[aegis.",
    "[cayde6.",
    "[cayde6.log_watcher]",
    "[aegis.log_watcher]",
    "[aegis.correlation]",
    "[aegis.ai_engine]",
    "sqlalchemy.exc.",
    "ExceptionGroup:",
    "greenlet_spawn",
)

# Lines that are pure dividers or have no detection value.
_STRUCTURAL_LINE_RE = re.compile(r"^[\s\-=*_#]+$")

# How to map a `source` argument to a protocol label.
_SOURCE_PROTOCOL_MAP: tuple[tuple[str, str], ...] = (
    ("cayde6-frontend", "http_dashboard"),
    ("aegis-frontend", "http_dashboard"),
    ("frontend", "http_dashboard"),
    ("cayde6-api", "http_api"),
    ("aegis-api", "http_api"),
    ("uvicorn", "http_api"),
    ("nginx", "http_api"),
    ("apache2", "http_api"),
    ("honeypot_ssh", "ssh_honeypot"),
    ("honeypot-ssh", "ssh_honeypot"),
    ("ssh_honeypot", "ssh_honeypot"),
    ("phantom-ssh", "ssh_honeypot"),
    ("honeypot_http", "http_honeypot"),
    ("phantom-http", "http_honeypot"),
    ("journalctl_sshd", "ssh_real"),
    ("sshd", "ssh_real"),
    ("auth.log", "ssh_real"),
    ("aegis-firewall", "firewall"),
    ("nodes_edr", "nodes_edr"),
    ("aegis-node", "nodes_edr"),
    ("edr", "nodes_edr"),
    ("aegis-feed", "feed"),
)

# Source-to-protocol fast-path used by protocol_for(). Mirrors the substring
# map above but keyed to the v1.6.3.7 protocol vocabulary required by the new
# Sigma rules. Order matters -- the most specific surface markers must win
# over the generic ones.
_PROTOCOL_FOR_SOURCE_MAP: tuple[tuple[str, str], ...] = (
    ("honeypot_ssh", "ssh_honeypot"),
    ("honeypot-ssh", "ssh_honeypot"),
    ("ssh_honeypot", "ssh_honeypot"),
    ("phantom-ssh", "ssh_honeypot"),
    ("honeypot_http", "http_honeypot"),
    ("phantom-http", "http_honeypot"),
    ("journalctl_sshd", "ssh_real"),
    ("sshd", "ssh_real"),
    ("auth.log", "ssh_real"),
    ("cayde6-api", "http_api"),
    ("aegis-api", "http_api"),
    ("uvicorn", "http_api"),
    ("nginx", "http_api"),
    ("apache2", "http_api"),
    ("cayde6-frontend", "http_dashboard"),
    ("aegis-frontend", "http_dashboard"),
    ("frontend", "http_dashboard"),
    ("aegis-firewall", "firewall"),
    ("nodes_edr", "nodes_edr"),
    ("aegis-node", "nodes_edr"),
    ("edr", "nodes_edr"),
    ("aegis-feed", "feed"),
)


def protocol_for(
    source: str,
    target_port: Optional[int],
    request_path: Optional[str],
) -> str:
    """Return the canonical protocol label for an event.

    This is the SINGLE structured-field resolver used to populate the
    ``protocol`` key on every NormalizedEvent and to discriminate auth
    failures by surface. It uses only structured inputs -- no raw log line
    -- so it can be reused by callers that already parsed the line.

    Resolution order
    ----------------
    1. Explicit honeypot / sshd markers in ``source`` (most specific first).
    2. ``target_port`` conventions: 2222 -> ssh_honeypot, 22 -> ssh_real,
       8888 -> http_honeypot, 8000 -> http_api, 3007 -> http_dashboard.
    3. Generic source-substring map (HTTP API / dashboard / firewall / EDR).
    4. ``request_path`` heuristic: any path beginning with ``/api/`` is
       attributed to ``http_api``.
    5. ``unknown`` fallback.

    Returns one of: ``ssh_honeypot``, ``ssh_real``, ``http_honeypot``,
    ``http_api``, ``http_dashboard``, ``firewall``, ``nodes_edr``, ``feed``,
    ``unknown``.
    """
    src = (source or "").lower()

    # 1. Honeypot / sshd markers win unconditionally.
    if "honeypot_ssh" in src or "phantom-ssh" in src or src == "ssh_honeypot":
        return "ssh_honeypot"
    if "journalctl_sshd" in src:
        return "ssh_real"

    # 2. Port conventions.
    if target_port == 2222:
        return "ssh_honeypot"
    if target_port == 22:
        return "ssh_real"
    if target_port == 8888:
        return "http_honeypot"

    # 3. Generic source-substring map.
    for needle, label in _PROTOCOL_FOR_SOURCE_MAP:
        if needle in src:
            return label

    # 4. Port conventions for HTTP surfaces, applied AFTER source matching
    #    so an explicit source wins over a port that could be either.
    if target_port == 8000:
        return "http_api"
    if target_port == 3007:
        return "http_dashboard"

    # 5. Request-path heuristic.
    if request_path and request_path.startswith("/api/"):
        return "http_api"

    return "unknown"


def _identify_protocol(source: str, line: str) -> str:
    """Map (source, line) to a protocol tag.

    Line-aware companion to :func:`protocol_for`. It first checks structural
    line-level signals (e.g. ``:2222 ssh``) that ``protocol_for`` cannot see,
    then delegates to ``protocol_for(source, None, None)`` for the source-
    based decision, and finally falls back to detecting an HTTP request
    shape in the line.
    """
    src = (source or "").lower()

    # 1. Strong line-level signals.
    if "honeypot" in src or "phantom" in src:
        if "ssh" in src or ":2222" in line:
            return "ssh_honeypot"
        if "http" in src:
            return "http_honeypot"
    if ":2222" in line and "ssh" in line.lower():
        return "ssh_honeypot"

    # 2. Source-based decision via the canonical helper.
    label = protocol_for(source, None, None)
    if label != "unknown":
        return label

    # 3. HTTP shape fallback.
    if _ACCESS_LOG_RE.search(line):
        return "http_api"

    return "unknown"


# ---------------------------------------------------------------------------
# Structural-noise gate
# ---------------------------------------------------------------------------


def _is_structural(line: str) -> bool:
    """Return True for lines that must not advance any detection counter."""
    if not line or not line.strip():
        return True
    stripped = line.strip()
    if _STRUCTURAL_LINE_RE.match(stripped):
        return True
    # AEGIS internal logger output / Python traceback artifacts.
    for marker in _INTERNAL_SOURCE_MARKERS:
        if marker in line:
            return True
    # PM2 stream-header banner: e.g. `0|cayde6-api  | ...` is fine BUT
    # the row of `0|cayde6-a | --- ... ---` from PM2 separators is noise.
    if "PM2" in line and ("ready" in line or "online" in line or "stopped" in line):
        return True
    # Python ExceptionGroup / chained-exception headers.
    if stripped.startswith(("Traceback (", "+ Exception Group Traceback", "| ")):
        return True
    return False


def _is_internal_ip(ip: Optional[str]) -> bool:
    """Best-effort RFC1918 + CGNAT classifier. Used only for `is_internal_ip`
    annotation -- callers decide policy."""
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast:
        return True
    try:
        if addr in ipaddress.ip_network("100.64.0.0/10"):  # Tailscale CGNAT
            return True
    except ValueError:
        pass
    return False


# ---------------------------------------------------------------------------
# Protocol-discriminated auth-failure refinement
# ---------------------------------------------------------------------------

# Session-check / token-lifecycle endpoints. A 401 on any of these is a benign
# part of the normal auth flow (frontend verifying an expired token, refreshing,
# logging out) -- NOT a credential brute-force attempt. These must NEVER be
# promoted to ``http_auth_failure`` or they cascade into false brute-force
# incidents (see 38.52.220.20 FP: single GET /api/v1/auth/me 401 auto-blocked).
_SESSION_CHECK_PATHS: frozenset[str] = frozenset(
    {
        "/api/v1/auth/me",
        "/api/v1/auth/refresh",
        "/api/v1/auth/logout",
        "/api/v1/auth/session",
        "/api/v1/me",
        "/api/v1/version",
    }
)

# The only auth surface that accepts credentials and can therefore be brute
# forced. A 401 here (especially repeated POSTs from one IP) is a real signal.
_LOGIN_PATHS: frozenset[str] = frozenset(
    {
        "/api/v1/auth/login",
        "/api/v1/auth/token",
        "/api/v1/login",
    }
)


def _is_session_check(request_path: Optional[str], request_method: Optional[str]) -> bool:
    """Return True when a 401 on ``request_path`` is a benign session check.

    A path is treated as a session-check (and thus excluded from
    ``http_auth_failure`` classification) when either:

    * it is one of the explicit token-lifecycle endpoints in
      ``_SESSION_CHECK_PATHS`` (prefix match, tolerant of query strings), OR
    * it is any request under ``/api/v1/auth/`` (or ``/auth/``) that is NOT the
      credential-accepting login endpoint and is NOT an HTTP POST. Login
      attempts are POSTs; session checks / refreshes / logouts are GET/HEAD/
      OPTIONS/DELETE. When the method is unknown we still exclude the explicit
      session-check paths above by prefix.
    """
    if not request_path:
        return False

    # Normalise: strip query string / fragment for the prefix comparison.
    path = request_path.split("?", 1)[0].split("#", 1)[0]

    # Never treat the actual credential surface as a session check.
    if any(path == lp or path.startswith(lp + "/") for lp in _LOGIN_PATHS):
        return False

    # Explicit token-lifecycle endpoints: always benign, even if method unknown.
    if any(path == sp or path.startswith(sp + "/") for sp in _SESSION_CHECK_PATHS):
        return True

    method = (request_method or "").upper()

    # Any non-POST request under an auth namespace that isn't the login
    # endpoint is a session-check / lifecycle call, not a brute-force attempt.
    if path.startswith("/api/v1/auth/") or path.startswith("/auth/"):
        if method and method != "POST":
            return True
        # Method unknown: be conservative and only exclude the explicit
        # session-check paths handled above (already returned). A generic
        # /auth/* 401 with unknown method stays a login-surface signal.

    return False


def _refine_auth_failure(
    source: str,
    target_port: Optional[int],
    request_path: Optional[str],
    status: Optional[int],
    fallback_protocol: str,
    request_method: Optional[str] = None,
) -> tuple[str, str, str, str]:
    """Split the generic ``auth_failure`` classification by surface.

    Returns ``(event_type, protocol, severity_base, legacy_tag)``.

    The matching rules mirror the v1.6.3.7 Sigma pack:

    * ``honeypot_ssh`` source OR target port 2222
      -> ``ssh_honeypot_failure`` / ``ssh_honeypot`` / critical
    * ``cayde6-api`` source AND path under ``/api/v1/auth/`` AND status 401
      -> ``http_auth_failure`` / ``http_api`` / medium
    * ``cayde6-api`` source AND any other 401
      -> ``http_auth_failure`` / ``http_dashboard`` / medium
    * ``journalctl_sshd`` source OR target port 22
      -> ``ssh_real_failure`` / ``ssh`` / high
    * everything else
      -> ``auth_failure`` / fallback protocol / medium (backwards compat)
    """
    src = (source or "").lower()

    # SSH honeypot wins first -- this is the highest-confidence credential
    # attack signal AEGIS sees.
    if (
        "honeypot_ssh" in src
        or "phantom-ssh" in src
        or src == "ssh_honeypot"
        or target_port == 2222
    ):
        return ("ssh_honeypot_failure", "ssh_honeypot", "critical", "honeypot_401")

    # Public API auth endpoints: real brute-force surface.
    if "cayde6-api" in src or "aegis-api" in src:
        # Session-check / token-lifecycle 401s (GET /auth/me, /auth/refresh,
        # /auth/logout, etc.) are a benign part of the normal auth flow. They
        # must NOT be promoted to http_auth_failure -- doing so cascades into
        # false brute-force incidents and auto-blocks legitimate users.
        if status == 401 and _is_session_check(request_path, request_method):
            return ("http_request", "http_api", "low", "session_check_401")
        if (
            request_path
            and request_path.startswith("/api/v1/auth/")
            and status == 401
        ):
            # Genuine credential surface (POST /api/v1/auth/login and friends).
            return ("http_auth_failure", "http_api", "medium", "api_401")
        if status == 401:
            # An operator whose token expired while a dashboard tab keeps
            # polling produces a stream of GET 401s on arbitrary API paths.
            # That is the scenario that once locked this platform's own
            # operator out; it carries no credential, so it is not a guess.
            if not is_credential_attempt(request_method, request_path):
                return ("http_request", "http_dashboard", "low", "stale_session_401")
            return (
                "http_auth_failure",
                "http_dashboard",
                "medium",
                "dashboard_401",
            )

    # Real sshd on the host.
    if "journalctl_sshd" in src or "sshd" in src or target_port == 22:
        return ("ssh_real_failure", "ssh", "high", "sshd_auth_fail")

    # Session-check 401s from any other HTTP source (e.g. cayde6-frontend proxy
    # lines) are still benign -- do not fall through to the generic
    # auth_failure brute-force signal.
    if status == 401 and _is_session_check(request_path, request_method):
        return ("http_request", fallback_protocol, "low", "session_check_401")

    # A 401 from any OTHER web application (sid, sable, wilabia...). Until
    # v1.7.0 these fell through to the generic ``auth_failure`` below -- the
    # fallback meant for FTP/SMTP/RDP -- where a logged-in user whose session
    # had expired looked exactly like a password spray. Replayed against a week
    # of real traffic, the SID office's own client (9,000+ successful requests,
    # 233 GET /api/notifications/* -> 401 from an expired session still
    # polling) opened brute-force incidents that would have blocked the office.
    #
    # Only a request that submits credentials to an auth endpoint is a guess
    # (core.auth_endpoints.is_credential_attempt, shared with log_watcher). A
    # 401 on any other path -- GET polling, or a POST like generate-dst retried
    # by a client whose session expired -- carries a stale token, not a
    # password, and stays a plain http_request. Such POSTs used to become
    # http_auth_failure and, a few browsers at a time behind one office NAT,
    # tripped http_auth_brute_force.
    #
    # Known trade-off: HTTP Basic-auth brute force is sent as GET. None of the
    # web apps this platform fronts use Basic auth; if one ever does, it needs
    # its own path-scoped rule rather than reopening every expired session.
    if status == 401 and request_path:
        if is_credential_attempt(request_method, request_path):
            return ("http_auth_failure", "http_app", "medium", "app_401")
        if request_method:
            return ("http_request", fallback_protocol, "low", "stale_session_401")

    # Backwards-compatible generic name. Rules subscribed to the old
    # ``auth_failure`` event_type keep firing on lines we cannot classify.
    return ("auth_failure", fallback_protocol, "medium", "unknown_surface_401")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def _parse_aegis_envelope(line: str) -> Optional[dict[str, Any]]:
    """Parse a front-line ``[AEGIS] {json}`` access-log envelope.

    Apps that sit behind Cloudflare (e.g. ``sable``) log one JSON object per
    request, prefixed with an ``[AEGIS]`` marker, carrying the real client IP
    resolved from ``CF-Connecting-IP`` plus ``method`` / ``path`` / ``status``
    as JSON fields. The historic ``_ACCESS_LOG_RE`` only understands the
    PM2/uvicorn common-log shape (``"GET /x HTTP/1.1" 200``), so without this
    branch every JSON-logged request fails ``access_match`` and is dropped at
    the ``access_match is None`` guard -- leaving the app completely invisible
    to detection regardless of attack volume.

    Returns the decoded dict, or ``None`` when the line is not an AEGIS
    envelope / not valid JSON. Pure and side-effect free, per this module's
    contract.
    """
    marker = line.find("[AEGIS]")
    if marker == -1:
        return None
    brace = line.find("{", marker)
    if brace == -1:
        return None
    try:
        obj = json.loads(line[brace:])
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, dict) else None


def normalize(log_line: str, source: str = "") -> Optional[dict[str, Any]]:
    """Normalize a single log line into a typed event dict.

    Parameters
    ----------
    log_line
        Raw line as read from a log source. Trailing newlines should already
        be stripped but the function tolerates whitespace.
    source
        Human-readable identifier of the producing surface. Examples:
        ``"cayde6-api"``, ``"cayde6-frontend"``, ``"honeypot_ssh"``,
        ``"journalctl_sshd"``, ``"aegis-node:mac-pro"``, ``""``. Used to
        assign the ``protocol`` tag so that a 401 on the operator dashboard
        can be distinguished from a 401 on the public API and from a
        credential probe against the SSH honeypot.

    Returns
    -------
    dict | None
        ``None`` when the line is structural noise (PM2 dividers, AEGIS's
        own logger output, exception headers, blank lines). Otherwise a
        ``NormalizedEvent`` dict with the following keys::

            {
                "event_type": str,            # 'http_auth_failure',
                                              # 'ssh_honeypot_failure',
                                              # 'ssh_real_failure',
                                              # 'auth_failure' (fallback),
                                              # 'sql_injection', ...
                "source_ip": str | None,
                "source_port": int | None,
                "target_port": int | None,    # ALWAYS present (None if unknown)
                "protocol": str,              # 'http_api' | 'http_dashboard'
                                              # | 'ssh_honeypot' | 'ssh_real'
                                              # | 'ssh' | 'http_honeypot'
                                              # | 'nodes_edr' | 'unknown' | ...
                "request_path": str | None,
                "request_method": str | None,
                "response_status": int | None,
                "user_agent": str | None,
                "severity_base": str,         # 'low' | 'medium' | 'high' | 'critical'
                "threat_type": str,
                "pattern_name": str | None,   # None when no pattern matched
                "required_signal_count": int,
                "is_internal_ip": bool,
                "tags": list[str],
                "raw": str,                   # truncated original line
                "source": str,
            }

        When NO pattern matched but the line was still parseable as an HTTP
        access-log entry (e.g. a plain 200 OK), the dict is still returned
        with ``event_type='http_request'`` and ``pattern_name=None`` so that
        the correlation engine can still count it for rate-based rules.

    Notes
    -----
    This function is PURE -- no DB calls, no event-bus publishing, no side
    effects. Callers decide what to do with the event.

    v1.6.3.7 behavioural change: auth events are now split by surface. A
    line that matches the generic 401 pattern is promoted to
    ``http_auth_failure`` / ``ssh_honeypot_failure`` / ``ssh_real_failure``
    when the source / port / path say so. The legacy ``auth_failure``
    event_type is preserved as the fallback so any rule subscribed to the
    old name keeps firing.
    """
    if log_line is None:
        return None
    line = log_line.rstrip("\r\n")
    if _is_structural(line):
        return None

    # Structured `[AEGIS] {json}` envelope (Cloudflare-fronted front-line apps
    # like sable). Parsed up front so its fields override the common-log scrape
    # below and its presence lets the line survive the `access_match is None`
    # drop guard -- otherwise these JSON lines are silently discarded.
    aegis_env = _parse_aegis_envelope(line)

    # Initial protocol guess from source + line shape. Will be refined below
    # once we have structured fields (target_port, request_path).
    protocol = _identify_protocol(source, line)

    # ----- Parse the access-log envelope if present.
    method: Optional[str] = None
    path: Optional[str] = None
    status: Optional[int] = None
    source_ip: Optional[str] = None
    source_port: Optional[int] = None
    target_port: Optional[int] = None

    access_match = _ACCESS_LOG_RE.search(line)
    if access_match:
        source_ip = access_match.group("ip")
        sport = access_match.group("sport")
        if sport:
            try:
                source_port = int(sport)
            except ValueError:
                source_port = None
        method = access_match.group("method")
        path = access_match.group("path")
        status_raw = access_match.group("status")
        if status_raw:
            try:
                status = int(status_raw)
            except ValueError:
                status = None

    # Fallbacks for non-access-log lines.
    if source_ip is None:
        ip_match = _IP_RE.search(line)
        if ip_match:
            source_ip = ip_match.group(1)

    if status is None:
        sfb = _STATUS_FALLBACK_RE.search(line)
        if sfb:
            try:
                status = int(sfb.group(1))
            except ValueError:
                status = None

    # Structured envelope fields win over the regex scrape: they carry the
    # Cloudflare-resolved client IP (incl. IPv6-mapped forms the IPv4-only
    # _IP_RE cannot see) and the exact method/path/status.
    if aegis_env is not None:
        env_ip = aegis_env.get("src_ip")
        if env_ip:
            source_ip = str(env_ip)
        env_method = aegis_env.get("method")
        if env_method:
            method = str(env_method).upper()
        env_path = aegis_env.get("path")
        if env_path:
            path = str(env_path)
        env_status = aegis_env.get("status")
        if env_status is not None:
            try:
                status = int(env_status)
            except (TypeError, ValueError):
                pass

    # target_port heuristics: prefer the protocol convention, fall back to a
    # bare :port if the line carries one that is NOT the source_port.
    if protocol == "ssh_honeypot":
        target_port = 2222
    elif protocol == "ssh_real":
        target_port = 22
    elif protocol == "http_honeypot":
        target_port = 8888
    elif protocol in ("http_api", "http_dashboard"):
        # Default to the public AEGIS port; callers may override.
        target_port = 8000 if protocol == "http_api" else 3007

    if target_port is None:
        for port_match in _PORT_RE.finditer(line):
            try:
                cand = int(port_match.group(1))
            except ValueError:
                continue
            if cand == source_port:
                continue
            if 1 <= cand <= 65535:
                target_port = cand
                break

    # Re-resolve the protocol using the canonical structured-field helper
    # now that target_port and request_path are known. This keeps the
    # ``protocol`` field consistent with the discrimination performed below
    # for auth failures, and lets callers reuse `protocol_for` directly.
    refined_protocol = protocol_for(source, target_port, path)
    if refined_protocol != "unknown":
        protocol = refined_protocol

    # User-agent: last quoted segment (common-log), else the envelope's `ua`.
    ua_match = _USER_AGENT_RE.search(line)
    user_agent = ua_match.group(1) if ua_match else None
    if not user_agent and aegis_env is not None:
        env_ua = aegis_env.get("ua")
        if env_ua:
            user_agent = str(env_ua)

    # ----- Pattern matching -- first hit wins (table ordered by specificity).
    # For structured envelopes we also match against the URL-decoded path so
    # percent-encoded payloads (%2Fetc%2Fpasswd, union%20select, onfocus%3D...)
    # cannot slip past the signature table. The raw line is preserved so all
    # existing raw-shape patterns keep matching.
    scan_surface = line
    if aegis_env is not None and path:
        try:
            scan_surface = f"{line}\n{unquote(path)}"
        except Exception:
            scan_surface = line
    matched: Optional[LogPattern] = None
    # Non-ASCII text bypasses the pre-filter (Unicode case folding in `re` is
    # wider than str.lower()); ASCII lines skip signatures that cannot match.
    low = scan_surface.lower() if scan_surface.isascii() else None
    if low is None or _ioc_gate_open(low):
        candidates = PATTERNS
    else:
        candidates = _NON_IOC_PATTERNS
    for pattern in candidates:
        if low is not None:
            terms = _GENERIC_GATES.get(pattern.name)
            if terms is not None and not _terms_hit(terms, low):
                continue
        if pattern.regex.search(scan_surface):
            matched = pattern
            break

    # ----- Refine event classification when the pattern alone is ambiguous.
    if matched is None:
        # No security pattern matched, but the line is still a parseable
        # HTTP request -- emit a generic http_request event so that rate /
        # enumeration rules can count it. A structured `[AEGIS]` envelope is
        # just as parseable as a common-log access line, so it survives here
        # too. If neither is present, drop the line.
        if access_match is None and aegis_env is None:
            return None
        event_type = "http_request"
        severity_base = "low"
        threat_type = "http_traffic"
        pattern_name = None
        required = 1
        tags: list[str] = []
        # Promote 4xx/5xx into more specific event types so Sigma rules
        # don't need to re-parse the status code.
        if status == 401:
            event_type = "auth_failure"
            severity_base = "medium"
            threat_type = "brute_force"
            required = 15
        elif status == 500:
            event_type = "http_request"
            severity_base = "low"
            threat_type = "error_spike"
            required = 10
            tags.append("error_5xx")
    else:
        event_type = matched.event_type
        severity_base = matched.severity_base
        threat_type = matched.threat_type
        pattern_name = matched.name
        required = matched.required_signal_count
        tags = list(matched.tags)

    # Protocol-discriminated auth refinement (v1.6.3.7). A line classified as
    # the generic ``auth_failure`` is promoted to a typed event keyed on the
    # surface so the new Sigma rules (http_auth_brute_force,
    # ssh_honeypot_attempt, generic_credential_attack) actually fire. The
    # legacy tags are preserved so dashboards / suppression filters that key
    # on ``honeypot_401`` etc. keep working.
    if event_type == "auth_failure":
        refined_type, refined_proto, refined_sev, legacy_tag = _refine_auth_failure(
            source=source,
            target_port=target_port,
            request_path=path,
            status=status,
            fallback_protocol=protocol,
            request_method=method,
        )
        event_type = refined_type
        protocol = refined_proto
        severity_base = refined_sev
        if legacy_tag not in tags:
            tags.append(legacy_tag)

    return {
        "event_type": event_type,
        "source_ip": source_ip,
        "source_port": source_port,
        "target_port": target_port,
        "protocol": protocol,
        "request_path": path,
        "request_method": method,
        "response_status": status,
        "user_agent": user_agent,
        "severity_base": severity_base,
        "threat_type": threat_type,
        "pattern_name": pattern_name,
        "required_signal_count": required,
        "is_internal_ip": _is_internal_ip(source_ip),
        "tags": tags,
        "raw": line[:1000],
        "source": source or "",
    }


# ---------------------------------------------------------------------------
# Convenience accessors -- consumed by log_watcher / correlation_engine to
# avoid duplicating the pattern table at import sites.
# ---------------------------------------------------------------------------


def pattern_by_name(name: str) -> Optional[LogPattern]:
    """Return the LogPattern whose ``.name`` equals ``name``, or None."""
    for pattern in PATTERNS:
        if pattern.name == name:
            return pattern
    return None


def pattern_names() -> tuple[str, ...]:
    """Stable tuple of all pattern names, in declaration order."""
    return tuple(p.name for p in PATTERNS)


__all__ = (
    "LogPattern",
    "PATTERNS",
    "normalize",
    "pattern_by_name",
    "pattern_names",
    "protocol_for",
)
