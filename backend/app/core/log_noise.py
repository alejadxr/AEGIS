"""Quiet the chatty third-party loggers whose INFO records only add noise.

AEGIS tails its own log, so every INFO record written here is read back,
filtered and (before this) normalized. ``httpx`` logs one INFO line per outbound
request (the periodic switch probe) and APScheduler logs one per job run.
Both are lowered to WARNING; warnings and errors still reach the log.

Override with environment variables (any standard level name):

* ``AEGIS_HTTPX_LOG_LEVEL``      for ``httpx`` and ``httpcore`` (default WARNING)
* ``AEGIS_SCHEDULER_LOG_LEVEL``  for ``apscheduler.executors`` and
  ``apscheduler.scheduler`` (default WARNING)

Set to ``INFO`` or ``DEBUG`` to get the old verbosity back for troubleshooting.
"""

from __future__ import annotations

import logging
import os

_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("AEGIS_HTTPX_LOG_LEVEL", ("httpx", "httpcore")),
    ("AEGIS_SCHEDULER_LOG_LEVEL", ("apscheduler.executors", "apscheduler.scheduler")),
)


def _level(env_name: str) -> int:
    raw = os.environ.get(env_name, "").strip().upper()
    if not raw:
        return logging.WARNING
    level = logging.getLevelName(raw)
    return level if isinstance(level, int) else logging.WARNING


def install() -> None:
    """Apply the configured levels. Idempotent; call after ``basicConfig``."""
    for env_name, names in _GROUPS:
        level = _level(env_name)
        for name in names:
            logging.getLogger(name).setLevel(level)
