"""Short-lived in-memory cache over the threat_intel table.

Two readers hit threat_intel far more often than it changes:

* ``check_ip_reputation`` (one lookup per sigma-matched event) -- cached per IP,
  negative answers included.
* the network monitors that rebuild their set of IOC IPs -- they only need the
  ``ioc_value`` column, not hydrated rows.

Invalidation: every committed write to ThreatIntel (ORM insert/update/delete or
a bulk DML statement) clears the cache from a Session ``after_commit`` hook, so
a reader can never refill it with pre-commit data. ``TTL_SECONDS`` is the
backstop for writers in other processes.
"""
import logging
import time
from typing import Any, Optional

from sqlalchemy import event, select
from sqlalchemy.orm import Session

from app.models.threat_intel import ThreatIntel

logger = logging.getLogger(__name__)

TTL_SECONDS = 60.0
MAX_ENTRIES = 5000
_DIRTY_KEY = "threat_intel_dirty"

_reputation: dict[str, tuple[float, list[dict]]] = {}
_ip_set: Optional[tuple[float, frozenset]] = None


def invalidate() -> None:
    global _ip_set
    _reputation.clear()
    _ip_set = None


def get_reputation_rows(ip: str) -> Optional[list[dict]]:
    hit = _reputation.get(ip)
    if hit and time.monotonic() - hit[0] < TTL_SECONDS:
        return hit[1]
    return None


def put_reputation_rows(ip: str, rows: list[dict]) -> None:
    if len(_reputation) >= MAX_ENTRIES:
        _reputation.clear()
    _reputation[ip] = (time.monotonic(), rows)


async def load_ip_iocs(db) -> frozenset:
    """Values of every ``ioc_type == 'ip'`` row, cached; column-only query."""
    global _ip_set
    if _ip_set and time.monotonic() - _ip_set[0] < TTL_SECONDS:
        return _ip_set[1]
    result = await db.execute(select(ThreatIntel.ioc_value).where(ThreatIntel.ioc_type == "ip"))
    values = frozenset(v for (v,) in result.all() if v)
    _ip_set = (time.monotonic(), values)
    return values


# --- invalidation hooks -------------------------------------------------------

def _mark_dirty(session: Session) -> None:
    session.info[_DIRTY_KEY] = True


def _on_orm_change(mapper: Any, connection: Any, target: Any) -> None:
    # Resolve the owning session lazily: mapper events get no session argument.
    from sqlalchemy.orm import object_session
    sess = object_session(target)
    if sess is not None:
        _mark_dirty(sess)


def _on_execute(orm_execute_state: Any) -> None:
    if not (orm_execute_state.is_insert or orm_execute_state.is_update or orm_execute_state.is_delete):
        return
    try:
        mappers = orm_execute_state.all_mappers
    except Exception:
        return
    if any(m.class_ is ThreatIntel for m in mappers):
        _mark_dirty(orm_execute_state.session)


def _after_commit(session: Session) -> None:
    if session.info.pop(_DIRTY_KEY, False):
        invalidate()



for _evt in ("after_insert", "after_update", "after_delete"):
    event.listen(ThreatIntel, _evt, _on_orm_change)
event.listen(Session, "do_orm_execute", _on_execute)
event.listen(Session, "after_commit", _after_commit)
