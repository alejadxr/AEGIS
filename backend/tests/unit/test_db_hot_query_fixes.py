"""Indexes, threat_intel cache invalidation and the retention SQL pre-filter."""
import importlib.util
import pathlib
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest_asyncio
from sqlalchemy import delete, event, inspect
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models.action import Action
from app.models.attacker_profile import AttackerProfile
from app.models.incident import Incident
from app.models.threat_intel import ThreatIntel

IP = "203.0.113.77"
OTHER = "198.51.100.9"


# --- index declarations -------------------------------------------------------

def _index_cols(model):
    return {i.name: [c.name for c in i.columns] for i in model.__table__.indexes}


def test_models_declare_the_lookup_indexes():
    ti = _index_cols(ThreatIntel)
    assert ti["ix_threat_intel_value_type"] == ["ioc_value", "ioc_type"]
    assert ti["ix_threat_intel_source_value"] == ["source", "ioc_value"]
    assert _index_cols(AttackerProfile)["ix_attacker_profiles_source_ip_client"] == ["source_ip", "client_id"]


def test_migration_chains_after_the_previous_head():
    versions = pathlib.Path(__file__).resolve().parents[2] / "alembic" / "versions"
    path = next(versions.glob("e6a3b9d24f58_*.py"))
    spec = importlib.util.spec_from_file_location("mig_e6a3", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.down_revision == "d5f2a8c13e47"


@pytest_asyncio.fixture
async def engine():
    eng = create_async_engine("sqlite+aiosqlite:///:memory:")
    yield eng
    await eng.dispose()


def _ours(conn):
    found = set()
    for t in ("threat_intel", "attacker_profiles"):
        found |= {i["name"] for i in inspect(conn).get_indexes(t)}
    return {n for n in found if n.startswith(("ix_threat_intel_", "ix_attacker_profiles_source"))}


async def test_ensure_indexes_adds_missing_indexes_to_existing_tables(engine):
    from app.core.schema_indexes import ENSURED_INDEXES, ensure_indexes
    wanted = {n for _, n in ENSURED_INDEXES}
    async with engine.begin() as conn:
        # Simulate prod: the tables exist already, without the new indexes.
        for t in (ThreatIntel.__table__, AttackerProfile.__table__):
            await conn.run_sync(lambda c, t=t: t.create(c, checkfirst=True))
        for name in wanted:
            await conn.exec_driver_sql(f"DROP INDEX IF EXISTS {name}")
        assert await conn.run_sync(_ours) == set()
        await conn.run_sync(ensure_indexes)
        assert await conn.run_sync(_ours) == wanted
        await conn.run_sync(ensure_indexes)  # idempotent
        assert await conn.run_sync(_ours) == wanted


# --- threat_intel cache -------------------------------------------------------

@pytest_asyncio.fixture
async def ti_env(engine, monkeypatch):
    async with engine.begin() as conn:
        await conn.run_sync(lambda c: ThreatIntel.__table__.create(c))
    factory = async_sessionmaker(engine, expire_on_commit=False)
    from app.services import threat_feeds, threat_intel_cache
    monkeypatch.setattr(threat_feeds, "async_session", factory)
    monkeypatch.setattr(threat_feeds.threat_feed_manager, "_check_cached_blocklists", lambda ip: [])
    threat_intel_cache.invalidate()
    queries = []

    @event.listens_for(engine.sync_engine, "before_cursor_execute")
    def _count(conn, cur, stmt, params, ctx, many):
        if "FROM threat_intel" in stmt:
            queries.append(stmt)

    yield SimpleNamespace(factory=factory, queries=queries, mgr=threat_feeds.threat_feed_manager,
                          cache=threat_intel_cache)
    threat_intel_cache.invalidate()


async def _add(factory, ip, source="feedx"):
    async with factory() as db:
        db.add(ThreatIntel(ioc_type="ip", ioc_value=ip, threat_type="scanner", confidence=0.5, source=source))
        await db.commit()


async def test_reputation_lookup_is_cached_including_clean_answers(ti_env):
    for _ in range(3):
        assert (await ti_env.mgr.check_ip_reputation(IP))["verdict"] == "clean"
    assert len(ti_env.queries) == 1


async def test_cache_is_invalidated_by_an_orm_insert(ti_env):
    assert (await ti_env.mgr.check_ip_reputation(IP))["verdict"] == "clean"
    await _add(ti_env.factory, IP)
    res = await ti_env.mgr.check_ip_reputation(IP)
    assert res["verdict"] == "suspicious" and res["db_records"][0]["source"] == "feedx"


async def test_cache_is_invalidated_by_a_bulk_delete(ti_env):
    await _add(ti_env.factory, IP)
    assert (await ti_env.mgr.check_ip_reputation(IP))["verdict"] == "suspicious"
    async with ti_env.factory() as db:
        await db.execute(delete(ThreatIntel).where(ThreatIntel.source == "feedx"))
        await db.commit()
    assert (await ti_env.mgr.check_ip_reputation(IP))["verdict"] == "clean"


async def test_rolled_back_write_does_not_invalidate_but_ttl_does(ti_env, monkeypatch):
    await ti_env.mgr.check_ip_reputation(IP)
    async with ti_env.factory() as db:
        db.add(ThreatIntel(ioc_type="ip", ioc_value=IP, source="x"))
        await db.flush()
        await db.rollback()
    await ti_env.mgr.check_ip_reputation(IP)
    assert len(ti_env.queries) == 1
    monkeypatch.setattr(ti_env.cache, "TTL_SECONDS", 0.0)
    await ti_env.mgr.check_ip_reputation(IP)
    assert len(ti_env.queries) == 2


async def test_ip_ioc_set_is_cached_and_refreshed_on_write(ti_env):
    await _add(ti_env.factory, IP)
    async with ti_env.factory() as db:
        assert await ti_env.cache.load_ip_iocs(db) == frozenset({IP})
        assert await ti_env.cache.load_ip_iocs(db) == frozenset({IP})
    assert len(ti_env.queries) == 1
    await _add(ti_env.factory, OTHER)
    async with ti_env.factory() as db:
        assert await ti_env.cache.load_ip_iocs(db) == frozenset({IP, OTHER})


# --- retention pre-filter -----------------------------------------------------

def _act(aid, params, status="executed", atype="block_ip"):
    # One address per action so no other live block "covers" the due one.
    target = IP if aid == "due" else f"192.0.2.{(sum(map(ord, aid)) % 200) + 1}"
    return Action(id=aid, client_id="c1", incident_id="inc1", action_type=atype, target=target,
                  status=status, parameters=params)


def _exp(hours):
    return (datetime.utcnow() + timedelta(hours=hours)).isoformat()


async def test_retention_expires_exactly_the_due_provisional_blocks(ops_env, db_factory, monkeypatch):
    from app.services import block_policy, retention
    monkeypatch.setattr(retention, "async_session", db_factory)
    monkeypatch.setattr(retention, "DRY_RUN", False)
    monkeypatch.setattr(retention, "firewall_client",
                        SimpleNamespace(unblock_ip=ops_env.pi_unblock), raising=False)
    monkeypatch.setattr(retention, "ip_blocker_service", ops_env.blocker, raising=False)
    monkeypatch.setattr(block_policy, "probe_evidence", AsyncMock(return_value=None))

    async with db_factory() as db:
        db.add(Incident(id="inc1", client_id="c1", title="bf", severity="medium",
                        source_ip=IP, raw_alert={"threat_type": "brute_force"}))
        db.add_all([
            _act("due", {"provisional": True, "expires_at": _exp(-1)}),
            _act("future", {"provisional": True, "expires_at": _exp(5)}),
            _act("confirmed", {}),                                   # no expires_at
            _act("not_prov", {"expires_at": _exp(-1)}),              # not provisional
            _act("done", {"provisional": True, "expires_at": _exp(-1), "expired_at": "x"}),
            _act("jsonnull", {"provisional": True, "expires_at": None}),
            _act("empty", {"provisional": True, "expires_at": ""}),
            _act("pending", {"provisional": True, "expires_at": _exp(-1)}, status="pending"),
            _act("other_type", {"provisional": True, "expires_at": _exp(-1)}, atype="notify"),
        ])
        await db.commit()

    summary = await retention.expire_provisional_blocks()
    assert summary["expired"] == 1 and summary["scanned"] == 2   # due + future only

    async with db_factory() as db:
        status = {a: (await db.get(Action, a)).status for a in
                  ("due", "future", "confirmed", "not_prov", "done", "jsonnull", "empty",
                   "pending", "other_type")}
    assert status == {"due": "expired", "future": "executed", "confirmed": "executed",
                      "not_prov": "executed", "done": "executed", "jsonnull": "executed",
                      "empty": "executed", "pending": "pending", "other_type": "executed"}
