"""Batched retention of agent_events (EDR telemetry)."""
from datetime import datetime, timedelta

import pytest
import pytest_asyncio
from sqlalchemy import event, func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models.base import Base
from app.models.client import Client
from app.models.endpoint_agent import (
    AgentEvent, EndpointAgent, EventCategory, EventSeverity,
)
from app.services import retention


@pytest_asyncio.fixture
async def factory():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")

    @event.listens_for(engine.sync_engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        dbapi_conn.execute("PRAGMA foreign_keys=ON")

    tables = [Client, EndpointAgent, AgentEvent]
    async with engine.begin() as conn:
        await conn.run_sync(lambda c: Base.metadata.create_all(c, tables=[m.__table__ for m in tables]))
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


async def _seed(factory, n_old=12, n_new=3):
    now = datetime.utcnow()
    async with factory() as db:
        db.add(Client(id="c1", name="t", slug="t", api_key="k"))
        await db.flush()
        db.add(EndpointAgent(id="a1", client_id="c1", hostname="host.example.com"))
        await db.flush()
        for i in range(n_old):
            db.add(AgentEvent(agent_id="a1", client_id="c1", category=EventCategory.process,
                              severity=EventSeverity.info, title=f"old{i}",
                              timestamp=now - timedelta(days=45)))
        for i in range(n_new):
            db.add(AgentEvent(agent_id="a1", client_id="c1", category=EventCategory.process,
                              severity=EventSeverity.info, title=f"new{i}",
                              timestamp=now - timedelta(days=2)))
        await db.commit()


async def _count(factory):
    async with factory() as db:
        return (await db.execute(select(func.count(AgentEvent.id)))).scalar()


@pytest.mark.asyncio
async def test_batched_purge_deletes_only_old(factory):
    await _seed(factory)
    deleted = await retention.purge_agent_events(
        datetime.utcnow() - timedelta(days=30), batch_size=5, pause_s=0,
        dry_run=False, session_factory=factory)
    assert deleted == 12
    assert await _count(factory) == 3
    async with factory() as db:
        titles = {r[0] for r in (await db.execute(select(AgentEvent.title))).all()}
    assert titles == {"new0", "new1", "new2"}


@pytest.mark.asyncio
async def test_batch_boundary_exact_multiple(factory):
    await _seed(factory, n_old=10)
    deleted = await retention.purge_agent_events(
        datetime.utcnow() - timedelta(days=30), batch_size=5, pause_s=0,
        dry_run=False, session_factory=factory)
    assert deleted == 10 and await _count(factory) == 3


@pytest.mark.asyncio
async def test_dry_run_deletes_nothing(factory):
    await _seed(factory)
    n = await retention.purge_agent_events(
        datetime.utcnow() - timedelta(days=30), batch_size=5, pause_s=0,
        dry_run=True, session_factory=factory)
    assert n == 12 and await _count(factory) == 15


@pytest.mark.asyncio
async def test_nothing_to_purge(factory):
    await _seed(factory, n_old=0)
    n = await retention.purge_agent_events(
        datetime.utcnow() - timedelta(days=30), batch_size=5, pause_s=0,
        dry_run=False, session_factory=factory)
    assert n == 0 and await _count(factory) == 3


@pytest.mark.asyncio
async def test_per_run_batch_cap_leaves_rest_for_next_night(factory):
    await _seed(factory, n_old=12)
    cutoff = datetime.utcnow() - timedelta(days=30)
    first = await retention.purge_agent_events(
        cutoff, batch_size=5, pause_s=0, dry_run=False, session_factory=factory, max_batches=2)
    assert first == 10 and await _count(factory) == 5
    second = await retention.purge_agent_events(
        cutoff, batch_size=5, pause_s=0, dry_run=False, session_factory=factory, max_batches=2)
    assert second == 2 and await _count(factory) == 3
