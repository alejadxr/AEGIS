"""index agent_events.timestamp for the retention purge

Revision ID: f7b4c0e35a69
Revises: e6a3b9d24f58
Create Date: 2026-12-10 00:00:00.000000

The only index on agent_events is (agent_id, category, timestamp), which cannot
serve "timestamp < cutoff" across all agents. Without this index each purge
batch (SELECT id ... WHERE timestamp < cutoff LIMIT 5000) scans the heap from
the start and re-skips every dead tuple left by earlier batches, which gets
slower with each batch on a 12M-row table. Built CONCURRENTLY so inserts from
the agents are not blocked (~12M rows: expect a minute or two and ~300 MB).
"""
from typing import Sequence, Union

from alembic import op

revision: str = "f7b4c0e35a69"
down_revision: Union[str, None] = "e6a3b9d24f58"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_agent_events_timestamp "
            "ON agent_events (timestamp)"
        )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute("DROP INDEX CONCURRENTLY IF EXISTS ix_agent_events_timestamp")
