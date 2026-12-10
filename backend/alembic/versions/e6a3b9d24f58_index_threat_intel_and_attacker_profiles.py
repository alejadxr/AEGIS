"""index threat_intel (ioc_value, ioc_type), (source, ioc_value) and attacker_profiles (source_ip, client_id)

Revision ID: e6a3b9d24f58
Revises: d5f2a8c13e47
Create Date: 2026-12-10 00:00:00.000000

pg_stat_user_tables showed ~272k sequential scans on threat_intel (7k rows,
83 MB, primary key only) and ~279k on attacker_profiles in 52 h. Every lookup
filters by ioc_value / source_ip. IF NOT EXISTS keeps this idempotent with the
startup safety net in app/core/schema_indexes.py, which creates the same
indexes on databases the app boots against without running Alembic.
"""
from typing import Sequence, Union

from alembic import op

revision: str = "e6a3b9d24f58"
down_revision: Union[str, None] = "d5f2a8c13e47"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("CREATE INDEX IF NOT EXISTS ix_threat_intel_value_type ON threat_intel (ioc_value, ioc_type)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_threat_intel_source_value ON threat_intel (source, ioc_value)")
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_attacker_profiles_source_ip_client "
        "ON attacker_profiles (source_ip, client_id)"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_attacker_profiles_source_ip_client")
    op.execute("DROP INDEX IF EXISTS ix_threat_intel_source_value")
    op.execute("DROP INDEX IF EXISTS ix_threat_intel_value_type")
