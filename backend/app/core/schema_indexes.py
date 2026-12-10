"""Idempotent index bootstrap for databases that already have the tables.

The app creates its schema with ``Base.metadata.create_all``, which only emits
indexes together with a table it creates. On an existing production database a
new ``Index(...)`` on the model would therefore never appear, and Alembic is
not run by the app. This creates the listed indexes if missing (the same ones
the Alembic migration e6a3b9d24f58 creates), so a plain restart is enough.
"""
import logging

from app.models.base import Base

logger = logging.getLogger(__name__)

ENSURED_INDEXES = (
    ("threat_intel", "ix_threat_intel_value_type"),
    ("threat_intel", "ix_threat_intel_source_value"),
    ("attacker_profiles", "ix_attacker_profiles_source_ip_client"),
)


def ensure_indexes(sync_conn) -> list[str]:
    """Create any missing ENSURED_INDEXES. Never raises: a failure is logged."""
    created: list[str] = []
    for table_name, index_name in ENSURED_INDEXES:
        table = Base.metadata.tables.get(table_name)
        if table is None:
            continue
        for idx in table.indexes:
            if idx.name != index_name:
                continue
            try:
                # SAVEPOINT: a failure must not abort the caller's transaction.
                with sync_conn.begin_nested():
                    idx.create(sync_conn, checkfirst=True)
                created.append(index_name)
            except Exception as exc:
                logger.warning(f"could not ensure index {index_name}: {exc}")
    return created
