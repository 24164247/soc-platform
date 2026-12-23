"""Add the raw-event hash chain column.

Each raw row now stores the payload hash of the previous row of the same
source family. The chain is extended under a per-family advisory lock in the
ingestion repository, and verified by ``/quality/integrity/{source_type}``.

Revision ID: 0013_raw_event_chain
Revises: 0012_drop_notes_saved_views
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0013_raw_event_chain"
down_revision: str | Sequence[str] | None = "0012_drop_notes_saved_views"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "raw_events",
        sa.Column(
            "prev_hash",
            sa.String(length=64),
            nullable=True,
            comment="بصمة السجل السابق لنفس المصدر — سلسلة hash مترابطة",
        ),
    )
    op.create_index(
        "ix_raw_events_source_chain",
        "raw_events",
        ["source_type", "id"],
        unique=False,
    )
    op.execute(
        """
        WITH chained AS (
            SELECT id,
                   lag(payload_hash) OVER (
                       PARTITION BY source_type ORDER BY id
                   ) AS previous
            FROM raw_events
        )
        UPDATE raw_events AS target
        SET prev_hash = chained.previous
        FROM chained
        WHERE target.id = chained.id
        """
    )


def downgrade() -> None:
    op.drop_index("ix_raw_events_source_chain", table_name="raw_events")
    op.drop_column("raw_events", "prev_hash")
