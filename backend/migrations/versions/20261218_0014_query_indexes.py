"""indexes for the query language (filter columns)

Revision ID: 0014_query_indexes
Revises: 0013_raw_event_chain
Create Date: 2026-12-18

The SPL-like query language filters on normalized_events columns that were
not indexed before (event_action, event_category, event_outcome,
severity_label, username, quality_status, parser_name). These B-tree indexes
keep field filters and stats groupings cheap without changing the schema.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0014_query_indexes"
down_revision: str | Sequence[str] | None = "0013_raw_event_chain"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_INDEXES: tuple[tuple[str, str], ...] = (
    ("ix_normalized_events_severity_label", "severity_label"),
    ("ix_normalized_events_action", "event_action"),
    ("ix_normalized_events_category", "event_category"),
    ("ix_normalized_events_outcome", "event_outcome"),
    ("ix_normalized_events_username", "username"),
    ("ix_normalized_events_quality", "quality_status"),
    ("ix_normalized_events_parser", "parser_name"),
)


def upgrade() -> None:
    for name, column in _INDEXES:
        op.create_index(name, "normalized_events", [column])


def downgrade() -> None:
    for name, _column in reversed(_INDEXES):
        op.drop_index(name, table_name="normalized_events")
