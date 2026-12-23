"""Add Zeek and Suricata as first-class network sensor source/collector types.

Revision ID: 0015_sensor_source_types
Revises: 0014_query_indexes
Create Date: 2026-12-20
"""
from collections.abc import Sequence

from alembic import op

revision: str = "0015_sensor_source_types"
down_revision: str | Sequence[str] | None = "0014_query_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NEW_SOURCE_TYPES = (
    "windows",
    "linux",
    "network_device",
    "firewall",
    "web_server",
    "application",
    "database",
    "dns",
    "dhcp",
    "vpn",
    "zeek",
    "suricata",
    "unknown",
)
_OLD_SOURCE_TYPES = (
    "windows",
    "linux",
    "network_device",
    "firewall",
    "web_server",
    "application",
    "database",
    "dns",
    "dhcp",
    "vpn",
    "unknown",
)
_NEW_COLLECTOR_TYPES = (
    "wazuh_agent",
    "syslog_ng",
    "filebeat",
    "winlogbeat",
    "api_push",
    "zeek",
    "suricata",
    "manual",
)
_OLD_COLLECTOR_TYPES = (
    "wazuh_agent",
    "syslog_ng",
    "filebeat",
    "winlogbeat",
    "api_push",
    "manual",
)


def _check_sql(column: str, values: tuple[str, ...]) -> str:
    return "(" + column + ")::text = ANY (ARRAY[" + ", ".join(
        "'" + value + "'::character varying" for value in values
    ) + "]::text[])"


def _replace(table: str, constraint: str, column: str, values: tuple[str, ...]) -> None:
    op.execute(f"ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {constraint}")
    op.execute(
        f"ALTER TABLE {table} ADD CONSTRAINT {constraint} "
        f"CHECK ({_check_sql(column, values)})"
    )


def upgrade() -> None:
    _replace("log_sources", "ck_log_sources_source_type", "source_type", _NEW_SOURCE_TYPES)
    _replace("dlq_records", "ck_dlq_records_source_type", "source_type", _NEW_SOURCE_TYPES)
    _replace("log_sources", "ck_log_sources_collector_type", "collector_type", _NEW_COLLECTOR_TYPES)
    op.execute("ALTER TABLE collectors DROP CONSTRAINT IF EXISTS ck_collectors_type")
    op.execute(
        "ALTER TABLE collectors ADD CONSTRAINT ck_collectors_type "
        f"CHECK ({_check_sql('type', _NEW_COLLECTOR_TYPES)})"
    )


def downgrade() -> None:
    _replace("log_sources", "ck_log_sources_source_type", "source_type", _OLD_SOURCE_TYPES)
    _replace("dlq_records", "ck_dlq_records_source_type", "source_type", _OLD_SOURCE_TYPES)
    _replace("log_sources", "ck_log_sources_collector_type", "collector_type", _OLD_COLLECTOR_TYPES)
    op.execute("ALTER TABLE collectors DROP CONSTRAINT IF EXISTS ck_collectors_type")
    op.execute(
        "ALTER TABLE collectors ADD CONSTRAINT ck_collectors_type "
        f"CHECK ({_check_sql('type', _OLD_COLLECTOR_TYPES)})"
    )
