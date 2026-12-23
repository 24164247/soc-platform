"""Add managed detection-rule fields and seed built-in platform rules.

Revision ID: 0016_rules_management
Revises: 0015_sensor_source_types
Create Date: 2026-12-23
"""
from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0016_rules_management"
down_revision: str | Sequence[str] | None = "0015_sensor_source_types"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_BUILTIN_RULES: list[dict[str, object]] = [
    {
        "rule_id": "100001",
        "name": "Brute Force SSH — تكرار فشل دخول",
        "title": "محاولة تخمين كلمة سر SSH",
        "description": "فشل متكرر في تسجيل الدخول عبر SSH من مصدر واحد.",
        "level": 8,
        "mitre_tactics": ["Credential Access"],
        "mitre_techniques": ["T1110"],
        "match_conditions": {
            "event.action": ["authentication_failure"],
            "collector.source_type": ["linux", "network_device"],
        },
        "threshold": 5,
        "window_sec": 300,
        "dedup_window_sec": 3600,
    },
    {
        "rule_id": "100002",
        "name": "Brute Force Logon — Windows",
        "title": "محاولة تخمين كلمة سر Windows",
        "description": "فشل متكرر في تسجيل الدخول عبر Windows.",
        "level": 8,
        "mitre_tactics": ["Credential Access"],
        "mitre_techniques": ["T1110"],
        "match_conditions": {
            "event.action": ["authentication_failure", "logon_failed"],
            "collector.source_type": ["windows"],
        },
        "threshold": 5,
        "window_sec": 300,
        "dedup_window_sec": 3600,
    },
    {
        "rule_id": "100003",
        "name": "Firewall Deny — حجب متكرر",
        "title": "رفض جدار الحماية",
        "description": "حجب متكرر من جدار الحماية لاتصال ما.",
        "level": 7,
        "mitre_tactics": [],
        "mitre_techniques": [],
        "match_conditions": {"event.action": ["firewall_deny", "firewall_rule"]},
        "threshold": 20,
        "window_sec": 300,
        "dedup_window_sec": 3600,
    },
    {
        "rule_id": "100004",
        "name": "SQL Injection — محاولة",
        "title": "محاولة حقن SQL",
        "description": "محاولة حقن SQL في طلب ويب.",
        "level": 10,
        "mitre_tactics": ["Initial Access"],
        "mitre_techniques": ["T1190"],
        "match_conditions": {"event.action": ["sqli_attempt", "http_sqli_attempt"]},
        "threshold": 1,
        "window_sec": 300,
        "dedup_window_sec": 3600,
    },
    {
        "rule_id": "100005",
        "name": "XSS — محاولة",
        "title": "محاولة تنفيذ سكربتات (XSS)",
        "description": "محاولة إدخال سكربت عبر طلب ويب.",
        "level": 9,
        "mitre_tactics": ["Initial Access"],
        "mitre_techniques": ["T1189"],
        "match_conditions": {"event.action": ["xss_attempt", "http_xss_attempt"]},
        "threshold": 1,
        "window_sec": 300,
        "dedup_window_sec": 3600,
    },
    {
        "rule_id": "100008",
        "name": "DNS Resolution Failure",
        "title": "فشل تحليل DNS",
        "description": "فشل حل اسم نطاق أو فشل استجابة DNS.",
        "level": 7,
        "mitre_tactics": [],
        "mitre_techniques": [],
        "match_conditions": {"event.action": ["dns_resolution_failed"]},
        "threshold": 20,
        "window_sec": 120,
        "dedup_window_sec": 3600,
    },
    {
        "rule_id": "100009",
        "name": "DHCP Assignment Failure",
        "title": "فشل تخصيص عنوان DHCP",
        "description": "تم رفض تخصيص DHCP أو وصل DECLINE أو NAK.",
        "level": 8,
        "mitre_tactics": [],
        "mitre_techniques": [],
        "match_conditions": {"event.action": ["dhcp_assignment_failed"]},
        "threshold": 5,
        "window_sec": 300,
        "dedup_window_sec": 3600,
    },
    {
        "rule_id": "100010",
        "name": "VPN Authentication Failure",
        "title": "فشل جلسة VPN",
        "description": "تم رفض مصادقة VPN أو انقطع الجلسة بصورة غير طبيعية.",
        "level": 9,
        "mitre_tactics": [],
        "mitre_techniques": [],
        "match_conditions": {"event.action": ["vpn_session_failed"]},
        "threshold": 5,
        "window_sec": 300,
        "dedup_window_sec": 3600,
    },
    {
        "rule_id": "100011",
        "name": "File Integrity — Modification",
        "title": "تعديل ملف خاضع للمراقبة",
        "description": "تغيّر ملف في مسار مراقَب بنظام سلامة الملفات (FIM).",
        "level": 6,
        "mitre_tactics": ["Persistence", "Defense Evasion"],
        "mitre_techniques": ["T1565.001"],
        "match_conditions": {"event.action": ["file_modified"]},
        "threshold": 3,
        "window_sec": 300,
        "dedup_window_sec": 3600,
    },
    {
        "rule_id": "100012",
        "name": "File Integrity — Deletion",
        "title": "حذف ملف خاضع للمراقبة",
        "description": "حُذف ملف من مسار مراقَب بنظام سلامة الملفات (FIM).",
        "level": 8,
        "mitre_tactics": ["Defense Evasion"],
        "mitre_techniques": ["T1070.004"],
        "match_conditions": {"event.action": ["file_deleted"]},
        "threshold": 1,
        "window_sec": 300,
        "dedup_window_sec": 3600,
    },
]


_BUILTIN_SEVERITY = {
    "100001": "high",
    "100002": "high",
    "100003": "medium",
    "100004": "critical",
    "100005": "high",
    "100008": "medium",
    "100009": "high",
    "100010": "high",
    "100011": "medium",
    "100012": "high",
}


def _derived_severity(level: int) -> str:
    if level <= 3:
        return "info"
    if level <= 6:
        return "low"
    if level <= 9:
        return "medium"
    if level <= 12:
        return "high"
    return "critical"


def upgrade() -> None:
    op.add_column(
        "rules",
        sa.Column(
            "title",
            sa.String(length=255),
            nullable=True,
            comment="عنوان مختصر يظهر في التنبيه — NULL يعني استخدام name",
        ),
    )
    op.add_column(
        "rules",
        sa.Column(
            "match_conditions",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
            comment="شروط المطابقة على الحدث الموحّد: field -> [قيم محتملة] (AND بين الحقول)",
        ),
    )
    op.add_column(
        "rules",
        sa.Column(
            "threshold",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
            comment="عدد التكرار المطلوب قبل إنشاء التنبيه",
        ),
    )
    op.add_column(
        "rules",
        sa.Column(
            "window_sec",
            sa.Integer(),
            nullable=True,
            server_default=sa.text("300"),
            comment="نافذة زمنية (ثوانٍ) لحساب عتبة التكرار",
        ),
    )
    op.add_column(
        "rules",
        sa.Column(
            "dedup_window_sec",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("3600"),
            comment="نافذة إزالة التكرار (ثوانٍ) لدمج التنبيهات المتشابهة",
        ),
    )
    op.add_column(
        "rules",
        sa.Column(
            "tags",
            postgresql.ARRAY(sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::text[]"),
            comment="وسوم تصنيفية للقاعدة",
        ),
    )
    op.add_column(
        "rules",
        sa.Column(
            "is_builtin",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
            comment="قاعدة مدمجة تُزرع مع المنصة — تُعدّل وتُعطّل ولا تُحذف",
        ),
    )
    op.create_check_constraint("ck_rules_threshold", "rules", "threshold BETWEEN 1 AND 100000")
    op.create_check_constraint(
        "ck_rules_window_sec", "rules", "window_sec IS NULL OR window_sec BETWEEN 1 AND 86400"
    )
    op.create_check_constraint(
        "ck_rules_dedup_window_sec", "rules", "dedup_window_sec BETWEEN 1 AND 604800"
    )
    op.create_index("ix_rules_is_builtin", "rules", ["is_builtin"], unique=False)

    rules_table = sa.table(
        "rules",
        sa.column("rule_id", sa.String),
        sa.column("name", sa.String),
        sa.column("title", sa.String),
        sa.column("description", sa.Text),
        sa.column("level", sa.SmallInteger),
        sa.column("groups", postgresql.ARRAY(sa.Text)),
        sa.column("mitre_tactics", postgresql.ARRAY(sa.Text)),
        sa.column("mitre_techniques", postgresql.ARRAY(sa.Text)),
        sa.column("source", sa.String),
        sa.column("is_enabled", sa.Boolean),
        sa.column("severity_override", sa.String),
        sa.column("match_conditions", postgresql.JSONB),
        sa.column("threshold", sa.Integer),
        sa.column("window_sec", sa.Integer),
        sa.column("dedup_window_sec", sa.Integer),
        sa.column("tags", postgresql.ARRAY(sa.Text)),
        sa.column("is_builtin", sa.Boolean),
        sa.column("last_synced_at", sa.DateTime(timezone=True)),
    )
    now = datetime.now(UTC)
    rows = [
        {
            "rule_id": rule["rule_id"],
            "name": rule["name"],
            "title": rule["title"],
            "description": rule["description"],
            "level": rule["level"],
            "groups": [],
            "mitre_tactics": rule["mitre_tactics"],
            "mitre_techniques": rule["mitre_techniques"],
            "source": "custom",
            "is_enabled": True,
            "severity_override": (
                _BUILTIN_SEVERITY[str(rule["rule_id"])]
                if _BUILTIN_SEVERITY[str(rule["rule_id"])]
                != _derived_severity(int(rule["level"]))
                else None
            ),
            "match_conditions": rule["match_conditions"],
            "threshold": rule["threshold"],
            "window_sec": rule["window_sec"],
            "dedup_window_sec": rule["dedup_window_sec"],
            "tags": [],
            "is_builtin": True,
            "last_synced_at": now,
        }
        for rule in _BUILTIN_RULES
    ]
    op.bulk_insert(rules_table, rows)


def downgrade() -> None:
    op.execute("DELETE FROM rules WHERE is_builtin IS TRUE")
    op.drop_index("ix_rules_is_builtin", table_name="rules")
    op.drop_constraint("ck_rules_dedup_window_sec", "rules", type_="check")
    op.drop_constraint("ck_rules_window_sec", "rules", type_="check")
    op.drop_constraint("ck_rules_threshold", "rules", type_="check")
    op.drop_column("rules", "is_builtin")
    op.drop_column("rules", "tags")
    op.drop_column("rules", "dedup_window_sec")
    op.drop_column("rules", "window_sec")
    op.drop_column("rules", "threshold")
    op.drop_column("rules", "match_conditions")
    op.drop_column("rules", "title")
