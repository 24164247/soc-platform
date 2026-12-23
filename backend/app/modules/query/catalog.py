"""كتالوج الحقول القابلة للبحث والفلترة.

الحقول المعروفة تُترجم إلى أعمدة حقيقية (فهرسة سريعة)، وأي حقل آخر يُقرأ
من ``payload`` (JSONB) عبر مسار مُتحقَّق منه — بلا تركيب SQL من نص المستخدم.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from app.modules.query.parser import QueryError

__all__ = [
    "FieldDefinition",
    "FieldRef",
    "catalog",
    "resolve_field",
]


FieldKind = Literal["time", "number", "string"]

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_MAX_FIELD_LENGTH = 160


@dataclass(frozen=True)
class FieldDefinition:
    name: str
    kind: FieldKind
    description: str
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class FieldRef:
    """حقل بعد التحقق: تعبير SQL آمن + نوعه + هل هو عمود مفهرس."""

    name: str
    expr: str
    kind: FieldKind
    column: bool


FIELD_DEFINITIONS: tuple[FieldDefinition, ...] = (
    FieldDefinition(
        "timestamp",
        "time",
        "زمن وقوع الحدث (UTC)",
        ("_time", "time"),
    ),
    FieldDefinition("event_id", "string", "المعرّف المستقر للحدث"),
    FieldDefinition(
        "raw_ref",
        "string",
        "مرجع السجل الخام المرتبط (raw_events.raw_id)",
        ("raw_id",),
    ),
    FieldDefinition(
        "source",
        "string",
        "عائلة المصدر (windows, linux, firewall, ...)",
        ("source_type", "sourcetype"),
    ),
    FieldDefinition("source_name", "string", "اسم المصدر (sshd, nginx, ...)"),
    FieldDefinition("source_ip", "string", "عنوان IP المصدر", ("src_ip", "src")),
    FieldDefinition("destination_ip", "string", "عنوان IP الوجهة", ("dest_ip", "dst_ip")),
    FieldDefinition(
        "source_port",
        "number",
        "منفذ المصدر (ECS source.port)",
        ("src_port",),
    ),
    FieldDefinition(
        "destination_port",
        "number",
        "منفذ الوجهة (ECS destination.port)",
        ("dest_port",),
    ),
    FieldDefinition(
        "protocol",
        "string",
        "بروتوكول الشبكة (ECS network.transport)",
        ("network_protocol",),
    ),
    FieldDefinition("hostname", "string", "اسم المضيف", ("host",)),
    FieldDefinition("asset_id", "string", "معرّف الأصل المرتبط", ("asset",)),
    FieldDefinition(
        "event_type",
        "string",
        "نوع الحدث / الفعل (authentication_failure, ...)",
        ("action", "event_action"),
    ),
    FieldDefinition("event_category", "string", "فئة الحدث", ("category",)),
    FieldDefinition("outcome", "string", "نتيجة الحدث", ("event_outcome",)),
    FieldDefinition(
        "severity",
        "string",
        "تصنيف الخطورة النصي (informational/low/medium/high/critical) — "
        "استخدم severity_num للمقارنة الرقمية",
    ),
    FieldDefinition("severity_label", "string", "تصنيف الخطورة النصي"),
    FieldDefinition("severity_num", "number", "درجة الخطورة الرقمية 1-15"),
    FieldDefinition("username", "string", "المستخدم المرتبط بالحدث", ("user",)),
    FieldDefinition("rule_id", "string", "معرّف القاعدة إن أنتج تنبيهاً"),
    FieldDefinition("quality_status", "string", "حالة جودة المعالجة", ("quality",)),
    FieldDefinition("parser_name", "string", "المحلّل الذي طابق السجل", ("parser",)),
    FieldDefinition(
        "message",
        "string",
        "الرسالة الأصلية الخام",
        ("raw_message", "_raw"),
    ),
    FieldDefinition("payload", "string", "الحدث الكامل كـ JSON نصي"),
)

_COLUMN_EXPR: dict[str, str] = {
    "timestamp": "event_timestamp",
    "event_id": "event_id",
    "raw_ref": "raw_ref",
    "source": "source_type",
    "source_name": "source_name",
    "source_ip": "source_ip",
    "destination_ip": "destination_ip",
    "source_port": "payload #>> '{source,port}'",
    "destination_port": "payload #>> '{destination,port}'",
    "protocol": "payload #>> '{network,transport}'",
    "hostname": "hostname",
    "asset_id": "asset_id",
    "event_type": "event_action",
    "event_category": "event_category",
    "outcome": "event_outcome",
    "severity": "severity_label",
    "severity_label": "severity_label",
    "severity_num": "severity",
    "username": "username",
    "rule_id": "rule_id",
    "quality_status": "quality_status",
    "parser_name": "parser_name",
    "message": "raw_message",
    "payload": "payload::text",
}

_KNOWN: dict[str, FieldDefinition] = {}
for _definition in FIELD_DEFINITIONS:
    _KNOWN[_definition.name.lower()] = _definition
    for _alias in _definition.aliases:
        _KNOWN[_alias.lower()] = _definition


def catalog() -> list[dict[str, object]]:
    """يُعيد كتالوج الحقول للواجهة (إكمال تلقائي ومساعدة)."""
    return [
        {
            "name": definition.name,
            "kind": definition.kind,
            "description": definition.description,
            "aliases": list(definition.aliases),
        }
        for definition in FIELD_DEFINITIONS
    ]


def resolve_field(field: str, *, numeric: bool = False) -> FieldRef:
    """يحوّل اسم حقل إلى تعبير SQL آمن بعد التحقق الصارم من الاسم."""
    raw = field.strip()
    if not raw:
        raise QueryError("اسم حقل فارغ")
    if len(raw) > _MAX_FIELD_LENGTH:
        raise QueryError(f"اسم حقل طويل جداً: {raw}")
    if not _IDENTIFIER_RE.fullmatch(raw):
        raise QueryError(f"اسم حقل غير صالح: {raw}")

    key = raw.lower()
    if key == "severity" and numeric:
        return FieldRef(name=raw, expr="severity", kind="number", column=True)
    if key == "_time":
        key = "timestamp"

    definition = _KNOWN.get(key)
    if definition is not None:
        expr = _COLUMN_EXPR[definition.name]
        kind: FieldKind = definition.kind
        # `column` يعني أن التعبير عمود حقيقي قابل للمقارنة المباشرة، لا مسار JSON.
        is_column = expr.isidentifier()
        if numeric and kind == "string":
            # طلب رقمي صريح من دالة/ترتيب: نُبقي التعبير ونترك التحويل للمُصرِّف.
            return FieldRef(name=raw, expr=expr, kind="string", column=is_column)
        return FieldRef(name=raw, expr=expr, kind=kind, column=is_column)

    path = raw[len("payload.") :] if key.startswith("payload.") else raw
    parts = path.split(".")
    if not all(_IDENTIFIER_RE.fullmatch(part) for part in parts):
        raise QueryError(f"مسار حقل غير صالح: {raw}")
    json_path = "{" + ",".join(parts) + "}"
    return FieldRef(
        name=raw,
        expr=f"payload #>> '{json_path}'",
        kind="number" if numeric else "string",
        column=False,
    )
