"""مُصرِّف AST إلى SQL مُعامَل وآمن.

كل قيمة من المستخدم تصبح معاملاً (``:p1``)، وكل اسم حقل يمر عبر كتالوج
الحقول. لا يُركَّب أي جزء من نص الاستعلام داخل SQL مباشرة.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from app.modules.query.catalog import FieldRef, resolve_field
from app.modules.query.parser import (
    Aggregation,
    BoolNode,
    Compare,
    MatchAll,
    Node,
    Not,
    Query,
    QueryError,
    SortSpec,
    StatsSpec,
    Term,
)

__all__ = [
    "CompiledAggregation",
    "CompiledField",
    "CompiledQuery",
    "CompiledStats",
    "compile_query",
    "quote_identifier",
]

DEFAULT_FIELDS: tuple[str, ...] = (
    "timestamp",
    "source",
    "hostname",
    "event_type",
    "severity",
    "outcome",
    "username",
    "source_ip",
    "message",
)

_NUMERIC_SORT_FIELDS = frozenset({"severity", "severity_num"})
_RELATIVE_RE = re.compile(r"^-(\d+)([smhdw])$", re.IGNORECASE)
_NUMBER_RE = re.compile(r"^-?\d+(?:\.\d+)?$")


@dataclass(frozen=True)
class CompiledField:
    name: str
    expr: str
    kind: str


@dataclass(frozen=True)
class CompiledAggregation:
    name: str
    expr: str


@dataclass
class CompiledStats:
    group_by: list[CompiledField]
    aggregations: list[CompiledAggregation]
    order: list[tuple[str, bool]]
    limit: int


@dataclass
class CompiledQuery:
    where_sql: str
    params: dict[str, Any]
    fields: list[CompiledField] = field(default_factory=list)
    order: list[tuple[str, bool]] = field(default_factory=list)
    limit: int = 100
    stats: CompiledStats | None = None
    warnings: list[str] = field(default_factory=list)


def compile_query(
    query: Query,
    *,
    scope_group_ids: frozenset[uuid.UUID] | None = None,
    time_from: datetime | None = None,
    time_to: datetime | None = None,
    max_results: int = 100,
    now: datetime | None = None,
) -> CompiledQuery:
    """يُصرّف استعلاماً مُحلَّلاً إلى خطة SQL جاهزة للتنفيذ."""
    compiler = _Compiler(now=now)
    return compiler.compile(
        query,
        scope_group_ids=scope_group_ids,
        time_from=time_from,
        time_to=time_to,
        max_results=max_results,
    )


def quote_identifier(name: str) -> str:
    """يضع اسم عمود/اسم مستعار بين علامتَي اقتباس مزدوجتين."""
    return '"' + name.replace('"', '""') + '"'


class _Compiler:
    def __init__(self, *, now: datetime | None = None) -> None:
        self._now = (now or datetime.now(UTC)).astimezone(UTC)
        self._params: dict[str, Any] = {}
        self._counter = 0
        self._earliest: datetime | None = None
        self._latest: datetime | None = None

    def compile(
        self,
        query: Query,
        *,
        scope_group_ids: frozenset[uuid.UUID] | None,
        time_from: datetime | None,
        time_to: datetime | None,
        max_results: int,
    ) -> CompiledQuery:
        warnings: list[str] = []
        clauses = [self._compile_node(query.root)]
        clauses.extend(self._compile_node(node) for node in query.where)

        time_clauses = self._time_clauses(time_from, time_to, warnings)
        clauses.extend(time_clauses)

        scope_clause = self._scope_clause(scope_group_ids)
        if scope_clause is not None:
            clauses.append(scope_clause)

        where_sql = " AND ".join(f"({clause})" for clause in clauses if clause != "TRUE")
        if not where_sql:
            where_sql = "TRUE"

        limit = max(1, min(query.limit if query.limit is not None else max_results, max_results, 1000))
        if query.limit is not None and query.limit > limit:
            warnings.append(f"تم تقييد عدد النتائج إلى {limit} كحد أقصى.")

        if query.stats is not None:
            stats = self._compile_stats(query.stats, query.sort, limit)
            return CompiledQuery(
                where_sql=where_sql,
                params=self._params,
                fields=[],
                order=stats.order,
                limit=stats.limit,
                stats=stats,
                warnings=warnings,
            )

        fields = self._compile_event_fields(query.fields)
        order = self._compile_event_order(query.sort, fields)
        return CompiledQuery(
            where_sql=where_sql,
            params=self._params,
            fields=fields,
            order=order,
            limit=limit,
            warnings=warnings,
        )

    # ─── WHERE ─────────────────────────────────────────────────────

    def _compile_node(self, node: Node) -> str:
        if isinstance(node, MatchAll):
            return "TRUE"
        if isinstance(node, Term):
            return self._compile_term(node)
        if isinstance(node, Compare):
            return self._compile_compare(node)
        if isinstance(node, Not):
            return f"NOT ({self._compile_node(node.child)})"
        if isinstance(node, BoolNode):
            return f"({self._compile_node(node.left)} {node.op} {self._compile_node(node.right)})"
        raise QueryError(f"عقدة استعلام غير معروفة: {type(node).__name__}")

    def _compile_term(self, node: Term) -> str:
        value = node.value.strip()
        if not value or value == "*":
            return "TRUE"
        pattern = self._param(self._like_pattern(value, implicit_contains=True))
        return (
            f"(COALESCE(raw_message, '') ILIKE {pattern} ESCAPE '\\' "
            f"OR payload::text ILIKE {pattern} ESCAPE '\\')"
        )

    def _compile_compare(self, node: Compare) -> str:
        key = node.field.strip().lower()
        if key in ("earliest", "latest"):
            moment = self._parse_time_value(node.value)
            if key == "earliest":
                self._earliest = moment if self._earliest is None else max(self._earliest, moment)
            else:
                self._latest = moment if self._latest is None else min(self._latest, moment)
            return "TRUE"

        numeric = (key == "severity" and self._is_number(node.value)) or key == "severity_num"
        ref = resolve_field(node.field, numeric=numeric)
        op = node.op

        if op in ("=", "!="):
            return self._compile_equality(ref, op, node.value)
        if op not in ("<", "<=", ">", ">="):
            raise QueryError(f"عامل مقارنة غير مدعوم: {op}")

        if ref.kind == "time":
            moment = self._parse_time_value(node.value)
            return f"{ref.expr} {op} {self._param(moment)}"
        if ref.kind != "number":
            raise QueryError(f"المقارنة {op} تتطلب حقلاً رقمياً أو زمنياً: {node.field}")
        number = self._to_number(node.value, field=node.field)
        return f"({ref.expr})::double precision {op} {self._param(number)}"

    def _compile_equality(self, ref: FieldRef, op: str, value: str) -> str:
        if value == "*":
            match = f"{ref.expr} IS NOT NULL"
            return match if op == "=" else f"NOT ({match})"

        if "*" in value:
            pattern = self._param(self._like_pattern(value, implicit_contains=False))
            match = f"COALESCE({ref.expr}::text, '') ILIKE {pattern} ESCAPE '\\'"
            return match if op == "=" else f"NOT ({match})"

        if ref.kind == "time":
            match = f"{ref.expr} = {self._param(self._parse_time_value(value))}"
        elif ref.kind == "number":
            number = self._param(self._to_number(value, field=ref.name))
            expr = ref.expr if ref.column else f"({ref.expr})::double precision"
            match = f"{expr} = {number}"
        else:
            match = (
                f"LOWER(COALESCE({ref.expr}::text, '')) = "
                f"LOWER({self._param(value)})"
            )
        return match if op == "=" else f"NOT ({match})"

    # ─── الوقت والنطاق ─────────────────────────────────────────────

    def _time_clauses(
        self,
        time_from: datetime | None,
        time_to: datetime | None,
        warnings: list[str],
    ) -> list[str]:
        earliest = self._earliest
        latest = self._latest
        start = _as_utc(time_from)
        end = _as_utc(time_to)
        if start is not None:
            earliest = start if earliest is None else max(earliest, start)
        if end is not None:
            latest = end if latest is None else min(latest, end)

        if earliest is None and latest is None:
            warnings.append(
                "لم يُحدَّد نطاق زمني (earliest/latest) — قد يكون البحث أبطأ على بيانات كبيرة."
            )
        elif earliest is not None and latest is not None and earliest > latest:
            warnings.append("النطاق الزمني مقلوب (earliest بعد latest) — لن تُعاد نتائج.")

        clauses: list[str] = []
        if earliest is not None:
            clauses.append(f"event_timestamp >= {self._param(earliest)}")
        if latest is not None:
            clauses.append(f"event_timestamp <= {self._param(latest)}")
        return clauses

    def _parse_time_value(self, value: str) -> datetime:
        candidate = value.strip()
        if not candidate:
            raise QueryError("قيمة زمنية فارغة")
        if candidate.lower() == "now":
            return self._now

        relative = _RELATIVE_RE.fullmatch(candidate)
        if relative is not None:
            amount = int(relative.group(1))
            unit = relative.group(2).lower()
            seconds = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit] * amount
            return self._now - timedelta(seconds=seconds)

        if candidate.lower() == "@d":
            return self._now.replace(hour=0, minute=0, second=0, microsecond=0)
        if candidate.lower() == "@h":
            return self._now.replace(minute=0, second=0, microsecond=0)

        try:
            parsed = datetime.fromisoformat(candidate.replace("Z", "+00:00"))
        except ValueError as exc:
            raise QueryError(
                f"قيمة زمنية غير مفهومة: {value} — استخدم ISO 8601 أو -15m/-1h/-7d/now"
            ) from exc
        return _as_utc(parsed)  # type: ignore[return-value]

    def _scope_clause(self, scope_group_ids: frozenset[uuid.UUID] | None) -> str | None:
        if scope_group_ids is None:
            return None
        if not scope_group_ids:
            return "1 = 0"
        placeholders = [
            self._param(group_id) for group_id in sorted(scope_group_ids, key=str)
        ]
        return (
            "asset_id IN (SELECT asset_id::text FROM asset_group_members "
            f"WHERE asset_group_id IN ({', '.join(placeholders)}))"
        )

    # ─── الإسقاط والترتيب ──────────────────────────────────────────

    def _compile_event_fields(self, requested: tuple[str, ...] | None) -> list[CompiledField]:
        names = requested or DEFAULT_FIELDS
        fields: list[CompiledField] = []
        seen: set[str] = set()
        for name in names:
            key = name.lower()
            if key in seen:
                continue
            ref = resolve_field(name)
            fields.append(CompiledField(name=name, expr=ref.expr, kind=ref.kind))
            seen.add(key)
        return fields

    def _compile_event_order(
        self,
        sort_specs: tuple[SortSpec, ...],
        fields: list[CompiledField],
    ) -> list[tuple[str, bool]]:
        available = {item.name.lower(): item.expr for item in fields}
        order: list[tuple[str, bool]] = []
        for spec in sort_specs:
            key = spec.field.lower()
            numeric = key in _NUMERIC_SORT_FIELDS
            expr = None if numeric else available.get(key)
            if expr is None:
                ref = resolve_field(spec.field, numeric=numeric)
                expr = ref.expr
                if ref.kind == "number" and not ref.column:
                    expr = f"({expr})::double precision"
            order.append((expr, spec.descending))
        return order or [("event_timestamp", True)]

    # ─── التجميعات ─────────────────────────────────────────────────

    def _compile_stats(
        self,
        spec: StatsSpec,
        sort_specs: tuple[SortSpec, ...],
        limit: int,
    ) -> CompiledStats:
        group_by: list[CompiledField] = []
        seen_groups: set[str] = set()
        for name in spec.group_by:
            key = name.lower()
            if key in seen_groups:
                continue
            ref = resolve_field(name)
            group_by.append(CompiledField(name=name, expr=ref.expr, kind=ref.kind))
            seen_groups.add(key)

        aggregations: list[CompiledAggregation] = []
        seen_aliases: set[str] = set()
        for aggregation in spec.aggregations:
            compiled = self._compile_aggregation(aggregation)
            key = compiled.name.lower()
            if key in seen_aliases:
                raise QueryError(f"اسم مستعار مكرر في stats: {compiled.name}")
            if key in seen_groups:
                raise QueryError(f"اسم مستعار يتعارض مع حقل تجميع: {compiled.name}")
            aggregations.append(compiled)
            seen_aliases.add(key)

        available: dict[str, str] = {
            item.name.lower(): quote_identifier(item.name) for item in group_by
        }
        available.update(
            {item.name.lower(): quote_identifier(item.name) for item in aggregations}
        )

        order: list[tuple[str, bool]] = []
        for sort_spec in sort_specs:
            expr = available.get(sort_spec.field.lower())
            if expr is None:
                raise QueryError(
                    f"لا يمكن الترتيب بحقل غير موجود في ناتج stats: {sort_spec.field}"
                )
            order.append((expr, sort_spec.descending))

        if not order:
            target = next(
                (item.name for item in aggregations if item.name.lower() == "count"),
                aggregations[0].name,
            )
            order = [(quote_identifier(target), True)]

        return CompiledStats(
            group_by=group_by,
            aggregations=aggregations,
            order=order,
            limit=limit,
        )

    def _compile_aggregation(self, aggregation: Aggregation) -> CompiledAggregation:
        func = aggregation.func.lower()
        alias = aggregation.alias or self._default_alias(aggregation)

        if func == "count":
            if aggregation.field:
                ref = resolve_field(aggregation.field)
                expr = f"count({ref.expr})"
            else:
                expr = "count(*)"
        elif func in ("dc", "distinct_count"):
            if not aggregation.field:
                raise QueryError(f"الدالة {func} تحتاج حقلاً")
            ref = resolve_field(aggregation.field)
            expr = f"count(DISTINCT {ref.expr})"
        elif func in ("avg", "sum", "min", "max"):
            if not aggregation.field:
                raise QueryError(f"الدالة {func} تحتاج حقلاً")
            ref = resolve_field(aggregation.field, numeric=True)
            inner = ref.expr
            if ref.kind != "number" or not ref.column:
                inner = f"({inner})::double precision"
            expr = f"{func}({inner})"
        else:
            raise QueryError(f"دالة تجميع غير مدعومة: {func}")

        return CompiledAggregation(name=alias, expr=f"{expr} AS {quote_identifier(alias)}")

    @staticmethod
    def _default_alias(aggregation: Aggregation) -> str:
        field_name = aggregation.field or ""
        sanitized = re.sub(r"[^A-Za-z0-9_]", "_", field_name).strip("_")
        if not sanitized:
            return aggregation.func
        if sanitized[0].isdigit():
            sanitized = f"_{sanitized}"
        if aggregation.func == "count" and not aggregation.field:
            return "count"
        return f"{aggregation.func}_{sanitized}"

    # ─── مساعدات ───────────────────────────────────────────────────

    def _param(self, value: Any) -> str:
        self._counter += 1
        key = f"p{self._counter}"
        self._params[key] = value
        return f":{key}"

    @staticmethod
    def _like_pattern(value: str, *, implicit_contains: bool) -> str:
        escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = escaped.replace("*", "%")
        if implicit_contains and "*" not in value:
            pattern = f"%{pattern}%"
        return pattern

    @staticmethod
    def _is_number(value: str) -> bool:
        return _NUMBER_RE.fullmatch(value.strip()) is not None

    def _to_number(self, value: str, *, field: str) -> int | float:
        candidate = value.strip()
        if not _NUMBER_RE.fullmatch(candidate):
            raise QueryError(f"القيمة ليست رقماً للحقل {field}: {value}")
        if "." in candidate:
            return float(candidate)
        return int(candidate)


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)
