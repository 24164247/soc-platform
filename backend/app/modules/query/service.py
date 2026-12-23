"""تنفيذ استعلامات SPL المبسّطة عبر PostgreSQL.

الاستعلام يُحلَّل ويُصرَّف ثم يُنفَّذ في استعلامين: عدّاد مطابقات، ثم النتائج
(أحداث أو تجميعات). كل القيم معاملات، وكل أسماء الحقول مُتحقَّق منها.
"""

from __future__ import annotations

from time import perf_counter
from typing import Any

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import Principal
from app.core.logging import get_logger
from app.modules.query.compiler import (
    CompiledQuery,
    compile_query,
    quote_identifier,
)
from app.modules.query.parser import QueryError, parse_query
from app.modules.query.schemas import QueryRequest

logger = get_logger(__name__)


async def run_query_service(
    session: AsyncSession,
    principal: Principal,
    request: QueryRequest,
) -> dict[str, Any]:
    """ينفّذ استعلاماً ويعيد صفوفاً ديناميكية جاهزة للعرض."""
    parsed = parse_query(request.q)
    compiled = compile_query(
        parsed,
        scope_group_ids=(
            None if principal.is_unrestricted else principal.data_scope_group_ids
        ),
        time_from=request.time_from,
        time_to=request.time_to,
        max_results=request.max_results,
    )

    started = perf_counter()
    try:
        total = await _count_matches(session, compiled)
        if compiled.stats is not None:
            columns, rows = await _run_stats(session, compiled, parsed.fields)
            mode = "stats"
        else:
            columns, rows = await _run_events(session, compiled)
            mode = "events"
    except SQLAlchemyError as exc:
        logger.warning(
            "query_execution_failed",
            error_type=type(exc).__name__,
            query=request.q[:200],
        )
        raise QueryError(
            "تعذّر تنفيذ الاستعلام — تحقق من أنواع الحقول والقيم."
        ) from exc

    took_ms = round((perf_counter() - started) * 1000, 1)
    return {
        "query": request.q,
        "mode": mode,
        "columns": columns,
        "rows": rows,
        "total": total,
        "returned": len(rows),
        "limit": compiled.limit,
        "took_ms": took_ms,
        "warnings": compiled.warnings,
    }


async def _count_matches(session: AsyncSession, compiled: CompiledQuery) -> int:
    sql = f"SELECT count(*) FROM normalized_events WHERE {compiled.where_sql}"
    result = await session.execute(text(sql), dict(compiled.params))
    return int(result.scalar_one())


async def _run_events(
    session: AsyncSession,
    compiled: CompiledQuery,
) -> tuple[list[str], list[dict[str, Any]]]:
    columns = [item.name for item in compiled.fields]
    selects = [
        f"{item.expr} AS {quote_identifier(item.name)}" for item in compiled.fields
    ]
    if not any(item.name.lower() == "event_id" for item in compiled.fields):
        selects.insert(0, 'event_id AS "event_id"')
        columns.insert(0, "event_id")

    order_sql = ", ".join(
        f"{expr} {'DESC' if descending else 'ASC'}"
        for expr, descending in compiled.order
    )
    sql = (
        f"SELECT {', '.join(selects)} FROM normalized_events "
        f"WHERE {compiled.where_sql} ORDER BY {order_sql} LIMIT :_limit"
    )
    params = {**compiled.params, "_limit": compiled.limit}
    rows = (await session.execute(text(sql), params)).all()
    return columns, [dict(row._mapping) for row in rows]


async def _run_stats(
    session: AsyncSession,
    compiled: CompiledQuery,
    requested_fields: tuple[str, ...] | None,
) -> tuple[list[str], list[dict[str, Any]]]:
    stats = compiled.stats
    if stats is None:
        raise QueryError("لا توجد خطة تجميع للتنفيذ")

    columns = [item.name for item in stats.group_by] + [
        item.name for item in stats.aggregations
    ]
    selects = [
        f"{item.expr} AS {quote_identifier(item.name)}" for item in stats.group_by
    ]
    selects.extend(item.expr for item in stats.aggregations)

    group_sql = ", ".join(item.expr for item in stats.group_by)
    order_sql = ", ".join(
        f"{expr} {'DESC' if descending else 'ASC'}"
        for expr, descending in stats.order
    )
    sql = f"SELECT {', '.join(selects)} FROM normalized_events WHERE {compiled.where_sql}"
    if group_sql:
        sql += f" GROUP BY {group_sql}"
    sql += f" ORDER BY {order_sql} LIMIT :_limit"

    params = {**compiled.params, "_limit": stats.limit}
    rows = [dict(row._mapping) for row in (await session.execute(text(sql), params)).all()]

    if requested_fields is not None:
        wanted = {name.lower() for name in requested_fields}
        kept = [name for name in columns if name.lower() in wanted]
        if not kept:
            raise QueryError(
                "حقول fields/table لا تطابق أي عمود في ناتج stats "
                f"(المتاح: {', '.join(columns)})"
            )
        rows = [{name: row.get(name) for name in kept} for row in rows]
        columns = kept

    return columns, rows
