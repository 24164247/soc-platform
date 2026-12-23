"""مسارات لغة الاستعلام — البحث بالحقول والأوامر بأسلوب Splunk."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from app.core.constants import Permission
from app.core.dependencies import AsyncSessionDep, Principal, require_permission
from app.modules.query.catalog import catalog
from app.modules.query.parser import QueryError
from app.modules.query.schemas import QueryRequest
from app.modules.query.service import run_query_service

router = APIRouter(prefix="/query", tags=["لغة الاستعلام"])

_COMMANDS: list[dict[str, str]] = [
    {
        "name": "search",
        "syntax": "search <تعبير>",
        "description": "بحث نصّي أو شروط حقول (اختياري في بداية الاستعلام).",
    },
    {
        "name": "where",
        "syntax": "where <تعبير>",
        "description": "شرط إضافي يُدمج مع البحث الأساسي.",
    },
    {
        "name": "fields",
        "syntax": "fields field1, field2",
        "description": "تحديد الأعمدة المعروضة (table مرادف).",
    },
    {
        "name": "table",
        "syntax": "table field1, field2",
        "description": "مرادف لـ fields.",
    },
    {
        "name": "sort",
        "syntax": "sort -field1, field2",
        "description": "ترتيب النتائج؛ سالب يعني تنازلياً.",
    },
    {
        "name": "head",
        "syntax": "head 50",
        "description": "تحديد عدد الصفوف (limit مرادف).",
    },
    {
        "name": "limit",
        "syntax": "limit 50",
        "description": "مرادف لـ head.",
    },
    {
        "name": "stats",
        "syntax": "stats count [as total] [by field1, field2]",
        "description": "تجميع: count, dc, avg, sum, min, max مع by.",
    },
    {
        "name": "top",
        "syntax": "top [10] field",
        "description": "أعلى القيم تكراراً لحقل.",
    },
    {
        "name": "rare",
        "syntax": "rare [10] field",
        "description": "أقل القيم تكراراً لحقل.",
    },
]


@router.post("", name="run_query")
async def run_query(
    payload: QueryRequest,
    session: AsyncSessionDep,
    principal: Principal = Depends(require_permission(Permission.EVENTS_READ)),
) -> dict[str, Any]:
    """ينفّذ استعلاماً بأسلوب Splunk على الأحداث ضمن نطاق الدور."""
    try:
        return await run_query_service(session, principal, payload)
    except QueryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/fields", name="query_fields")
async def list_query_fields(
    _principal: Principal = Depends(require_permission(Permission.EVENTS_READ)),
) -> dict[str, Any]:
    """يُعيد الحقول المدعومة والأوامر — للمساعدة والإكمال في الواجهة."""
    return {"fields": catalog(), "commands": _COMMANDS}
