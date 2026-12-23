"""مخطوطات طلبات لغة الاستعلام."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class QueryRequest(BaseModel):
    """طلب تنفيذ استعلام SPL مبسّط على الأحداث."""

    model_config = ConfigDict(str_strip_whitespace=True)

    q: str = Field(
        ...,
        min_length=1,
        max_length=4000,
        description=(
            "استعلام بأسلوب Splunk. أمثلة: "
            "`source=linux severity>=7 earliest=-24h`، "
            "`event_type=authentication_failure | stats count by source_ip`"
        ),
    )
    time_from: datetime | None = Field(
        default=None,
        description="حدّ زمني أدنى إضافي (ISO 8601) — يتقاطع مع earliest.",
    )
    time_to: datetime | None = Field(
        default=None,
        description="حدّ زمني أعلى إضافي (ISO 8601) — يتقاطع مع latest.",
    )
    max_results: int = Field(
        default=100,
        ge=1,
        le=1000,
        description="أقصى عدد صفوف/مجموعات تُعاد.",
    )
