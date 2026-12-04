"""نماذج للحفظ والتعليقات — Phase 16."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, CreatedAtMixin, TimestampMixin
from app.db.mixins import text_not_blank


class SavedView(TimestampMixin, Base):
    """رؤية محفوظة للبحث — Phase 16.

    تُخزّن معايير البحث ليُعاود المحلل استخدامها.
    """

    __tablename__ = "saved_views"
    __table_args__ = (
        text_not_blank("name"),
        Index("ix_saved_views_user_name", "user_id", "name"),
        {"comment": "رؤى البحث المحفوظة لكل محلل"},
    )

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str | None] = mapped_column(String(255), nullable=True)
    filters: Mapped[dict] = mapped_column(
        JSONB, nullable=False, default=dict,
        comment="معاملات البحث المحفوظة",
    )
    is_shared: Mapped[bool] = mapped_column(default=False)


class EventNote(CreatedAtMixin, Base):
    """تعليق محلل على حدث — Phase 16.

    مشابه لـ AlertNote لكن للأحداث.
    """

    __tablename__ = "event_notes"
    __table_args__ = (
        text_not_blank("body"),
        Index("ix_event_notes_event_created", "event_id", "created_at"),
        Index("ix_event_notes_user_id", "user_id"),
        {"comment": "تعليقات المحللين على الأحداث — مُضاف فقط"},
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[str] = mapped_column(String(64), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
