"""Saved Views للـ Event Explorer — Phase 16."""
from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.db.models.handlers import EventNote, SavedView


# ─── schemas ─────────────────────────────────────────────────────────
class SavedViewCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=255)
    filters: dict = Field(default_factory=dict)
    is_shared: bool = False


class SavedViewOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    name: str
    description: str | None
    filters: dict
    is_shared: bool
    created_at: datetime
    updated_at: datetime | None


class EventNoteCreate(BaseModel):
    event_id: str
    body: str = Field(min_length=1)


class EventNoteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: str
    user_id: uuid.UUID
    body: str
    created_at: datetime


# ─── repository functions ──────────────────────────────────────────
async def create_saved_view(
    session, *, user_id: uuid.UUID, name: str, description: str | None,
    filters: dict, is_shared: bool
) -> SavedView:
    view = SavedView(
        user_id=user_id,
        name=name,
        description=description,
        filters=filters,
        is_shared=is_shared,
    )
    session.add(view)
    await session.flush()
    return view


async def list_saved_views(session, *, user_id: uuid.UUID, include_shared: bool = False):
    from sqlalchemy import select

    q = select(SavedView).where(SavedView.user_id == user_id)
    if include_shared:
        q = q.where((SavedView.user_id == user_id) | (SavedView.is_shared == True))
    else:
        q = q.where(SavedView.user_id == user_id)
    q = q.order_by(SavedView.created_at.desc())
    result = await session.execute(q)
    return list(result.scalars().all())


async def delete_saved_view(session, view_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    from sqlalchemy import delete

    result = await session.execute(
        delete(SavedView).where(SavedView.id == view_id, SavedView.user_id == user_id)
    )
    return result.rowcount > 0


async def create_event_note(
    session, *, event_id: str, user_id: uuid.UUID, body: str
) -> EventNote:
    note = EventNote(event_id=event_id, user_id=user_id, body=body)
    session.add(note)
    await session.flush()
    return note


async def list_event_notes(session, *, event_id: str):
    from sqlalchemy import select

    result = await session.execute(
        select(EventNote)
        .where(EventNote.event_id == event_id)
        .order_by(EventNote.created_at.asc())
    )
    return list(result.scalars().all())