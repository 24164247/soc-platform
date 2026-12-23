"""عقود إدارة مفاتيح الـ API."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ApiKeyCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=128)
    scopes: list[str] = Field(min_length=1)
    expires_at: datetime | None = None


class ApiKeyRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    prefix: str
    scopes: list[str]
    owner_id: UUID
    last_used_at: datetime | None = None
    usage_count: int
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    is_active: bool
    created_at: datetime


class ApiKeyCreated(ApiKeyRead):
    """يعيد المفتاح مرة واحدة فقط — لا يُخزَّن نصّه الصريح."""

    token: str
