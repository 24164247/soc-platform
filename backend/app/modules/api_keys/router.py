"""مسارات إدارة مفاتيح الـ API."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import Principal, require_permission
from app.db.dependency import get_db_session
from app.modules.api_keys.schemas import ApiKeyCreate, ApiKeyCreated, ApiKeyRead
from app.modules.api_keys.service import (
    create_api_key_service,
    list_api_keys_service,
    revoke_api_key_service,
)

router = APIRouter(prefix="/api-keys", tags=["مفاتيح الـ API"])


@router.get("", response_model=list[ApiKeyRead])
async def list_api_keys(
    session: AsyncSession = Depends(get_db_session),
    _authorize: Principal = Depends(require_permission("users:admin")),
) -> list[ApiKeyRead]:
    """يعرض المفاتيح ببادئاتها فقط — لا يُعاد أي سرّ بعد الإنشاء."""
    keys = await list_api_keys_service(session)
    return [ApiKeyRead.model_validate(key) for key in keys]


@router.post("", response_model=ApiKeyCreated, status_code=201)
async def create_api_key(
    payload: ApiKeyCreate,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("users:admin")),
) -> ApiKeyCreated:
    """يصدر مفتاحاً جديداً ويعيد نصّه مرة واحدة فقط."""
    result = await create_api_key_service(
        session,
        principal=principal,
        name=payload.name,
        scopes=payload.scopes,
        expires_at=payload.expires_at,
    )
    key = result["key"]
    return ApiKeyCreated(
        **ApiKeyRead.model_validate(key).model_dump(),
        token=result["token"],
    )


@router.delete("/{key_id}", response_model=ApiKeyRead)
async def revoke_api_key(
    key_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("users:admin")),
) -> ApiKeyRead:
    """يبطل المفتاح فوراً — الطلبات اللاحقة به تعيد 401."""
    key = await revoke_api_key_service(session, principal=principal, key_id=key_id)
    return ApiKeyRead.model_validate(key)
