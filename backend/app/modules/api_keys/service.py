"""منطق إصدار مفاتيح الـ API وإبطالها."""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.core.constants import AuditAction, Permission
from app.core.dependencies import Principal
from app.core.exceptions import NotFoundError, ValidationFailedError
from app.core.security import hash_api_key
from app.db.models.identity import ApiKey


def _new_key() -> tuple[str, str]:
    token = "soc_" + secrets.token_urlsafe(32)
    return token, token[:12]


def _validate_scopes(scopes: list[str]) -> list[str]:
    allowed = {permission.value for permission in Permission}
    unknown = sorted({scope for scope in scopes if scope not in allowed})
    if unknown:
        raise ValidationFailedError(
            "نطاق صلاحية غير معروف",
            errors=[
                {"field": "scopes", "message": f"unknown scope: {scope}", "type": "value_error"}
                for scope in unknown
            ],
        )
    return list(dict.fromkeys(scopes))


async def create_api_key_service(
    session: AsyncSession,
    *,
    principal: Principal,
    name: str,
    scopes: list[str],
    expires_at: datetime | None = None,
) -> dict[str, Any]:
    scopes = _validate_scopes(scopes)
    if expires_at is not None:
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        if expires_at <= datetime.now(UTC):
            raise ValidationFailedError("تاريخ انتهاء المفتاح يجب أن يكون في المستقبل")

    token, prefix = _new_key()
    key = ApiKey(
        id=uuid.uuid4(),
        name=name,
        prefix=prefix,
        key_hash=hash_api_key(token),
        scopes=scopes,
        owner_id=principal.user_id,
        expires_at=expires_at,
        is_active=True,
    )
    session.add(key)
    await session.flush()
    await record_audit(
        session,
        action=AuditAction.CREATE,
        resource_type="api_key",
        resource_id=str(key.id),
        actor=principal,
        after={
            "name": key.name,
            "prefix": key.prefix,
            "scopes": list(key.scopes),
            "expires_at": key.expires_at,
        },
    )
    await session.commit()
    return {"key": key, "token": token}


async def list_api_keys_service(session: AsyncSession) -> list[ApiKey]:
    result = await session.execute(select(ApiKey).order_by(ApiKey.created_at.desc()))
    return list(result.scalars().all())


async def revoke_api_key_service(
    session: AsyncSession,
    *,
    principal: Principal,
    key_id: uuid.UUID,
) -> ApiKey:
    key = await session.get(ApiKey, key_id)
    if key is None:
        raise NotFoundError("مفتاح الـ API غير موجود")
    if not key.is_active:
        return key
    key.is_active = False
    key.revoked_at = datetime.now(UTC)
    await session.flush()
    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="api_key",
        resource_id=str(key.id),
        actor=principal,
        before={"is_active": True},
        after={"is_active": False, "revoked_at": key.revoked_at},
    )
    await session.commit()
    return key
