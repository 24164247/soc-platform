"""Detection-rule management API."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query, Response, status

from app.core.constants import Permission
from app.core.context import RequestContextDep
from app.core.dependencies import AsyncSessionDep, CurrentPrincipal, require_permission
from app.modules.rules import service
from app.modules.rules.schemas import (
    RuleCreate,
    RuleListResponse,
    RuleOut,
    RulePreviewRequest,
    RuleTestRequest,
    RuleTestResponse,
    RuleUpdate,
)

router = APIRouter(prefix="/rules", tags=["قواعد الكشف"])

_read = require_permission(Permission.RULES_READ)
_write = require_permission(Permission.RULES_WRITE)


@router.get("", response_model=RuleListResponse, dependencies=[Depends(_read)])
async def list_rules(
    session: AsyncSessionDep,
    search: str | None = Query(default=None, max_length=128),
    enabled: bool | None = Query(default=None),
    severity: Literal["info", "low", "medium", "high", "critical"] | None = Query(default=None),
    source: Literal["wazuh", "custom"] | None = Query(default=None),
    builtin: bool | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
) -> RuleListResponse:
    return await service.list_rules_service(
        session,
        search=search,
        enabled=enabled,
        severity=severity,
        source=source,
        builtin=builtin,
        page=page,
        page_size=page_size,
    )


@router.post("/preview", response_model=RuleTestResponse, dependencies=[Depends(_read)])
async def preview_rule(
    payload: RulePreviewRequest,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
) -> RuleTestResponse:
    return await service.preview_rule_service(session, payload, principal)


@router.get("/{rule_id}", response_model=RuleOut, dependencies=[Depends(_read)])
async def get_rule(rule_id: str, session: AsyncSessionDep) -> RuleOut:
    return await service.get_rule_service(session, rule_id)


@router.post(
    "",
    response_model=RuleOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(_write)],
)
async def create_rule(
    payload: RuleCreate,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> RuleOut:
    return await service.create_rule_service(session, payload, principal, context=context)


@router.patch("/{rule_id}", response_model=RuleOut, dependencies=[Depends(_write)])
async def update_rule(
    rule_id: str,
    payload: RuleUpdate,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> RuleOut:
    return await service.update_rule_service(
        session, rule_id, payload, principal, context=context
    )


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(_write)])
async def delete_rule(
    rule_id: str,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> Response:
    await service.delete_rule_service(session, rule_id, principal, context=context)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{rule_id}/reset", response_model=RuleOut, dependencies=[Depends(_write)])
async def reset_rule(
    rule_id: str,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
    context: RequestContextDep,
) -> RuleOut:
    return await service.reset_rule_service(session, rule_id, principal, context=context)


@router.post("/{rule_id}/test", response_model=RuleTestResponse, dependencies=[Depends(_read)])
async def test_rule(
    rule_id: str,
    payload: RuleTestRequest,
    principal: CurrentPrincipal,
    session: AsyncSessionDep,
) -> RuleTestResponse:
    return await service.test_rule_service(session, rule_id, payload, principal)
