"""Service layer for detection-rule management."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import String, case, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.core.constants import AuditAction, FpLabel, RuleSource
from app.core.context import RequestContext
from app.core.dependencies import Principal
from app.core.exceptions import ConflictError, NotFoundError, ValidationFailedError
from app.db.models import AlertState, AssetGroupMember, FpFeedback, NormalizedEvent, Rule
from app.modules.rules import DEFAULT_RULES, _matches_rule, severity_for_level
from app.modules.rules.schemas import (
    RuleCreate,
    RuleListResponse,
    RuleOut,
    RulePreviewRequest,
    RuleStats,
    RuleTestRequest,
    RuleTestResponse,
    RuleTestSample,
    RuleUpdate,
)

_NULLABLE_UPDATE_FIELDS = {"title", "description", "severity_override"}


def _snapshot(rule: Rule) -> dict[str, Any]:
    return {
        "rule_id": rule.rule_id,
        "name": rule.name,
        "title": rule.title,
        "description": rule.description,
        "level": rule.level,
        "severity_override": rule.severity_override,
        "match": rule.match_conditions or {},
        "threshold": rule.threshold,
        "window_sec": rule.window_sec,
        "dedup_window_sec": rule.dedup_window_sec,
        "tags": list(rule.tags or []),
        "mitre_tactics": list(rule.mitre_tactics or []),
        "mitre_techniques": list(rule.mitre_techniques or []),
        "source": rule.source,
        "is_builtin": rule.is_builtin,
        "is_enabled": rule.is_enabled,
    }


def rule_to_engine_dict(rule: Rule) -> dict[str, Any]:
    return {
        "id": rule.rule_id,
        "name": rule.name,
        "title": rule.title or rule.name,
        "description": rule.description,
        "level": int(rule.level),
        "severity": rule.severity_override or severity_for_level(int(rule.level)),
        "match": rule.match_conditions or {},
        "threshold": int(rule.threshold or 1),
        "window_sec": rule.window_sec,
        "dedup_window_sec": int(rule.dedup_window_sec or 3600),
        "tags": list(rule.tags or []),
        "mitre": {
            "tactic": list(rule.mitre_tactics or []),
            "technique": list(rule.mitre_techniques or []),
        },
        "source_engine": "wazuh" if rule.source == RuleSource.WAZUH.value else "platform",
    }


def _rule_out(
    rule: Rule,
    *,
    alert_count: int = 0,
    fp_count: int = 0,
    last_alert_at: datetime | None = None,
) -> RuleOut:
    fp_rate = round((fp_count / alert_count * 100), 2) if alert_count else 0.0
    return RuleOut(
        rule_id=rule.rule_id,
        name=rule.name,
        title=rule.title,
        description=rule.description,
        level=int(rule.level),
        severity=rule.severity_override or severity_for_level(int(rule.level)),
        severity_override=rule.severity_override,
        match=rule.match_conditions or {},
        threshold=int(rule.threshold or 1),
        window_sec=rule.window_sec,
        dedup_window_sec=int(rule.dedup_window_sec or 3600),
        tags=list(rule.tags or []),
        mitre={
            "tactic": list(rule.mitre_tactics or []),
            "technique": list(rule.mitre_techniques or []),
        },
        source=rule.source,
        is_builtin=rule.is_builtin,
        is_enabled=rule.is_enabled,
        alert_count=alert_count,
        false_positive_count=fp_count,
        fp_rate_percent=fp_rate,
        last_alert_at=last_alert_at,
        created_at=rule.created_at,
        updated_at=rule.updated_at,
        last_synced_at=rule.last_synced_at,
    )


def _default_severity_override(rule: dict[str, Any]) -> str | None:
    severity = rule.get("severity")
    if severity and severity != severity_for_level(int(rule["level"])):
        return str(severity)
    return None


def _default_to_rule(rule: dict[str, Any]) -> Rule:
    mitre = rule.get("mitre") or {}
    return Rule(
        rule_id=str(rule["id"]),
        name=str(rule["name"]),
        title=rule.get("title"),
        description=rule.get("description"),
        level=int(rule["level"]),
        groups=[],
        mitre_tactics=list(mitre.get("tactic") or []),
        mitre_techniques=list(mitre.get("technique") or []),
        source=RuleSource.CUSTOM.value,
        is_enabled=True,
        severity_override=_default_severity_override(rule),
        match_conditions=rule.get("match") or {},
        threshold=int(rule.get("threshold") or 1),
        window_sec=rule.get("window_sec"),
        dedup_window_sec=int(rule.get("dedup_window_sec") or 3600),
        tags=[],
        is_builtin=True,
    )


async def ensure_default_rules_seeded(session: AsyncSession) -> None:
    count = (await session.execute(select(func.count(Rule.rule_id)))).scalar() or 0
    if count:
        return
    session.add_all(_default_to_rule(rule) for rule in DEFAULT_RULES)
    await session.commit()


async def load_active_rules(session: AsyncSession) -> list[dict[str, Any]]:
    """Load enabled platform/custom rules from DB; fall back to defaults only if table is empty."""
    all_rules = list(
        (
            await session.execute(
                select(Rule)
                .where(Rule.source == RuleSource.CUSTOM.value)
                .order_by(Rule.level.desc(), Rule.rule_id.asc())
            )
        ).scalars().all()
    )
    if not all_rules:
        return [dict(rule, source_engine="platform") for rule in DEFAULT_RULES]
    return [rule_to_engine_dict(rule) for rule in all_rules if rule.is_enabled]


async def _alert_stats(
    session: AsyncSession, rule_ids: list[str]
) -> tuple[dict[str, int], dict[str, int], dict[str, datetime]]:
    if not rule_ids:
        return {}, {}, {}
    alert_rows = (
        await session.execute(
            select(
                AlertState.rule_id,
                func.count(AlertState.alert_id),
                func.max(AlertState.first_seen),
            )
            .where(AlertState.rule_id.in_(rule_ids))
            .group_by(AlertState.rule_id)
        )
    ).all()
    alert_counts = {str(rule_id): int(count) for rule_id, count, _ in alert_rows}
    last_alerts = {
        str(rule_id): last_seen for rule_id, _, last_seen in alert_rows if last_seen is not None
    }
    fp_rows = (
        await session.execute(
            select(FpFeedback.rule_id, func.count(FpFeedback.id))
            .where(
                FpFeedback.rule_id.in_(rule_ids),
                FpFeedback.label == FpLabel.FALSE_POSITIVE.value,
            )
            .group_by(FpFeedback.rule_id)
        )
    ).all()
    fp_counts = {str(rule_id): int(count) for rule_id, count in fp_rows}
    return alert_counts, fp_counts, last_alerts


def _effective_severity_expr() -> Any:
    return case(
        (Rule.severity_override.is_not(None), Rule.severity_override),
        (Rule.level <= 3, "info"),
        (Rule.level <= 6, "low"),
        (Rule.level <= 9, "medium"),
        (Rule.level <= 12, "high"),
        else_="critical",
    )


async def list_rules_service(
    session: AsyncSession,
    *,
    search: str | None = None,
    enabled: bool | None = None,
    severity: str | None = None,
    source: str | None = None,
    builtin: bool | None = None,
    page: int = 1,
    page_size: int = 20,
) -> RuleListResponse:
    await ensure_default_rules_seeded(session)
    page = max(1, page)
    page_size = max(1, min(page_size, 100))

    filters = []
    if search:
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                Rule.rule_id.ilike(pattern),
                Rule.name.ilike(pattern),
                Rule.title.ilike(pattern),
                Rule.description.ilike(pattern),
            )
        )
    if enabled is not None:
        filters.append(Rule.is_enabled.is_(enabled))
    if severity:
        filters.append(_effective_severity_expr() == severity)
    if source:
        filters.append(Rule.source == source)
    if builtin is not None:
        filters.append(Rule.is_builtin.is_(builtin))

    count_stmt = select(func.count(Rule.rule_id))
    if filters:
        count_stmt = count_stmt.where(*filters)
    total = int((await session.execute(count_stmt)).scalar() or 0)

    stmt = select(Rule).order_by(Rule.level.desc(), Rule.rule_id.asc())
    if filters:
        stmt = stmt.where(*filters)
    stmt = stmt.offset((page - 1) * page_size).limit(page_size)
    rules = list((await session.execute(stmt)).scalars().all())

    stats_row = (
        await session.execute(
            select(
                func.count(Rule.rule_id),
                func.count(Rule.rule_id).filter(Rule.is_enabled.is_(True)),
                func.count(Rule.rule_id).filter(Rule.is_enabled.is_(False)),
                func.count(Rule.rule_id).filter(Rule.is_builtin.is_(True)),
                func.count(Rule.rule_id).filter(Rule.is_builtin.is_(False)),
            )
        )
    ).one()
    stats = RuleStats(
        total=int(stats_row[0] or 0),
        enabled=int(stats_row[1] or 0),
        disabled=int(stats_row[2] or 0),
        builtin=int(stats_row[3] or 0),
        custom=int(stats_row[4] or 0),
    )

    alert_counts, fp_counts, last_alerts = await _alert_stats(session, [r.rule_id for r in rules])
    items = [
        _rule_out(
            rule,
            alert_count=alert_counts.get(rule.rule_id, 0),
            fp_count=fp_counts.get(rule.rule_id, 0),
            last_alert_at=last_alerts.get(rule.rule_id),
        )
        for rule in rules
    ]
    return RuleListResponse(items=items, total=total, page=page, page_size=page_size, stats=stats)


async def get_rule_service(session: AsyncSession, rule_id: str) -> RuleOut:
    await ensure_default_rules_seeded(session)
    rule = await session.get(Rule, rule_id)
    if rule is None:
        raise NotFoundError(f"القاعدة {rule_id} غير موجودة")
    alert_counts, fp_counts, last_alerts = await _alert_stats(session, [rule_id])
    return _rule_out(
        rule,
        alert_count=alert_counts.get(rule_id, 0),
        fp_count=fp_counts.get(rule_id, 0),
        last_alert_at=last_alerts.get(rule_id),
    )


async def _next_custom_rule_id(session: AsyncSession) -> str:
    ids = list((await session.execute(select(Rule.rule_id))).scalars().all())
    numeric = [int(value) for value in ids if str(value).isdigit()]
    custom = [value for value in numeric if value >= 200000]
    return str((max(custom) if custom else 199999) + 1)


async def create_rule_service(
    session: AsyncSession,
    payload: RuleCreate,
    principal: Principal,
    *,
    context: RequestContext | None = None,
) -> RuleOut:
    await ensure_default_rules_seeded(session)
    rule_id = await _next_custom_rule_id(session)
    rule = Rule(
        rule_id=rule_id,
        name=payload.name,
        title=payload.title,
        description=payload.description,
        level=payload.level,
        groups=[],
        mitre_tactics=payload.mitre_tactics,
        mitre_techniques=payload.mitre_techniques,
        source=RuleSource.CUSTOM.value,
        is_enabled=payload.is_enabled,
        severity_override=payload.severity_override,
        match_conditions=payload.match,
        threshold=payload.threshold,
        window_sec=payload.window_sec,
        dedup_window_sec=payload.dedup_window_sec,
        tags=payload.tags,
        is_builtin=False,
    )
    session.add(rule)
    await session.flush()
    await record_audit(
        session,
        action=AuditAction.CREATE,
        resource_type="rule",
        resource_id=rule.rule_id,
        actor=principal,
        after=_snapshot(rule),
        context=context,
    )
    await session.commit()
    await session.refresh(rule)
    return _rule_out(rule)


async def update_rule_service(
    session: AsyncSession,
    rule_id: str,
    payload: RuleUpdate,
    principal: Principal,
    *,
    context: RequestContext | None = None,
) -> RuleOut:
    await ensure_default_rules_seeded(session)
    rule = await session.get(Rule, rule_id)
    if rule is None:
        raise NotFoundError(f"القاعدة {rule_id} غير موجودة")
    if rule.source == RuleSource.WAZUH.value:
        raise ConflictError("قواعد Wazuh تُدار من Wazuh ولا تُعدّل محليًا")
    before = _snapshot(rule)
    updates = payload.model_dump(exclude_unset=True)
    for field_name, value in updates.items():
        if value is None and field_name not in _NULLABLE_UPDATE_FIELDS:
            raise ValidationFailedError(f"الحقل {field_name} لا يمكن أن يكون فارغًا")
        if field_name == "match":
            rule.match_conditions = value
        else:
            setattr(rule, field_name, value)
    await session.flush()
    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="rule",
        resource_id=rule.rule_id,
        actor=principal,
        before=before,
        after=_snapshot(rule),
        context=context,
    )
    await session.commit()
    await session.refresh(rule)
    alert_counts, fp_counts, last_alerts = await _alert_stats(session, [rule_id])
    return _rule_out(
        rule,
        alert_count=alert_counts.get(rule_id, 0),
        fp_count=fp_counts.get(rule_id, 0),
        last_alert_at=last_alerts.get(rule_id),
    )


async def delete_rule_service(
    session: AsyncSession,
    rule_id: str,
    principal: Principal,
    *,
    context: RequestContext | None = None,
) -> None:
    rule = await session.get(Rule, rule_id)
    if rule is None:
        raise NotFoundError(f"القاعدة {rule_id} غير موجودة")
    if rule.is_builtin:
        raise ConflictError("لا يمكن حذف قاعدة مدمجة — عطّلها بدلًا من ذلك")
    if rule.source == RuleSource.WAZUH.value:
        raise ConflictError("قواعد Wazuh تُدار من Wazuh")
    before = _snapshot(rule)
    await session.delete(rule)
    await record_audit(
        session,
        action=AuditAction.DELETE,
        resource_type="rule",
        resource_id=rule_id,
        actor=principal,
        before=before,
        context=context,
    )
    await session.commit()


async def reset_rule_service(
    session: AsyncSession,
    rule_id: str,
    principal: Principal,
    *,
    context: RequestContext | None = None,
) -> RuleOut:
    await ensure_default_rules_seeded(session)
    rule = await session.get(Rule, rule_id)
    if rule is None:
        raise NotFoundError(f"القاعدة {rule_id} غير موجودة")
    if not rule.is_builtin:
        raise ConflictError("إعادة الضبط متاحة للقواعد المدمجة فقط")
    default = next((item for item in DEFAULT_RULES if str(item["id"]) == rule_id), None)
    if default is None:
        raise NotFoundError(f"لا توجد نسخة افتراضية للقاعدة {rule_id}")
    before = _snapshot(rule)
    mitre = default.get("mitre") or {}
    rule.name = str(default["name"])
    rule.title = default.get("title")
    rule.description = default.get("description")
    rule.level = int(default["level"])
    rule.severity_override = _default_severity_override(default)
    rule.match_conditions = default.get("match") or {}
    rule.threshold = int(default.get("threshold") or 1)
    rule.window_sec = default.get("window_sec")
    rule.dedup_window_sec = int(default.get("dedup_window_sec") or 3600)
    rule.tags = []
    rule.mitre_tactics = list(mitre.get("tactic") or [])
    rule.mitre_techniques = list(mitre.get("technique") or [])
    rule.is_enabled = True
    await session.flush()
    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="rule",
        resource_id=rule.rule_id,
        actor=principal,
        before=before,
        after=_snapshot(rule),
        context=context,
    )
    await session.commit()
    await session.refresh(rule)
    return _rule_out(rule)


async def _run_dry_run(
    session: AsyncSession,
    *,
    rule_id: str | None,
    engine_rule: dict[str, Any],
    principal: Principal,
    lookback_hours: int,
    limit: int,
) -> RuleTestResponse:
    since = datetime.now(UTC) - timedelta(hours=lookback_hours)
    stmt = select(NormalizedEvent).where(NormalizedEvent.created_at >= since)
    if not principal.is_unrestricted:
        groups = principal.data_scope_group_ids or frozenset()
        if not groups:
            return RuleTestResponse(
                rule_id=rule_id,
                evaluated_count=0,
                matched_count=0,
                lookback_hours=lookback_hours,
                limit=limit,
                truncated=False,
                samples=[],
            )
        visible_assets = select(cast(AssetGroupMember.asset_id, String)).where(
            AssetGroupMember.asset_group_id.in_(groups)
        )
        stmt = stmt.where(NormalizedEvent.asset_id.in_(visible_assets))
    stmt = stmt.order_by(NormalizedEvent.created_at.desc()).limit(limit + 1)
    rows = list((await session.execute(stmt)).scalars().all())
    truncated = len(rows) > limit
    rows = rows[:limit]
    samples: list[RuleTestSample] = []
    for event in rows:
        payload = event.payload or {}
        if not _matches_rule(payload, engine_rule):
            continue
        message = event.raw_message or (payload.get("message") if isinstance(payload, dict) else None)
        samples.append(
            RuleTestSample(
                event_id=event.event_id,
                timestamp=event.event_timestamp,
                source_type=event.source_type,
                hostname=event.hostname,
                event_action=event.event_action,
                event_outcome=event.event_outcome,
                raw_ref=event.raw_ref,
                message=str(message)[:240] if message else None,
            )
        )
    return RuleTestResponse(
        rule_id=rule_id,
        evaluated_count=len(rows),
        matched_count=len(samples),
        lookback_hours=lookback_hours,
        limit=limit,
        truncated=truncated,
        samples=samples,
    )


async def test_rule_service(
    session: AsyncSession,
    rule_id: str,
    payload: RuleTestRequest,
    principal: Principal,
) -> RuleTestResponse:
    await ensure_default_rules_seeded(session)
    rule = await session.get(Rule, rule_id)
    if rule is None:
        raise NotFoundError(f"القاعدة {rule_id} غير موجودة")
    if rule.source == RuleSource.WAZUH.value:
        raise ConflictError("اختبار قواعد Wazuh محليًا غير مدعوم")
    return await _run_dry_run(
        session,
        rule_id=rule.rule_id,
        engine_rule=rule_to_engine_dict(rule),
        principal=principal,
        lookback_hours=payload.lookback_hours,
        limit=payload.limit,
    )


async def preview_rule_service(
    session: AsyncSession,
    payload: RulePreviewRequest,
    principal: Principal,
) -> RuleTestResponse:
    engine_rule = {"id": "preview", "name": "preview", "match": payload.match}
    return await _run_dry_run(
        session,
        rule_id=None,
        engine_rule=engine_rule,
        principal=principal,
        lookback_hours=payload.lookback_hours,
        limit=payload.limit,
    )
