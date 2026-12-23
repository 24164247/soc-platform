"""Pydantic schemas for the Rules Management API."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

_FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_MAX_MATCH_FIELDS = 16
_MAX_MATCH_VALUES = 50
RuleSeverity = Literal["info", "low", "medium", "high", "critical"]


def _normalize_match(value: Any) -> dict[str, list[Any]]:
    if not isinstance(value, dict) or not value:
        raise ValueError("match must be a non-empty object of field -> values")
    if len(value) > _MAX_MATCH_FIELDS:
        raise ValueError(f"match supports at most {_MAX_MATCH_FIELDS} fields")
    clean: dict[str, list[Any]] = {}
    for field_name, expected in value.items():
        if not isinstance(field_name, str) or not _FIELD_NAME_RE.fullmatch(field_name.strip()):
            raise ValueError(f"invalid match field name: {field_name!r}")
        items = expected if isinstance(expected, list) else [expected]
        if not items:
            raise ValueError(f"match field {field_name!r} has no values")
        values: list[Any] = []
        for item in items:
            if isinstance(item, bool):
                normalized: Any = item
            elif isinstance(item, (int, float)):
                normalized = item
            elif isinstance(item, str):
                text = item.strip()
                if not text:
                    continue
                normalized = text
            else:
                raise ValueError(
                    f"match field {field_name!r} values must be strings, numbers, or booleans"
                )
            if normalized not in values:
                values.append(normalized)
        if not values:
            raise ValueError(f"match field {field_name!r} has no valid values")
        if len(values) > _MAX_MATCH_VALUES:
            raise ValueError(f"match field {field_name!r} has too many values")
        clean[field_name.strip()] = values
    return clean


def _clean_str_list(value: list[str], *, field_name: str, max_items: int = 32, max_len: int = 128) -> list[str]:
    out: list[str] = []
    for item in value:
        text = str(item).strip()
        if not text:
            continue
        text = text[:max_len]
        if text not in out:
            out.append(text)
    if len(out) > max_items:
        raise ValueError(f"{field_name} supports at most {max_items} values")
    return out


class RuleCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str = Field(min_length=2, max_length=255)
    title: str | None = Field(default=None, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    level: int = Field(ge=1, le=15)
    severity_override: RuleSeverity | None = None
    match: dict[str, list[Any]]
    threshold: int = Field(default=1, ge=1, le=100000)
    window_sec: int = Field(default=300, ge=1, le=86400)
    dedup_window_sec: int = Field(default=3600, ge=1, le=604800)
    tags: list[str] = Field(default_factory=list)
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    is_enabled: bool = True

    @field_validator("match", mode="before")
    @classmethod
    def validate_match(cls, value: Any) -> dict[str, list[Any]]:
        return _normalize_match(value)

    @field_validator("tags", "mitre_tactics", "mitre_techniques")
    @classmethod
    def validate_lists(cls, value: list[str], info: Any) -> list[str]:
        return _clean_str_list(value, field_name=info.field_name)


class RuleUpdate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=255)
    title: str | None = Field(default=None, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    level: int | None = Field(default=None, ge=1, le=15)
    severity_override: RuleSeverity | None = None
    match: dict[str, list[Any]] | None = None
    threshold: int | None = Field(default=None, ge=1, le=100000)
    window_sec: int | None = Field(default=None, ge=1, le=86400)
    dedup_window_sec: int | None = Field(default=None, ge=1, le=604800)
    tags: list[str] | None = None
    mitre_tactics: list[str] | None = None
    mitre_techniques: list[str] | None = None
    is_enabled: bool | None = None

    @field_validator("match", mode="before")
    @classmethod
    def validate_match(cls, value: Any) -> dict[str, list[Any]]:
        if value is None:
            raise ValueError("match cannot be null")
        return _normalize_match(value)

    @field_validator("tags", "mitre_tactics", "mitre_techniques")
    @classmethod
    def validate_lists(cls, value: list[str] | None, info: Any) -> list[str] | None:
        if value is None:
            raise ValueError(f"{info.field_name} cannot be null")
        return _clean_str_list(value, field_name=info.field_name)


class RuleStats(BaseModel):
    total: int
    enabled: int
    disabled: int
    builtin: int
    custom: int


class RuleOut(BaseModel):
    rule_id: str
    name: str
    title: str | None
    description: str | None
    level: int
    severity: str
    severity_override: str | None
    match: dict[str, list[Any]]
    threshold: int
    window_sec: int | None
    dedup_window_sec: int
    tags: list[str]
    mitre: dict[str, list[str]]
    source: str
    is_builtin: bool
    is_enabled: bool
    alert_count: int = 0
    false_positive_count: int = 0
    fp_rate_percent: float = 0.0
    last_alert_at: datetime | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    last_synced_at: datetime | None = None


class RuleListResponse(BaseModel):
    items: list[RuleOut]
    total: int
    page: int
    page_size: int
    stats: RuleStats


class RuleTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    lookback_hours: int = Field(default=24, ge=1, le=168)
    limit: int = Field(default=100, ge=1, le=500)


class RulePreviewRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    match: dict[str, list[Any]]
    lookback_hours: int = Field(default=24, ge=1, le=168)
    limit: int = Field(default=100, ge=1, le=500)

    @field_validator("match", mode="before")
    @classmethod
    def validate_match(cls, value: Any) -> dict[str, list[Any]]:
        return _normalize_match(value)


class RuleTestSample(BaseModel):
    event_id: str
    timestamp: datetime | None
    source_type: str | None
    hostname: str | None
    event_action: str | None
    event_outcome: str | None
    raw_ref: str | None
    message: str | None


class RuleTestResponse(BaseModel):
    rule_id: str | None
    evaluated_count: int
    matched_count: int
    lookback_hours: int
    limit: int
    truncated: bool
    samples: list[RuleTestSample]
