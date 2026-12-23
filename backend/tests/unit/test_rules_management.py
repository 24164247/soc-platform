import pytest
from pydantic import ValidationError

from app.core.constants import RuleSource
from app.db.models.rules import Rule
from app.modules.rules import DEFAULT_RULES
from app.modules.rules.schemas import RuleCreate, RulePreviewRequest, RuleUpdate
from app.modules.rules.service import rule_to_engine_dict


def _payload(**overrides):
    base = {
        "name": "Suspicious DNS Query",
        "title": "استعلام DNS مشبوه",
        "level": 8,
        "match": {"event.action": "dns_query", "dns.question.name": ["evil.example", "c2.example"]},
        "threshold": 3,
        "window_sec": 120,
        "dedup_window_sec": 3600,
        "tags": ["dns", " c2 ", "dns"],
        "mitre_tactics": ["Command and Control"],
        "mitre_techniques": ["T1071.004"],
        "is_enabled": True,
    }
    base.update(overrides)
    return base


def test_rule_create_normalizes_conditions_and_lists():
    payload = RuleCreate(**_payload())
    assert payload.match == {
        "event.action": ["dns_query"],
        "dns.question.name": ["evil.example", "c2.example"],
    }
    assert payload.tags == ["dns", "c2"]
    assert payload.mitre_techniques == ["T1071.004"]


@pytest.mark.parametrize(
    "match",
    [
        {},
        {"": ["x"]},
        {"bad field": ["x"]},
        {"event.action": []},
        {"event.action": [None]},
        {"event.action": [""]},
    ],
)
def test_rule_create_rejects_invalid_match(match):
    with pytest.raises(ValidationError):
        RuleCreate(**_payload(match=match))


def test_rule_create_rejects_out_of_range_threshold_and_level():
    with pytest.raises(ValidationError):
        RuleCreate(**_payload(level=0))
    with pytest.raises(ValidationError):
        RuleCreate(**_payload(threshold=0))
    with pytest.raises(ValidationError):
        RuleCreate(**_payload(window_sec=0))


def test_rule_update_allows_partial_toggle_and_rejects_null_match():
    update = RuleUpdate(is_enabled=False)
    assert update.model_dump(exclude_unset=True) == {"is_enabled": False}
    with pytest.raises(ValidationError):
        RuleUpdate(match=None)


def test_rule_preview_uses_same_match_validation():
    preview = RulePreviewRequest(match={"collector.source_type": ["vpn"]})
    assert preview.match == {"collector.source_type": ["vpn"]}
    with pytest.raises(ValidationError):
        RulePreviewRequest(match={})


def test_all_default_rules_have_valid_match_conditions():
    for rule in DEFAULT_RULES:
        RuleCreate(
            name=rule["name"],
            level=int(rule["level"]),
            match=rule.get("match") or {},
            threshold=int(rule.get("threshold") or 1),
            window_sec=int(rule.get("window_sec") or 300),
            dedup_window_sec=int(rule.get("dedup_window_sec") or 3600),
            is_enabled=True,
        )


def test_rule_to_engine_dict_derives_severity_and_platform_engine():
    rule = Rule(
        rule_id="200001",
        name="Custom rule",
        title="عنوان مخصص",
        description="desc",
        level=8,
        groups=[],
        mitre_tactics=["Credential Access"],
        mitre_techniques=["T1110"],
        source=RuleSource.CUSTOM.value,
        is_enabled=True,
        severity_override=None,
        match_conditions={"event.action": ["custom_action"]},
        threshold=4,
        window_sec=120,
        dedup_window_sec=600,
        tags=["custom"],
        is_builtin=False,
    )
    engine_rule = rule_to_engine_dict(rule)
    assert engine_rule["id"] == "200001"
    assert engine_rule["severity"] == "medium"
    assert engine_rule["source_engine"] == "platform"
    assert engine_rule["match"] == {"event.action": ["custom_action"]}
    assert engine_rule["threshold"] == 4
    assert engine_rule["dedup_window_sec"] == 600
    assert engine_rule["mitre"]["technique"] == ["T1110"]

    rule.severity_override = "critical"
    assert rule_to_engine_dict(rule)["severity"] == "critical"
