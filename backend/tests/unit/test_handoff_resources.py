from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.core.exceptions import ValidationFailedError
from app.modules.handoff.service import (
    _alert_for_handoff,
    _raw_for_handoff,
    _validate_consumer_resource,
)


def test_project_1_gets_events_and_alerts_only() -> None:
    _validate_consumer_resource("project_1", "events")
    _validate_consumer_resource("project_1", "alerts")
    with pytest.raises(ValidationFailedError):
        _validate_consumer_resource("project_1", "raw_events")


def test_raw_events_are_reserved_for_project_3() -> None:
    with pytest.raises(ValidationFailedError):
        _validate_consumer_resource("project_2", "raw_events")
    _validate_consumer_resource("project_3", "raw_events")


def test_alert_payload_is_complete_and_json_safe() -> None:
    now = datetime(2026, 12, 4, tzinfo=UTC)
    alert = SimpleNamespace(
        alert_id="alert-1",
        event_id="evt-1",
        rule_id="100003",
        rule_level=7,
        title="رفض جدار الحماية",
        description="حجب متكرر",
        severity="high",
        severity_score=80,
        risk_score=88,
        confidence=70,
        status="open",
        occurrence_count=3,
        first_seen=now,
        last_seen=now,
        asset_id=uuid4(),
        tags=["firewall"],
        sla_breached=False,
        sla_due_at=None,
    )

    payload = _alert_for_handoff(alert)

    assert payload["alert_id"] == "alert-1"
    assert payload["event_id"] == "evt-1"
    assert payload["first_seen"] == now.isoformat()
    assert payload["tags"] == ["firewall"]
    assert payload["asset_id"] is not None


def test_raw_payload_keeps_the_original_bytes_and_processing_state() -> None:
    now = datetime(2026, 12, 4, tzinfo=UTC)
    raw = SimpleNamespace(
        raw_id="raw-1",
        source_id="src-1",
        collector_id="collector-1",
        collector_type="syslog_ng",
        source_type="vpn",
        source_name="OPNsense VPN",
        source_ip="192.168.20.1",
        source_hostname="opnsense",
        original_timestamp=now,
        received_at=now,
        payload_format="plain",
        payload_hash="abc123",
        processing_status="processed",
        processing_error=None,
        normalized_event_id="evt-1",
        raw_payload="openvpn: peer connection established",
    )

    payload = _raw_for_handoff(raw)

    assert payload["source_type"] == "vpn"
    assert payload["raw_payload"] == "openvpn: peer connection established"
    assert payload["processing_status"] == "processed"
    assert payload["normalized_event_id"] == "evt-1"
