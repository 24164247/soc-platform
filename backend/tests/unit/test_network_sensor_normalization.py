import json

from jsonschema import Draft202012Validator

from app.core.config import get_settings
from app.modules.ingestion.router import _SOURCE_TYPES
from app.modules.normalization.service import normalize_raw_to_event

FIXTURES = get_settings().repo_root / "tests" / "fixtures" / "logs"
SCHEMA = json.loads(
    (get_settings().repo_root / "schemas" / "normalized-event.v1.schema.json").read_text(
        encoding="utf-8"
    )
)
VALIDATOR = Draft202012Validator(SCHEMA)


def _raw(source_type: str, line: str) -> dict:
    return {
        "raw_id": f"raw-{source_type}-test",
        "source_type": source_type,
        "original": line,
        "original_format": "json",
        "received_at": "2026-12-20T10:15:30Z",
        "collector_id": f"collector-{source_type}",
        "collector_type": source_type,
        "source_hostname": "sensor-01.soc.local",
    }


def _fixture_lines(name: str) -> list[dict]:
    return [
        json.loads(line)
        for line in (FIXTURES / name).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_sensor_source_types_are_registered() -> None:
    assert "zeek" in _SOURCE_TYPES
    assert "suricata" in _SOURCE_TYPES
    assert "database" not in _SOURCE_TYPES
    raw_schema = json.loads(
        (
            get_settings().repo_root / "schemas" / "raw-log.v1.schema.json"
        ).read_text(encoding="utf-8")
    )
    assert {"zeek", "suricata"} <= set(raw_schema["properties"]["source_type"]["enum"])
    assert {"zeek", "suricata"} <= set(
        raw_schema["properties"]["collector_type"]["enum"]
    )


def test_suricata_fixture_lines_normalize_to_schema_valid_events() -> None:
    rows = _fixture_lines("suricata_eve.jsonl")
    events = []
    for index, row in enumerate(rows):
        event, dropped = normalize_raw_to_event(
            _raw("suricata", json.dumps(row)),
            f"evt-suricata-{index}",
        )
        assert event is not None
        assert dropped == []
        errors = list(VALIDATOR.iter_errors(event))
        assert not errors, [error.message for error in errors]
        events.append(event)

    alert = events[0]
    assert alert["collector"]["source_type"] == "suricata"
    assert alert["event"]["kind"] == "alert"
    assert alert["event"]["action"] == "ids_alert"
    assert alert["event"]["severity"] == 8
    assert alert["rule"]["id"] == "2013028"
    assert alert["rule"]["name"] == "ET POLICY curl User-Agent Outbound"
    assert alert["rule"]["source_engine"] == "suricata"
    assert alert["rule"]["mitre"]["id"] == ["T1071.001"]
    assert alert["source"]["ip"] == "192.168.200.150"
    assert alert["destination"]["port"] == 443
    assert alert["network"]["transport"] == "tcp"
    assert alert["network"]["community_id"] == "1:y1p1nQ0lQ2r2yQ0l"
    assert alert["observer"]["product"] == "Suricata"
    assert alert["observer"]["type"] == "ids"

    dns = events[1]
    assert dns["dns"]["question"]["name"] == "example.com"
    assert dns["dns"]["question"]["type"] == "A"
    assert dns["dns"]["response_code"] == "NOERROR"
    assert dns["event"]["outcome"] == "success"

    http = events[2]
    assert http["http"]["request"]["method"] == "GET"
    assert http["http"]["response"]["status_code"] == 403
    assert http["url"]["domain"] == "web.example.com"
    assert "admin/login.php" in http["url"]["full"]
    assert http["event"]["outcome"] == "failure"

    tls = events[3]
    assert tls["tls"]["server_name"] == "c2.example.net"
    assert tls["tls"]["client"]["ja3"] == "abc123def456"
    assert tls["tls"]["client"]["ja4"] == "t13d1516h2_8daaf6152771_02713d6af862"

    flow = events[4]
    assert flow["network"]["bytes"] == 4700
    assert flow["labels"]["flow_state"] == "established"

    ssh = events[5]
    assert ssh["labels"]["ssh_client_software"] == "OpenSSH_9.0"
    assert ssh["labels"]["ssh_server_software"] == "OpenSSH_8.9"

    smb = events[6]
    assert smb["file"]["name"] == "secret.docx"
    assert smb["labels"]["smb_command"] == "SMB2_COMMAND_CREATE"

    fileinfo = events[7]
    assert fileinfo["file"]["size"] == 20480
    assert fileinfo["file"]["hash"]["sha256"].startswith("a3f5c9")

    anomaly = events[8]
    assert anomaly["event"]["action"] == "network_anomaly"
    assert anomaly["labels"]["anomaly_type"] == "applayer"


def test_zeek_fixture_lines_normalize_to_schema_valid_events() -> None:
    rows = _fixture_lines("zeek_sensor.jsonl")
    events = []
    for index, row in enumerate(rows):
        event, dropped = normalize_raw_to_event(
            _raw("zeek", json.dumps(row)),
            f"evt-zeek-{index}",
        )
        assert event is not None
        assert dropped == []
        errors = list(VALIDATOR.iter_errors(event))
        assert not errors, [error.message for error in errors]
        events.append(event)

    conn = events[0]
    assert conn["collector"]["source_type"] == "zeek"
    assert conn["event"]["action"] == "network_connection"
    assert conn["event"]["outcome"] == "success"
    assert conn["source"]["ip"] == "192.168.200.50"
    assert conn["destination"]["port"] == 443
    assert conn["network"]["transport"] == "tcp"
    assert conn["network"]["bytes"] == 2560
    assert conn["event"]["dataset"] == "zeek.conn"
    assert conn["labels"]["zeek_uid"] == "C1a2b3"
    assert conn["observer"]["product"] == "Zeek"

    dns = events[1]
    assert dns["dns"]["question"]["name"] == "example.com"
    assert dns["dns"]["question"]["type"] == "A"
    assert dns["dns"]["response_code"] == "NOERROR"
    assert dns["source"]["ip"] == "192.168.200.50"

    http = events[2]
    assert http["http"]["request"]["method"] == "GET"
    assert http["http"]["response"]["status_code"] == 403
    assert http["url"]["domain"] == "web.example.com"

    tls = events[3]
    assert tls["tls"]["server_name"] == "c2.example.net"
    assert tls["tls"]["client"]["ja3"] == "abc123"
    assert tls["tls"]["established"] is True

    notice = events[4]
    assert notice["event"]["kind"] == "alert"
    assert notice["rule"]["name"] == "Scan::Port_Scan"
    assert notice["rule"]["source_engine"] == "zeek"

    weird = events[5]
    assert weird["event"]["action"] == "network_anomaly"
    assert weird["labels"]["weird_name"] == "bad_TCP_checksum"

    files = events[6]
    assert files["file"]["name"] == "secret.docx"
    assert files["file"]["size"] == 20480
    assert files["file"]["hash"]["sha256"].startswith("a3f5c9")

    ssh = events[7]
    assert ssh["event"]["outcome"] == "failure"
    assert ssh["labels"]["ssh_client"] == "SSH-2.0-OpenSSH_9.0"

    smb = events[8]
    assert smb["event"]["action"] == "smb_file_operation"
    assert smb["file"]["name"] == "secrets.zip"
