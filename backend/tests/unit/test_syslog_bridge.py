"""syslog-ng → SIME bridge: source IP and source-family parsing."""

from __future__ import annotations

import ast
import asyncio
import json
from pathlib import Path

from app.modules.ingestion import syslog_bridge
from app.modules.ingestion.syslog_bridge import SyslogBridge, classify_source


def test_parse_five_field_syslog_line_keeps_sender_ip() -> None:
    line = (
        "2026-12-13T16:40:00+00:00\t192.168.200.143\tTEST-SWITCH\t"
        "filterlog: 5,0,0,0,em0,match,block,in,4"
    )
    parsed = SyslogBridge._parse_line(line)
    assert parsed["source_ip"] == "192.168.200.143"
    assert parsed["host"] == "TEST-SWITCH"
    assert parsed["message"].startswith("filterlog:")
    assert parsed["timestamp"] == "2026-12-13T16:40:00+00:00"


def test_parse_rfc3164_fallback_has_no_fake_ip() -> None:
    parsed = SyslogBridge._parse_line(
        "<134>Dec 13 16:40:00 fw-edge filterlog: blocked packet"
    )
    assert parsed["source_ip"] is None
    assert parsed["host"] == "fw-edge"


def test_classify_firewall_dns_dhcp_vpn() -> None:
    assert classify_source("filterlog: block in", "fw", None) == "firewall"
    assert classify_source("named[12]: query", "dns", None) == "dns"
    assert classify_source("dhcpd: DHCPACK", "dhcp", None) == "dhcp"
    assert classify_source("openvpn: peer connected", "vpn", None) == "vpn"
    assert classify_source("system info", "switch", None) == "network_device"


def test_asset_type_wins_over_message_heuristic() -> None:
    assert classify_source("unrelated text", "host", "firewall") == "firewall"


def test_native_collector_classifier_matches_bridge() -> None:
    """The host listener and the Docker bridge must not drift apart."""
    repo_root = Path(__file__).resolve().parents[3]
    tree = ast.parse(
        (repo_root / "scripts" / "native_syslog_collector.py").read_text(
            encoding="utf-8"
        )
    )
    tables: dict[str, tuple[str, ...]] = {}
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in {"_FIREWALL", "_DNS", "_DHCP", "_VPN"}
        ):
            tables[node.targets[0].id] = tuple(ast.literal_eval(node.value))
    assert tables["_FIREWALL"] == syslog_bridge._FIREWALL_HINTS
    assert tables["_DNS"] == syslog_bridge._DNS_HINTS
    assert tables["_DHCP"] == syslog_bridge._DHCP_HINTS
    assert tables["_VPN"] == syslog_bridge._VPN_HINTS

def test_replay_age_cutoff_skips_only_old_lines() -> None:
    bridge = SyslogBridge()
    bridge.max_replay_age = 3600
    assert bridge._is_recent("2099-01-01T00:00:00+00:00") is True
    assert bridge._is_recent("2000-01-01T00:00:00+00:00") is False
    # Unparsable timestamps are accepted (device clock problems must not drop).
    assert bridge._is_recent("not-a-time") is True
    assert bridge._is_recent(None) is True


def test_cursor_write_failure_does_not_rebaseline(tmp_path) -> None:
    bridge = SyslogBridge()
    bridge.path = tmp_path
    bridge.cursor_path = tmp_path / "cursor.json"
    log_file = tmp_path / "firewall.log"
    log_file.write_bytes(b"first\n")
    bridge._save_cursor = lambda cursor: False  # type: ignore[method-assign]

    first = bridge._ensure_cursor()
    assert first[str(log_file)] == len(b"first\n")

    with log_file.open("ab") as handle:
        handle.write(b"second\n")
    second = bridge._ensure_cursor()

    # The in-memory cursor is reused; a failed write must not skip to EOF.
    assert second[str(log_file)] == len(b"first\n")
    assert second is first


def test_first_start_baselines_existing_files_instead_of_replaying(tmp_path) -> None:
    bridge = SyslogBridge()
    bridge.path = tmp_path
    bridge.cursor_path = tmp_path / "cursor.json"
    log_file = tmp_path / "firewall.log"
    log_file.write_bytes(b"old line 1\nold line 2\nold line 3\n")

    cursor = bridge._ensure_cursor()

    assert cursor == {str(log_file): log_file.stat().st_size}
    assert bridge.cursor_path.exists()


def test_existing_cursor_is_kept_so_downtime_logs_are_read(tmp_path) -> None:
    bridge = SyslogBridge()
    bridge.path = tmp_path
    bridge.cursor_path = tmp_path / "cursor.json"
    log_file = tmp_path / "firewall.log"
    log_file.write_bytes(b"line during downtime\n")
    bridge.cursor_path.write_text(
        json.dumps({str(log_file): 0}), encoding="utf-8"
    )

    cursor = bridge._ensure_cursor()

    assert cursor[str(log_file)] == 0


def test_cursor_only_advances_by_processed_lines(tmp_path) -> None:
    bridge = SyslogBridge()
    bridge.path = tmp_path
    bridge.cursor_path = tmp_path / "cursor.json"
    bridge.max_lines = 2
    log_file = tmp_path / "fw.log"
    log_file.write_bytes(b"line-1\nline-2\nline-3\nline-4\nline-5\n")
    ingested: list[str] = []

    async def fake_ingest(session, file, line) -> None:
        ingested.append(line)

    bridge._ingest_line = fake_ingest  # type: ignore[method-assign]
    cursor = {str(log_file): 0}


    first = asyncio.run(bridge._process_file(None, log_file, cursor))
    assert first == 2
    assert ingested == ["line-1", "line-2"]
    assert cursor[str(log_file)] == len(b"line-1\nline-2\n")

    second = asyncio.run(bridge._process_file(None, log_file, cursor))
    assert second == 2
    assert ingested == ["line-1", "line-2", "line-3", "line-4"]

    third = asyncio.run(bridge._process_file(None, log_file, cursor))
    assert third == 1
    assert ingested[-1] == "line-5"
    assert cursor[str(log_file)] == log_file.stat().st_size


def test_partial_trailing_line_is_not_lost(tmp_path) -> None:
    bridge = SyslogBridge()
    bridge.path = tmp_path
    bridge.cursor_path = tmp_path / "cursor.json"
    bridge.max_lines = 100
    log_file = tmp_path / "fw.log"
    log_file.write_bytes(b"complete\npartial")
    ingested: list[str] = []

    async def fake_ingest(session, file, line) -> None:
        ingested.append(line)

    bridge._ingest_line = fake_ingest  # type: ignore[method-assign]
    cursor = {str(log_file): 0}


    assert asyncio.run(bridge._process_file(None, log_file, cursor)) == 1
    assert cursor[str(log_file)] == len(b"complete\n")

    with log_file.open("ab") as handle:
        handle.write(b"\n")

    assert asyncio.run(bridge._process_file(None, log_file, cursor)) == 1
    assert ingested == ["complete", "partial"]
    assert cursor[str(log_file)] == log_file.stat().st_size
