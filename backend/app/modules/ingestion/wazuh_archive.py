"""Ingest Wazuh archived events into the platform's durable raw-event pipeline."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import CollectorType, OriginalFormat, SourceType
from app.modules.ingestion.service import ingest_raw_lines

_COLLECTOR_ID = "wazuh-manager-archive"


def _file_identity(path: Path) -> str:
    stat = path.stat()
    return f"{stat.st_dev}:{stat.st_ino}"


def _read_offset(cursor_path: Path, identity: str, file_size: int) -> int:
    if not cursor_path.exists():
        return 0

    cursor = json.loads(cursor_path.read_text(encoding="utf-8"))
    if not isinstance(cursor, dict):
        raise ValueError("Wazuh archive cursor must be a JSON object")
    if cursor.get("identity") != identity:
        return 0

    offset = cursor.get("offset")
    if not isinstance(offset, int) or offset < 0:
        raise ValueError("Wazuh archive cursor offset must be a non-negative integer")
    return offset if offset <= file_size else 0


def _write_offset(cursor_path: Path, identity: str, offset: int) -> None:
    cursor_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = cursor_path.with_name(f"{cursor_path.name}.tmp")
    temporary_path.write_text(
        json.dumps({"identity": identity, "offset": offset}),
        encoding="utf-8",
    )
    temporary_path.replace(cursor_path)


def _source_metadata(line: str) -> dict[str, str | None]:
    try:
        document = json.loads(line)
    except json.JSONDecodeError:
        document = {}
    if not isinstance(document, dict):
        document = {}

    agent = document.get("agent")
    agent = agent if isinstance(agent, dict) else {}
    data = document.get("data")
    data = data if isinstance(data, dict) else {}
    location = str(document.get("location") or "").casefold()

    if location == "eventchannel" or isinstance(data.get("win"), dict):
        source_type = SourceType.WINDOWS
    elif any(
        token in location
        for token in ("dns", "named", "unbound", "dnsmasq", "bind9", "coredns")
    ):
        source_type = SourceType.DNS
    elif any(token in location for token in ("dhcp", "dhcpd", "dhcrelay", "kea-dhcp")):
        source_type = SourceType.DHCP
    elif any(
        token in location
        for token in ("vpn", "openvpn", "wireguard", "ipsec", "strongswan", "charon", "anyconnect")
    ):
        source_type = SourceType.VPN
    elif location.startswith("/var/log/") or location in {"journald", "syslog"}:
        source_type = SourceType.LINUX
    elif any(token in location for token in ("nginx", "apache", "httpd")):
        source_type = SourceType.WEB_SERVER
    elif any(token in location for token in ("postgres", "mysql", "mariadb", "database")):
        source_type = SourceType.DATABASE
    elif any(token in location for token in ("firewall", "iptables", "opnsense", "pf")):
        source_type = SourceType.FIREWALL
    else:
        source_type = SourceType.APPLICATION

    name = agent.get("name")
    source_ip = agent.get("ip")
    if not isinstance(name, str) or not name:
        name = None
    if not isinstance(source_ip, str) or source_ip in {"", "any", "0.0.0.0"}:
        source_ip = None
    agent_id = agent.get("id")
    if not isinstance(agent_id, str) or not agent_id:
        agent_id = None

    return {
        "agent_id": agent_id,
        "source_type": source_type,
        "source_name": name,
        "source_hostname": name,
        "source_ip": source_ip,
    }


async def ingest_wazuh_archive_once(
    *,
    archive_path: Path,
    cursor_path: Path,
    session: AsyncSession,
    batch_size: int = 200,
) -> dict[str, int]:
    """Processes complete JSON lines once and checkpoints only durable outcomes."""
    stats = {"scanned": 0, "accepted": 0, "quarantined": 0, "failed": 0, "skipped": 0}
    if not archive_path.is_file():
        return stats

    identity = _file_identity(archive_path)
    offset = _read_offset(cursor_path, identity, archive_path.stat().st_size)

    with archive_path.open("rb") as stream:
        stream.seek(offset)
        while stats["scanned"] < batch_size:
            line_start = stream.tell()
            raw_line = stream.readline()
            if not raw_line or not raw_line.endswith(b"\n"):
                break

            next_offset = stream.tell()
            line = raw_line.rstrip(b"\r\n").decode("utf-8")
            if line.strip():
                metadata = _source_metadata(line)
                if metadata["agent_id"] in {None, "000"}:
                    stats["skipped"] += 1
                    stats["scanned"] += 1
                    _write_offset(cursor_path, identity, next_offset)
                    continue

                raw_id_hash = hashlib.sha256(
                    f"{identity}:{line_start}:".encode() + raw_line.rstrip(b"\r\n")
                ).hexdigest()
                result: dict[str, Any] = await ingest_raw_lines(
                    [line],
                    source_type=metadata["source_type"] or SourceType.APPLICATION,
                    session=session,
                    raw_id=f"raw-{raw_id_hash[:60]}",
                    collector_id=_COLLECTOR_ID,
                    collector_type=CollectorType.WAZUH_AGENT,
                    source_name=metadata["source_name"],
                    source_ip=metadata["source_ip"],
                    source_hostname=metadata["source_hostname"],
                    original_format=OriginalFormat.JSON,
                )
                stats["accepted"] += int(result["accepted"])
                stats["quarantined"] += int(result["quarantined"])
                stats["failed"] += int(result["failed"])
                if result["failed"]:
                    break

            stats["scanned"] += 1
            _write_offset(cursor_path, identity, next_offset)

    return stats
