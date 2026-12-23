"""Bridge syslog-ng files into the SIME raw/event pipeline.

The receiver has always written files for Filebeat, so network logs reached
Elasticsearch but never PostgreSQL, normalized events, alerts or handoff. The
files also used to lose the sender address. This worker closes both gaps:

* reads the same files syslog-ng writes (no extra listener, no port conflict);
* parses the five-field line written by ``syslog-ng.conf``
  (``ISO<TAB>SOURCEIP<TAB>HOST<TAB>HEADER+MESSAGE``);
* classifies firewall/DNS/DHCP/VPN/network-device from the message and, when
  known, from the asset inventory;
* feeds ``ingest_raw_lines`` with ``source_ip`` so ``source.ip`` is populated.

It keeps a persisted byte offset per file, so a restart does not duplicate a
day's logs and a stopped platform does not lose them.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import re
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import func, select

from app.core.config import get_settings
from app.db.models.assets import Asset, AssetIdentifier
from app.db.session import get_session_factory
from app.modules.ingestion.service import ingest_raw_lines

logger = logging.getLogger(__name__)

_RFC3164 = re.compile(
    r"^(?:<\d{1,3}>)?"
    r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<msg>.*)$"
)

_ASSET_TYPE_MAP = {
    "firewall": "firewall",
    "network_device": "network_device",
    "server": "linux",
    "workstation": "windows",
    "laptop": "windows",
    "web_server": "web_server",
    "database": "linux",
    "application": "application",
    "container": "application",
}

_FIREWALL_HINTS = (
    "filterlog",
    "pf:",
    "pf ",
    "fortigate",
    "asa-",
    "asa:",
    "iptables",
    "ufw",
    "firewall",
    "pfirewall",
    "dropped",
    "blocked",
    "deny",
)
_DNS_HINTS = ("dnsmasq", "named[", "named:", "unbound", "bind", "query:", " dns ")
_DHCP_HINTS = ("dhcpd", "dhcp", "lease", "dhcpack", "dhcpdiscover", "dhcprequest")
_VPN_HINTS = ("openvpn", "wireguard", "ipsec", "charon", "vpn", "tunnel", "pptp", "l2tp")


def classify_source(message: str, host: str, asset_type: str | None) -> str:
    if asset_type:
        mapped = _ASSET_TYPE_MAP.get(asset_type)
        if mapped:
            return mapped
    text = f"{host} {message}".lower()
    if any(hint in text for hint in _FIREWALL_HINTS):
        return "firewall"
    if any(hint in text for hint in _DNS_HINTS):
        return "dns"
    if any(hint in text for hint in _DHCP_HINTS):
        return "dhcp"
    if any(hint in text for hint in _VPN_HINTS):
        return "vpn"
    return "network_device"


class SyslogBridge:
    def __init__(self) -> None:
        settings = get_settings()
        self.path = Path(settings.syslog_bridge.path)
        self.cursor_path = Path(settings.syslog_bridge.cursor_path)
        self.poll_seconds = settings.syslog_bridge.poll_seconds
        self.max_lines = settings.syslog_bridge.max_lines_per_poll
        self.max_replay_age = settings.syslog_bridge.max_replay_age_seconds
        self._asset_cache: dict[str, tuple[str | None, float]] = {}
        self._cursor: dict[str, int] | None = None
        self._cursor_warned = 0.0
        self._files: list[Path] | None = None
        self._files_at = 0.0
        self._file_refresh = max(30.0, self.poll_seconds * 15)
        self._old_skipped = 0
        self._old_warned = 0.0

    async def run(self) -> None:
        if not get_settings().syslog_bridge.enabled:
            logger.info("syslog_bridge_disabled")
            return
        logger.info("syslog_bridge_started", extra={"path": str(self.path)})
        while True:
            try:
                await self.poll_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("syslog_bridge_poll_failed", extra={"error": str(exc)})
            await asyncio.sleep(self.poll_seconds)

    def _log_files(self, *, force: bool = False) -> list[Path]:
        """Cache the file list; a recursive glob every 2 seconds is wasteful."""
        now = time.monotonic()
        if (
            not force
            and self._files is not None
            and now - self._files_at < self._file_refresh
        ):
            return self._files
        self._files = sorted(self.path.rglob("*.log"))
        self._files_at = now
        return self._files

    async def poll_once(self) -> int:
        if not self.path.exists():
            return 0
        cursor = self._ensure_cursor()
        processed = 0
        files = self._log_files()
        if not files:
            return 0
        factory = get_session_factory()
        async with factory() as session:
            for file in files:
                if processed >= self.max_lines:
                    break
                try:
                    processed += await self._process_file(session, file, cursor)
                except Exception as exc:
                    logger.warning(
                        "syslog_bridge_file_failed",
                        extra={"file": str(file), "error": str(exc)},
                    )
            try:
                await session.commit()
            except Exception:
                await session.rollback()
                raise
        self._save_cursor(cursor)
        if processed:
            logger.info("syslog_bridge_ingested", extra={"lines": processed})
        return processed

    async def _process_file(self, session: Any, file: Path, cursor: dict[str, int]) -> int:
        stat = file.stat()
        key = str(file)
        offset = int(cursor.get(key, 0))
        if stat.st_size < offset:
            offset = 0
        if stat.st_size == offset:
            return 0
        count = 0
        consumed = 0
        with file.open("rb") as handle:
            handle.seek(offset)
            while count < self.max_lines:
                raw_line = handle.readline()
                if not raw_line:
                    break
                if not raw_line.endswith(b"\n"):
                    # Keep the incomplete trailing line for the next poll.
                    break
                line = raw_line.decode("utf-8", "replace").strip("\r\n")
                if line:
                    await self._ingest_line(session, file, line)
                consumed += len(raw_line)
                count += 1
        cursor[key] = offset + consumed
        return count

    async def _ingest_line(self, session: Any, file: Path, line: str) -> None:
        parsed = self._parse_line(line)
        source_ip = parsed["source_ip"]
        host = parsed["host"]
        message = parsed["message"]
        timestamp = parsed.get("timestamp")
        if not self._is_recent(timestamp):
            return
        asset_type = await self._asset_type(session, source_ip) if source_ip else None
        message_text = message or ""
        source_type = classify_source(message_text, host or "", asset_type)
        raw_id = "syslog-" + hashlib.sha256(
            f"{source_ip}|{host}|{line}".encode()
        ).hexdigest()[:40]
        await ingest_raw_lines(
            [message_text],
            source_type=source_type,
            session=session,
            raw_id=raw_id,
            collector_id="syslog-ng",
            collector_type="syslog_ng",
            source_name=host or source_ip or "syslog",
            source_ip=source_ip,
            source_hostname=host or None,
            original_format="syslog_rfc3164",
            event_time=timestamp,
        )
        if source_ip:
            logger.debug(
                "syslog_ingested",
                extra={
                    "file": file.name,
                    "host": host,
                    "source_ip": source_ip,
                    "source_type": source_type,
                },
            )

    @staticmethod
    def _parse_line(line: str) -> dict[str, str | None]:
        parts = line.split("\t", 3)
        if len(parts) == 4:
            iso, raw_ip, host, message = parts
            source_ip = None
            if raw_ip:
                try:
                    ipaddress.ip_address(raw_ip)
                    source_ip = raw_ip
                except ValueError:
                    source_ip = None
            return {
                "source_ip": source_ip,
                "host": host or "syslog",
                "message": message,
                "timestamp": iso.strip() or None,
            }
        match = _RFC3164.match(line)
        if match:
            return {
                "source_ip": None,
                "host": match.group("host"),
                "message": f"{match.group('ts')} {match.group('host')} {match.group('msg')}",
                "timestamp": None,
            }
        return {
            "source_ip": None,
            "host": "syslog",
            "message": line,
            "timestamp": None,
        }

    def _is_recent(self, timestamp: str | None) -> bool:
        """Skip backlog older than the replay window (device clock permitting).

        A restart replays everything written while the platform was down. Without
        a cutoff, days-old activity would enter live alerts; unparsable timestamps
        are accepted so a broken device clock cannot silently drop records.
        """
        if not timestamp or self.max_replay_age <= 0:
            return True
        try:
            parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        except ValueError:
            return True
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        if datetime.now(UTC) - parsed <= timedelta(seconds=self.max_replay_age):
            return True
        self._old_skipped += 1
        now = time.monotonic()
        if now - self._old_warned >= 300:
            self._old_warned = now
            logger.warning(
                "syslog_bridge_old_lines_skipped",
                extra={
                    "skipped": self._old_skipped,
                    "max_age_seconds": self.max_replay_age,
                },
            )
        return False

    async def _asset_type(self, session: Any, source_ip: str) -> str | None:
        cached = self._asset_cache.get(source_ip)
        if cached and time.monotonic() - cached[1] < 300:
            return cached[0]
        try:
            row = (
                await session.execute(
                    select(Asset.asset_type)
                    .join(
                        AssetIdentifier,
                        AssetIdentifier.asset_id == Asset.id,
                    )
                    .where(
                        AssetIdentifier.identifier_type == "ip",
                        func.lower(AssetIdentifier.value) == source_ip.lower(),
                    )
                    .limit(1)
                )
            ).scalar_one_or_none()
        except Exception:
            row = None
        self._asset_cache[source_ip] = (str(row) if row else None, time.monotonic())
        return str(row) if row else None

    def _ensure_cursor(self) -> dict[str, int]:
        """Baseline existing files once so a first start never replays history.

        A persisted cursor means this is a restart: keep it so logs written
        while the platform was down are still ingested. Only an empty cursor
        (first install, or a lost state volume) baselines files at EOF. The
        in-memory cursor is kept even when persistence fails, so a read-only
        cursor path cannot re-baseline (and skip lines) on every poll.
        """
        if self._cursor is not None:
            return self._cursor
        cursor = self._load_cursor()
        if not cursor:
            files = self._log_files(force=True)
            for file in files:
                try:
                    cursor[str(file)] = file.stat().st_size
                except OSError:
                    continue
            if cursor:
                self._save_cursor(cursor)
                logger.info("syslog_bridge_baselined", extra={"files": len(cursor)})
        self._cursor = cursor
        return cursor

    def _load_cursor(self) -> dict[str, int]:
        try:
            data = json.loads(self.cursor_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {str(key): int(value) for key, value in data.items()}
        except (OSError, ValueError, TypeError):
            return {}
        return {}

    def _save_cursor(self, cursor: dict[str, int]) -> bool:
        try:
            self.cursor_path.parent.mkdir(parents=True, exist_ok=True)
            temp = self.cursor_path.with_name(self.cursor_path.name + ".tmp")
            temp.write_text(json.dumps(cursor), encoding="utf-8")
            temp.replace(self.cursor_path)
            return True
        except OSError as exc:
            now = time.monotonic()
            if now - self._cursor_warned >= 300:
                self._cursor_warned = now
                logger.error(
                    "syslog_bridge_cursor_failed",
                    extra={"error": str(exc), "cursor": str(self.cursor_path)},
                )
            return False


async def run_syslog_bridge() -> None:
    await SyslogBridge().run()
