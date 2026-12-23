"""Native LAN syslog collector for Windows (stdlib only).

Why this exists: Docker Desktop NATs inbound connections, so a device's syslog
arrives at the container with the Docker gateway address (172.x) instead of its
real LAN IP. This listener runs on the Windows host, binds UDP 514 / TCP 601
directly, and forwards each line to the agent-ingest API with the real
``source_ip`` observed on the socket.

Run elevated (for the firewall rule) once:
    python scripts\\native_syslog_collector.py

Install as a logon task:
    python scripts\\native_syslog_collector.py --install-task
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOG = ROOT / "logs" / "native-syslog.log"
API_DEFAULT = "http://127.0.0.1:8081"
AGENT_PREFIX = "syslog-lan"
_LOG_HANDLE = None

_RFC3164 = re.compile(
    r"^<(?P<pri>\d{1,3})>"
    r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<rest>.*)$"
)
_RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>1\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+"
    r"(?P<app>\S+)\s+(?P<proc>\S+)\s+(?P<msgid>\S+)\s+(?P<rest>.*)$"
)

# Keep these tables identical to syslog_bridge._FIREWALL_HINTS/_DNS_HINTS so the
# same device message is classified the same way through either ingest path.
_FIREWALL = ("filterlog", "pf:", "pf ", "fortigate", "asa-", "asa:", "iptables",
             "ufw", "firewall", "pfirewall", "dropped", "blocked", "deny")
_DNS = ("dnsmasq", "named[", "named:", "unbound", "bind", "query:", " dns ")
_DHCP = ("dhcpd", "dhcp", "lease", "dhcpack", "dhcpdiscover", "dhcprequest")
_VPN = ("openvpn", "wireguard", "ipsec", "charon", "vpn", "tunnel", "pptp", "l2tp")


def log(message: str, *, error: bool = False) -> None:
    text = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}"
    print(text, file=sys.stderr if error else sys.stdout, flush=True)
    if _LOG_HANDLE is not None:
        _LOG_HANDLE.write(text + "\n")
        _LOG_HANDLE.flush()


def read_env(name: str) -> str:
    env_path = ROOT / ".env"
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            if line.startswith(f"{name}="):
                return line.split("=", 1)[1].strip()
    return os.environ.get(name, "")


def classify(message: str, host: str) -> str:
    text = f"{host} {message}".lower()
    if any(hint in text for hint in _FIREWALL):
        return "firewall"
    if any(hint in text for hint in _DNS):
        return "dns"
    if any(hint in text for hint in _DHCP):
        return "dhcp"
    if any(hint in text for hint in _VPN):
        return "vpn"
    return "network_device"


def parse_header(line: str) -> tuple[str, str]:
    match = _RFC5424.match(line)
    if match:
        return match.group("host"), match.group("rest")
    match = _RFC3164.match(line)
    if match:
        return match.group("host"), match.group("rest")
    return "", line


def post_json(url: str, payload: dict, token: str, agent_id: str) -> dict:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Authorization": f"Bearer {token}",
            "X-SIME-Agent-Id": agent_id,
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read().decode("utf-8"))


class Collector:
    def __init__(
        self,
        api: str,
        token: str,
        agent_id: str,
        hostname: str,
        max_pending: int = 50_000,
    ) -> None:
        self.api = api.rstrip("/")
        self.token = token
        self.agent_id = agent_id
        self.hostname = hostname
        self.max_pending = max(1, int(max_pending))
        self.batches: dict[tuple[str, str, str], list[str]] = {}
        self.sources: dict[tuple[str, str], dict[str, str]] = {}
        self.pending = 0
        self.dropped = 0
        self._drop_warned = 0.0
        self.lines = 0
        self.batches_sent = 0
        self.failed = 0

    def add(self, addr: str, line: str) -> None:
        if self.pending >= self.max_pending:
            # Syslog has no backpressure; drop new lines rather than growing
            # without bound when the API is down or a sender floods us.
            self.dropped += 1
            now = time.monotonic()
            if now - self._drop_warned >= 60:
                self._drop_warned = now
                log(
                    f"pending queue full ({self.max_pending}); dropped={self.dropped}",
                    error=True,
                )
            return
        host, rest = parse_header(line)
        host = (host or addr).strip()[:120]
        if not host or host == "-":
            host = addr
        source_type = classify(rest, host)
        key = (source_type, host, addr)
        self.batches.setdefault(key, []).append(line)
        self.pending += 1
        self.sources[(source_type, host)] = {
            "source_type": source_type,
            "source_name": host,
            "original_format": "syslog_rfc3164",
        }
        self.lines += 1

    async def flush(self) -> None:
        pending = self.batches
        self.batches = {}
        self.pending = 0
        for (source_type, host, source_ip), lines in pending.items():
            for start in range(0, len(lines), 500):
                chunk = lines[start : start + 500]
                payload = {
                    "agent_id": self.agent_id,
                    "hostname": self.hostname,
                    "source_type": source_type,
                    "source_name": host,
                    "source_ip": source_ip,
                    "original_format": "syslog_rfc3164",
                    "lines": chunk,
                }
                try:
                    result = await asyncio.to_thread(
                        post_json,
                        f"{self.api}/api/v1/ingest/agent/batch",
                        payload,
                        self.token,
                        self.agent_id,
                    )
                    self.batches_sent += 1
                    log(
                        f"{source_type:15} {host:30} {source_ip:15} "
                        f"lines={result.get('accepted', 0)}/{len(chunk)}"
                    )
                except Exception as exc:  # noqa: BLE001 - keep collector alive
                    self.failed += 1
                    log(f"delivery failed for {host}: {exc}", error=True)
                    room = max(0, self.max_pending - self.pending)
                    keep = chunk[:room]
                    self.batches.setdefault(
                        (source_type, host, source_ip), []
                    ).extend(keep)
                    self.pending += len(keep)
                    self.dropped += len(chunk) - len(keep)

    async def heartbeat(self) -> None:
        payload = {
            "agent_id": self.agent_id,
            "agent_name": "SYSLOG-LAN collector",
            "hostname": self.hostname,
            "platform": sys.platform,
            "agent_version": "1.0",
            "expected_interval_seconds": 60,
            "sources": list(self.sources.values())[:90],
        }
        try:
            await asyncio.to_thread(
                post_json,
                f"{self.api}/api/v1/ingest/agent/heartbeat",
                payload,
                self.token,
                self.agent_id,
            )
        except Exception as exc:  # noqa: BLE001
            log(f"heartbeat failed: {exc}", error=True)


class UDPServer(asyncio.DatagramProtocol):
    def __init__(self, collector: Collector) -> None:
        self.collector = collector

    def datagram_received(self, data: bytes, addr) -> None:
        line = data.decode("utf-8", "replace").strip()
        if line:
            self.collector.add(addr[0], line)

    def error_received(self, exc: Exception) -> None:
        log(f"UDP error: {exc}", error=True)


async def handle_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, collector: Collector) -> None:
    peer = writer.get_extra_info("peername")
    addr = peer[0] if peer else "unknown"
    try:
        while True:
            raw = await reader.readline()
            if not raw:
                break
            line = raw.decode("utf-8", "replace").strip()
            if line:
                collector.add(addr, line)
    finally:
        writer.close()


def install_task(script_path: Path) -> None:
    python = sys.executable
    command = f'"{python}" "{script_path}"'
    completed = subprocess.run(
        [
            "schtasks",
            "/Create",
            "/TN",
            "SIME Native Syslog Collector",
            "/SC",
            "ONLOGON",
            "/RL",
            "HIGHEST",
            "/TR",
            command,
            "/F",
        ],
        check=False,
    )
    if completed.returncode == 0:
        log("Scheduled task created: SIME Native Syslog Collector")
        log('Start it now: schtasks /Run /TN "SIME Native Syslog Collector"')
    else:
        log(
            "Could not create the scheduled task (run this command elevated). "
            "Use --install-startup for a per-user logon entry instead.",
            error=True,
        )


def install_startup(script_path: Path) -> None:
    appdata = os.environ.get("APPDATA")
    if not appdata:
        raise SystemExit("APPDATA is not set")
    startup = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    startup.mkdir(parents=True, exist_ok=True)
    python = sys.executable
    pythonw = str(Path(python).with_name("pythonw.exe"))
    if Path(pythonw).exists():
        python = pythonw
    command_file = startup / "SIME-Native-Syslog.cmd"
    command_file.write_text(
        f'@echo off\r\nstart "" /min "{python}" "{script_path}" --log-file "{DEFAULT_LOG}"\r\n',
        encoding="ascii",
    )
    log(f"Startup entry created: {command_file}")
    log("It will start automatically at your next Windows logon.")


async def run(args: argparse.Namespace) -> None:
    global _LOG_HANDLE
    log_path = Path(args.log_file)
    if not log_path.is_absolute():
        log_path = ROOT / log_path
    log_path.parent.mkdir(parents=True, exist_ok=True)
    _LOG_HANDLE = log_path.open("a", encoding="utf-8")

    token = args.token or read_env("SIME_AGENT_TOKEN")
    if not token:
        raise SystemExit("SIME_AGENT_TOKEN is missing from .env")
    hostname = socket.gethostname()
    agent_id = f"{AGENT_PREFIX}-{hostname.lower()}"[:64]
    collector = Collector(
        args.api, token, agent_id, hostname, max_pending=args.max_pending
    )

    loop = asyncio.get_running_loop()
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: UDPServer(collector),
            local_addr=(args.bind, args.udp_port),
        )
    except OSError as exc:
        raise SystemExit(
            f"Cannot bind UDP {args.udp_port}: {exc}. "
            "Stop the Docker syslog-ng port mapping or use --udp-port 5514."
        ) from exc
    server = None
    if args.tcp_port:
        try:
            server = await asyncio.start_server(
                lambda r, w: handle_tcp(r, w, collector),
                host=args.bind,
                port=args.tcp_port,
            )
        except OSError as exc:
            log(f"TCP {args.tcp_port} unavailable: {exc}", error=True)

    log(f"SYSLOG LAN collector listening on {args.bind}:{args.udp_port}/udp")
    if server:
        log(f"SYSLOG LAN collector listening on {args.bind}:{args.tcp_port}/tcp")
    log(f"Forwarding to {args.api} as {agent_id}")
    log("Press Ctrl+C to stop.")

    last_heartbeat = 0.0
    try:
        while True:
            await asyncio.sleep(args.flush_seconds)
            if collector.batches:
                await collector.flush()
            if time.monotonic() - last_heartbeat > 60:
                await collector.heartbeat()
                last_heartbeat = time.monotonic()
    finally:
        transport.close()
        if server:
            server.close()
        if collector.batches:
            await collector.flush()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", default=API_DEFAULT)
    parser.add_argument("--token", default="")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--udp-port", type=int, default=514)
    parser.add_argument("--tcp-port", type=int, default=601)
    parser.add_argument("--flush-seconds", type=float, default=2.0)
    parser.add_argument("--max-pending", type=int, default=50_000)
    parser.add_argument("--log-file", default=str(DEFAULT_LOG))
    parser.add_argument("--install-task", action="store_true")
    parser.add_argument("--install-startup", action="store_true")
    args = parser.parse_args()
    if args.install_task:
        install_task(Path(__file__).resolve())
        return 0
    if args.install_startup:
        install_startup(Path(__file__).resolve())
        return 0
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
