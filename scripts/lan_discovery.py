"""LAN discovery: find live devices and their open TCP ports.

Built for the SOC lab network (default 192.168.200.0/23, gateway
192.168.201.1) but works on any IPv4 CIDR. Standard library only: no nmap,
no pip. Run it from an elevated prompt on the platform host so it sees the
same LAN as the syslog receiver.

Examples:
    python scripts/lan_discovery.py
    python scripts/lan_discovery.py --cidr 192.168.200.0/23 --json assets/found.json
    python scripts/lan_discovery.py --ports 22,80,443,8291,8728 --timeout 0.4
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import itertools
import json
import socket
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

DEFAULT_PORTS = (
    21, 22, 23, 53, 80, 123, 135, 139, 161, 443, 445, 623, 902, 1883,
    3389, 5060, 5985, 5986, 8080, 8291, 8443, 8728, 8729, 9100, 9389,
)

PORT_LABELS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    53: "dns",
    80: "http",
    123: "ntp",
    135: "msrpc",
    139: "netbios",
    161: "snmp",
    443: "https",
    445: "smb",
    623: "ipmi",
    902: "vmware",
    1883: "mqtt",
    3389: "rdp",
    5060: "sip",
    5985: "winrm-http",
    5986: "winrm-https",
    8080: "http-alt",
    8291: "mikrotik-winbox",
    8443: "https-alt",
    8728: "mikrotik-api",
    8729: "mikrotik-api-ssl",
    9100: "printer",
    9389: "ad-web-services",
}

# A port combination is a better identity than a single banner. These rules are
# deliberately transparent so an operator can correct a guess.
FINGERPRINTS = (
    ({"8728", "8291"}, "MikroTik RouterOS"),
    ({"8729"}, "MikroTik RouterOS (API-SSL)"),
    ({"8291"}, "MikroTik WinBox"),
    ({"5985", "3389"}, "Windows Server (WinRM/RDP)"),
    ({"445", "135"}, "Windows host"),
    ({"3389"}, "Windows RDP"),
    ({"22", "80", "443"}, "Linux/network appliance"),
    ({"23"}, "Switch/router (Telnet)"),
    ({"9100"}, "Network printer"),
    ({"53"}, "DNS service"),
    ({"623"}, "IPMI/BMC"),
    ({"902"}, "VMware ESXi"),
)


@dataclass
class Host:
    ip: str
    hostname: str | None = None
    mac: str | None = None
    open_ports: list[int] = field(default_factory=list)
    banners: dict[str, str] = field(default_factory=dict)
    device_guess: str = "unknown"
    sources: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            **asdict(self),
            "port_labels": {
                str(port): PORT_LABELS.get(port, "unknown") for port in self.open_ports
            },
        }


def arp_table() -> dict[str, str]:
    """Return IP -> MAC from the OS ARP cache (Windows and Linux)."""
    table: dict[str, str] = {}
    try:
        if sys.platform.startswith("win"):
            output = subprocess.run(
                ["arp", "-a"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            ).stdout
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    ip, mac = parts[0], parts[1]
                    if ip.count(".") == 3 and "-" in mac:
                        table[ip] = mac.upper()
        else:
            for line in Path("/proc/net/arp").read_text(encoding="utf-8").splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 4:
                    table[parts[0]] = parts[3].upper()
    except (OSError, subprocess.SubprocessError):
        pass
    return table


async def _banner(host: str, port: int, timeout: float) -> str | None:
    if port not in {21, 22, 23, 25, 80, 443, 8080, 8291, 8443}:
        return None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        if port in {80, 8080, 443, 8443}:
            writer.write(
                f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: SIME-discovery\r\n\r\n".encode()
            )
            await writer.drain()
        data = await asyncio.wait_for(reader.read(512), timeout=timeout)
        text = data.decode("utf-8", "replace").strip().splitlines()
        return text[0][:200] if text else None
    except (OSError, asyncio.TimeoutError):
        return None
    finally:
        writer.close()


async def probe_host(ip: str, ports: tuple[int, ...], timeout: float) -> Host:
    host = Host(ip=ip)
    for port in ports:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=timeout
            )
        except (OSError, asyncio.TimeoutError):
            continue
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        host.open_ports.append(port)
        banner = await _banner(ip, port, timeout)
        if banner:
            host.banners[str(port)] = banner
    return host


def guess_device(open_ports: list[int]) -> str:
    port_set = {str(port) for port in open_ports}
    for signature, label in FINGERPRINTS:
        if signature.issubset(port_set):
            return label
    return "unknown"


def reverse_dns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, socket.herror):
        return None


async def scan(
    cidr: str,
    ports: tuple[int, ...],
    timeout: float,
    concurrency: int,
    include_arp: bool,
    max_hosts: int = 1024,
) -> list[Host]:
    network = ipaddress.ip_network(cidr, strict=False)
    arp = arp_table() if include_arp else {}
    semaphore = asyncio.Semaphore(concurrency)

    async def one(ip: str) -> Host | None:
        async with semaphore:
            host = await probe_host(ip, ports, timeout)
            in_arp = ip in arp
            if host.open_ports:
                host.sources.append("tcp")
            if in_arp:
                host.mac = arp[ip]
                host.sources.append("arp")
            if not host.open_ports and not in_arp:
                return None
            host.device_guess = guess_device(host.open_ports)
            try:
                host.hostname = await asyncio.wait_for(
                    asyncio.to_thread(reverse_dns, ip), timeout=max(1.0, timeout * 4)
                )
            except TimeoutError:
                host.hostname = None
            return host

    # A cap keeps an accidental /16 from allocating tens of thousands of
    # coroutines; operators can raise it explicitly.
    host_iter = itertools.islice(network.hosts(), max(1, int(max_hosts)))
    tasks = [one(str(ip)) for ip in host_iter]
    results = [item for item in await asyncio.gather(*tasks) if item is not None]
    results.sort(key=lambda item: tuple(int(part) for part in item.ip.split(".")))
    return results


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cidr", default="192.168.200.0/23")
    parser.add_argument("--ports", default=",".join(str(port) for port in DEFAULT_PORTS))
    parser.add_argument("--timeout", type=float, default=0.35)
    parser.add_argument("--concurrency", type=int, default=256)
    parser.add_argument("--max-hosts", type=int, default=1024)
    parser.add_argument("--json", default="")
    parser.add_argument("--no-arp", action="store_true")
    args = parser.parse_args()

    ports = tuple(dict.fromkeys(int(item) for item in args.ports.split(",") if item.strip()))
    started = datetime.now(UTC)
    network = ipaddress.ip_network(args.cidr, strict=False)
    if network.num_addresses - 2 > args.max_hosts:
        print(
            f"Warning: {args.cidr} has {network.num_addresses - 2} hosts; "
            f"scanning the first {args.max_hosts} (raise --max-hosts to scan all).",
            file=sys.stderr,
        )
    hosts = asyncio.run(
        scan(
            args.cidr,
            ports,
            args.timeout,
            max(1, args.concurrency),
            not args.no_arp,
            max_hosts=max(1, args.max_hosts),
        )
    )
    payload = {
        "scanned_at": started.isoformat().replace("+00:00", "Z"),
        "cidr": args.cidr,
        "ports": list(ports),
        "hosts": [host.as_dict() for host in hosts],
    }
    print(f"Scanned {args.cidr} for {len(ports)} ports; found {len(hosts)} hosts.")
    print(f"{'IP':16} {'Device':30} {'Open ports'}")
    print("-" * 78)
    for host in hosts:
        open_ports = ", ".join(str(port) for port in host.open_ports) or "-"
        print(f"{host.ip:16} {host.device_guess[:30]:30} {open_ports}")
        for port, banner in host.banners.items():
            print(f"    {port}: {banner[:90]}")
    if args.json:
        path = Path(args.json)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nWrote {path}")
    return 0 if hosts else 1


if __name__ == "__main__":
    raise SystemExit(main())
