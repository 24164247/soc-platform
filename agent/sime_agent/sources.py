"""The unified source catalog: one agent, every log family, one run.

The endpoint agent ships seven families from a single process:

    Windows Event Log | Linux syslog/journald | firewall | web server |
    DNS | DHCP | VPN

``collect_all_sources`` in the config (on by default) expands the platform
defaults through these helpers, so a fresh install or an upgraded one collects
all of them together. Operators who want a narrower agent set it to ``false``.

The helpers here also answer "which families are actually configured?" for the
status UI and ``doctor`` output.
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .config import AgentConfig, FileSourceConfig

SOURCE_FAMILIES: tuple[str, ...] = (
    "windows",
    "linux",
    "firewall",
    "web_server",
    "dns",
    "dhcp",
    "vpn",
    "application",
)

FAMILY_TITLES: dict[str, str] = {
    "windows": "Windows Event Log",
    "linux": "Linux Syslog/journald",
    "firewall": "Firewall",
    "web_server": "Web server",
    "dns": "DNS",
    "dhcp": "DHCP",
    "vpn": "VPN",
    "application": "Application / FIM / DB",
}

_SOURCE_TYPE_FAMILY: dict[str, str] = {
    "windows": "windows",
    "linux": "linux",
    "firewall": "firewall",
    "network_device": "firewall",
    "web_server": "web_server",
    "dns": "dns",
    "dhcp": "dhcp",
    "vpn": "vpn",
    "application": "application",
}


def family_for_source_type(source_type: str) -> str | None:
    """Map a wire ``source_type`` to the family it belongs to."""
    return _SOURCE_TYPE_FAMILY.get(source_type)


def merge_channels(configured: Sequence[str], defaults: Iterable[str]) -> list[str]:
    """Append missing default channels, preserving operator order first."""
    merged = list(configured)
    seen = {channel.casefold() for channel in merged}
    for channel in defaults:
        key = channel.casefold()
        if key and key not in seen:
            seen.add(key)
            merged.append(channel)
    return merged


def _path_key(path: str) -> str:
    expanded = os.path.expandvars(os.path.expanduser(str(path)))
    return os.path.normcase(os.path.normpath(expanded))


def merge_files(
    configured: Sequence[FileSourceConfig],
    defaults: Iterable[FileSourceConfig],
) -> list[FileSourceConfig]:
    """Append missing default log files, deduplicated by resolved path."""
    merged = list(configured)
    seen = {_path_key(item.path) for item in merged}
    for item in defaults:
        key = _path_key(item.path)
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


def source_family_counts(config: AgentConfig) -> dict[str, int]:
    """Count sources the runner will actually build (0 means not collected).

    A family is only counted when its collector can exist on this host: the
    Windows collector is built on Windows only, and journald only when
    ``journalctl`` is installed. Otherwise an agent with ``collect_all_sources``
    would report Windows on Linux and Linux on Windows.
    """
    counts = {family: 0 for family in SOURCE_FAMILIES}
    if config.windows.enabled and os.name == "nt":
        for channel in config.windows.channels:
            family = family_for_source_type(config.windows.source_type_for(channel))
            if family:
                counts[family] += 1
    if config.journald.enabled and os.name != "nt" and shutil.which("journalctl"):
        counts["linux"] += 1
    for item in config.files:
        family = family_for_source_type(item.source_type)
        if family:
            counts[family] += 1
    if config.fim.enabled and config.fim.paths and (
        config.windows.enabled or config.journald.enabled or config.files
    ):
        counts["application"] += 1
    return counts


def active_source_families(config: AgentConfig) -> list[str]:
    """Families with at least one configured source, in catalog order."""
    counts = source_family_counts(config)
    return [family for family in SOURCE_FAMILIES if counts[family]]


def describe_families(config: AgentConfig) -> str:
    """One-line coverage summary for logs and `doctor`."""
    counts = source_family_counts(config)
    parts = [
        f"{FAMILY_TITLES[family]} ({counts[family]})"
        for family in SOURCE_FAMILIES
        if counts[family]
    ]
    return ", ".join(parts) if parts else "none"
