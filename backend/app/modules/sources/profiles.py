"""ملفات تعريف المنافذ لكل عائلة مصدر.

المستخدم يضيف المستضيف/الجهاز فقط. المنصة تعرف المنافذ والبروتوكولات
المعتادة لكل عائلة، تعرضها له، تختبر الاتصال بها، وتختار أفضل منفذ متاح.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.core.constants import CollectorType, SourceProtocol, SourceType


@dataclass(frozen=True)
class PortProfile:
    port: int
    protocol: str
    collector_type: str
    service: str
    priority: int


_PROFILES: dict[str, tuple[PortProfile, ...]] = {
    SourceType.WINDOWS.value: (
        PortProfile(1514, SourceProtocol.TCP.value, CollectorType.WAZUH_AGENT.value, "Wazuh Agent", 1),
        PortProfile(5044, SourceProtocol.TCP.value, CollectorType.WINLOGBEAT.value, "Winlogbeat / Beats", 2),
        PortProfile(8000, SourceProtocol.TCP.value, CollectorType.API_PUSH.value, "SOC Ingest API", 3),
    ),
    SourceType.LINUX.value: (
        PortProfile(1514, SourceProtocol.TCP.value, CollectorType.WAZUH_AGENT.value, "Wazuh Agent", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 3),
        PortProfile(5044, SourceProtocol.TCP.value, CollectorType.FILEBEAT.value, "Filebeat / Beats", 4),
    ),
    SourceType.NETWORK_DEVICE.value: (
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(6514, SourceProtocol.TLS.value, CollectorType.SYSLOG_NG.value, "Syslog TLS", 3),
    ),
    SourceType.FIREWALL.value: (
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(6514, SourceProtocol.TLS.value, CollectorType.SYSLOG_NG.value, "Syslog TLS", 3),
    ),
    SourceType.WEB_SERVER.value: (
        PortProfile(5044, SourceProtocol.TCP.value, CollectorType.FILEBEAT.value, "Filebeat / Beats", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 3),
        PortProfile(8000, SourceProtocol.TCP.value, CollectorType.API_PUSH.value, "SOC Ingest API", 4),
    ),
    SourceType.APPLICATION.value: (
        PortProfile(5044, SourceProtocol.TCP.value, CollectorType.FILEBEAT.value, "Filebeat / Beats", 1),
        PortProfile(8000, SourceProtocol.TCP.value, CollectorType.API_PUSH.value, "SOC Ingest API", 2),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 3),
    ),
    SourceType.DATABASE.value: (
        PortProfile(5044, SourceProtocol.TCP.value, CollectorType.FILEBEAT.value, "Filebeat / Beats", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 3),
    ),
    # خدمات DNS/DHCP/VPN: عائلات مستقلة، وتُجمع غالباً عبر Syslog أو Filebeat.
    SourceType.DNS.value: (
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(5044, SourceProtocol.TCP.value, CollectorType.FILEBEAT.value, "Filebeat / Beats", 3),
    ),
    SourceType.DHCP.value: (
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(5044, SourceProtocol.TCP.value, CollectorType.FILEBEAT.value, "Filebeat / Beats", 3),
    ),
    SourceType.VPN.value: (
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(6514, SourceProtocol.TLS.value, CollectorType.SYSLOG_NG.value, "Syslog TLS", 3),
    ),
    SourceType.UNKNOWN.value: (
        PortProfile(514, SourceProtocol.UDP.value, CollectorType.SYSLOG_NG.value, "Syslog UDP", 1),
        PortProfile(601, SourceProtocol.TCP.value, CollectorType.SYSLOG_NG.value, "Syslog-ng TCP", 2),
        PortProfile(5044, SourceProtocol.TCP.value, CollectorType.FILEBEAT.value, "Filebeat / Beats", 3),
        PortProfile(1514, SourceProtocol.TCP.value, CollectorType.WAZUH_AGENT.value, "Wazuh Agent", 4),
    ),
}


def profiles_for(source_type: str) -> tuple[PortProfile, ...]:
    return _PROFILES.get(source_type, _PROFILES[SourceType.UNKNOWN.value])


def recommended_profile(source_type: str) -> PortProfile:
    return profiles_for(source_type)[0]


def all_profiles() -> dict[str, list[dict[str, object]]]:
    return {
        source_type: [
            {
                "port": profile.port,
                "protocol": profile.protocol,
                "collector_type": profile.collector_type,
                "service": profile.service,
                "priority": profile.priority,
            }
            for profile in profiles
        ]
        for source_type, profiles in _PROFILES.items()
    }
