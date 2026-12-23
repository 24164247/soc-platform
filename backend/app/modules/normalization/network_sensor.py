"""Normalize Zeek and Suricata JSON telemetry into the SIME ECS event shape.

Both tools emit structured JSON records (Zeek JSON logs, Suricata EVE JSON).
This module maps their protocol fields into the same normalized-event.v1
document used by every other source family so they are stored, indexed,
queried, displayed and handed off exactly like any other event.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

_PROTO_NUMBERS = {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 51: "ah", 58: "icmpv6", 132: "sctp"}
_PROTO_NAMES = {"6": "tcp", "17": "udp", "1": "icmp"}
_SUCCESS_STATUS = {200, 201, 202, 204, 301, 302, 304}


def normalize_sensor_event(
    source_type: str,
    document: dict[str, Any],
    event: dict[str, Any],
    mapping: dict[str, Any],
) -> tuple[bool, list[str]]:
    if source_type == "suricata":
        return _normalize_suricata(document, event, mapping)
    if source_type == "zeek":
        return _normalize_zeek(document, event, mapping)
    return False, []


def _lookup(document: Any, *paths: str) -> Any:
    if not isinstance(document, dict):
        return None
    for path in paths:
        if path in document:
            value = document[path]
            if value not in (None, ""):
                return value
        current: Any = document
        found = True
        for part in path.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                found = False
                break
        if found and current not in (None, ""):
            return current
    return None


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"t", "true", "yes", "1"}:
            return True
        if lowered in {"f", "false", "no", "0"}:
            return False
    if value in (0, 1):
        return bool(value)
    return None


def _string(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, list):
        return value[0] if value else None
    text = str(value).strip()
    return text or None


def _software(value: Any) -> str | None:
    if isinstance(value, dict):
        return _string(value.get("software_version") or value.get("name") or value.get("proto_version"))
    return _string(value)


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if item not in (None, "")]
    if isinstance(value, str):
        return [value] if value.strip() else []
    return [str(value)]


def _iso_time(value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            dt = datetime.fromtimestamp(float(value), tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        # Suricata uses +0000 without a colon.
        if len(text) >= 5 and text[-5] in "+-" and text[-4:].isdigit():
            text = f"{text[:-5]}{text[-5:-2]}:{text[-2:]}"
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _event_field(event: dict[str, Any], section: str, key: str, default: str = "?") -> str:
    block = event.get(section)
    if isinstance(block, dict):
        value = block.get(key)
        if value not in (None, ""):
            return str(value)
    return default


def _transport(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return None
    key = str(value).strip()
    if isinstance(value, int) and value in _PROTO_NUMBERS:
        return _PROTO_NUMBERS[value]
    if key.isdigit() and int(key) in _PROTO_NUMBERS:
        return _PROTO_NUMBERS[int(key)]
    lower = key.lower()
    return _PROTO_NAMES.get(lower, lower)


def _put(target: dict[str, Any], path: str, value: Any) -> None:
    if value is None or value == "" or value == []:
        return
    parts = path.split(".")
    current = target
    for part in parts[:-1]:
        nxt = current.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            current[part] = nxt
        current = nxt
    current[parts[-1]] = value


def _set_event_core(event: dict[str, Any], config: dict[str, Any]) -> None:
    body = event.setdefault("event", {})
    if config.get("kind"):
        body["kind"] = config["kind"]
    if config.get("category"):
        body["category"] = list(config["category"])
    if config.get("type"):
        body["type"] = list(config["type"])
    if config.get("action"):
        body["action"] = config["action"]
    if config.get("severity") is not None:
        body["severity"] = max(1, min(15, int(config["severity"])))
    if config.get("outcome"):
        body["outcome"] = config["outcome"]


def _apply_observer(event: dict[str, Any], mapping: dict[str, Any], sensor_name: str | None, observer_type: str | None) -> None:
    observer_cfg = mapping.get("observer") or {}
    observer = event.setdefault("observer", {})
    observer["type"] = observer_type or "network"
    if observer_cfg.get("product"):
        observer["product"] = observer_cfg["product"]
    if observer_cfg.get("vendor"):
        observer["vendor"] = observer_cfg["vendor"]
    if sensor_name:
        observer["name"] = sensor_name
    labels = event.get("labels")
    version = labels.get("sensor_version") if isinstance(labels, dict) else None
    if version:
        observer["version"] = version


def _apply_endpoints(document: dict[str, Any], event: dict[str, Any]) -> None:
    src_ip = _string(_lookup(document, "src_ip", "id.orig_h", "origin_ip"))
    src_port = _as_int(_lookup(document, "src_port", "id.orig_p", "origin_port"))
    dst_ip = _string(_lookup(document, "dest_ip", "id.resp_h", "response_ip"))
    dst_port = _as_int(_lookup(document, "dest_port", "id.resp_p", "response_port"))
    if src_ip:
        _put(event, "source.ip", src_ip)
    if src_port is not None:
        _put(event, "source.port", src_port)
    if dst_ip:
        _put(event, "destination.ip", dst_ip)
    if dst_port is not None:
        _put(event, "destination.port", dst_port)
    transport = _transport(_lookup(document, "proto", "transport"))
    if transport:
        _put(event, "network.transport", transport)
    app_proto = _string(_lookup(document, "app_proto", "service"))
    if app_proto:
        _put(event, "network.protocol", app_proto)
    community_id = _string(_lookup(document, "community_id"))
    if community_id:
        _put(event, "network.community_id", community_id)


def _set_summary(event: dict[str, Any], text: str) -> None:
    cleaned = " ".join(text.split())
    if cleaned:
        event["message"] = cleaned[:2000]


def _normalize_suricata(
    document: dict[str, Any],
    event: dict[str, Any],
    mapping: dict[str, Any],
) -> tuple[bool, list[str]]:
    event_type = str(_lookup(document, "event_type") or "event").strip().lower()
    event_types = mapping.get("event_types") or {}
    config = dict(event_types.get(event_type) or mapping.get("default") or {})
    config.setdefault("kind", "alert" if event_type == "alert" else "event")
    config.setdefault("category", ["intrusion_detection", "network"] if event_type == "alert" else ["network"])
    config.setdefault("type", ["info"])
    config.setdefault("action", "ids_alert" if event_type == "alert" else f"suricata_{event_type}")
    config.setdefault("severity", 8 if event_type == "alert" else 3)

    labels = event.setdefault("labels", {})
    labels["sensor"] = "suricata"
    labels["suricata_event_type"] = event_type
    event.setdefault("event", {})["dataset"] = "suricata.eve"
    if document.get("flow_id") is not None:
        labels["flow_id"] = str(document["flow_id"])
    in_iface = _string(document.get("in_iface"))
    if in_iface:
        labels["in_iface"] = in_iface

    timestamp = _iso_time(_lookup(document, "timestamp", "@timestamp"))
    if timestamp:
        event["@timestamp"] = timestamp
    _apply_endpoints(document, event)

    alert = _dict(document.get("alert"))
    if event_type == "alert" and alert:
        severity_map = mapping.get("alert_severity_map") or {1: 12, 2: 8, 3: 5, 4: 4}
        risk_map = mapping.get("alert_risk_map") or {1: 85, 2: 65, 3: 45, 4: 30}
        raw_severity = _as_int(alert.get("severity"))
        config["severity"] = severity_map.get(raw_severity, 8)
        rule = event.setdefault("rule", {})
        rule_id = _lookup(alert, "signature_id", "sid")
        if rule_id is not None:
            rule["id"] = str(rule_id)
        signature = _string(_lookup(alert, "signature", "name"))
        if signature:
            rule["name"] = signature
        category = _string(alert.get("category"))
        if category:
            rule["description"] = category
        rule["source_engine"] = "suricata"
        if raw_severity is not None:
            body = event.setdefault("event", {})
            body["risk_score"] = risk_map.get(raw_severity, 50)
        metadata = document.get("metadata")
        if isinstance(metadata, dict):
            mitre_ids = _string_list(_lookup(metadata, "mitre_technique_id", "mitre_technique_id"))
            mitre_tactics = _string_list(_lookup(metadata, "mitre_tactic_id"))
            if mitre_ids or mitre_tactics:
                rule["mitre"] = {
                    "id": mitre_ids,
                    "tactic": mitre_tactics,
                    "technique": mitre_ids,
                }
            for meta_key, meta_value in metadata.items():
                if isinstance(meta_value, (str, int, float, bool)):
                    labels[f"meta_{meta_key}"] = meta_value
                elif isinstance(meta_value, list) and all(isinstance(item, (str, int, float, bool)) for item in meta_value):
                    labels[f"meta_{meta_key}"] = ",".join(str(item) for item in meta_value)
        _set_summary(
            event,
            f"Suricata alert {signature or rule_id or 'rule'} [{category or 'uncategorized'}] "
            f"{_event_field(event, 'source', 'ip')} -> {_event_field(event, 'destination', 'ip')}",
        )
        if not event["event"].get("outcome"):
            event["event"]["outcome"] = "failure"

    elif event_type == "dns":
        dns = _dict(document.get("dns"))
        rrname = _string(_lookup(dns, "rrname", "query"))
        if not rrname and isinstance(dns.get("grouped"), dict):
            rrname = next(iter(dns["grouped"]), None)
        rrtype = _string(_lookup(dns, "rrtype", "qtype"))
        rcode = _string(_lookup(dns, "rcode"))
        answers = _string_list(dns.get("answers"))
        _put(event, "dns.question.name", rrname)
        _put(event, "dns.question.type", rrtype)
        _put(event, "dns.response_code", rcode)
        if answers:
            labels["dns_answers"] = ",".join(answers)
        dns_type = str(dns.get("type") or "query").lower()
        config["action"] = "dns_query" if dns_type == "query" else "dns_response"
        outcome = "unknown"
        if rcode:
            outcome = "success" if rcode.upper() in {"NOERROR", "0", "OK"} else "failure"
        config["outcome"] = outcome
        _set_summary(event, f"Suricata DNS {dns_type} {rrname or '?'} {rrtype or ''} rcode={rcode or '?'}")

    elif event_type == "http":
        http_data = _dict(document.get("http"))
        count = _as_int(_lookup(http_data, "length"))
        status = _as_int(_lookup(http_data, "status"))
        _put(event, "http.host", _string(http_data.get("hostname")))
        _put(event, "http.method", _string(http_data.get("http_method")))
        _put(event, "http.request.method", _string(http_data.get("http_method")))
        _put(event, "http.response.status_code", status)
        _put(event, "http.response.mime_type", _string(http_data.get("http_content_type")))
        _put(event, "http.request.user_agent", _string(http_data.get("http_user_agent")))
        _put(event, "http.request.bytes", count)
        url_path = _string(http_data.get("url"))
        host = _string(http_data.get("hostname"))
        if url_path:
            if url_path.startswith("http://") or url_path.startswith("https://"):
                _put(event, "url.full", url_path)
            elif host:
                _put(event, "url.full", f"http://{host}{url_path}")
            _put(event, "url.path", url_path)
        _put(event, "url.domain", host)
        _put(event, "http.host", host)
        if status is not None:
            if 200 <= status < 400 or status in _SUCCESS_STATUS:
                config["outcome"] = "success"
            elif status >= 400:
                config["outcome"] = "failure"
        _set_summary(event, f"Suricata HTTP {http_data.get('http_method') or ''} {host or ''}{url_path or ''} -> {status or '?'}")

    elif event_type == "tls":
        tls = _dict(document.get("tls"))
        _put(event, "tls.server_name", _string(tls.get("sni")))
        _put(event, "tls.version", _string(tls.get("version")))
        _put(event, "tls.cipher", _string(tls.get("cipher")))
        _put(event, "tls.client.ja3", _string(tls.get("ja3")))
        _put(event, "tls.client.ja4", _string(tls.get("ja4")))
        _put(event, "tls.server.ja3s", _string(tls.get("ja3s")))
        _put(event, "tls.server.ja4s", _string(tls.get("ja4s")))
        if tls.get("session_resumed") is not None:
            _put(event, "tls.established", _as_bool(tls.get("session_resumed")))
        _put(event, "labels.tls_fingerprint", _string(tls.get("fingerprint")))
        _put(event, "labels.tls_subject", _string(tls.get("subject")))
        _put(event, "labels.tls_issuer", _string(tls.get("issuerdn")))
        _set_summary(event, f"Suricata TLS {tls.get('sni') or _event_field(event, 'destination', 'ip')} {tls.get('version') or ''}")

    elif event_type == "flow":
        flow = _dict(document.get("flow"))
        total_bytes = (_as_int(flow.get("bytes_toserver")) or 0) + (_as_int(flow.get("bytes_toclient")) or 0)
        if total_bytes:
            _put(event, "network.bytes", total_bytes)
        labels["flow_state"] = _string(flow.get("state"))
        labels["flow_reason"] = _string(flow.get("reason"))
        if flow.get("age") is not None:
            labels["flow_age"] = str(flow["age"])
        if flow.get("alerted") is not None:
            labels["flow_alerted"] = _as_bool(flow["alerted"])
        _set_summary(
            event,
            f"Suricata flow {_event_field(event, 'source', 'ip')} -> {_event_field(event, 'destination', 'ip')} bytes={total_bytes}",
        )

    elif event_type == "ssh":
        ssh = _dict(document.get("ssh"))
        labels["ssh_client_software"] = _software(ssh.get("client"))
        labels["ssh_server_software"] = _software(ssh.get("server"))
        labels["ssh_protocol"] = _string(ssh.get("proto"))
        _set_summary(event, f"Suricata SSH {_event_field(event, 'source', 'ip')} -> {_event_field(event, 'destination', 'ip')}")

    elif event_type == "smb":
        smb = _dict(document.get("smb"))
        filename = _string(smb.get("filename"))
        if filename:
            _put(event, "file.name", filename.split("\\")[-1])
            _put(event, "file.path", filename)
        labels["smb_share"] = _string(smb.get("share"))
        labels["smb_command"] = _string(smb.get("command"))
        labels["smb_status"] = _string(smb.get("status")) or _string(smb.get("status_code"))
        _set_summary(event, f"Suricata SMB {smb.get('command') or 'operation'} {filename or smb.get('share') or ''}")

    elif event_type == "fileinfo":
        info = _dict(document.get("fileinfo"))
        filename = _string(info.get("filename"))
        if filename:
            _put(event, "file.name", filename.split("\\")[-1].split("/")[-1])
            _put(event, "file.path", filename)
        size = _as_int(info.get("size"))
        if size is not None:
            _put(event, "file.size", size)
        _put(event, "file.hash.sha256", _string(info.get("sha256")))
        _put(event, "file.hash.sha1", _string(info.get("sha1")))
        _put(event, "file.hash.md5", _string(info.get("md5")))
        labels["file_magic"] = _string(info.get("magic"))
        labels["file_state"] = _string(info.get("state"))
        _set_summary(event, f"Suricata file {filename or 'observed'} size={size or '?'}")

    elif event_type == "anomaly":
        anomaly = _dict(document.get("anomaly"))
        labels["anomaly_type"] = _string(anomaly.get("type"))
        labels["anomaly_event"] = _string(anomaly.get("event"))
        labels["anomaly_layer"] = _string(anomaly.get("layer"))
        _set_summary(event, f"Suricata anomaly {anomaly.get('type') or ''} {anomaly.get('event') or ''}")

    elif event_type == "stats":
        _set_summary(event, "Suricata sensor statistics")

    else:
        _set_summary(event, f"Suricata {event_type} event")

    if config.get("outcome"):
        event.setdefault("event", {})["outcome"] = config["outcome"]
    _set_event_core(event, config)
    event.setdefault("event", {}).setdefault("outcome", "unknown")
    observer_type = "ids" if event_type in {"alert"} else "network" if event_type != "stats" else "sensor"
    sensor_name = _string(document.get("host")) or _event_field(event, "host", "hostname", "") or None
    _apply_observer(event, mapping, sensor_name, observer_type)
    return True, []


def _detect_zeek_log_type(document: dict[str, Any]) -> str:
    explicit = _string(_lookup(document, "_path", "path", "log_type"))
    if explicit:
        name = explicit.replace("\\", "/").split("/")[-1].lower()
        if name.endswith(".log"):
            name = name[:-4]
        return "tls" if name == "ssl" else name
    if _lookup(document, "query", "qtype_name", "rcode_name") is not None:
        return "dns"
    if _lookup(document, "method", "uri", "host") is not None and _lookup(document, "uid") is not None:
        return "http"
    if _lookup(document, "server_name", "ja3", "ja3s", "cipher", "subject", "issuer") is not None:
        return "tls"
    if _lookup(document, "note", "msg") is not None:
        return "notice"
    if _lookup(document, "name", "peer") is not None and _lookup(document, "uid") is None:
        return "weird"
    if _lookup(document, "filename", "mime_type", "total_bytes") is not None and _lookup(document, "uid") is not None:
        return "files"
    if _lookup(document, "auth_success", "client", "server") is not None and _lookup(document, "uid") is not None:
        return "ssh"
    if _lookup(document, "id.orig_h", "orig_h") is not None and _lookup(document, "conn_state", "duration", "orig_bytes") is not None:
        return "conn"
    return "generic"


def _normalize_zeek(
    document: dict[str, Any],
    event: dict[str, Any],
    mapping: dict[str, Any],
) -> tuple[bool, list[str]]:
    log_type = _detect_zeek_log_type(document)
    log_types = mapping.get("log_types") or {}
    config = dict(log_types.get(log_type) or mapping.get("default") or {})
    config.setdefault("kind", "event")
    config.setdefault("category", ["network"])
    config.setdefault("type", ["info"])
    config.setdefault("action", f"zeek_{log_type}" if log_type != "generic" else "network_event")
    config.setdefault("severity", 3)

    labels = event.setdefault("labels", {})
    labels["sensor"] = "zeek"
    labels["zeek_log_type"] = log_type
    event.setdefault("event", {})["dataset"] = f"zeek.{log_type}"
    uid = _string(_lookup(document, "uid"))
    if uid:
        labels["zeek_uid"] = uid

    timestamp = _iso_time(_lookup(document, "ts", "@timestamp"))
    if timestamp:
        event["@timestamp"] = timestamp
    _apply_endpoints(document, event)

    outcome: str | None = None
    summary = f"Zeek {log_type} event"

    if log_type == "conn":
        conn_state = _string(_lookup(document, "conn_state"))
        orig_bytes = _as_int(_lookup(document, "orig_bytes"))
        resp_bytes = _as_int(_lookup(document, "resp_bytes"))
        total_bytes = (orig_bytes or 0) + (resp_bytes or 0)
        if total_bytes:
            _put(event, "network.bytes", total_bytes)
        for key, path in (
            ("conn_state", "labels.zeek_conn_state"),
            ("duration", "labels.zeek_duration"),
            ("orig_bytes", "labels.zeek_orig_bytes"),
            ("resp_bytes", "labels.zeek_resp_bytes"),
            ("history", "labels.zeek_history"),
        ):
            value = _lookup(document, key)
            if value is not None:
                _put(event, path, str(value))
        if conn_state in {"SF", "S1", "S2", "S3", "RSTO", "RSTR"}:
            outcome = "success"
        elif conn_state in {"REJ", "S0"}:
            outcome = "failure"
        else:
            outcome = "unknown"
        summary = (
            f"Network connection {_event_field(event, 'source', 'ip')} -> "
            f"{_event_field(event, 'destination', 'ip')} "
            f"{_event_field(event, 'network', 'transport', '')} state={conn_state or '?'}"
        )

    elif log_type == "dns":
        query = _string(_lookup(document, "query"))
        qtype = _string(_lookup(document, "qtype_name"))
        rcode = _string(_lookup(document, "rcode_name"))
        answers = _string_list(document.get("answers"))
        _put(event, "dns.question.name", query)
        _put(event, "dns.question.type", qtype)
        _put(event, "dns.response_code", rcode)
        if answers:
            labels["dns_answers"] = ",".join(answers)
        if rcode:
            outcome = "success" if rcode.upper() in {"NOERROR", "0", "OK"} else "failure"
        else:
            outcome = "unknown"
        summary = f"DNS query {query or '?'} {qtype or ''} rcode={rcode or '?'}"

    elif log_type == "http":
        method = _string(_lookup(document, "method"))
        host = _string(_lookup(document, "host"))
        uri = _string(_lookup(document, "uri"))
        status = _as_int(_lookup(document, "status_code"))
        _put(event, "http.host", host)
        _put(event, "http.method", method)
        _put(event, "http.request.method", method)
        _put(event, "http.response.status_code", status)
        _put(event, "http.request.user_agent", _string(_lookup(document, "user_agent")))
        _put(event, "http.request.bytes", _as_int(_lookup(document, "request_body_len")))
        _put(event, "http.response.bytes", _as_int(_lookup(document, "response_body_len")))
        mime_types = _string_list(_lookup(document, "resp_mime_types"))
        if mime_types:
            _put(event, "http.response.mime_type", mime_types[0])
        if uri:
            _put(event, "url.path", uri)
            if host:
                _put(event, "url.full", f"http://{host}{uri}")
        _put(event, "url.domain", host)
        if status is not None:
            outcome = "success" if 200 <= status < 400 else "failure" if status >= 400 else "unknown"
        else:
            outcome = "unknown"
        summary = f"HTTP {method or ''} {host or ''}{uri or ''} -> {status or '?'}"

    elif log_type == "tls":
        _put(event, "tls.server_name", _string(_lookup(document, "server_name")))
        _put(event, "tls.version", _string(_lookup(document, "version")))
        _put(event, "tls.cipher", _string(_lookup(document, "cipher")))
        _put(event, "tls.client.ja3", _string(_lookup(document, "ja3")))
        _put(event, "tls.client.ja4", _string(_lookup(document, "ja4")))
        _put(event, "tls.server.ja3s", _string(_lookup(document, "ja3s")))
        _put(event, "tls.server.ja4s", _string(_lookup(document, "ja4s")))
        established = _as_bool(_lookup(document, "established"))
        if established is not None:
            _put(event, "tls.established", established)
        _put(event, "labels.tls_subject", _string(_lookup(document, "subject")))
        _put(event, "labels.tls_issuer", _string(_lookup(document, "issuer")))
        _put(event, "labels.tls_validation_status", _string(_lookup(document, "validation_status")))
        summary = f"TLS session {_lookup(document, 'server_name') or _event_field(event, 'destination', 'ip')} {_lookup(document, 'version') or ''}"

    elif log_type == "ssh":
        auth_success = _as_bool(_lookup(document, "auth_success"))
        _put(event, "labels.ssh_client", _string(_lookup(document, "client")))
        _put(event, "labels.ssh_server", _string(_lookup(document, "server")))
        if auth_success is True:
            outcome = "success"
            _put(event, "event.outcome", "success")
        elif auth_success is False:
            outcome = "failure"
            _put(event, "event.outcome", "failure")
        else:
            outcome = "unknown"
        summary = f"SSH {_lookup(document, 'client') or ''} -> {_lookup(document, 'server') or ''} auth={auth_success}"

    elif log_type == "notice":
        note = _string(_lookup(document, "note"))
        msg = _string(_lookup(document, "msg"))
        rule = event.setdefault("rule", {})
        if note:
            rule["id"] = note
            rule["name"] = note
        if msg:
            rule["description"] = msg
        rule["source_engine"] = "zeek"
        _put(event, "labels.notice_sub", _string(_lookup(document, "sub")))
        outcome = "unknown"
        summary = f"Zeek notice {note or ''}: {msg or ''}"

    elif log_type == "weird":
        name = _string(_lookup(document, "name"))
        peer = _string(_lookup(document, "peer"))
        _put(event, "labels.weird_name", name)
        _put(event, "labels.weird_peer", peer)
        outcome = "failure"
        summary = f"Zeek weird {name or ''} peer={peer or '?'}"

    elif log_type in {"files", "smb_files"}:
        filename = _string(_lookup(document, "filename", "name"))
        if filename:
            _put(event, "file.name", filename.replace("\\", "/").split("/")[-1])
            _put(event, "file.path", filename)
        size = _as_int(_lookup(document, "total_bytes", "size"))
        if size is not None:
            _put(event, "file.size", size)
        _put(event, "file.hash.sha256", _string(_lookup(document, "sha256")))
        _put(event, "file.hash.sha1", _string(_lookup(document, "sha1")))
        _put(event, "file.hash.md5", _string(_lookup(document, "md5")))
        _put(event, "labels.file_mime_type", _string(_lookup(document, "mime_type")))
        _put(event, "labels.file_conn_uids", ",".join(_string_list(_lookup(document, "conn_uids"))))
        outcome = "unknown"
        summary = f"File {filename or 'observed'} size={size or '?'}"

    elif log_type == "smb_mapping":
        _put(event, "labels.smb_share", _string(_lookup(document, "share")))
        _put(event, "labels.smb_path", _string(_lookup(document, "path")))
        outcome = "unknown"
        summary = f"SMB mapping {_lookup(document, 'share') or ''}{_lookup(document, 'path') or ''}"

    elif log_type == "software":
        _put(event, "labels.software_name", _string(_lookup(document, "software_type")))
        _put(event, "labels.software_host", _string(_lookup(document, "host")))
        outcome = "unknown"
        summary = f"Software detected {_lookup(document, 'host') or ''}"

    elif log_type == "intel":
        matched = _lookup(document, "matched") or []
        sources = _string_list(_lookup(document, "sources"))
        rule = event.setdefault("rule", {})
        rule["source_engine"] = "zeek"
        rule["groups"] = sources
        _put(event, "labels.intel_matched", ",".join(_string_list(matched)))
        outcome = "failure"
        summary = f"Zeek intel match {_lookup(document, 'seen_indicator') or ''}"

    else:
        outcome = "unknown"
        summary = f"Zeek {log_type} event"

    if outcome is not None:
        config["outcome"] = outcome
    _set_event_core(event, config)
    event.setdefault("event", {}).setdefault("outcome", "unknown")
    observer_type = "ids" if log_type in {"notice", "intel"} else "network"
    sensor_name = _event_field(event, "host", "hostname", "") or _string(_lookup(document, "host")) or None
    _apply_observer(event, mapping, sensor_name, observer_type)
    if outcome is not None:
        event.setdefault("event", {})["outcome"] = outcome
    _set_summary(event, summary)
    return True, []
