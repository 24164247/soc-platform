from pathlib import Path
from xml.etree import ElementTree

_ROOT = Path(__file__).resolve().parents[3]


def test_wazuh_local_rules_xml_is_well_formed_and_uses_project_id_range() -> None:
    root = ElementTree.parse(_ROOT / "rules" / "local_rules.xml").getroot()
    ids = [
        int(rule.attrib["id"])
        for rule in root.findall("rule")
        if "id" in rule.attrib
    ]
    assert len(ids) == 15
    assert len(ids) == len(set(ids))
    assert all(rule_id >= 100000 for rule_id in ids)
    assert all(rule.find("description") is not None for rule in root.findall("rule"))
    assert all(rule.find("mitre") is not None for rule in root.findall("rule"))


def test_wazuh_local_decoder_xml_is_well_formed() -> None:
    content = (
        _ROOT / "parsers" / "decoders" / "local_soc.xml"
    ).read_text(encoding="utf-8")
    for name in (
        "soc-json",
        "soc-ssh",
        "soc-fortigate",
        "soc-cisco-asa",
        "soc-nginx",
        "soc-postgresql",
    ):
        assert f'<decoder name="{name}">' in content


def test_detection_positive_and_negative_fixtures_exist() -> None:
    fixture_dir = _ROOT / "tests" / "fixtures" / "logs"
    positive = {
        "linux_auth.log",
        "windows_security.json",
        "fortigate.log",
        "nginx_access.log",
        "postgresql_audit.log",
        "cisco_asa.log",
        "app_json.log",
    }
    for name in positive:
        path = fixture_dir / name
        assert path.is_file(), name
        assert path.stat().st_size > 0, name
    negative = fixture_dir / "soc_negative.log"
    assert negative.is_file()
    assert negative.stat().st_size > 0
