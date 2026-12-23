"""اختبارات لغة الاستعلام (SPL مبسّطة) — محلّل ومُصرِّف بلا قاعدة بيانات."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest

from app.modules.query.compiler import compile_query, quote_identifier
from app.modules.query.parser import (
    BoolNode,
    Compare,
    MatchAll,
    Not,
    QueryError,
    Term,
    parse_query,
)

_NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)


def _compile(text: str, **kwargs):
    parsed = parse_query(text)
    return compile_query(parsed, now=_NOW, **kwargs)


def test_parses_quoted_phrase_and_boolean_expression() -> None:
    parsed = parse_query('("failed password" OR event_type=auth_failure) NOT host=web*')

    assert isinstance(parsed.root, BoolNode)
    assert parsed.root.op == "AND"
    assert isinstance(parsed.root.right, Not)
    assert isinstance(parsed.root.left, BoolNode)
    assert parsed.root.left.op == "OR"
    assert isinstance(parsed.root.left.left, Term)
    assert parsed.root.left.left.value == "failed password"


def test_parses_field_comparison_without_spaces() -> None:
    parsed = parse_query("source=linux severity>=7")

    assert isinstance(parsed.root, BoolNode)
    assert isinstance(parsed.root.left, Compare)
    assert (parsed.root.left.field, parsed.root.left.op, parsed.root.left.value) == (
        "source",
        "=",
        "linux",
    )


def test_match_all_and_empty_search() -> None:
    assert isinstance(parse_query("*").root, MatchAll)
    assert isinstance(parse_query("search").root, MatchAll)


def test_values_are_parameterized_not_inlined() -> None:
    compiled = _compile("source=linux username='root; DROP TABLE users'")

    assert "linux" not in compiled.where_sql
    assert "DROP TABLE" not in compiled.where_sql
    assert "linux" in compiled.params.values()
    assert "root; DROP TABLE users" in compiled.params.values()


def test_invalid_field_name_is_rejected() -> None:
    with pytest.raises(QueryError):
        _compile("source;drop=1")
    with pytest.raises(QueryError):
        _compile("payload.@timestamp=1")


def test_unknown_field_reads_payload_path() -> None:
    compiled = _compile("destination.port=443")

    assert "payload #>> '{destination,port}'" in compiled.where_sql
    assert "443" in compiled.params.values()


def test_wildcard_translates_to_ilike() -> None:
    compiled = _compile("hostname=web*")

    assert "ILIKE" in compiled.where_sql
    assert "web%" in compiled.params.values()


def test_splunk_compatible_aliases_map_to_the_right_columns() -> None:
    src = _compile("src=10.0.0.5")
    dest = _compile("dst_ip=10.0.0.9")
    source_type = _compile("sourcetype=linux")

    assert "source_ip" in src.where_sql
    assert "destination_ip" in dest.where_sql
    assert "source_type" in source_type.where_sql


def test_numeric_payload_field_is_cast_before_comparison() -> None:
    compiled = _compile("destination_port=443")

    assert "payload #>> '{destination,port}'" in compiled.where_sql
    assert "::double precision = " in compiled.where_sql
    assert 443 in compiled.params.values()


def test_negation_and_null_semantics() -> None:
    compiled = _compile("username!=root")

    assert "NOT (" in compiled.where_sql
    assert "LOWER(COALESCE(username::text, ''))" in compiled.where_sql


def test_relative_time_modifier_is_applied() -> None:
    compiled = _compile("source=linux earliest=-24h latest=now")

    assert "event_timestamp >=" in compiled.where_sql
    assert "event_timestamp <=" in compiled.where_sql
    assert datetime(2026, 12, 17, 12, 0, tzinfo=UTC) in compiled.params.values()
    assert _NOW in compiled.params.values()


def test_numeric_severity_comparison_uses_numeric_column() -> None:
    compiled = _compile("severity>=7")

    assert "severity" in compiled.where_sql
    assert "severity_label" not in compiled.where_sql
    assert 7 in compiled.params.values()


def test_textual_severity_uses_label_column() -> None:
    compiled = _compile("severity=high")

    assert "severity_label" in compiled.where_sql
    assert "high" in compiled.params.values()


def test_ordering_comparison_requires_numeric_or_time_field() -> None:
    with pytest.raises(QueryError):
        _compile("source>linux")


def test_stats_count_by_field() -> None:
    compiled = _compile(
        "source=linux earliest=-1h | stats count as total by source_ip"
    )

    assert compiled.stats is not None
    assert [group.name for group in compiled.stats.group_by] == ["source_ip"]
    assert [aggregation.name for aggregation in compiled.stats.aggregations] == ["total"]
    assert 'count(*) AS "total"' in compiled.stats.aggregations[0].expr
    assert compiled.stats.order == [('"total"', True)]


def test_stats_distinct_count_and_average() -> None:
    compiled = _compile(
        "earliest=-1h | stats count, dc(username) as users, avg(severity) as avg_sev "
        "by source"
    )

    assert compiled.stats is not None
    names = [aggregation.name for aggregation in compiled.stats.aggregations]
    assert names == ["count", "users", "avg_sev"]
    assert 'count(DISTINCT username) AS "users"' in compiled.stats.aggregations[1].expr
    assert 'avg(severity) AS "avg_sev"' in compiled.stats.aggregations[2].expr


def test_stats_group_by_payload_path() -> None:
    compiled = _compile("earliest=-1h | stats count by destination.port")

    assert compiled.stats is not None
    assert compiled.stats.group_by[0].expr == "payload #>> '{destination,port}'"


def test_fields_selects_projection() -> None:
    compiled = _compile("earliest=-1h | fields timestamp, hostname, destination.port")

    assert [item.name for item in compiled.fields] == [
        "timestamp",
        "hostname",
        "destination.port",
    ]
    assert compiled.fields[2].expr == "payload #>> '{destination,port}'"


def test_sort_and_head_are_applied() -> None:
    compiled = _compile("earliest=-1h | sort -severity, hostname | head 25")

    assert compiled.order == [("severity", True), ("hostname", False)]
    assert compiled.limit == 25


def test_limit_is_capped_by_request_max_results() -> None:
    compiled = _compile("earliest=-1h | head 500", max_results=100)

    assert compiled.limit == 100
    assert compiled.warnings


def test_top_and_rare_build_aggregations() -> None:
    top = _compile("earliest=-1h | top 5 source_ip")
    rare = _compile("earliest=-1h | rare source_ip")

    assert top.stats is not None and top.stats.order == [('"count"', True)]
    assert top.limit == 5
    assert rare.stats is not None and rare.stats.order == [('"count"', False)]
    assert rare.limit == 10


def test_where_after_pipe_is_combined() -> None:
    compiled = _compile("source=linux | where username=root")

    assert "source_type" in compiled.where_sql
    assert "username" in compiled.where_sql
    assert "linux" in compiled.params.values()
    assert "root" in compiled.params.values()


def test_unsupported_command_is_rejected() -> None:
    with pytest.raises(QueryError):
        parse_query("source=linux | rex field=message")


def test_scope_filter_is_added() -> None:
    group_id = uuid.uuid4()
    compiled = _compile(
        "earliest=-1h",
        scope_group_ids=frozenset({group_id}),
    )

    assert "asset_group_members" in compiled.where_sql
    assert group_id in compiled.params.values()

    empty_scope = _compile("earliest=-1h", scope_group_ids=frozenset())
    assert "1 = 0" in empty_scope.where_sql


def test_quote_identifier_escapes_double_quotes() -> None:
    assert quote_identifier('a"b') == '"a""b"'
