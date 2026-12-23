"""محلّل لغة الاستعلام المبسّطة — SPL Subset.

يدعم:

    search failed password source=linux
    hostname=web* AND severity>=7
    (username=root OR username=admin) NOT outcome=success
    source=windows earliest=-24h | stats count by hostname
    severity=high | fields timestamp, hostname, source_ip | sort -timestamp | head 50

الأوامر المدعومة بعد ``|``:
    search / where, fields / table, sort, head / limit, stats, top, rare
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

__all__ = [
    "Aggregation",
    "BoolNode",
    "Compare",
    "MatchAll",
    "Node",
    "Not",
    "Query",
    "QueryError",
    "SortSpec",
    "StatsSpec",
    "Term",
    "parse_query",
]


class QueryError(ValueError):
    """خطأ صياغة أو حقل غير مسموح — يُعرَض للمستخدم كطلب غير صالح."""

    def __init__(self, message: str, position: int | None = None) -> None:
        self.position = position
        detail = f"{message} (الموضع {position})" if position is not None else message
        super().__init__(detail)


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    position: int


@dataclass(frozen=True)
class Compare:
    field: str
    op: str
    value: str


@dataclass(frozen=True)
class Term:
    value: str


@dataclass(frozen=True)
class Not:
    child: Node


@dataclass(frozen=True)
class BoolNode:
    op: str
    left: Node
    right: Node


@dataclass(frozen=True)
class MatchAll:
    pass


Node = Compare | Term | Not | BoolNode | MatchAll


@dataclass(frozen=True)
class Aggregation:
    func: str
    field: str | None = None
    alias: str | None = None


@dataclass(frozen=True)
class StatsSpec:
    aggregations: tuple[Aggregation, ...]
    group_by: tuple[str, ...] = ()


@dataclass(frozen=True)
class SortSpec:
    field: str
    descending: bool = False


@dataclass(frozen=True)
class Query:
    root: Node
    where: tuple[Node, ...] = ()
    fields: tuple[str, ...] | None = None
    sort: tuple[SortSpec, ...] = ()
    limit: int | None = None
    stats: StatsSpec | None = None


_OP_CHARS: Final = frozenset("=<>!")
_STRUCTURAL: Final = {")": "rparen", "(": "lparen", "|": "pipe", ",": "comma"}
_ALIAS_RE: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_STATS_FUNCS: Final = frozenset({"count", "dc", "distinct_count", "avg", "sum", "min", "max"})


def parse_query(text: str) -> Query:
    """يُحلّل استعلاماً كاملاً (بحث + أوامر) إلى شجرة AST."""
    if not text or not text.strip():
        raise QueryError("الاستعلام فارغ")

    segments = _split_pipeline(text)
    first = segments[0].strip()
    first_tokens = _tokenize(first)
    if first_tokens and _is_word(first_tokens[0], "search"):
        first_tokens = first_tokens[1:]

    root: Node = _Parser(first_tokens).parse() if first_tokens else MatchAll()
    extra_where: list[Node] = []
    fields: tuple[str, ...] | None = None
    sort: tuple[SortSpec, ...] = ()
    limit: int | None = None
    stats: StatsSpec | None = None

    for segment in segments[1:]:
        tokens = _tokenize(segment)
        if not tokens:
            raise QueryError("أمر فارغ بعد |")
        if tokens[0].kind != "word":
            raise QueryError("اسم الأمر يجب أن يكون كلمة", tokens[0].position)
        command = tokens[0].value.lower()
        rest = tokens[1:]

        if command in ("where", "search"):
            if not rest:
                raise QueryError(f"الأمر {command} يحتاج تعبيراً", tokens[0].position)
            extra_where.append(_Parser(rest).parse())
        elif command in ("fields", "table"):
            fields = _parse_field_list(rest)
        elif command == "sort":
            sort = _parse_sort(rest)
        elif command in ("head", "limit"):
            limit = _parse_limit(rest)
        elif command == "stats":
            if stats is not None:
                raise QueryError("يمكن استخدام stats مرة واحدة فقط", tokens[0].position)
            stats = _parse_stats(rest)
        elif command in ("top", "rare"):
            if stats is not None:
                raise QueryError("لا يمكن دمج top/rare مع stats", tokens[0].position)
            top_limit, top_field = _parse_top(rest)
            stats = StatsSpec(
                aggregations=(Aggregation("count", None, "count"),),
                group_by=(top_field,),
            )
            sort = (SortSpec("count", descending=command == "top"),)
            limit = top_limit
        else:
            raise QueryError(
                "أمر غير مدعوم. المدعوم: search, where, fields, table, sort, "
                "head, limit, stats, top, rare",
                tokens[0].position,
            )

    return Query(
        root=root,
        where=tuple(extra_where),
        fields=fields,
        sort=sort,
        limit=limit,
        stats=stats,
    )


def _split_pipeline(text: str) -> list[str]:
    """يقسم الاستعلام على ``|`` مع تجاهل الأنابيب داخل النصوص المقتبسة."""
    segments: list[str] = []
    start = 0
    index = 0
    quote: str | None = None
    while index < len(text):
        char = text[index]
        if quote is not None:
            if char == "\\" and index + 1 < len(text):
                index += 2
                continue
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == "|":
            segments.append(text[start:index])
            start = index + 1
        index += 1
    if quote is not None:
        raise QueryError("نص مقتبس غير مغلق", len(text) - 1)
    segments.append(text[start:])
    return segments


def _tokenize(text: str) -> list[Token]:
    tokens: list[Token] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char.isspace():
            index += 1
            continue
        if char in _STRUCTURAL:
            tokens.append(Token(_STRUCTURAL[char], char, index))
            index += 1
            continue
        if char in ("'", '"'):
            value, index = _read_quoted(text, index)
            tokens.append(Token("string", value, index))
            continue
        if char in _OP_CHARS:
            if index + 1 < length and text[index + 1] == "=":
                tokens.append(Token("op", text[index : index + 2], index))
                index += 2
                continue
            if char == "!":
                raise QueryError("عامل غير صالح: !", index)
            tokens.append(Token("op", char, index))
            index += 1
            continue

        start = index
        while index < length:
            current = text[index]
            if current.isspace() or current in _STRUCTURAL or current in _OP_CHARS:
                break
            if current in ("'", '"'):
                break
            index += 1
        if start == index:
            raise QueryError(f"رمز غير مفهوم: {text[index]!r}", index)
        tokens.append(Token("word", text[start:index], start))
    return tokens


def _read_quoted(text: str, start: int) -> tuple[str, int]:
    quote = text[start]
    index = start + 1
    parts: list[str] = []
    while index < len(text):
        char = text[index]
        if char == "\\" and index + 1 < len(text):
            parts.append(text[index + 1])
            index += 2
            continue
        if char == quote:
            return "".join(parts), index + 1
        parts.append(char)
        index += 1
    raise QueryError("نص مقتبس غير مغلق", start)


class _Parser:
    def __init__(self, tokens: list[Token]) -> None:
        self._tokens = tokens
        self._position = 0

    def parse(self) -> Node:
        node = self._parse_or()
        if not self._at_end():
            token = self._peek()
            raise QueryError(f"رمز غير متوقع: {token.value!r}", token.position)
        return node

    def _parse_or(self) -> Node:
        node = self._parse_and()
        while self._match_keyword("OR"):
            node = BoolNode("OR", node, self._parse_and())
        return node

    def _parse_and(self) -> Node:
        node = self._parse_not()
        while not self._at_end() and not self._peek_kind("rparen"):
            if self._peek_keyword("OR"):
                break
            if self._match_keyword("AND"):
                pass
            node = BoolNode("AND", node, self._parse_not())
        return node

    def _parse_not(self) -> Node:
        if self._match_keyword("NOT"):
            return Not(self._parse_not())
        return self._parse_primary()

    def _parse_primary(self) -> Node:
        if self._match_kind("lparen"):
            node = self._parse_or()
            if not self._match_kind("rparen"):
                raise QueryError("قوس مغلق مفقود", self._peek().position)
            return node

        token = self._peek()
        if token.kind == "string":
            self._position += 1
            return Term(token.value)

        if token.kind != "word":
            raise QueryError(f"تعبير غير متوقع: {token.value!r}", token.position)

        if self._peek_kind("op", offset=1):
            field = token.value
            op = self._tokens[self._position + 1].value
            value_index = self._position + 2
            value_token = self._tokens[value_index] if value_index < len(self._tokens) else None
            if value_token is None or value_token.kind not in ("word", "string"):
                raise QueryError(f"قيمة مفقودة بعد {field}{op}", token.position)
            self._position += 3
            return Compare(field=field, op=op, value=value_token.value)

        self._position += 1
        if token.value == "*":
            return MatchAll()
        return Term(token.value)

    def _at_end(self) -> bool:
        return self._position >= len(self._tokens)

    def _peek(self, offset: int = 0) -> Token:
        index = self._position + offset
        if index >= len(self._tokens):
            fallback = self._tokens[-1].position if self._tokens else 0
            return Token("eof", "", fallback)
        return self._tokens[index]

    def _peek_kind(self, kind: str, offset: int = 0) -> bool:
        return self._peek(offset).kind == kind

    def _peek_keyword(self, keyword: str) -> bool:
        return _is_word(self._peek(), keyword)

    def _match_kind(self, kind: str) -> bool:
        if self._peek_kind(kind):
            self._position += 1
            return True
        return False

    def _match_keyword(self, keyword: str) -> bool:
        if self._peek_keyword(keyword):
            self._position += 1
            return True
        return False


def _is_word(token: Token, value: str) -> bool:
    return token.kind == "word" and token.value.lower() == value.lower()


def _parse_field_list(tokens: list[Token]) -> tuple[str, ...]:
    fields: list[str] = []
    for token in tokens:
        if token.kind == "comma":
            continue
        if token.kind not in ("word", "string"):
            raise QueryError(f"اسم حقل غير صالح: {token.value!r}", token.position)
        fields.append(token.value)
    if not fields:
        raise QueryError("قائمة الحقول فارغة")
    return tuple(fields)


def _parse_sort(tokens: list[Token]) -> tuple[SortSpec, ...]:
    specs: list[SortSpec] = []
    for token in tokens:
        if token.kind == "comma":
            continue
        if token.kind not in ("word", "string"):
            raise QueryError(f"حقل ترتيب غير صالح: {token.value!r}", token.position)
        value = token.value
        if value.startswith("-"):
            specs.append(SortSpec(value[1:], descending=True))
        elif value.startswith("+"):
            specs.append(SortSpec(value[1:], descending=False))
        else:
            specs.append(SortSpec(value, descending=False))
    if not specs or any(not spec.field for spec in specs):
        raise QueryError("الأمر sort يحتاج حقلاً واحداً على الأقل")
    return tuple(specs)


def _parse_limit(tokens: list[Token]) -> int:
    if not tokens or tokens[0].kind != "word" or not tokens[0].value.isdigit():
        raise QueryError("الأمر head/limit يحتاج رقماً")
    if len(tokens) > 1:
        raise QueryError("الأمر head/limit يقبل رقماً واحداً")
    value = int(tokens[0].value)
    if value < 1:
        raise QueryError("الحد يجب أن يكون أكبر من صفر")
    return value


def _parse_stats(tokens: list[Token]) -> StatsSpec:
    aggregations: list[Aggregation] = []
    position = 0
    while position < len(tokens):
        token = tokens[position]
        if token.kind == "comma":
            position += 1
            continue
        if _is_word(token, "by"):
            break
        if token.kind not in ("word", "string"):
            raise QueryError(f"دالة تجميع غير صالحة: {token.value!r}", token.position)

        func = token.value.lower()
        if func not in _STATS_FUNCS:
            raise QueryError(
                "دالة تجميع غير مدعومة. المدعوم: count, dc, avg, sum, min, max",
                token.position,
            )
        position += 1

        field: str | None = None
        if position < len(tokens) and tokens[position].kind == "lparen":
            position += 1
            if position >= len(tokens) or tokens[position].kind not in ("word", "string"):
                raise QueryError("اسم حقل مفقود داخل دالة التجميع")
            field = tokens[position].value
            position += 1
            if position >= len(tokens) or tokens[position].kind != "rparen":
                raise QueryError("قوس مغلق مفقود في دالة التجميع")
            position += 1
        elif func != "count":
            raise QueryError(f"الدالة {func} تحتاج حقلاً بين قوسين", token.position)

        alias: str | None = None
        if position < len(tokens) and _is_word(tokens[position], "as"):
            position += 1
            if position >= len(tokens) or tokens[position].kind not in ("word", "string"):
                raise QueryError("اسم مستعار مفقود بعد as")
            alias = tokens[position].value
            if not _ALIAS_RE.fullmatch(alias):
                raise QueryError(f"اسم مستعار غير صالح: {alias}", tokens[position].position)
            position += 1

        aggregations.append(Aggregation(func=func, field=field, alias=alias))

    if not aggregations:
        aggregations.append(Aggregation(func="count", field=None, alias="count"))

    group_by: tuple[str, ...] = ()
    if position < len(tokens) and _is_word(tokens[position], "by"):
        position += 1
        group_by = _parse_field_list(tokens[position:])
        position = len(tokens)

    if position < len(tokens):
        raise QueryError(f"رمز غير متوقع في stats: {tokens[position].value!r}")

    return StatsSpec(aggregations=tuple(aggregations), group_by=group_by)


def _parse_top(tokens: list[Token]) -> tuple[int, str]:
    if not tokens:
        raise QueryError("الأمر top/rare يحتاج حقلاً")

    limit = 10
    position = 0
    first = tokens[0]
    if first.kind == "word" and first.value.isdigit():
        limit = int(first.value)
        position = 1
    elif (
        first.kind == "word"
        and first.value.lower() == "limit"
        and len(tokens) >= 3
        and tokens[1].kind == "op"
        and tokens[1].value == "="
        and tokens[2].kind == "word"
        and tokens[2].value.isdigit()
    ):
        limit = int(tokens[2].value)
        position = 3

    if position >= len(tokens) or tokens[position].kind not in ("word", "string"):
        raise QueryError("اسم الحقل مفقود بعد top/rare")
    field = tokens[position].value
    position += 1

    if position < len(tokens):
        raise QueryError(f"رمز غير متوقع بعد top/rare: {tokens[position].value!r}")
    if limit < 1:
        raise QueryError("الحد يجب أن يكون أكبر من صفر")

    return limit, field
