"""Lightweight, offline, stdlib-only HCL2 (``.tf``) fallback parser.

Used when ``terraform show -json`` is unavailable. Only managed ``resource``
blocks are materialized; every other top-level block (``variable``, ``locals``,
``output``, ``provider``, ``terraform``, ``data``, ``module``...) is parsed for
syntax and then skipped. Expressions are evaluated just far enough to recover
literal values, ``jsonencode(...)`` policy documents, and resource references;
anything dynamic (operators, conditionals, ``for`` expressions, unknown
functions, variables) evaluates to ``None`` while still contributing refs.

The resulting ``TfResource`` objects flow through the exact same
classification, guard, and edge helpers as ``terraform show -json`` plans.
"""

import json
import re
import textwrap
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.engine.terraform_parser import (
    INDEX_PATTERN,
    TerraformPlanError,
    TfResource,
    build_resource_graph,
    link_value_references,
    normalize_reference,
)
from app.schemas import GraphEdge, GraphNode

# --------------------------------------------------------------------------- #
# Expression model
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Ref:
    """A traversal such as ``aws_iam_role.app.arn`` or ``var.name``."""

    path: str


@dataclass(frozen=True)
class Interp:
    """A ``${...}`` interpolation inside a template string."""

    source: str
    expr: "Expr"


@dataclass(frozen=True)
class Template:
    """A string template mixing literal text and interpolations."""

    parts: tuple["str | Interp", ...]


@dataclass(frozen=True)
class Call:
    """A function call such as ``jsonencode({...})``."""

    name: str
    args: tuple["Expr", ...]


@dataclass(frozen=True)
class Unknown:
    """A dynamic expression whose value is unknown offline."""

    children: tuple["Expr", ...] = ()


type Expr = (
    None
    | bool
    | int
    | float
    | str
    | Ref
    | Template
    | Call
    | Unknown
    | list[Expr]
    | dict[str, Expr]
)


@dataclass
class Body:
    """Attributes and nested blocks of a block body (or the file itself)."""

    attributes: dict[str, Expr] = field(default_factory=dict)
    blocks: list["Block"] = field(default_factory=list)


@dataclass
class Block:
    """A labelled block such as ``resource "aws_s3_bucket" "data" { ... }``."""

    type: str
    labels: tuple[str, ...]
    body: Body
    line: int


# --------------------------------------------------------------------------- #
# Lexer
# --------------------------------------------------------------------------- #

TemplateParts = tuple[tuple[bool, str], ...]


@dataclass(frozen=True)
class Token:
    """A lexical token; ``parts`` holds (is_interpolation, text) for strings."""

    kind: str
    value: str
    line: int
    parts: TemplateParts = ()


TRIVIA = re.compile(r"(?:\s+|#[^\n]*|//[^\n]*|/\*.*?\*/)+", re.DOTALL)
SIMPLE_TOKENS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("number", re.compile(r"\d+(?:\.\d+)?(?:[eE][+-]?\d+)?")),
    ("ident", re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")),
    ("op", re.compile(r"==|!=|<=|>=|&&|\|\||=>|\.\.\.|[{}\[\]()=,.:?!<>+\-*/%]")),
)
HEREDOC_HEADER = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\r?\n")
SIMPLE_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    '"': '"',
    "\\": "\\",
}
UNICODE_ESCAPE_WIDTH: dict[str, int] = {"u": 4, "U": 8}
# Bounds recursion (brackets, unary chains, conditionals, nested blocks, and
# nested string interpolations in both the lexer and the parser) far below the
# interpreter limit, so hostile input fails with a syntax error instead of
# ``RecursionError``.
MAX_NESTING_DEPTH = 64


def _syntax_error(line: int, message: str) -> TerraformPlanError:
    return TerraformPlanError(f"HCL syntax error (line {line}): {message}")


def _scan_quoted(text: str, pos: int, line: int, nesting: int = 0) -> int:
    """Index of the closing quote of a string whose body starts at ``pos``."""
    if nesting > MAX_NESTING_DEPTH:
        raise _syntax_error(line, f"nesting exceeds {MAX_NESTING_DEPTH} levels")
    while pos < len(text):
        char = text[pos]
        if char == '"':
            return pos
        if char == "\n":
            break
        if char == "\\" or text.startswith(("$${", "%%{"), pos):
            pos += 2
        elif text.startswith(("${", "%{"), pos):
            pos = _scan_braces(text, pos + 2, line, nesting + 1)
        else:
            pos += 1
    raise _syntax_error(line, "unterminated string literal")


def _scan_braces(text: str, pos: int, line: int, nesting: int) -> int:
    """Index just past the ``}`` closing an interpolation opened before ``pos``."""
    depth = 1
    while pos < len(text):
        char = text[pos]
        if char == '"':
            pos = _scan_quoted(text, pos + 1, line, nesting)
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return pos + 1
        pos += 1
    raise _syntax_error(line, "unclosed template interpolation")


def _decode_escape(raw: str, pos: int, line: int) -> tuple[str, int]:
    code = raw[pos + 1 : pos + 2]
    if code in SIMPLE_ESCAPES:
        return SIMPLE_ESCAPES[code], pos + 2
    width = UNICODE_ESCAPE_WIDTH.get(code)
    digits = raw[pos + 2 : pos + 2 + (width or 0)]
    if width is None or len(digits) != width:
        raise _syntax_error(line, f"invalid escape sequence '\\{code}'")
    try:
        return chr(int(digits, 16)), pos + 2 + width
    except ValueError as exc:
        raise _syntax_error(line, f"invalid unicode escape '{digits}'") from exc


def template_parts(raw: str, line: int, escapes: bool) -> TemplateParts:
    """Split template text into literal and ``${...}`` interpolation parts."""
    parts: list[tuple[bool, str]] = []
    buffer: list[str] = []
    pos = 0
    while pos < len(raw):
        if raw.startswith(("$${", "%%{"), pos):
            buffer.append(raw[pos + 1 : pos + 3])
            pos += 3
        elif raw.startswith("${", pos):
            end = _scan_braces(raw, pos + 2, line, nesting=1)
            _flush(parts, buffer)
            parts.append((True, raw[pos + 2 : end - 1].strip("~ \t\r\n")))
            pos = end
        elif escapes and raw[pos] == "\\":
            char, pos = _decode_escape(raw, pos, line)
            buffer.append(char)
        else:
            buffer.append(raw[pos])
            pos += 1
    _flush(parts, buffer)
    return tuple(parts)


def _flush(parts: list[tuple[bool, str]], buffer: list[str]) -> None:
    if buffer:
        parts.append((False, "".join(buffer)))
        buffer.clear()


class Lexer:
    """Converts HCL2 source text into a flat token list."""

    def __init__(self, text: str, line: int = 1) -> None:
        self.text = text
        self.pos = 0
        self.line = line

    def run(self) -> list[Token]:
        """Tokenize the whole input, terminated by an ``eof`` token."""
        tokens: list[Token] = []
        while self._skip_trivia():
            tokens.append(self._next_token())
        tokens.append(Token("eof", "", self.line))
        return tokens

    def _advance_to(self, end: int) -> None:
        self.line += self.text.count("\n", self.pos, end)
        self.pos = end

    def _skip_trivia(self) -> bool:
        match = TRIVIA.match(self.text, self.pos)
        if match is not None:
            self._advance_to(match.end())
        if self.text.startswith("/*", self.pos):
            raise _syntax_error(self.line, "unclosed block comment")
        return self.pos < len(self.text)

    def _next_token(self) -> Token:
        if self.text[self.pos] == '"':
            return self._string()
        heredoc = HEREDOC_HEADER.match(self.text, self.pos)
        if heredoc is not None:
            return self._heredoc(heredoc)
        for kind, pattern in SIMPLE_TOKENS:
            match = pattern.match(self.text, self.pos)
            if match is not None:
                token = Token(kind, match.group(0), self.line)
                self._advance_to(match.end())
                return token
        raise _syntax_error(self.line, f"unexpected character {self.text[self.pos]!r}")

    def _string(self) -> Token:
        end = _scan_quoted(self.text, self.pos + 1, self.line)
        raw = self.text[self.pos + 1 : end]
        token = Token("string", raw, self.line, template_parts(raw, self.line, True))
        self._advance_to(end + 1)
        return token

    def _heredoc(self, header: re.Match[str]) -> Token:
        marker = re.escape(header.group(2))
        closing = re.compile(rf"^[ \t]*{marker}[ \t]*\r?$", re.MULTILINE)
        end = closing.search(self.text, header.end())
        if end is None:
            raise _syntax_error(self.line, f"unclosed heredoc '{header.group(2)}'")
        body = self.text[header.end() : end.start()]
        if header.group(1):
            body = textwrap.dedent(body)
        token = Token("string", body, self.line, template_parts(body, self.line, False))
        self._advance_to(end.end())
        return token


# --------------------------------------------------------------------------- #
# Parser
# --------------------------------------------------------------------------- #

KEYWORDS: dict[str, Expr] = {"true": True, "false": False, "null": None}
BINARY_OPERATORS: frozenset[str] = frozenset(
    {"==", "!=", "<", "<=", ">", ">=", "&&", "||", "+", "-", "*", "/", "%"}
)
OPENERS: frozenset[str] = frozenset({"{", "[", "("})
CLOSERS: frozenset[str] = frozenset({"}", "]", ")"})


class Parser:
    """Recursive-descent parser over a token list (newlines are insignificant)."""

    def __init__(self, tokens: list[Token], depth: int = 0) -> None:
        self.tokens = tokens
        self.index = 0
        self.depth = depth

    # -- token helpers ----------------------------------------------------- #

    def peek(self) -> Token:
        """The current token without consuming it."""
        return self.tokens[self.index]

    def advance(self) -> Token:
        """Consume and return the current token (``eof`` is never consumed)."""
        token = self.tokens[self.index]
        if token.kind != "eof":
            self.index += 1
        return token

    def at(self, value: str) -> bool:
        """Whether the current token is the operator/punctuation ``value``."""
        token = self.peek()
        return token.kind == "op" and token.value == value

    def expect(self, value: str) -> Token:
        """Consume the operator ``value`` or raise a syntax error."""
        if not self.at(value):
            raise self.error(self.peek(), f"expected '{value}'")
        return self.advance()

    def error(self, token: Token, message: str) -> TerraformPlanError:
        """Build a syntax error located at ``token``."""
        found = "end of input" if token.kind == "eof" else repr(token.value)
        return _syntax_error(token.line, f"{message}, found {found}")

    def _enter(self) -> None:
        """Descend one nesting level or fail on pathologically deep input."""
        self.depth += 1
        if self.depth > MAX_NESTING_DEPTH:
            raise self.error(self.peek(), f"nesting exceeds {MAX_NESTING_DEPTH} levels")

    # -- structure --------------------------------------------------------- #

    def parse_file(self) -> Body:
        """Parse a whole configuration file body."""
        return self.parse_body(closing=None)

    def parse_body(self, closing: str | None) -> Body:
        """Parse attributes and blocks until ``closing`` (or end of input)."""
        self._enter()
        body = Body()
        while not self._body_done(closing):
            name = self.advance()
            if name.kind != "ident":
                raise self.error(name, "expected an attribute or block name")
            if self.at("="):
                self.advance()
                body.attributes[name.value] = self.parse_expression()
            else:
                body.blocks.append(self._parse_block(name))
        if closing is not None:
            self.advance()
        self.depth -= 1
        return body

    def _body_done(self, closing: str | None) -> bool:
        token = self.peek()
        if token.kind == "eof":
            if closing is not None:
                raise self.error(token, f"unclosed block, expected '{closing}'")
            return True
        return closing is not None and self.at(closing)

    def _parse_block(self, name: Token) -> Block:
        labels: list[str] = []
        while self.peek().kind in {"string", "ident"}:
            labels.append(self._label(self.advance()))
        self.expect("{")
        return Block(name.value, tuple(labels), self.parse_body("}"), name.line)

    def _label(self, token: Token) -> str:
        if any(is_interp for is_interp, _ in token.parts):
            raise self.error(token, "block labels cannot contain interpolations")
        return "".join(text for _, text in token.parts) or token.value

    # -- expressions ------------------------------------------------------- #

    def parse_expression(self) -> Expr:
        """Parse an expression, including conditionals and binary operators."""
        condition = self._parse_binary()
        if not self.at("?"):
            return condition
        self.advance()
        self._enter()
        when_true = self.parse_expression()
        self.expect(":")
        when_false = self.parse_expression()
        self.depth -= 1
        return Unknown((condition, when_true, when_false))

    def _parse_binary(self) -> Expr:
        left = self._parse_unary()
        while self.peek().kind == "op" and self.peek().value in BINARY_OPERATORS:
            self.advance()
            left = Unknown((left, self._parse_unary()))
        return left

    def _parse_unary(self) -> Expr:
        self._enter()
        expr = self._unary()
        self.depth -= 1
        return expr

    def _unary(self) -> Expr:
        if not (self.at("-") or self.at("!")):
            return self._parse_postfix()
        operator = self.advance().value
        operand = self._parse_unary()
        if operator == "-" and type(operand) in {int, float}:
            return -operand  # type: ignore[operator]
        return Unknown((operand,))

    def _parse_postfix(self) -> Expr:
        expr = self._parse_primary()
        while self.at(".") or self.at("["):
            if self.advance().value == ".":
                suffix = "." + self._attribute_name()
            else:
                suffix = self._index_suffix()
            expr = (
                Ref(expr.path + suffix) if isinstance(expr, Ref) else Unknown((expr,))
            )
        return expr

    def _attribute_name(self) -> str:
        token = self.advance()
        if token.kind in {"ident", "number"} or token.value == "*":
            return token.value
        raise self.error(token, "expected an attribute name after '.'")

    def _index_suffix(self) -> str:
        if self.at("*"):
            self.advance()
            self.expect("]")
            return "[*]"
        key = self.parse_expression()
        self.expect("]")
        return f"[{key}]" if isinstance(key, int | str) else "[*]"

    def _parse_primary(self) -> Expr:
        token = self.advance()
        if token.kind == "number":
            return _number(token.value)
        if token.kind == "string":
            return self._template(token)
        if token.kind == "ident":
            return self._identifier(token)
        handler = BRACKET_HANDLERS.get(token.value) if token.kind == "op" else None
        if handler is None:
            raise self.error(token, "expected an expression")
        return handler(self)

    def parse_parenthesized(self) -> Expr:
        """Parse ``( expr )`` after the opening parenthesis."""
        inner = self.parse_expression()
        self.expect(")")
        return inner

    def _identifier(self, token: Token) -> Expr:
        if token.value in KEYWORDS:
            return KEYWORDS[token.value]
        if self.at("("):
            self.advance()
            return Call(token.value, tuple(self._parse_sequence(")")))
        return Ref(token.value)

    def _template(self, token: Token) -> Expr:
        if not any(is_interp for is_interp, _ in token.parts):
            return "".join(text for _, text in token.parts)
        parts: list[str | Interp] = [
            (
                Interp(text, parse_expression_source(text, token.line, self.depth))
                if is_interp
                else text
            )
            for is_interp, text in token.parts
        ]
        return Template(tuple(parts))

    def _parse_sequence(self, closing: str) -> list[Expr]:
        items: list[Expr] = []
        while not self.at(closing):
            if self.peek().kind == "eof":
                raise self.error(self.peek(), f"expected '{closing}'")
            items.append(self.parse_expression())
            if self.at(",") or self.at("..."):
                self.advance()
            elif not self.at(closing):
                raise self.error(self.peek(), f"expected ',' or '{closing}'")
        self.advance()
        return items

    def _is_for_expression(self) -> bool:
        token = self.peek()
        return token.kind == "ident" and token.value == "for"

    def parse_tuple(self) -> Expr:
        """Parse ``[ ... ]`` after the opening bracket."""
        if self._is_for_expression():
            return self._skip_group()
        return self._parse_sequence("]")

    def parse_object(self) -> Expr:
        """Parse ``{ key = value ... }`` after the opening brace."""
        if self._is_for_expression():
            return self._skip_group()
        result: dict[str, Expr] = {}
        while not self.at("}"):
            key = self._object_key()
            if not (self.at("=") or self.at(":")):
                raise self.error(self.peek(), "expected '=' or ':' after object key")
            self.advance()
            result[key] = self.parse_expression()
            if self.at(","):
                self.advance()
        self.advance()
        return result

    def _object_key(self) -> str:
        token = self.advance()
        if token.kind in {"ident", "number"}:
            return token.value
        if token.kind == "string":
            return "".join(f"${{{t}}}" if i else t for i, t in token.parts)
        if token.value == "(":
            return str(self.parse_parenthesized())
        raise self.error(token, "expected an object key")

    def _skip_group(self) -> Expr:
        """Skip a ``for`` expression up to its matching closing bracket."""
        depth = 1
        while depth:
            token = self.advance()
            if token.kind == "eof":
                raise self.error(token, "unclosed 'for' expression")
            if token.kind == "op" and token.value in OPENERS:
                depth += 1
            elif token.kind == "op" and token.value in CLOSERS:
                depth -= 1
        return Unknown()


BRACKET_HANDLERS: dict[str, Callable[[Parser], Expr]] = {
    "[": Parser.parse_tuple,
    "{": Parser.parse_object,
    "(": Parser.parse_parenthesized,
}


def _number(text: str) -> int | float:
    return int(text) if text.isdigit() else float(text)


def parse_expression_source(source: str, line: int, depth: int = 0) -> Expr:
    """Parse the source of a single ``${...}`` interpolation at ``depth``."""
    parser = Parser(Lexer(source, line).run(), depth)
    expr = parser.parse_expression()
    if parser.peek().kind != "eof":
        raise parser.error(parser.peek(), "unexpected token in interpolation")
    return expr


def parse_hcl(payload: str) -> Body:
    """Parse HCL2 source into a ``Body`` syntax tree."""
    return Parser(Lexer(payload).run()).parse_file()


# --------------------------------------------------------------------------- #
# Evaluation (offline, best effort)
# --------------------------------------------------------------------------- #

META_ARGUMENTS: frozenset[str] = frozenset(
    {"count", "for_each", "depends_on", "provider"}
)
META_BLOCKS: frozenset[str] = frozenset(
    {"lifecycle", "dynamic", "provisioner", "connection"}
)
NAME_KEYS: tuple[str, ...] = ("bucket", "name", "identifier", "function_name")
MAX_RESOLVE_DEPTH = 8


def _first_arg(args: list[Any]) -> Any:
    return args[0] if len(args) == 1 else None


def _jsonencode(args: list[Any]) -> Any:
    return json.dumps(args[0], separators=(",", ":")) if len(args) == 1 else None


FUNCTIONS: dict[str, Callable[[list[Any]], Any]] = {
    "jsonencode": _jsonencode,
    "tolist": _first_arg,
    "toset": _first_arg,
    "tostring": _first_arg,
}


def _render(value: Any, source: str) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str | int | float):
        return str(value)
    return f"${{{source}}}"


type RawValues = dict[str, Expr]


class Resolver:
    """Evaluates expressions against the literal values of sibling resources."""

    def __init__(self, raw: dict[str, RawValues]) -> None:
        self.raw = raw

    def resource(self, address: str) -> TfResource:
        """Materialize a ``TfResource`` with resolved values and refs."""
        refs: set[str] = set()
        values = {
            key: value
            for key, value in (
                (key, self.resolve(expr, refs, 0))
                for key, expr in self.raw[address].items()
            )
            if value is not None
        }
        resource_type, name = address.split(".", 1)
        resource = TfResource(address, resource_type, name, values)
        for ref in refs:
            target = normalize_reference(ref, "")
            if target is not None and target in self.raw and target != address:
                resource.refs.add(target)
        return resource

    def resolve(self, expr: Expr, refs: set[str], depth: int) -> Any:
        """Evaluate ``expr`` to a JSON-like value (``None`` when unknown)."""
        if isinstance(expr, list):
            return [self.resolve(item, refs, depth) for item in expr]
        if isinstance(expr, dict):
            return {k: self.resolve(v, refs, depth) for k, v in expr.items()}
        if isinstance(expr, Ref):
            refs.add(expr.path)
            return self.lookup(expr.path, depth)
        if isinstance(expr, Template | Call | Unknown):
            return self._resolve_dynamic(expr, refs, depth)
        return expr

    def _resolve_dynamic(
        self, expr: Template | Call | Unknown, refs: set[str], depth: int
    ) -> Any:
        if isinstance(expr, Template):
            return "".join(self._part(part, refs, depth) for part in expr.parts)
        children = [self.resolve(child, refs, depth) for child in _children(expr)]
        function = FUNCTIONS.get(expr.name) if isinstance(expr, Call) else None
        return function(children) if function is not None else None

    def _part(self, part: str | Interp, refs: set[str], depth: int) -> str:
        if isinstance(part, str):
            return part
        return _render(self.resolve(part.expr, refs, depth), part.source)

    def lookup(self, path: str, depth: int) -> Any:
        """Resolve ``<type>.<name>.<attr>`` to a sibling resource's literal."""
        parts = [INDEX_PATTERN.sub("", part) for part in path.split(".")]
        values = self.raw.get(".".join(parts[:2]))
        if values is None or len(parts) < 3 or depth >= MAX_RESOLVE_DEPTH:
            return None
        if parts[2] in values:
            return self.resolve(values[parts[2]], set(), depth + 1)
        return self._computed(parts[0], values, parts[2], depth)

    def _computed(
        self, resource_type: str, values: RawValues, attr: str, depth: int
    ) -> Any:
        """Approximate well-known computed attributes (``id``, S3 ``arn``)."""
        names = (self.resolve(values.get(key), set(), depth + 1) for key in NAME_KEYS)
        name = next((n for n in names if isinstance(n, str) and n), None)
        if name is None or attr not in {"id", "arn"}:
            return None
        if attr == "id":
            return name
        return f"arn:aws:s3:::{name}" if resource_type == "aws_s3_bucket" else None


def _children(expr: Call | Unknown) -> tuple[Expr, ...]:
    return expr.args if isinstance(expr, Call) else expr.children


# --------------------------------------------------------------------------- #
# Resource extraction & graph construction
# --------------------------------------------------------------------------- #


def block_values(body: Body) -> RawValues:
    """Attributes plus nested blocks accumulated into lists (Terraform JSON)."""
    values: RawValues = {
        key: expr for key, expr in body.attributes.items() if key not in META_ARGUMENTS
    }
    for block in body.blocks:
        if block.type in META_BLOCKS:
            continue
        nested = values.setdefault(block.type, [])
        if isinstance(nested, list):
            nested.append(block_values(block.body))
    return values


def _raw_resources(body: Body) -> dict[str, RawValues]:
    raw: dict[str, RawValues] = {}
    for block in body.blocks:
        if block.type != "resource":
            continue
        if len(block.labels) != 2:
            raise _syntax_error(block.line, "resource blocks need a type and a name")
        address = ".".join(block.labels)
        if address in raw:
            raise _syntax_error(block.line, f"duplicate resource '{address}'")
        raw[address] = block_values(block.body)
    return raw


def parse_hcl_resources(payload: str) -> dict[str, TfResource]:
    """Extract managed resources (values + refs) from HCL2 source."""
    raw = _raw_resources(parse_hcl(payload))
    if not raw:
        raise TerraformPlanError("HCL payload contains no managed resource blocks")
    resolver = Resolver(raw)
    resources = {address: resolver.resource(address) for address in sorted(raw)}
    link_value_references(resources)
    return resources


def parse_terraform_hcl(payload: str) -> tuple[list[GraphNode], list[GraphEdge]]:
    """Parse HCL2 ``.tf`` source into the same graph as ``terraform show -json``."""
    return build_resource_graph(parse_hcl_resources(payload))
