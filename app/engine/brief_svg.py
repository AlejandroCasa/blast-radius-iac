"""SVG handling for the PR Security & FinOps Brief.

* :func:`sanitize_svg` neutralizes a browser-supplied standalone SVG export
  (scripts, event handlers, external/``javascript:`` links, embedded HTML) so
  it can be embedded in a Markdown brief or served back to a client.
* :func:`render_summary_card` draws a deterministic, compact topology summary
  card server-side, so API and CLI consumers always receive a complete brief.

Sanitization runs in two layers:

1. A defensive regex pre-strip applied to a fixed point (so nested tricks such
   as ``<scr<script></script>ipt>`` collapse) that removes prolog/DTD
   declarations, blocked elements, event handlers, and unsafe links, so valid
   client exports parse cleanly.
2. A fail-closed XML pass: the markup is parsed with :mod:`defusedxml` (DTDs,
   entities, and external references forbidden), every element is walked
   against a strict SVG allowlist, every attribute and ``<style>`` block is
   re-validated on its *decoded* value, and the surviving tree is re-serialized
   canonically. Any parse error, entity/DTD attempt, or non-``<svg>`` root
   yields ``None``.

The brief then embeds the SVG as an ``<img>`` data URI, a context in which
browsers never execute script even if a construct slipped through.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from html import escape
from typing import Protocol

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring


class Element(Protocol):
    """Read-only view of a parsed XML element (structural, stdlib-compatible)."""

    @property
    def tag(self) -> str: ...

    @property
    def text(self) -> str | None: ...

    @property
    def tail(self) -> str | None: ...

    @property
    def attrib(self) -> dict[str, str]: ...

    def __iter__(self) -> Iterator["Element"]: ...

    def __len__(self) -> int: ...


SVG_NS = "http://www.w3.org/2000/svg"
XLINK_NS = "http://www.w3.org/1999/xlink"
XML_NS = "http://www.w3.org/XML/1998/namespace"
MAX_SANITIZE_PASSES = 8

ALLOWED_ELEMENTS: frozenset[str] = frozenset(
    {
        "svg",
        "g",
        "defs",
        "symbol",
        "title",
        "desc",
        "rect",
        "circle",
        "ellipse",
        "line",
        "polyline",
        "polygon",
        "path",
        "text",
        "tspan",
        "use",
        "image",
        "linearGradient",
        "radialGradient",
        "stop",
        "clipPath",
        "mask",
        "pattern",
        "marker",
        "style",
        "filter",
        "feBlend",
        "feColorMatrix",
        "feComposite",
        "feDropShadow",
        "feFlood",
        "feGaussianBlur",
        "feMerge",
        "feMergeNode",
        "feOffset",
    }
)
_NS_PREFIXES: dict[str, str] = {XLINK_NS: "xlink", XML_NS: "xml"}

_SVG_BODY = re.compile(r"<svg\b.*</svg\s*>", re.IGNORECASE | re.DOTALL)
_BLOCKED_TAGS = r"script|foreignobject|iframe|object|embed|audio|video|handler|set"
_PAIRED_BLOCKED = re.compile(
    rf"<({_BLOCKED_TAGS})\b[^>]*>.*?</\1\s*>", re.IGNORECASE | re.DOTALL
)
_LONE_BLOCKED = re.compile(rf"</?(?:{_BLOCKED_TAGS})\b[^>]*>", re.IGNORECASE)
_DECLARATIONS = re.compile(r"<!(?:DOCTYPE|ENTITY)[^>]*>|<\?[^>]*\?>", re.IGNORECASE)
# Unquoted values stop before a self-closing ``/>`` so ``<rect onload=x/>``
# keeps a well-formed ``<rect/>``.
_UNQUOTED = r"""(?:[^\s/>"']|/(?!>))+"""
_EVENT_ATTR = re.compile(
    rf"""\s+on[a-z0-9_:.-]*\s*=\s*(?:"[^"]*"|'[^']*'|{_UNQUOTED})""", re.IGNORECASE
)
# Only same-document references (``#id``) survive; any other link is dropped.
_EXTERNAL_HREF = re.compile(
    rf"""\s+(?:xlink:)?href\s*=\s*(?:"(?!\#)[^"]*"|'(?!\#)[^']*'|(?!\#){_UNQUOTED})""",
    re.IGNORECASE,
)
_SMIL_HREF = re.compile(
    r"<animate\w*\b[^>]*attributename\s*=\s*[\"']?(?:xlink:)?href[^>]*>",
    re.IGNORECASE,
)
_CSS_DANGER = re.compile(
    r"@import[^;]*;?|expression\s*\(|(?:java|vb)script\s*:|url\s*\(\s*(?!['\"]?\#)",
    re.IGNORECASE,
)
_SUSPICIOUS = re.compile(
    r"<\s*/?\s*(?:script|foreignobject|iframe)|\son[a-z0-9_:.-]*\s*=|"
    r"(?:java|vb)script\s*:",
    re.IGNORECASE,
)
_SVG_OPEN = re.compile(r"<svg\b[^>]*>", re.IGNORECASE)

_STRIP_PATTERNS: tuple[re.Pattern[str], ...] = (
    _DECLARATIONS,
    _PAIRED_BLOCKED,
    _LONE_BLOCKED,
    _SMIL_HREF,
    _EVENT_ATTR,
    _EXTERNAL_HREF,
    _CSS_DANGER,
)


def _strip_once(markup: str) -> str:
    for pattern in _STRIP_PATTERNS:
        markup = pattern.sub("", markup)
    return markup


def _ensure_namespace(markup: str, opening: str) -> str:
    """Declare the SVG (and, if referenced, XLink) namespace on the root."""
    declarations = ""
    if "xmlns=" not in opening:
        declarations += f' xmlns="{SVG_NS}"'
    if "xlink:" in markup and "xmlns:xlink=" not in opening:
        declarations += f' xmlns:xlink="{XLINK_NS}"'
    return markup.replace("<svg", f"<svg{declarations}", 1)


def _pre_strip(markup: str) -> str | None:
    """Regex layer: extract the ``<svg>`` body and strip it to a fixed point."""
    body = _SVG_BODY.search(markup)
    if body is None:
        return None
    cleaned = body.group(0)
    for _ in range(MAX_SANITIZE_PASSES):
        stripped = _strip_once(cleaned)
        if stripped == cleaned:
            break
        cleaned = stripped
    opening = _SVG_OPEN.match(cleaned)
    if _SUSPICIOUS.search(cleaned) or opening is None:
        return None
    return _ensure_namespace(cleaned, opening.group(0))


def _split(name: str) -> tuple[str, str]:
    """Split an ElementTree ``{namespace}local`` name."""
    if name.startswith("{"):
        namespace, _, local = name[1:].partition("}")
        return namespace, local
    return "", name


def escape_attr(value: str) -> str:
    """Escape a double-quoted XML attribute value (keeps ``'`` readable)."""
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("\n", "&#10;")
        .replace("\r", "&#13;")
        .replace("\t", "&#9;")
    )


def _element_allowed(element: Element) -> bool:
    namespace, local = _split(element.tag)
    if namespace != SVG_NS or local not in ALLOWED_ELEMENTS:
        return False
    if local == "style":
        return len(element) == 0 and not _CSS_DANGER.search(element.text or "")
    return True


def _attr_qualified_name(key: str) -> str | None:
    namespace, local = _split(key)
    if not namespace:
        return local
    prefix = _NS_PREFIXES.get(namespace)
    return None if prefix is None else f"{prefix}:{local}"


def _attr_allowed(local: str, value: str) -> bool:
    lowered = local.lower()
    if lowered.startswith("on"):
        return False
    if lowered == "href":
        return value.strip().startswith("#")
    return not _CSS_DANGER.search(value)


@dataclass
class _Writer:
    """Canonical serializer for an allowlisted SVG tree."""

    parts: list[str] = field(default_factory=list)
    uses_xlink: bool = False

    def attributes(self, element: Element) -> str:
        rendered: list[str] = []
        for key, value in element.attrib.items():
            name = _attr_qualified_name(key)
            if name is None or not _attr_allowed(_split(key)[1], value):
                continue
            self.uses_xlink = self.uses_xlink or name.startswith("xlink:")
            rendered.append(f' {name}="{escape_attr(value)}"')
        return "".join(rendered)

    def children(self, element: Element) -> None:
        if element.text:
            self.parts.append(escape(element.text))
        for child in element:
            if _element_allowed(child):
                self.element(child)
            if child.tail:
                self.parts.append(escape(child.tail))

    def element(self, element: Element) -> None:
        local = _split(element.tag)[1]
        attrs = self.attributes(element)
        start = len(self.parts)
        self.children(element)
        if len(self.parts) == start:
            self.parts.append(f"<{local}{attrs}/>")
            return
        self.parts.insert(start, f"<{local}{attrs}>")
        self.parts.append(f"</{local}>")

    def document(self, root: Element) -> str:
        attrs = self.attributes(root)
        self.children(root)
        xlink = f' xmlns:xlink="{XLINK_NS}"' if self.uses_xlink else ""
        return f'<svg xmlns="{SVG_NS}"{xlink}{attrs}>{"".join(self.parts)}</svg>'


def _parse_svg(markup: str) -> Element | None:
    """Defused, fail-closed XML parse; ``None`` unless the root is ``<svg>``."""
    try:
        root = fromstring(
            markup, forbid_dtd=True, forbid_entities=True, forbid_external=True
        )
    except (DefusedXmlException, ParseError):
        return None
    return root if root.tag == f"{{{SVG_NS}}}svg" else None


def sanitize_svg(markup: str | None) -> str | None:
    """Return a script-free standalone ``<svg>`` or ``None`` if unusable."""
    if not markup:
        return None
    cleaned = _pre_strip(markup)
    if cleaned is None:
        return None
    root = _parse_svg(cleaned)
    if root is None:
        return None
    return _Writer().document(root)


# --------------------------------------------------------------------------- #
# Server-rendered summary card
# --------------------------------------------------------------------------- #

CARD_WIDTH = 760
CARD_HEIGHT = 300
CARD_PAD = 28
CHAIN_LIMIT = 6
LABEL_LIMIT = 16

BACKGROUND = "#090B10"
SURFACE = "#12161C"
HAIRLINE = "#232A35"
TEXT_PRIMARY = "#F2F4F8"
TEXT_MUTED = "#8A94A6"
TONES: dict[str, str] = {
    "coral": "#FF3366",
    "amber": "#E5A93C",
    "cyan": "#38BDF8",
    "teal": "#2DD4BF",
    "green": "#22C55E",
    "neutral": "#C3CAD6",
}
FONT = "Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif"
MONO = "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace"


@dataclass(frozen=True)
class CardStat:
    """One labelled metric tile of the summary card."""

    label: str
    value: str
    tone: str = "neutral"


@dataclass(frozen=True)
class SummaryCard:
    """Everything the deterministic summary card renders."""

    eyebrow: str
    title: str
    score: int
    score_caption: str
    score_tone: str
    stats: tuple[CardStat, ...]
    chain_caption: str
    chain: tuple[str, ...] = ()
    chain_tone: str = "coral"


def truncate(text: str, limit: int) -> str:
    """Shorten ``text`` to ``limit`` characters with an ASCII ellipsis."""
    return text if len(text) <= limit else f"{text[: limit - 3]}..."


def _text(x: float, y: float, content: str, **attrs: str) -> str:
    extra = "".join(f' {key.replace("_", "-")}="{val}"' for key, val in attrs.items())
    return f'<text x="{x:g}" y="{y:g}"{extra}>{escape(content)}</text>'


def _label(x: float, y: float, content: str, anchor: str = "start") -> str:
    return _text(
        x,
        y,
        content,
        fill=TEXT_MUTED,
        font_size="10",
        letter_spacing="1.4",
        text_anchor=anchor,
        font_family=FONT,
    )


def _header(card: SummaryCard) -> list[str]:
    right = CARD_WIDTH - CARD_PAD
    tone = TONES[card.score_tone]
    track = CARD_WIDTH - 2 * CARD_PAD
    meter = round(track * card.score / 100, 1)
    return [
        _label(CARD_PAD, 40, card.eyebrow),
        _text(
            CARD_PAD,
            68,
            truncate(card.title, 52),
            fill=TEXT_PRIMARY,
            font_size="20",
            font_weight="600",
            font_family=FONT,
        ),
        _label(right, 40, "BLAST RADIUS SCORE", anchor="end"),
        _text(
            right,
            70,
            f"{card.score} / 100",
            fill=tone,
            font_size="26",
            font_weight="700",
            text_anchor="end",
            font_family=MONO,
        ),
        _label(right, 88, card.score_caption, anchor="end"),
        f'<rect x="{CARD_PAD}" y="100" width="{track}" height="4" rx="2" '
        f'fill="{HAIRLINE}"/>',
        f'<rect x="{CARD_PAD}" y="100" width="{meter:g}" height="4" rx="2" '
        f'fill="{tone}"/>',
    ]


def _stats(stats: tuple[CardStat, ...]) -> list[str]:
    width = (CARD_WIDTH - 2 * CARD_PAD) / max(len(stats), 1)
    parts: list[str] = []
    for index, stat in enumerate(stats):
        x = CARD_PAD + index * width
        parts.append(
            f'<rect x="{x + 2:g}" y="120" width="{width - 4:g}" height="64" '
            f'rx="8" fill="{SURFACE}" stroke="{HAIRLINE}"/>'
        )
        parts.append(_label(x + 14, 142, stat.label))
        parts.append(
            _text(
                x + 14,
                170,
                truncate(stat.value, 18),
                fill=TONES[stat.tone],
                font_size="18",
                font_weight="600",
                font_family=MONO,
            )
        )
    return parts


def _chain_labels(chain: tuple[str, ...]) -> list[str]:
    labels = list(chain[:CHAIN_LIMIT])
    if len(chain) > CHAIN_LIMIT:
        labels[-1] = f"+{len(chain) - CHAIN_LIMIT + 1} more"
    return labels


def _chain(card: SummaryCard) -> list[str]:
    parts = [_label(CARD_PAD, 214, card.chain_caption)]
    labels = _chain_labels(card.chain)
    if not labels:
        return parts
    tone = TONES[card.chain_tone]
    step = (CARD_WIDTH - 2 * CARD_PAD - 60) / max(len(labels) - 1, 1)
    xs = [CARD_PAD + 30 + index * step for index in range(len(labels))]
    parts.append(
        f'<line x1="{xs[0]:g}" y1="244" x2="{xs[-1]:g}" y2="244" '
        f'stroke="{tone}" stroke-opacity="0.55" stroke-width="2"/>'
    )
    for x, label in zip(xs, labels, strict=True):
        parts.append(
            f'<circle cx="{x:g}" cy="244" r="7" fill="{BACKGROUND}" '
            f'stroke="{tone}" stroke-width="2"/>'
        )
        parts.append(
            _text(
                x,
                272,
                truncate(label, LABEL_LIMIT),
                fill=TEXT_PRIMARY,
                font_size="10",
                text_anchor="middle",
                font_family=MONO,
            )
        )
    return parts


def render_summary_card(card: SummaryCard) -> str:
    """Deterministic standalone SVG summary card (no scripts, no external refs)."""
    body = "".join([*_header(card), *_stats(card.stats), *_chain(card)])
    return (
        f'<svg xmlns="{SVG_NS}" width="{CARD_WIDTH}" height="{CARD_HEIGHT}" '
        f'viewBox="0 0 {CARD_WIDTH} {CARD_HEIGHT}" role="img" '
        f'aria-label="{escape_attr(card.title)}">'
        f'<rect width="{CARD_WIDTH}" height="{CARD_HEIGHT}" rx="14" '
        f'fill="{BACKGROUND}"/>{body}</svg>'
    )
