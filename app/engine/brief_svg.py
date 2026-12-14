"""SVG handling for the PR Security & FinOps Brief.

* :func:`sanitize_svg` neutralizes a browser-supplied standalone SVG export
  (scripts, event handlers, external/``javascript:`` links, embedded HTML) so
  it can be embedded in a Markdown brief or served back to a client.
* :func:`render_summary_card` draws a deterministic, compact topology summary
  card server-side, so API and CLI consumers always receive a complete brief.

Sanitization is a defensive regex pass applied to a fixed point (so nested
tricks such as ``<scr<script></script>ipt>`` collapse), followed by a
verification step that rejects anything still suspicious. The brief then embeds
the SVG as an ``<img>`` data URI, a context in which browsers never execute
script even if a construct slipped through.
"""

import re
from dataclasses import dataclass
from html import escape

SVG_NS = "http://www.w3.org/2000/svg"
MAX_SANITIZE_PASSES = 8

_SVG_BODY = re.compile(r"<svg\b.*</svg\s*>", re.IGNORECASE | re.DOTALL)
_BLOCKED_TAGS = r"script|foreignobject|iframe|object|embed|audio|video|handler|set"
_PAIRED_BLOCKED = re.compile(
    rf"<({_BLOCKED_TAGS})\b[^>]*>.*?</\1\s*>", re.IGNORECASE | re.DOTALL
)
_LONE_BLOCKED = re.compile(rf"</?(?:{_BLOCKED_TAGS})\b[^>]*>", re.IGNORECASE)
_DECLARATIONS = re.compile(r"<!(?:DOCTYPE|ENTITY)[^>]*>|<\?[^>]*\?>", re.IGNORECASE)
_EVENT_ATTR = re.compile(
    r"""\s+on[a-z0-9_:.-]*\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)""", re.IGNORECASE
)
# Only same-document references (``#id``) survive; any other link is dropped.
_EXTERNAL_HREF = re.compile(
    r"""\s+(?:xlink:)?href\s*=\s*(?:"(?!\#)[^"]*"|'(?!\#)[^']*'|(?![\#"'])[^\s>]+)""",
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


def _ensure_namespace(markup: str) -> str:
    opening = _SVG_OPEN.match(markup)
    if opening is None or "xmlns=" in opening.group(0):
        return markup
    return markup.replace("<svg", f'<svg xmlns="{SVG_NS}"', 1)


def sanitize_svg(markup: str | None) -> str | None:
    """Return a script-free standalone ``<svg>`` or ``None`` if unusable."""
    if not markup:
        return None
    body = _SVG_BODY.search(markup)
    if body is None:
        return None
    cleaned = body.group(0)
    for _ in range(MAX_SANITIZE_PASSES):
        stripped = _strip_once(cleaned)
        if stripped == cleaned:
            break
        cleaned = stripped
    if _SUSPICIOUS.search(cleaned) or not _SVG_OPEN.match(cleaned):
        return None
    return _ensure_namespace(cleaned)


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
        f'aria-label="{escape(card.title)}">'
        f'<rect width="{CARD_WIDTH}" height="{CARD_HEIGHT}" rx="14" '
        f'fill="{BACKGROUND}"/>{body}</svg>'
    )
