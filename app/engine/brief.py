"""Deterministic GitHub PR-ready Security & FinOps Brief (Markdown + SVG).

Two flavours share one renderer:

* :func:`build_analysis_brief` - a single analyzed plan / manifest set.
* :func:`build_diff_brief` - a Before/After PR diff highlighting the blast-radius
  delta, newly introduced and closed attack paths, and the monthly FinOps delta.

The Markdown is pure and offline: identical inputs always yield a byte-identical
brief (no timestamps, sorted collections, fixed number formatting). User-derived
text is HTML-escaped and table cells are pipe-escaped so resource names can never
inject markup into the rendered pull-request comment.
"""

import base64
import re
from collections.abc import Iterable
from html import escape

from app import __version__
from app.engine.brief_svg import (
    CardStat,
    SummaryCard,
    render_summary_card,
    sanitize_svg,
    truncate,
)
from app.engine.graph import severity_for
from app.schemas import (
    AnalysisResult,
    AttackPath,
    BriefResponse,
    DiffResponse,
    DiffStatus,
    FinOpsSummary,
    SvgSource,
)

BRAND = "BlastRadius-IaC"
TABLE_SUMMARY_LIMIT = 220
TOP_DRIVER_LIMIT = 5
PATH_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2}
SCORE_TONE = {"critical": "coral", "high": "amber", "medium": "cyan", "low": "teal"}
STATUS_TONE: dict[DiffStatus, str] = {
    "regressed": "coral",
    "improved": "green",
    "unchanged": "neutral",
}
REMEDIATION_BLOCKS: tuple[tuple[str, str, str], ...] = (
    ("remediation_terraform", "Terraform HCL", "hcl"),
    ("remediation_opa_rego", "OPA / Rego", "rego"),
    ("remediation_k8s", "Kubernetes NetworkPolicy", "yaml"),
)
_BACKTICK_RUN = re.compile(r"`+")

Labels = dict[str, str]


# --------------------------------------------------------------------------- #
# Formatting primitives
# --------------------------------------------------------------------------- #


def slugify(text: str) -> str:
    """Filesystem-safe slug, identical to the cockpit's ``slugify``."""
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "scenario"


def brief_filename(title: str) -> str:
    """``blastradius-<slug>-brief.md``."""
    return f"blastradius-{slugify(title)}-brief.md"


def usd(value: float) -> str:
    """``$1,234.56``."""
    return f"${value:,.2f}"


def signed_usd(value: float) -> str:
    """``+$12.00`` / ``-$3.50`` / ``$0.00``."""
    amount = round(value, 2)
    if amount == 0:
        return usd(0.0)
    return f"{'+' if amount > 0 else '-'}{usd(abs(amount))}"


def _text(value: str) -> str:
    """Neutralize HTML in user-derived text (``<`` opens tags, ``&`` entities)."""
    return value.replace("&", "&amp;").replace("<", "&lt;")


def _cell(value: str) -> str:
    flat = " ".join(value.split())
    return _text(flat).replace("|", "\\|")


def fence(content: str, language: str) -> str:
    """Fenced code block that can never be terminated early by ``content``."""
    longest = max((len(run) for run in _BACKTICK_RUN.findall(content)), default=0)
    marker = "`" * max(3, longest + 1)
    return f"{marker}{language}\n{content.rstrip()}\n{marker}"


def _labels(*results: AnalysisResult) -> Labels:
    labels: Labels = {}
    for result in results:
        labels.update((node.id, node.label) for node in result.nodes)
    return labels


def _chain(path: AttackPath, labels: Labels) -> list[str]:
    return [labels.get(node_id, node_id) for node_id in path.nodes]


def _ranked(paths: Iterable[AttackPath]) -> list[AttackPath]:
    return sorted(paths, key=lambda p: (PATH_SEVERITY_RANK[p.severity], p.id))


def _severity_counts(paths: list[AttackPath]) -> dict[str, int]:
    counts = dict.fromkeys(PATH_SEVERITY_RANK, 0)
    for path in paths:
        counts[path.severity] += 1
    return counts


def _path_breakdown(paths: list[AttackPath]) -> str:
    counts = _severity_counts(paths)
    return (
        f"{len(paths)} ({counts['critical']} critical / {counts['high']} high / "
        f"{counts['medium']} medium)"
    )


# --------------------------------------------------------------------------- #
# Markdown sections
# --------------------------------------------------------------------------- #


def _risk_section(result: AnalysisResult) -> list[str]:
    score = result.blast_radius_score
    return [
        "## Executive risk summary",
        "",
        "| Signal | Value |",
        "| :--- | :--- |",
        f"| Blast radius score | **{score} / 100** "
        f"({severity_for(score).upper()}) |",
        f"| Attack paths | {_path_breakdown(result.attack_paths)} |",
        f"| Findings | {result.findings_count} |",
        f"| Resources / relations | {len(result.nodes)} / {len(result.edges)} |",
        f"| Source format | `{result.source_format}` |",
    ]


def _diff_verdict(response: DiffResponse) -> str:
    diff = response.diff
    return (
        f"**Verdict: {diff.status.upper()}** - "
        f"{len(diff.new_attack_paths)} newly introduced attack path(s), "
        f"{len(diff.resolved_attack_paths)} closed, "
        f"{len(diff.persisting_attack_paths)} persisting; "
        f"blast radius {diff.blast_radius_delta:+d}, "
        f"FinOps {signed_usd(diff.finops_delta_usd)} / mo."
    )


def _count_row(label: str, base: int, head: int) -> str:
    return f"| {label} | {base} | {head} | {head - base:+d} |"


def _diff_risk_section(response: DiffResponse) -> list[str]:
    base, head, diff = response.base, response.head, response.diff
    base_counts = _severity_counts(base.attack_paths)
    head_counts = _severity_counts(head.attack_paths)
    return [
        "## Executive risk summary",
        "",
        _diff_verdict(response),
        "",
        "| Signal | Base | Head | Delta |",
        "| :--- | ---: | ---: | ---: |",
        f"| Blast radius score | {diff.base_blast_score} | "
        f"**{diff.head_blast_score}** ({severity_for(diff.head_blast_score).upper()})"
        f" | **{diff.blast_radius_delta:+d}** |",
        _count_row("Attack paths", len(base.attack_paths), len(head.attack_paths)),
        _count_row("Critical paths", base_counts["critical"], head_counts["critical"]),
        _count_row("High paths", base_counts["high"], head_counts["high"]),
        _count_row("Resources", len(base.nodes), len(head.nodes)),
        f"| Newly introduced attack paths | - | {len(diff.new_attack_paths)} | - |",
        f"| Closed attack paths | {len(diff.resolved_attack_paths)} | - | - |",
    ]


def _drivers_table(finops: FinOpsSummary) -> list[str]:
    drivers = finops.top_cost_drivers[:TOP_DRIVER_LIMIT]
    if not drivers:
        return ["_No billable resources detected._"]
    rows = [
        f"| {_cell(d.label)} | `{_cell(d.resource_type)}` | "
        f"{usd(d.monthly_cost_usd)} | {_cell(d.optimization_hint)} |"
        for d in drivers
    ]
    return [
        "| Resource | Type | Monthly cost | Optimization hint |",
        "| :--- | :--- | ---: | :--- |",
        *rows,
    ]


def _finops_lines(finops: FinOpsSummary) -> list[str]:
    return [
        f"- **Total monthly cost:** {usd(finops.total_monthly_cost_usd)} / mo",
        f"- **Potential savings:** {usd(finops.potential_savings_usd)} / mo",
    ]


def _diff_finops_lines(response: DiffResponse) -> list[str]:
    diff = response.diff
    return [
        f"- **Total monthly cost:** {usd(diff.base_monthly_cost_usd)} -> "
        f"{usd(diff.head_monthly_cost_usd)} "
        f"(**{signed_usd(diff.finops_delta_usd)} / mo**)",
        f"- **Potential savings:** {usd(diff.base_potential_savings_usd)} -> "
        f"{usd(diff.head_potential_savings_usd)} "
        f"({signed_usd(diff.potential_savings_delta_usd)} / mo)",
    ]


def _finops_section(finops: FinOpsSummary, summary: list[str]) -> list[str]:
    return [
        "## FinOps summary",
        "",
        *summary,
        "",
        "### Top cost drivers",
        "",
        *_drivers_table(finops),
    ]


def _path_row(path: AttackPath, labels: Labels) -> str:
    chain = " -> ".join(_chain(path, labels))
    return (
        f"| {path.id} | {path.severity.upper()} | {_cell(path.title)} | "
        f"{len(path.nodes) - 1} hop(s) / {len(path.nodes)} nodes: {_cell(chain)} | "
        f"{_cell(truncate(path.summary, TABLE_SUMMARY_LIMIT))} |"
    )


def _path_table(
    heading: str, paths: list[AttackPath], labels: Labels, empty: str
) -> list[str]:
    lines = [heading, ""]
    if not paths:
        return [*lines, f"_{empty}_"]
    return [
        *lines,
        "| ID | Severity | Title | Hops / nodes | Summary |",
        "| :--- | :--- | :--- | :--- | :--- |",
        *(_path_row(path, labels) for path in _ranked(paths)),
    ]


def _critical_high(paths: list[AttackPath]) -> list[AttackPath]:
    return [path for path in paths if path.severity in ("critical", "high")]


def _remediation_blocks(path: AttackPath) -> list[str]:
    blocks: list[str] = []
    for attr, heading, language in REMEDIATION_BLOCKS:
        content: str = getattr(path, attr)
        if content.strip():
            blocks += [f"**{heading}**", "", fence(content, language), ""]
    return blocks


def _remediation_detail(path: AttackPath, labels: Labels, tag: str) -> list[str]:
    blocks = _remediation_blocks(path)
    if not blocks:
        return []
    chain = " -> ".join(_chain(path, labels))
    return [
        "<details>",
        f"<summary><strong>{path.id}</strong> [{path.severity.upper()}]{tag} "
        f"{_text(path.title)}</summary>",
        "",
        f"**Attack chain:** {_cell(chain)}",
        "",
        *blocks,
        "</details>",
        "",
    ]


def _remediation_section(
    paths: list[AttackPath], labels: Labels, new_keys: frozenset[tuple[str, ...]]
) -> list[str]:
    details: list[str] = []
    for path in _ranked(paths):
        tag = " NEW" if tuple(path.nodes) in new_keys else ""
        details += _remediation_detail(path, labels, tag)
    if not details:
        return ["## Remediation", "", "_No remediation patches required._"]
    return ["## Remediation", "", *details]


def _data_uri(svg: str) -> str:
    encoded = base64.b64encode(svg.encode("utf-8")).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


SVG_CAPTION: dict[SvgSource, str] = {
    "client": "Live cockpit graph export (sanitized standalone SVG).",
    "generated": "Deterministic server-rendered topology summary card.",
}


def _visual_section(title: str, svg: str, source: SvgSource) -> list[str]:
    return [
        "## Visual summary",
        "",
        f'<img alt="{escape(title)} blast-radius visual summary" '
        f'src="{_data_uri(svg)}" />',
        "",
        f"<sub>{SVG_CAPTION[source]} The same SVG is returned as `svg_markup` "
        "for hosts that strip data URIs.</sub>",
    ]


def _header(title: str, eyebrow: str) -> list[str]:
    return [
        f"# PR Security & FinOps Brief: {_text(title)}",
        "",
        f"> {eyebrow} Generated offline and deterministically by {BRAND} "
        f"v{__version__}; no cloud APIs were called.",
    ]


def _assemble(sections: Iterable[list[str]]) -> str:
    blocks = ["\n".join(section).rstrip() for section in sections]
    return "\n\n".join(blocks) + "\n"


# --------------------------------------------------------------------------- #
# Summary cards
# --------------------------------------------------------------------------- #


def _score_tone(score: int) -> str:
    return SCORE_TONE[severity_for(score)]


def _top_chain(paths: list[AttackPath], labels: Labels) -> tuple[str, ...]:
    ranked = _ranked(paths)
    return tuple(_chain(ranked[0], labels)) if ranked else ()


def _analysis_card(result: AnalysisResult, title: str) -> SummaryCard:
    counts = _severity_counts(result.attack_paths)
    chain = _top_chain(result.attack_paths, _labels(result))
    finops = result.finops
    return SummaryCard(
        eyebrow="BLASTRADIUS-IAC / PR SECURITY & FINOPS BRIEF",
        title=title,
        score=result.blast_radius_score,
        score_caption=severity_for(result.blast_radius_score).upper(),
        score_tone=_score_tone(result.blast_radius_score),
        stats=(
            CardStat(
                "ATTACK PATHS",
                f"{len(result.attack_paths)} / {counts['critical']} CRIT",
                "coral" if counts["critical"] else "teal",
            ),
            CardStat("MONTHLY COST", usd(finops.total_monthly_cost_usd), "amber"),
            CardStat("SAVINGS", usd(finops.potential_savings_usd), "teal"),
            CardStat("RESOURCES", f"{len(result.nodes)} / {len(result.edges)} REL"),
        ),
        chain_caption="TOP ATTACK PATH" if chain else "NO ATTACK PATHS DETECTED",
        chain=chain,
    )


def _diff_chain(response: DiffResponse) -> tuple[str, tuple[str, ...], str]:
    labels = _labels(response.base, response.head)
    diff = response.diff
    for caption, paths, tone in (
        ("TOP NEWLY INTRODUCED ATTACK PATH", diff.new_attack_paths, "coral"),
        ("TOP PERSISTING ATTACK PATH", diff.persisting_attack_paths, "amber"),
        ("TOP CLOSED ATTACK PATH", diff.resolved_attack_paths, "green"),
    ):
        if paths:
            return caption, _top_chain(paths, labels), tone
    return "NO ATTACK PATHS ON EITHER SIDE", (), "neutral"


def _diff_card(response: DiffResponse, title: str) -> SummaryCard:
    diff = response.diff
    caption, chain, chain_tone = _diff_chain(response)
    return SummaryCard(
        eyebrow=f"BLASTRADIUS-IAC / PR DIFF / {diff.status.upper()}",
        title=title,
        score=diff.head_blast_score,
        score_caption=f"BASE {diff.base_blast_score} / DELTA "
        f"{diff.blast_radius_delta:+d}",
        score_tone=_score_tone(diff.head_blast_score),
        stats=(
            CardStat("NEW PATHS", str(len(diff.new_attack_paths)), "coral"),
            CardStat("CLOSED PATHS", str(len(diff.resolved_attack_paths)), "green"),
            CardStat("FINOPS DELTA", f"{signed_usd(diff.finops_delta_usd)}/mo"),
            CardStat("STATUS", diff.status.upper(), STATUS_TONE[diff.status]),
        ),
        chain_caption=caption,
        chain=chain,
        chain_tone=chain_tone,
    )


def resolve_svg(svg_markup: str | None, card: SummaryCard) -> tuple[str, SvgSource]:
    """Sanitized client SVG, or the deterministic card when absent/unusable."""
    sanitized = sanitize_svg(svg_markup)
    if sanitized is not None:
        return sanitized, "client"
    return render_summary_card(card), "generated"


# --------------------------------------------------------------------------- #
# Public builders
# --------------------------------------------------------------------------- #


def build_analysis_brief(
    result: AnalysisResult, title: str | None = None, svg_markup: str | None = None
) -> BriefResponse:
    """Markdown brief for one analysis."""
    heading = title or result.scenario_name
    labels = _labels(result)
    svg, source = resolve_svg(svg_markup, _analysis_card(result, heading))
    sections = [
        _header(heading, "Single-plan analysis."),
        _risk_section(result),
        _finops_section(result.finops, _finops_lines(result.finops)),
        _path_table(
            "## Critical & high attack paths",
            _critical_high(result.attack_paths),
            labels,
            "No critical or high attack paths detected.",
        ),
        _remediation_section(result.attack_paths, labels, frozenset()),
        _visual_section(heading, svg, source),
    ]
    return BriefResponse(
        filename=brief_filename(heading),
        title=heading,
        mode="analysis",
        markdown=_assemble(sections),
        blast_radius_score=result.blast_radius_score,
        monthly_cost_usd=result.finops.total_monthly_cost_usd,
        svg_source=source,
        svg_markup=svg,
    )


def diff_title(response: DiffResponse) -> str:
    """Default PR diff title, matching the cockpit export naming."""
    return f"PR Diff {response.base.scenario_name} vs {response.head.scenario_name}"


def build_diff_brief(
    response: DiffResponse, title: str | None = None, svg_markup: str | None = None
) -> BriefResponse:
    """Markdown brief for a Before/After PR diff (head vs base)."""
    heading = title or diff_title(response)
    head, diff = response.head, response.diff
    labels = _labels(response.base, head)
    new_keys = frozenset(tuple(path.nodes) for path in diff.new_attack_paths)
    svg, source = resolve_svg(svg_markup, _diff_card(response, heading))
    sections = [
        _header(heading, "Before/After pull-request diff (head vs base)."),
        _diff_risk_section(response),
        _finops_section(head.finops, _diff_finops_lines(response)),
        _path_table(
            "## Newly introduced attack paths",
            diff.new_attack_paths,
            labels,
            "This PR introduces no new attack paths.",
        ),
        _path_table(
            "## Closed attack paths",
            diff.resolved_attack_paths,
            labels,
            "This PR closes no attack paths.",
        ),
        _path_table(
            "## Critical & high attack paths (head)",
            _critical_high(head.attack_paths),
            labels,
            "No critical or high attack paths remain in the head revision.",
        ),
        _remediation_section(head.attack_paths, labels, new_keys),
        _visual_section(heading, svg, source),
    ]
    return BriefResponse(
        filename=brief_filename(heading),
        title=heading,
        mode="diff",
        markdown=_assemble(sections),
        blast_radius_score=head.blast_radius_score,
        monthly_cost_usd=head.finops.total_monthly_cost_usd,
        svg_source=source,
        svg_markup=svg,
    )
