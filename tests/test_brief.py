"""PR Security & FinOps Brief: Markdown generator, SVG sanitizer, summary card."""

import base64
import re

import pytest

from app.engine.analyzer import analyze_payload
from app.engine.brief import (
    brief_filename,
    build_analysis_brief,
    build_diff_brief,
    diff_title,
    fence,
    signed_usd,
    slugify,
    usd,
)
from app.engine.brief_svg import (
    SVG_NS,
    CardStat,
    SummaryCard,
    _parse_svg,
    escape_attr,
    render_summary_card,
    sanitize_svg,
    truncate,
)
from app.engine.diff import diff_analyses
from app.engine.scenarios import (
    SCENARIOS,
    analyze_scenario,
    get_scenario,
    load_pr_sample,
)
from app.schemas import AnalysisResult, BriefRequest, DiffResponse

K8S_ID = "exposed-k8s-pod-cluster-admin"
BENIGN_TF = """\
resource "aws_s3_bucket" "audit_logs" {
  bucket = "audit-logs"
}

resource "aws_s3_bucket_public_access_block" "audit_logs" {
  bucket                  = aws_s3_bucket.audit_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
"""
DATA_URI = re.compile(r'src="data:image/svg\+xml;base64,([A-Za-z0-9+/=]+)"')
SVG_PREFIX = '<svg xmlns="http://www.w3.org/2000/svg"'


def _benign(name: str = "benign") -> AnalysisResult:
    return analyze_payload(BENIGN_TF, "terraform_hcl", name)


def _diff(base: AnalysisResult, head: AnalysisResult) -> DiffResponse:
    return DiffResponse(
        base_snapshot_id=None,
        head_snapshot_id=None,
        base=base,
        head=head,
        diff=diff_analyses(base, head),
    )


def _pr_sample_diff() -> DiffResponse:
    sample = load_pr_sample()
    base = analyze_payload(sample.base_payload, sample.base_format, sample.base_name)
    head = analyze_payload(sample.head_payload, sample.head_format, sample.head_name)
    return _diff(base, head)


def _embedded_svg(markdown: str) -> str:
    match = DATA_URI.search(markdown)
    assert match is not None
    return base64.b64decode(match.group(1)).decode("utf-8")


# --------------------------------------------------------------------------- #
# Formatting primitives
# --------------------------------------------------------------------------- #


def test_slugify_matches_cockpit_slug_rules() -> None:
    assert slugify("PR Diff main vs pr-482") == "pr-diff-main-vs-pr-482"
    assert slugify("  Exposed K8s Pod -> cluster-admin!  ") == (
        "exposed-k8s-pod-cluster-admin"
    )
    assert slugify("***") == "scenario"
    assert brief_filename("Multi-AZ RDS") == "blastradius-multi-az-rds-brief.md"


def test_usd_formatting_is_fixed_and_signed() -> None:
    assert usd(1234.5) == "$1,234.50"
    assert signed_usd(58.537) == "+$58.54"
    assert signed_usd(-3.5) == "-$3.50"
    assert signed_usd(0.001) == "$0.00"


def test_fence_outgrows_backtick_runs_in_content() -> None:
    assert fence("a = 1\n", "hcl") == "```hcl\na = 1\n```"
    hostile = fence("x ```` y", "rego")
    assert hostile.startswith("`````rego\n")
    assert hostile.endswith("\n`````")


def test_truncate_uses_ascii_ellipsis() -> None:
    assert truncate("short", 10) == "short"
    assert truncate("abcdefghijkl", 8) == "abcde..."


# --------------------------------------------------------------------------- #
# Single-plan analysis brief
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("scenario_id", [scenario.id for scenario in SCENARIOS])
def test_analysis_brief_has_every_section(scenario_id: str) -> None:
    result = analyze_scenario(scenario_id)
    name = get_scenario(scenario_id).name
    brief = build_analysis_brief(result, name)
    md = brief.markdown
    assert brief.mode == "analysis"
    assert brief.title == name
    assert brief.filename == f"blastradius-{slugify(name)}-brief.md"
    assert brief.blast_radius_score == result.blast_radius_score
    assert brief.monthly_cost_usd == result.finops.total_monthly_cost_usd
    for heading in (
        "# PR Security & FinOps Brief: ",
        "## Executive risk summary",
        "## FinOps summary",
        "### Top cost drivers",
        "## Critical & high attack paths",
        "## Remediation",
        "## Visual summary",
    ):
        assert heading in md
    assert f"**{result.blast_radius_score} / 100**" in md
    assert usd(result.finops.total_monthly_cost_usd) in md
    assert md.count("<details>") == md.count("</details>") >= 1
    assert "```hcl" in md
    assert "```rego" in md


def test_analysis_brief_is_deterministic() -> None:
    result = analyze_scenario(K8S_ID)
    assert build_analysis_brief(result) == build_analysis_brief(result)


def test_analysis_brief_tables_and_k8s_remediation() -> None:
    result = analyze_scenario(K8S_ID)
    md = build_analysis_brief(result).markdown
    assert "| ID | Severity | Title | Hops / nodes | Summary |" in md
    for path in result.attack_paths:
        assert f"| {path.id} | {path.severity.upper()} |" in md
        assert f"{len(path.nodes) - 1} hop(s)" in md
    assert "**Kubernetes NetworkPolicy**" in md
    assert "```yaml" in md
    assert "| Resource | Type | Monthly cost | Optimization hint |" in md
    assert "Ingress/reporting-public -> Service/reporting-api" in md


def test_analysis_brief_embeds_generated_card_when_no_svg() -> None:
    result = analyze_scenario(K8S_ID)
    brief = build_analysis_brief(result, "Exposed K8s")
    assert brief.svg_source == "generated"
    assert _embedded_svg(brief.markdown) == brief.svg_markup
    svg = brief.svg_markup
    assert svg.startswith(SVG_PREFIX)
    assert f"{result.blast_radius_score} / 100" in svg
    assert "TOP ATTACK PATH" in svg
    # The 7-node critical chain collapses its tail into a "+N more" marker.
    assert "+2 more" in svg
    assert "<script" not in svg
    assert "Deterministic server-rendered topology summary card." in brief.markdown


def test_analysis_brief_without_attack_paths() -> None:
    brief = build_analysis_brief(_benign())
    md = brief.markdown
    assert "_No critical or high attack paths detected._" in md
    assert "_No remediation patches required._" in md
    assert "NO ATTACK PATHS DETECTED" in brief.svg_markup
    assert "<circle" not in brief.svg_markup


def test_analysis_brief_without_billable_resources() -> None:
    result = _benign().model_copy(deep=True)
    result.finops.top_cost_drivers.clear()
    assert "_No billable resources detected._" in build_analysis_brief(result).markdown


def test_analysis_brief_escapes_user_derived_markup() -> None:
    hostile = "<img src=x onerror=alert(1)>|pwn"
    result = analyze_payload(BENIGN_TF, "terraform_hcl", hostile)
    brief = build_analysis_brief(result)
    assert "<img src=x" not in brief.markdown
    assert "&lt;img src=x onerror=alert(1)>|pwn" in brief.markdown
    assert "<img src=x" not in brief.svg_markup
    assert brief.filename == "blastradius-img-src-x-onerror-alert-1-pwn-brief.md"


def test_analysis_brief_embeds_sanitized_client_svg() -> None:
    client_svg = (
        '<?xml version="1.0"?><svg viewBox="0 0 10 10" onload="alert(1)">'
        '<script>alert(1)</script><rect width="10" height="10"/></svg>'
    )
    brief = build_analysis_brief(analyze_scenario(K8S_ID), svg_markup=client_svg)
    assert brief.svg_source == "client"
    assert brief.svg_markup == (
        f'{SVG_PREFIX} viewBox="0 0 10 10"><rect width="10" height="10"/></svg>'
    )
    assert _embedded_svg(brief.markdown) == brief.svg_markup
    assert "Live cockpit graph export (sanitized standalone SVG)." in brief.markdown


def test_analysis_brief_falls_back_when_client_svg_is_unusable() -> None:
    brief = build_analysis_brief(analyze_scenario(K8S_ID), svg_markup="<div>no</div>")
    assert brief.svg_source == "generated"


# --------------------------------------------------------------------------- #
# PR diff brief
# --------------------------------------------------------------------------- #


def test_diff_brief_highlights_introduced_and_closed_paths() -> None:
    response = _pr_sample_diff()
    diff = response.diff
    assert diff.new_attack_paths
    assert diff.resolved_attack_paths
    brief = build_diff_brief(response)
    md = brief.markdown
    assert brief.mode == "diff"
    assert brief.title == diff_title(response)
    assert brief.filename == f"blastradius-{slugify(brief.title)}-brief.md"
    assert brief.blast_radius_score == response.head.blast_radius_score
    assert brief.monthly_cost_usd == response.head.finops.total_monthly_cost_usd
    assert f"**Verdict: {diff.status.upper()}**" in md
    assert f"{len(diff.new_attack_paths)} newly introduced attack path(s)" in md
    assert f"{len(diff.resolved_attack_paths)} closed" in md
    assert "| Signal | Base | Head | Delta |" in md
    assert f"**{diff.blast_radius_delta:+d}**" in md
    assert f"**{signed_usd(diff.finops_delta_usd)} / mo**" in md
    for heading in (
        "## Newly introduced attack paths",
        "## Closed attack paths",
        "## Critical & high attack paths (head)",
        "## Remediation",
    ):
        assert heading in md
    for path in diff.new_attack_paths + diff.resolved_attack_paths:
        assert path.title in md
    assert "] NEW " in md
    assert "TOP NEWLY INTRODUCED ATTACK PATH" in brief.svg_markup
    assert f"PR DIFF / {diff.status.upper()}" in brief.svg_markup
    assert build_diff_brief(response) == brief


def test_diff_brief_unchanged_reports_no_new_or_closed_paths() -> None:
    result = analyze_scenario(K8S_ID)
    brief = build_diff_brief(_diff(result, result), title="Same PR")
    md = brief.markdown
    assert brief.title == "Same PR"
    assert "**Verdict: UNCHANGED**" in md
    assert "_This PR introduces no new attack paths._" in md
    assert "_This PR closes no attack paths._" in md
    assert "] NEW " not in md
    assert "TOP PERSISTING ATTACK PATH" in brief.svg_markup


def test_diff_brief_resolving_every_path() -> None:
    brief = build_diff_brief(_diff(analyze_scenario(K8S_ID), _benign("fixed")))
    md = brief.markdown
    assert "**Verdict: IMPROVED**" in md
    assert "_No critical or high attack paths remain in the head revision._" in md
    assert "TOP CLOSED ATTACK PATH" in brief.svg_markup


def test_diff_brief_without_paths_on_either_side() -> None:
    brief = build_diff_brief(_diff(_benign("a"), _benign("b")))
    assert "NO ATTACK PATHS ON EITHER SIDE" in brief.svg_markup


def test_diff_brief_accepts_client_svg() -> None:
    svg = f"{SVG_PREFIX}><g/></svg>"
    brief = build_diff_brief(_pr_sample_diff(), svg_markup=svg)
    assert brief.svg_source == "client"
    assert brief.svg_markup == svg


# --------------------------------------------------------------------------- #
# SVG sanitizer
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("markup", [None, "", "plain text", "<svg>unclosed"])
def test_sanitize_rejects_non_svg(markup: str | None) -> None:
    assert sanitize_svg(markup) is None


@pytest.mark.parametrize(
    ("markup", "forbidden"),
    [
        ("<svg><script>alert(1)</script></svg>", "script"),
        ("<svg><SCRIPT type='x'/></svg>", "SCRIPT"),
        # Nested tricks collapse to inert text, never a re-formed element.
        ("<svg><scr<script>x</script>ipt>alert(1)</script></svg>", "script"),
        ("<svg><rect onclick=\"alert(1)\" onmouseover='x' onload=y/></svg>", " on"),
        ("<svg><foreignObject><body>x</body></foreignObject></svg>", "body"),
        ("<svg><iframe src='//evil'></iframe></svg>", "iframe"),
        ('<svg><a href="javascript:alert(1)"><text>x</text></a></svg>', "href"),
        ('<svg><a xlink:href="https://evil.test"/></svg>', "evil"),
        ("<svg><image href=data:image/png;base64,AAAA /></svg>", "data:"),
        ('<svg><set attributeName="href" to="x"/></svg>', "set"),
        ('<svg><animate attributeName="xlink:href" values="x"/></svg>', "animate"),
        ("<svg><style>@import 'x.css'; a{b:c}</style></svg>", "@import"),
        ("<svg><style>a{background:url(https://evil)}</style></svg>", "url("),
        ('<svg><rect style="width:expression(alert(1))"/></svg>', "expression"),
    ],
)
def test_sanitize_strips_active_content(markup: str, forbidden: str) -> None:
    cleaned = sanitize_svg(markup)
    assert cleaned is not None
    assert cleaned.startswith(SVG_PREFIX)
    assert forbidden not in cleaned.removeprefix(SVG_PREFIX)


def test_sanitize_keeps_same_document_references() -> None:
    markup = (
        f'{SVG_PREFIX}><defs><linearGradient id="g"/></defs><use href="#node"/>'
        '<rect fill="url(#g)" style="fill:url(\'#g\')"/></svg>'
    )
    assert sanitize_svg(markup) == markup


def test_sanitize_strips_prolog_and_declarations() -> None:
    markup = (
        '<?xml version="1.0"?>\n<!DOCTYPE svg>\n'
        '<svg viewBox="0 0 1 1"><!DOCTYPE z><g/></svg> trailing'
    )
    assert sanitize_svg(markup) == f'{SVG_PREFIX} viewBox="0 0 1 1"><g/></svg>'


def test_sanitize_rejects_residual_suspicious_markup() -> None:
    assert sanitize_svg("<svg>< script>alert(1)</svg>") is None


BILLION_LAUGHS = (
    '<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY a "lol">'
    '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
    '<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>'
    "<svg><text>&c;</text></svg>"
)


@pytest.mark.parametrize(
    "markup",
    [
        BILLION_LAUGHS,
        '<!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]><svg>&x;</svg>',
        '<svg><!DOCTYPE svg [<!ENTITY x "y">]><text>&x;</text></svg>',
        "<svg><text>&nbsp;</text></svg>",
        "<svg><g></svg>",
        '<svg><rect width="1></svg>',
        "<svg><g><rect></g></rect></svg>",
        '<svg xmlns="http://www.w3.org/1999/xhtml"><g/></svg>',
    ],
)
def test_sanitize_fails_closed_on_entities_and_malformed_xml(markup: str) -> None:
    assert sanitize_svg(markup) is None


def test_sanitize_fails_closed_when_strip_passes_are_exhausted() -> None:
    nested = "<script>"
    for _ in range(12):
        nested = f"<scr{nested}ipt>"
    assert sanitize_svg(f"<svg>{nested}alert(1)</svg>") is None


def test_defused_parser_rejects_inline_dtd() -> None:
    hostile = f'<!DOCTYPE svg [<!ENTITY a "b">]><svg xmlns="{SVG_NS}">&a;</svg>'
    assert _parse_svg(hostile) is None
    assert _parse_svg(f'<svg xmlns="{SVG_NS}"/>') is not None


@pytest.mark.parametrize(
    ("markup", "forbidden"),
    [
        # Foreign / prefixed namespaces cannot smuggle script past the regexes.
        (
            '<svg><h:script xmlns:h="http://www.w3.org/1999/xhtml">alert(1)'
            "</h:script></svg>",
            "alert",
        ),
        (
            '<svg><s:script xmlns:s="http://www.w3.org/2000/svg">alert(1)'
            "</s:script></svg>",
            "alert",
        ),
        ('<svg><rect x:onclick="alert(1)" xmlns:x="urn:x"/></svg>', "alert"),
        # Reserved prefixes dodge the whitespace-anchored ``on*`` regex.
        ('<svg><rect xml:onload="alert(1)"/></svg>', "alert"),
        ('<svg><rect xlink:onclick="alert(1)"/></svg>', "alert"),
        # SMIL and unknown elements are dropped with their subtree.
        ('<svg><animate attributeName="fill" to="red"/></svg>', "animate"),
        ('<svg><animateTransform attributeName="x"/></svg>', "animate"),
        ('<svg><a href="#x"><text>pivot</text></a></svg>', "pivot"),
        ('<svg onload="alert(1)"><g/></svg>', "onload"),
        ('<svg><use href="https://evil.test/#x"/></svg>', "evil"),
        ('<svg><use xlink:href="//evil.test/x.svg#y"/></svg>', "evil"),
        # Decoded (entity / CDATA) payloads are re-validated after parsing.
        ('<svg><rect style="fill:&#117;rl(https://evil)"/></svg>', "evil"),
        ('<svg><rect fill="&#106;avascript:alert(1)"/></svg>', "javascript"),
        ("<svg><style>&#64;import 'x.css';</style></svg>", "import"),
        (
            "<svg><style><![CDATA[a{b:u]]><![CDATA[rl(https://evil)}]]></style></svg>",
            "evil",
        ),
        ("<svg><style><g/>a{b:c}</style></svg>", "style"),
    ],
)
def test_sanitize_neutralizes_tree_level_bypasses(markup: str, forbidden: str) -> None:
    cleaned = sanitize_svg(markup)
    assert cleaned is not None
    assert cleaned.startswith(SVG_PREFIX)
    assert forbidden not in cleaned.removeprefix(SVG_PREFIX)
    assert sanitize_svg(cleaned) == cleaned


def test_sanitize_keeps_xlink_references_and_escapes_text() -> None:
    markup = (
        '<svg><use xlink:href="#n" xml:space="preserve"/>'
        "<text>&lt;script&gt; a &amp; b<!-- note --></text> tail"
        '<image href="#sprite"/></svg>'
    )
    assert sanitize_svg(markup) == (
        f'{SVG_PREFIX} xmlns:xlink="http://www.w3.org/1999/xlink">'
        '<use xlink:href="#n" xml:space="preserve"/>'
        "<text>&lt;script&gt; a &amp; b</text> tail"
        '<image href="#sprite"/></svg>'
    )


def test_sanitize_preserves_tails_of_dropped_elements() -> None:
    markup = "<svg><text>a<a>x</a>b</text><desc>\n</desc></svg>"
    assert sanitize_svg(markup) == f"{SVG_PREFIX}><text>ab</text><desc>\n</desc></svg>"


def test_escape_attr_round_trips_through_sanitizer() -> None:
    assert escape_attr("a&<>\"\n\t\r'") == "a&amp;&lt;&gt;&quot;&#10;&#9;&#13;'"
    markup = f'{SVG_PREFIX} aria-label="{escape_attr("x\ny & \'z\'")}"></svg>'
    assert sanitize_svg(markup) == markup


def test_summary_card_is_escaped_and_deterministic() -> None:
    card = SummaryCard(
        eyebrow="EYEBROW",
        title='Title <b>"&"</b>',
        score=42,
        score_caption="MEDIUM",
        score_tone="cyan",
        stats=(CardStat("ONE", "1"), CardStat("TWO", "2", "coral")),
        chain_caption="ONLY NODE",
        chain=("solo",),
    )
    svg = render_summary_card(card)
    assert svg == render_summary_card(card)
    assert "<b>" not in svg
    assert "Title &lt;b&gt;&quot;&amp;&quot;&lt;/b&gt;" in svg
    assert svg.count("<circle") == 1
    assert sanitize_svg(svg) == svg


# --------------------------------------------------------------------------- #
# Request contract
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"scenario_id": K8S_ID}, "scenario"),
        ({"payload": "x"}, "payload"),
        ({"base_snapshot_id": "a", "head_snapshot_id": "b"}, "snapshots"),
        ({"base_payload": "a", "head_payload": "b"}, "inline"),
    ],
)
def test_brief_request_resolves_source(fields: dict[str, str], expected: str) -> None:
    assert BriefRequest.model_validate(fields).source() == expected


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"scenario_id": K8S_ID, "payload": "x"},
        {"scenario_id": K8S_ID, "base_payload": "a", "head_payload": "b"},
        {"base_payload": "a"},
        {"base_snapshot_id": "a", "head_payload": "b"},
    ],
)
def test_brief_request_rejects_ambiguous_sources(fields: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="supply"):
        BriefRequest.model_validate(fields).source()
