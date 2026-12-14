"""Integrity of the publishable ``plugins/blast-radius-iac`` marketplace bundle."""

import json
import re
import xml.etree.ElementTree as ET  # nosec B405 - parses a repo-local asset
from pathlib import Path
from typing import Any

import pytest
import yaml

from app import __version__
from app.cli import build_parser
from app.engine.rego_exporter import MODULES
from app.mcp import TOOLS

REPO_ROOT = Path(__file__).resolve().parents[1]
BUNDLE = REPO_ROOT / "plugins" / "blast-radius-iac"
POLICIES = BUNDLE / "examples" / "policies"
SKILL = BUNDLE / "skills" / "blast-radius-iac" / "SKILL.md"
RULES_DIR = BUNDLE / "rules"
LOGO = BUNDLE / "assets" / "logo.svg"

SVG_NS = "{http://www.w3.org/2000/svg}"
MCP_TOOL_NAMES = frozenset(tool.name for tool in TOOLS)
REGO_PACKAGES = frozenset(spec.package for spec in MODULES)
FRONTMATTER = re.compile(r"\A---\n(?P<body>.*?)\n---\n", re.DOTALL)
MARKDOWN_LINK = re.compile(r"\]\((?P<target>[^)\s]+)\)")
EXTERNAL_REF = re.compile(r"(?:https?:)?//", re.IGNORECASE)
FORBIDDEN_SVG_TAGS = frozenset({"script", "foreignobject", "image", "use"})
EMOJI = re.compile(
    "["
    "\U0001f000-\U0001faff"  # pictographs, emoticons, transport, symbols
    "☀-➿"  # misc symbols and dingbats
    "⬀-⯿"  # arrows and stars rendered as emoji
    "️‍"  # variation selector-16 and zero-width joiner
    "]"
)


def _json(name: str) -> dict[str, Any]:
    data = json.loads((BUNDLE / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _yaml(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _frontmatter(path: Path) -> dict[str, Any]:
    match = FRONTMATTER.match(path.read_text(encoding="utf-8"))
    assert match is not None, f"{path.name} has no YAML frontmatter"
    data = yaml.safe_load(match.group("body"))
    assert isinstance(data, dict)
    return data


def _relative_links(markdown: Path) -> list[str]:
    targets = MARKDOWN_LINK.findall(markdown.read_text(encoding="utf-8"))
    return [
        target.split("#", 1)[0]
        for target in targets
        if not EXTERNAL_REF.match(target) and not target.startswith(("#", "mailto:"))
    ]


def _flag_value(args: list[str], flag: str) -> str:
    return args[args.index(flag) + 1]


def _presets() -> dict[str, Any]:
    presets = _yaml(POLICIES / "ci-gate-thresholds.yaml")["presets"]
    assert isinstance(presets, dict)
    return presets


def _logo_root() -> ET.Element:
    return ET.fromstring(LOGO.read_text(encoding="utf-8"))  # noqa: S314  # nosec B314


# --------------------------------------------------------------------------- #
# Manifests
# --------------------------------------------------------------------------- #


def test_plugin_manifest_has_required_keys() -> None:
    manifest = _json("plugin.json")

    assert manifest["name"] == "blast-radius-iac"
    assert manifest["displayName"] == "BlastRadius-IaC Pre-Deploy Guardrail"
    assert manifest["version"] == __version__
    assert manifest["author"] == {"name": "AlejandroCasa"}
    assert manifest["repository"] == "https://github.com/AlejandroCasa/blast-radius-iac"
    assert manifest["logo"] == "assets/logo.svg"
    assert len(manifest["description"]) > 40
    prompts = manifest["suggestedPrompts"]
    assert 3 <= len(prompts) <= 4
    assert all(isinstance(prompt, str) and prompt.strip() for prompt in prompts)


def test_plugin_manifest_logo_exists() -> None:
    assert (BUNDLE / _json("plugin.json")["logo"]).is_file()


def test_mcp_config_defines_direct_stdio_server() -> None:
    servers = _json("mcp_config.json")["mcpServers"]

    assert set(servers) == {"blast-radius-iac", "blast-radius-iac-aegis"}
    assert servers["blast-radius-iac"]["command"] == "uv"
    assert servers["blast-radius-iac-aegis"]["command"] == "uvx"
    for server in servers.values():
        assert all(isinstance(arg, str) for arg in server["args"])
    assert servers["blast-radius-iac"]["args"] == [
        "run",
        "--directory",
        "${BLAST_RADIUS_HOME}",
        "python",
        "-m",
        "app.mcp_stdio",
        "--db-path",
        "${BLAST_RADIUS_DB_PATH}",
    ]


def test_mcp_config_aegis_entry_wraps_blast_radius_stdio() -> None:
    wrapped = _json("mcp_config.json")["mcpServers"]["blast-radius-iac-aegis"]
    args: list[str] = wrapped["args"]
    split = args.index("--")
    wrapper, child = args[:split], args[split + 1 :]

    assert wrapper[:3] == ["--from", "aegis-mcp-gateway==1.0.0", "aegis-mcp-wrap"]
    assert _flag_value(wrapper, "--server-name") == "blast-radius-iac"
    assert _flag_value(wrapper, "--agent-id") == "${AEGIS_AGENT_ID}"
    assert _flag_value(wrapper, "--environment") == "prod"
    assert _flag_value(wrapper, "--policy") == "${AEGIS_POLICY_PATH}"
    assert _flag_value(wrapper, "--db-path") == "${AEGIS_DB_PATH}"
    assert child == [
        "uv",
        "run",
        "--directory",
        "${BLAST_RADIUS_HOME}",
        "python",
        "-m",
        "app.mcp_stdio",
        "--db-path",
        "${BLAST_RADIUS_DB_PATH}",
    ]
    assert wrapped["env"]["AEGIS_POLICY_MODE"] == "enforce"
    assert wrapped["env"]["AEGIS_ENVIRONMENT"] == "prod"


# --------------------------------------------------------------------------- #
# Skill, rules, and documentation
# --------------------------------------------------------------------------- #


def test_skill_frontmatter_has_name_and_description() -> None:
    frontmatter = _frontmatter(SKILL)

    assert frontmatter["name"] == "blast-radius-iac"
    assert isinstance(frontmatter["description"], str)
    assert len(frontmatter["description"]) > 40


@pytest.mark.parametrize(
    "required",
    [
        "uv sync --frozen",
        "docker build",
        "app.mcp_stdio",
        "/mcp",
        "blast-radius check",
        "--max-blast-score",
        "--fail-on-critical-path",
        "--max-finops-delta",
        "--sarif",
        "--brief",
        "/api/v1/brief",
        "/api/v1/diff",
        "/api/v1/whatif",
        "/api/v1/policies/rego",
        "blast-radius export-rego",
        "conftest test",
        "app.stdio_wrap",
        "uvx --from aegis-mcp-gateway==1.0.0 aegis-mcp-wrap",
        "aegis-mcp-scan",
        "/api/v1/policies/replay",
        "AEGIS_POLICY_MODE=monitor",
        "aegis-companion-prod.yaml",
        "aegis-companion-dev.yaml",
        "app.mcp.companion",
        *sorted(MCP_TOOL_NAMES),
        *sorted(REGO_PACKAGES),
    ],
)
def test_skill_covers_workflow(required: str) -> None:
    assert required in SKILL.read_text(encoding="utf-8")


def test_rules_state_non_negotiable_pre_deploy_controls() -> None:
    rule_files = sorted(RULES_DIR.glob("*.md"))
    if not rule_files:
        pytest.skip("plugin rules/ markdown is provisioned by the Governor")
    rules = "\n".join(path.read_text(encoding="utf-8") for path in rule_files)

    for required in (
        "terraform apply",
        "tofu apply",
        "pulumi up",
        "--fail-on-critical-path",
        "--max-finops-delta",
        "conftest test",
        "Aegis-MCP",
        "$0/mo",
    ):
        assert required in rules


@pytest.mark.parametrize("markdown", ["README.md", "skills/blast-radius-iac/SKILL.md"])
def test_markdown_relative_links_exist(markdown: str) -> None:
    source = BUNDLE / markdown

    for target in _relative_links(source):
        assert (source.parent / target).exists(), f"{markdown} -> {target}"


def test_readme_links_every_bundle_artifact() -> None:
    links = set(_relative_links(BUNDLE / "README.md"))
    expected = {
        "plugin.json",
        "mcp_config.json",
        "assets/logo.svg",
        "skills/blast-radius-iac/SKILL.md",
        *(f"examples/policies/{path.name}" for path in POLICIES.glob("*.yaml")),
    }

    assert expected <= links


def test_relative_link_extraction_skips_external_and_anchor_targets() -> None:
    sample = BUNDLE / "README.md"
    links = _relative_links(sample)

    assert all(not EXTERNAL_REF.match(link) for link in links)
    assert all(link and not link.startswith("#") for link in links)


# --------------------------------------------------------------------------- #
# Example policies
# --------------------------------------------------------------------------- #


def test_example_policies_include_required_files() -> None:
    names = {path.name for path in POLICIES.glob("*.yaml")}

    assert {
        "aegis-companion-prod.yaml",
        "aegis-companion-dev.yaml",
        "ci-gate-thresholds.yaml",
    } <= names


@pytest.mark.parametrize(
    "policy", sorted(POLICIES.glob("*.yaml")), ids=lambda path: path.name
)
def test_example_policies_are_valid_yaml(policy: Path) -> None:
    assert _yaml(policy)


def test_aegis_companion_policy_allows_exactly_the_mcp_tools() -> None:
    policy = _yaml(POLICIES / "aegis-companion-prod.yaml")
    allowed = {
        tool
        for rule in policy["rules"]
        if rule["server_name"] == "blast-radius-iac"
        for tool in rule.get("allow_tools", [])
    }

    assert policy["default_action"] == "deny"
    assert len(MCP_TOOL_NAMES) == 4
    assert allowed == MCP_TOOL_NAMES
    assert all("*" not in tool for tool in allowed)


def test_aegis_companion_policy_caps_bytes_and_rate_for_every_tool() -> None:
    policy = _yaml(POLICIES / "aegis-companion-prod.yaml")
    capped = {
        constraint["tool_name"]
        for constraint in policy["tool_constraints"]
        if int(constraint["max_bytes"]) > 0
    }
    limited = {
        limit["tool_name"]
        for limit in policy["rate_limits"]
        if float(limit["rate_limit"]["capacity"]) > 0
    }
    scopes = [*policy["rules"], *policy["tool_constraints"], *policy["rate_limits"]]

    assert capped == MCP_TOOL_NAMES
    assert limited == MCP_TOOL_NAMES
    assert all(scope["server_name"] == "blast-radius-iac" for scope in scopes)
    assert all(scope["environments"] == ["prod"] for scope in scopes)


@pytest.mark.parametrize("preset_name", ["dev", "prod"])
def test_ci_gate_presets_match_their_cli_args(preset_name: str) -> None:
    preset = _presets()[preset_name]
    args: list[str] = preset["args"]

    assert int(_flag_value(args, "--max-blast-score")) == preset["max_blast_score"]
    assert float(_flag_value(args, "--max-finops-delta")) == float(
        preset["max_finops_delta_usd"]
    )
    assert ("--fail-on-critical-path" in args) is preset["fail_on_critical_path"]
    assert {"--sarif", "--brief"} <= set(args)


@pytest.mark.parametrize("preset_name", ["dev", "prod"])
def test_ci_gate_presets_parse_with_the_real_cli(preset_name: str) -> None:
    preset = _presets()[preset_name]
    parsed = build_parser().parse_args(
        ["check", "plan.json", "--base", "base-plan.json", *preset["args"]]
    )

    assert parsed.max_blast_score == preset["max_blast_score"]
    assert parsed.max_finops_delta == float(preset["max_finops_delta_usd"])
    assert parsed.fail_on_critical_path is preset["fail_on_critical_path"]
    assert set(preset["conftest"]["namespaces"]) == REGO_PACKAGES


def test_ci_gate_prod_preset_is_stricter_than_dev() -> None:
    dev, prod = _presets()["dev"], _presets()["prod"]

    assert prod["max_blast_score"] < dev["max_blast_score"]
    assert prod["max_finops_delta_usd"] < dev["max_finops_delta_usd"]
    assert prod["fail_on_critical_path"] is True
    assert prod["conftest"]["blocking"] is True


# --------------------------------------------------------------------------- #
# Logo and emoji invariant
# --------------------------------------------------------------------------- #


def test_logo_is_well_formed_svg() -> None:
    root = _logo_root()

    assert root.tag == f"{SVG_NS}svg"
    assert root.get("viewBox") == "0 0 128 128"
    assert root.find(f"{SVG_NS}title") is not None


def test_logo_has_no_scripts_or_external_refs() -> None:
    raw = LOGO.read_text(encoding="utf-8").lower()

    for element in _logo_root().iter():
        assert element.tag.removeprefix(SVG_NS).lower() not in FORBIDDEN_SVG_TAGS
        for name, value in element.attrib.items():
            assert not name.lower().startswith("on"), f"event handler {name}"
            assert not EXTERNAL_REF.search(value), f"external ref in {name}"
            assert "javascript:" not in value.lower()
    assert "<script" not in raw
    assert "url(" not in raw


def test_bundle_files_are_emoji_free() -> None:
    files = sorted(path for path in BUNDLE.rglob("*") if path.is_file())

    assert files
    for path in files:
        found = EMOJI.search(path.read_text(encoding="utf-8"))
        assert found is None, f"emoji {found.group()!r} in {path.relative_to(BUNDLE)}"


def test_emoji_pattern_detects_pictographs() -> None:
    assert EMOJI.search("ship it \U0001f680")
    assert EMOJI.search("✅ done")
    assert EMOJI.search("plain ascii -> $0/mo, 0-100 score") is None
