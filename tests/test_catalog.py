"""Versioned YAML catalogs: loading, coverage, validation, and compatibility."""

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any, get_args

import pytest
import yaml
from fastapi.testclient import TestClient

from app.engine import analyzer, finops, graph, remediation
from app.engine.catalog import (
    CATALOG_DIR,
    HEURISTICS_FILE,
    PRICING_FILE,
    REMEDIATIONS_FILE,
    CatalogError,
    HeuristicsCatalog,
    PricingCatalog,
    RemediationCatalog,
    catalog_metadata,
    load_catalog,
    load_heuristics,
    load_pricing,
    load_remediations,
)
from app.engine.remediation import build_remediations
from app.main import app
from app.schemas import Category, Exposure

ENGINE_DIR = Path(__file__).resolve().parents[1] / "app" / "engine"
FLAG_CALL = re.compile(r'\.flag\("([a-z_]+)"\)')

client = TestClient(app)

Mutation = Callable[[dict[str, Any]], object]


def emitted_flags() -> set[str]:
    """Every risk flag literally emitted by an engine module."""
    return {
        flag
        for source in ENGINE_DIR.glob("*.py")
        for flag in FLAG_CALL.findall(source.read_text(encoding="utf-8"))
    }


def _raw(name: str) -> dict[str, Any]:
    document = yaml.safe_load((CATALOG_DIR / name).read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def _write(tmp_path: Path, document: object) -> Path:
    path = tmp_path / "catalog.yaml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    return path


# --------------------------------------------------------------------------- #
# Packaged catalogs
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("name", [HEURISTICS_FILE, PRICING_FILE, REMEDIATIONS_FILE])
def test_catalogs_are_packaged_inside_app_with_semver(name: str) -> None:
    path = CATALOG_DIR / name
    assert path.is_file()
    assert path.parent.parent.name == "app"
    assert _raw(name)["version"] == "1.0.0"


def test_loaders_are_cached() -> None:
    assert load_heuristics() is load_heuristics()
    assert load_pricing() is load_pricing()
    assert load_remediations() is load_remediations()


def test_parsers_emit_at_least_twenty_flags() -> None:
    assert len(emitted_flags()) >= 20


def test_every_emitted_flag_has_weight_and_remediation() -> None:
    flags = emitted_flags()
    assert flags <= set(load_heuristics().flag_weights)
    assert flags <= set(load_remediations().flags)


def test_every_remediated_flag_has_rego_and_a_fix_snippet() -> None:
    for flag, refs in load_remediations().flags.items():
        assert refs.rego is not None, flag
        assert refs.terraform is not None or refs.k8s is not None, flag


def test_every_rego_rule_is_referenced_by_a_flag() -> None:
    catalog = load_remediations()
    referenced = {refs.rego for refs in catalog.flags.values()}
    assert referenced == set(catalog.rego_rules)


def test_heuristics_cover_every_category_and_exposure() -> None:
    heuristics = load_heuristics()
    assert set(heuristics.category_base_risk) == set(get_args(Category))
    assert set(heuristics.exposure_risk) == set(get_args(Exposure))


@pytest.mark.parametrize("instance_class", sorted(finops.RDS_HOURLY))
def test_every_rds_class_is_on_the_size_ladder(instance_class: str) -> None:
    assert instance_class.rpartition(".")[2] in load_pricing().size_ladder


def test_every_rate_is_positive_and_ratios_are_fractions() -> None:
    rates = load_pricing().rates.model_dump()
    for key, value in rates.items():
        assert value > 0, key
        if key.endswith("_rate"):
            assert value < 1, key


# --------------------------------------------------------------------------- #
# Backward compatibility of module constants
# --------------------------------------------------------------------------- #


def test_graph_constants_match_original_values() -> None:
    assert graph.CATEGORY_BASE_RISK["secret"] == 40
    assert graph.CATEGORY_BASE_RISK["network"] == 10
    assert graph.EXPOSURE_RISK == {"public": 25, "internal": 5, "restricted": 0}
    assert graph.FLAG_WEIGHTS["cluster_admin"] == 35
    assert graph.FLAG_WEIGHTS["open_database_port"] == 35
    assert len(graph.FLAG_WEIGHTS) == 31
    assert graph.FLAG_WEIGHTS["wildcard_oidc_trust"] == 35
    assert graph.FLAG_WEIGHTS["gpu_overprovisioned"] == 5
    assert graph.DEFAULT_FLAG_WEIGHT == 5
    assert sorted(graph.SENSITIVE_CATEGORIES) == [
        "database",
        "iam",
        "secret",
        "storage",
    ]
    assert sorted(graph.NON_ATTACK_RELATIONS) == ["depends_on"]


def test_analyzer_constants_match_original_values() -> None:
    assert analyzer.DEPTH_DECAY == 0.85
    assert analyzer.CRITICAL_ASSET_BONUS == 8
    assert analyzer.PUBLIC_ORIGIN_BONUS == 10
    assert analyzer.MAX_ATTACK_PATHS == 12
    assert analyzer.PATH_SCORE_BONUS == {"critical": 6, "high": 3, "medium": 1}


def test_finops_constants_match_original_values() -> None:
    assert finops.HOURS_PER_MONTH == 730.0
    assert finops.LAMBDA_INVOCATIONS == 1_000_000
    assert isinstance(finops.LAMBDA_INVOCATIONS, int)
    assert finops.LAMBDA_GB_SECOND == 0.0000166667
    assert finops.RDS_HOURLY["db.r6g.4xlarge"] == 1.798
    assert finops.EC2_HOURLY["r6g.xlarge"] == 0.2016
    assert finops.SIZE_LADDER[0] == "micro"
    assert finops.SIZE_LADDER[-1] == "8xlarge"
    assert finops.RDS_RIGHTSIZE_FROM == "2xlarge"
    assert finops.SAVINGS_PLAN_RATE == 0.28


def test_remediation_constants_resolve_named_templates() -> None:
    fixes = remediation.REMEDIATIONS
    assert len(fixes) == 31
    assert set(fixes) == set(graph.FLAG_WEIGHTS)
    state_kms, state_versions = (
        fixes["unencrypted_state_bucket"],
        fixes["unversioned_state_bucket"],
    )
    assert state_kms.terraform == state_versions.terraform
    assert state_kms.rego != state_versions.rego
    assert "kind: HorizontalPodAutoscaler" in fixes["gpu_overprovisioned"].k8s
    assert "$request.header" in fixes["unauthenticated_api_route"].terraform
    assert fixes["open_security_group"] == fixes["open_database_port"]
    assert 'authorization_type = "AWS_IAM"' in fixes["public_function_url"].terraform
    assert fixes["cluster_admin"].terraform == ""
    assert "kind: Role" in fixes["cluster_admin"].k8s
    assert remediation.K8S_NOT_APPLICABLE.startswith("# No Kubernetes objects")
    assert remediation.REGO_FALLBACK.startswith("warn contains msg if")
    assert "kubernetes_manifest" in remediation.TF_K8S_BRIDGE


def test_rego_templates_keep_raw_string_escapes() -> None:
    rego = remediation.REMEDIATIONS["wildcard_iam_action"].rego
    assert r'`"Action":\s*(\[[^\]]*)?"(\*|[a-z0-9-]+:\*)"`' in rego


def test_build_remediations_handles_flags_without_rego() -> None:
    catalog = load_remediations()
    bare = catalog.flags["public_bucket"].model_copy(update={"rego": None})
    fixes = build_remediations(catalog.model_copy(update={"flags": {"bare": bare}}))
    assert fixes["bare"].rego == ""
    assert fixes["bare"].k8s == ""
    assert fixes["bare"].terraform.startswith("# $address: block every public")


# --------------------------------------------------------------------------- #
# Validation errors
# --------------------------------------------------------------------------- #


def test_missing_file_raises_catalog_error(tmp_path: Path) -> None:
    with pytest.raises(CatalogError, match="cannot read file"):
        load_catalog(HeuristicsCatalog, tmp_path / "absent.yaml")


def test_invalid_yaml_raises_catalog_error(tmp_path: Path) -> None:
    path = tmp_path / "broken.yaml"
    path.write_text("version: [unclosed", encoding="utf-8")
    with pytest.raises(CatalogError, match="broken.yaml: invalid YAML"):
        load_catalog(HeuristicsCatalog, path)


def test_non_mapping_top_level_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(CatalogError, match="top level must be a mapping"):
        load_catalog(HeuristicsCatalog, _write(tmp_path, ["a", "b"]))


def test_bad_version_and_unknown_fields_are_reported(tmp_path: Path) -> None:
    document = _raw(HEURISTICS_FILE) | {"version": "v1", "surprise": 1}
    with pytest.raises(CatalogError) as info:
        load_catalog(HeuristicsCatalog, _write(tmp_path, document))
    message = str(info.value)
    assert "catalog.yaml failed validation" in message
    assert "version:" in message
    assert "surprise:" in message


def test_missing_category_weight_is_rejected(tmp_path: Path) -> None:
    document = _raw(HEURISTICS_FILE)
    del document["category_base_risk"]["network"]
    with pytest.raises(CatalogError, match="category_base_risk is missing.*network"):
        load_catalog(HeuristicsCatalog, _write(tmp_path, document))


def test_incomplete_path_score_bonus_is_rejected(tmp_path: Path) -> None:
    document = _raw(HEURISTICS_FILE)
    del document["scoring"]["path_score_bonus"]["medium"]
    with pytest.raises(CatalogError, match="path_score_bonus is missing.*medium"):
        load_catalog(HeuristicsCatalog, _write(tmp_path, document))


def test_negative_weight_is_rejected(tmp_path: Path) -> None:
    document = _raw(HEURISTICS_FILE)
    document["flag_weights"]["cluster_admin"] = -1
    with pytest.raises(CatalogError, match="flag_weights.cluster_admin"):
        load_catalog(HeuristicsCatalog, _write(tmp_path, document))


PRICING_MUTATIONS: list[tuple[Mutation, str]] = [
    (lambda d: d["rds_hourly"].pop("db.t3.medium"), "rds_hourly is missing"),
    (lambda d: d["ec2_hourly"].pop("t3.medium"), "ec2_hourly is missing"),
    (lambda d: d["size_ladder"].append("micro"), "must be unique"),
    (lambda d: d["size_ladder"].remove("large"), "size_ladder is missing"),
    (lambda d: d.update(rds_rightsize_from="huge"), "unknown entry 'huge'"),
    (lambda d: d["rates"].pop("nat_hourly"), "rates.nat_hourly"),
    (lambda d: d["rates"].update(savings_plan_rate=1.5), "savings_plan_rate"),
    (
        lambda d: d["opensearch_hourly"].pop("r6g.large.search"),
        "opensearch_hourly is missing",
    ),
    (lambda d: d.update(gpu_hourly={}), "gpu_hourly"),
    (lambda d: d["rates"].update(gpu_autoscale_rate=1.0), "gpu_autoscale_rate"),
]


@pytest.mark.parametrize(("mutation", "pattern"), PRICING_MUTATIONS)
def test_pricing_validation(tmp_path: Path, mutation: Mutation, pattern: str) -> None:
    document = _raw(PRICING_FILE)
    mutation(document)
    with pytest.raises(CatalogError, match=pattern):
        load_catalog(PricingCatalog, _write(tmp_path, document))


@pytest.mark.parametrize("kind", ["terraform", "rego", "k8s"])
def test_dangling_template_reference_is_rejected(tmp_path: Path, kind: str) -> None:
    document = _raw(REMEDIATIONS_FILE)
    document["flags"]["public_bucket"][kind] = "does_not_exist"
    pattern = f"flags.public_bucket.{kind} references unknown entry"
    with pytest.raises(CatalogError, match=pattern):
        load_catalog(RemediationCatalog, _write(tmp_path, document))


def test_rego_rule_target_is_validated(tmp_path: Path) -> None:
    document = _raw(REMEDIATIONS_FILE)
    document["rego_rules"]["public_db"]["target"] = "cloudformation"
    with pytest.raises(CatalogError, match="rego_rules.public_db.target"):
        load_catalog(RemediationCatalog, _write(tmp_path, document))


def test_rule_ids_for_flags_preserves_catalog_order_and_dedupes() -> None:
    catalog = load_remediations()
    ids = catalog.rule_ids_for(["open_database_port", "open_security_group", "nope"])
    assert ids == ["open_sg"]
    assert catalog.rule_ids_for(None) == list(catalog.rego_rules)
    assert catalog.rule_ids_for([]) == []


# --------------------------------------------------------------------------- #
# Metadata endpoint
# --------------------------------------------------------------------------- #


def test_catalog_metadata_counts() -> None:
    metadata = {info.name: info for info in catalog_metadata().catalogs}
    assert set(metadata) == {"heuristics", "finops_pricing", "remediations"}
    assert metadata["heuristics"].counts["flag_weights"] == 31
    assert metadata["finops_pricing"].counts["rds_hourly"] == 13
    assert metadata["finops_pricing"].counts["rates"] == 27
    assert metadata["finops_pricing"].counts["gpu_hourly"] == 6
    assert metadata["finops_pricing"].counts["opensearch_hourly"] == 6
    counts = metadata["remediations"].counts
    assert counts["flags"] == 31
    assert counts["rego_rules"] == (
        counts["rego_rules_terraform"] + counts["rego_rules_kubernetes"]
    )


def test_catalog_metadata_endpoint() -> None:
    response = client.get("/api/v1/catalog/metadata")
    assert response.status_code == 200
    body = response.json()
    assert [c["name"] for c in body["catalogs"]] == [
        "heuristics",
        "finops_pricing",
        "remediations",
    ]
    assert {c["version"] for c in body["catalogs"]} == {"1.0.0"}
    assert body["catalogs"][2]["file"] == "remediations.yaml"
