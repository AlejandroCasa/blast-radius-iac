"""Typed, validated loaders for the versioned YAML catalogs in ``app/catalogs``.

The catalogs externalize the risk heuristics, FinOps price tables, and
remediation/Rego templates. Each loader is cached (``lru_cache``) because the
catalogs are immutable package data; validation failures raise ``CatalogError``
with the catalog file name and every offending field.
"""

from collections.abc import Iterable, Mapping
from functools import lru_cache
from pathlib import Path
from typing import Literal, Self, get_args

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    NonNegativeInt,
    PositiveFloat,
    PositiveInt,
    ValidationError,
    model_validator,
)

from app.schemas import (
    CatalogInfo,
    CatalogMetadata,
    Category,
    Exposure,
    PathSeverity,
    RegoInputMode,
    Relation,
)

CATALOG_DIR = Path(__file__).resolve().parent.parent / "catalogs"
HEURISTICS_FILE = "heuristics.yaml"
PRICING_FILE = "finops_pricing.yaml"
REMEDIATIONS_FILE = "remediations.yaml"

RDS_FALLBACK_CLASS = "db.t3.medium"
EC2_FALLBACK_TYPE = "t3.medium"
OPENSEARCH_FALLBACK_TYPE = "r6g.large.search"
RIGHTSIZE_FLOOR = "large"

SEMVER_PATTERN = r"^\d+\.\d+\.\d+$"

RegoTarget = Literal["terraform", "kubernetes"]


class CatalogError(ValueError):
    """Raised when a catalog file is missing, malformed, or fails validation."""


def _require_keys(field: str, actual: Iterable[str], expected: Iterable[str]) -> None:
    missing = sorted(set(expected) - set(actual))
    if missing:
        raise ValueError(f"{field} is missing entries for: {', '.join(missing)}")


def _require_member(field: str, value: str, allowed: Iterable[str]) -> None:
    if value not in set(allowed):
        raise ValueError(f"{field} references unknown entry '{value}'")


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


# --------------------------------------------------------------------------- #
# Heuristics
# --------------------------------------------------------------------------- #


class Scoring(_Frozen):
    """Blast-radius and attack-path scoring constants."""

    depth_decay: float = Field(gt=0.0, le=1.0)
    critical_asset_bonus: NonNegativeInt
    public_origin_bonus: NonNegativeInt
    max_attack_paths: PositiveInt
    path_score_bonus: dict[PathSeverity, NonNegativeInt]

    @model_validator(mode="after")
    def _complete(self) -> Self:
        expected = get_args(PathSeverity)
        _require_keys("scoring.path_score_bonus", self.path_score_bonus, expected)
        return self


class HeuristicsCatalog(_Frozen):
    """Risk-scoring heuristics (``heuristics.yaml``)."""

    version: str = Field(pattern=SEMVER_PATTERN)
    category_base_risk: dict[Category, NonNegativeInt]
    exposure_risk: dict[Exposure, NonNegativeInt]
    default_flag_weight: NonNegativeInt
    flag_weights: dict[str, NonNegativeInt] = Field(min_length=1)
    sensitive_categories: tuple[Category, ...] = Field(min_length=1)
    non_attack_relations: tuple[Relation, ...]
    scoring: Scoring

    @model_validator(mode="after")
    def _complete(self) -> Self:
        categories = get_args(Category)
        _require_keys("category_base_risk", self.category_base_risk, categories)
        _require_keys("exposure_risk", self.exposure_risk, get_args(Exposure))
        return self


# --------------------------------------------------------------------------- #
# FinOps pricing
# --------------------------------------------------------------------------- #


class Rates(_Frozen):
    """Scalar list prices, usage assumptions, and savings ratios."""

    hours_per_month: PositiveFloat
    nat_hourly: PositiveFloat
    nat_data_gb: PositiveFloat
    nat_data_per_gb: PositiveFloat
    alb_hourly: PositiveFloat
    alb_lcu_monthly: PositiveFloat
    nlb_hourly: PositiveFloat
    eip_monthly: PositiveFloat
    secret_monthly: PositiveFloat
    kms_monthly: PositiveFloat
    s3_assumed_gb: PositiveFloat
    s3_gb_month: PositiveFloat
    rds_gp_gb_month: PositiveFloat
    lambda_invocations: PositiveInt
    lambda_avg_seconds: PositiveFloat
    lambda_gb_second: PositiveFloat
    lambda_request_per_million: PositiveFloat
    k8s_lb_monthly: PositiveFloat
    k8s_vcpu_month: PositiveFloat
    k8s_gib_month: PositiveFloat
    savings_plan_rate: float = Field(ge=0.0, lt=1.0)
    graviton_lambda_rate: float = Field(ge=0.0, lt=1.0)
    s3_tiering_rate: float = Field(ge=0.0, lt=1.0)
    k8s_gpu_month: PositiveFloat
    gpu_autoscale_rate: float = Field(ge=0.0, lt=1.0)
    opensearch_gb_month: PositiveFloat
    gcs_gb_month: PositiveFloat


class PricingCatalog(_Frozen):
    """Offline FinOps price tables (``finops_pricing.yaml``)."""

    version: str = Field(pattern=SEMVER_PATTERN)
    currency: Literal["USD"]
    region: str = Field(min_length=1)
    rates: Rates
    rds_hourly: dict[str, PositiveFloat] = Field(min_length=1)
    ec2_hourly: dict[str, PositiveFloat] = Field(min_length=1)
    gpu_hourly: dict[str, PositiveFloat] = Field(min_length=1)
    opensearch_hourly: dict[str, PositiveFloat] = Field(min_length=1)
    size_ladder: tuple[str, ...] = Field(min_length=1)
    rds_rightsize_from: str

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        _require_keys("rds_hourly", self.rds_hourly, [RDS_FALLBACK_CLASS])
        _require_keys("ec2_hourly", self.ec2_hourly, [EC2_FALLBACK_TYPE])
        opensearch = self.opensearch_hourly
        _require_keys("opensearch_hourly", opensearch, [OPENSEARCH_FALLBACK_TYPE])
        if len(set(self.size_ladder)) != len(self.size_ladder):
            raise ValueError("size_ladder entries must be unique")
        _require_keys("size_ladder", self.size_ladder, [RIGHTSIZE_FLOOR])
        ladder = self.size_ladder
        _require_member("rds_rightsize_from", self.rds_rightsize_from, ladder)
        return self


# --------------------------------------------------------------------------- #
# Remediations & Rego rules
# --------------------------------------------------------------------------- #


class RegoRule(_Frozen):
    """A Rego v1 rule body (no ``package``/``import``) for a Conftest target."""

    target: RegoTarget
    input: RegoInputMode = "document"
    source: str = Field(min_length=1)


class FlagRemediation(_Frozen):
    """Named template references for a single risk flag."""

    terraform: str | None = None
    rego: str | None = None
    k8s: str | None = None


class RemediationCatalog(_Frozen):
    """Remediation snippets and Rego rules (``remediations.yaml``)."""

    version: str = Field(pattern=SEMVER_PATTERN)
    terraform_templates: dict[str, str]
    k8s_templates: dict[str, str]
    rego_rules: dict[str, RegoRule]
    flags: dict[str, FlagRemediation] = Field(min_length=1)
    tf_k8s_bridge: str = Field(min_length=1)
    k8s_not_applicable: str = Field(min_length=1)
    rego_fallback: str = Field(min_length=1)

    @model_validator(mode="after")
    def _references_resolve(self) -> Self:
        for flag, fix in self.flags.items():
            refs = (
                ("terraform", fix.terraform, self.terraform_templates),
                ("rego", fix.rego, self.rego_rules),
                ("k8s", fix.k8s, self.k8s_templates),
            )
            for kind, name, pool in refs:
                if name is not None:
                    _require_member(f"flags.{flag}.{kind}", name, pool)
        return self

    def rule_ids_for(self, flags: Iterable[str] | None = None) -> list[str]:
        """Rego rule ids in catalog order, optionally limited to ``flags``."""
        if flags is None:
            return list(self.rego_rules)
        wanted = {
            ref
            for flag in flags
            if flag in self.flags and (ref := self.flags[flag].rego) is not None
        }
        return [rule_id for rule_id in self.rego_rules if rule_id in wanted]


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #


def _describe(exc: ValidationError) -> str:
    return "; ".join(
        f"{'.'.join(str(part) for part in err['loc']) or '<root>'}: {err['msg']}"
        for err in exc.errors()
    )


def load_catalog[ModelT: BaseModel](model: type[ModelT], path: Path) -> ModelT:
    """Read, parse, and validate a YAML catalog file into ``model``."""
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CatalogError(f"catalog {path.name}: cannot read file: {exc}") from exc
    except yaml.YAMLError as exc:
        raise CatalogError(f"catalog {path.name}: invalid YAML: {exc}") from exc
    if not isinstance(document, dict):
        raise CatalogError(f"catalog {path.name}: top level must be a mapping")
    try:
        return model.model_validate(document)
    except ValidationError as exc:
        message = f"catalog {path.name} failed validation: {_describe(exc)}"
        raise CatalogError(message) from exc


@lru_cache(maxsize=1)
def load_heuristics() -> HeuristicsCatalog:
    """The packaged risk heuristics catalog (cached)."""
    return load_catalog(HeuristicsCatalog, CATALOG_DIR / HEURISTICS_FILE)


@lru_cache(maxsize=1)
def load_pricing() -> PricingCatalog:
    """The packaged FinOps pricing catalog (cached)."""
    return load_catalog(PricingCatalog, CATALOG_DIR / PRICING_FILE)


@lru_cache(maxsize=1)
def load_remediations() -> RemediationCatalog:
    """The packaged remediation and Rego catalog (cached)."""
    return load_catalog(RemediationCatalog, CATALOG_DIR / REMEDIATIONS_FILE)


# --------------------------------------------------------------------------- #
# Metadata
# --------------------------------------------------------------------------- #


def _counts(entries: Mapping[str, Iterable[object]]) -> dict[str, int]:
    return {name: len(list(items)) for name, items in entries.items()}


def _heuristics_info(catalog: HeuristicsCatalog) -> CatalogInfo:
    counts = _counts(
        {
            "category_base_risk": catalog.category_base_risk,
            "exposure_risk": catalog.exposure_risk,
            "flag_weights": catalog.flag_weights,
            "sensitive_categories": catalog.sensitive_categories,
            "non_attack_relations": catalog.non_attack_relations,
        }
    )
    return CatalogInfo(
        name="heuristics", file=HEURISTICS_FILE, version=catalog.version, counts=counts
    )


def _pricing_info(catalog: PricingCatalog) -> CatalogInfo:
    counts = _counts(
        {
            "rates": Rates.model_fields,
            "rds_hourly": catalog.rds_hourly,
            "ec2_hourly": catalog.ec2_hourly,
            "gpu_hourly": catalog.gpu_hourly,
            "opensearch_hourly": catalog.opensearch_hourly,
            "size_ladder": catalog.size_ladder,
        }
    )
    return CatalogInfo(
        name="finops_pricing", file=PRICING_FILE, version=catalog.version, counts=counts
    )


def _remediations_info(catalog: RemediationCatalog) -> CatalogInfo:
    counts = _counts(
        {
            "flags": catalog.flags,
            "terraform_templates": catalog.terraform_templates,
            "k8s_templates": catalog.k8s_templates,
            "rego_rules": catalog.rego_rules,
        }
    )
    for target in get_args(RegoTarget):
        rules = catalog.rego_rules.values()
        counts[f"rego_rules_{target}"] = sum(rule.target == target for rule in rules)
    return CatalogInfo(
        name="remediations",
        file=REMEDIATIONS_FILE,
        version=catalog.version,
        counts=counts,
    )


def catalog_metadata() -> CatalogMetadata:
    """Versions and entry counts of every packaged catalog."""
    return CatalogMetadata(
        catalogs=[
            _heuristics_info(load_heuristics()),
            _pricing_info(load_pricing()),
            _remediations_info(load_remediations()),
        ]
    )
