"""Deterministic parser for ``terraform show -json`` plan documents (AWS focus)."""

import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from app.engine.graph import GraphBuilder, NodeDraft
from app.schemas import Category, Exposure, GraphEdge, GraphNode, Provider, Relation

JSONDict = dict[str, Any]

OPEN_CIDRS: frozenset[str] = frozenset({"0.0.0.0/0", "::/0"})
SENSITIVE_PORTS: frozenset[int] = frozenset({22, 3306, 3389, 5432, 6379, 1433, 27017})
PUBLIC_ACLS: frozenset[str] = frozenset({"public-read", "public-read-write"})
PAB_FLAGS: tuple[str, ...] = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)
IDENTIFIER_KEYS: tuple[str, ...] = (
    "arn",
    "id",
    "name",
    "bucket",
    "identifier",
    "function_name",
)
INDEX_PATTERN = re.compile(r"\[[^\]]*\]$")

CATEGORY_BY_TYPE: dict[str, Category] = {
    "aws_lambda_function": "compute",
    "aws_instance": "compute",
    "aws_ecs_service": "compute",
    "aws_lambda_function_url": "ingress",
    "aws_lambda_permission": "ingress",
    "aws_lb": "ingress",
    "aws_alb": "ingress",
    "aws_lb_listener": "ingress",
    "aws_lb_target_group": "ingress",
    "aws_lb_target_group_attachment": "ingress",
    "aws_api_gateway_rest_api": "ingress",
    "aws_apigatewayv2_api": "ingress",
    "aws_db_instance": "database",
    "aws_rds_cluster": "database",
    "aws_dynamodb_table": "database",
    "aws_secretsmanager_secret": "secret",  # nosec B105 - resource category
    "aws_secretsmanager_secret_version": "secret",  # nosec B105 - resource category
    "aws_ssm_parameter": "secret",
    "aws_kms_key": "secret",
    "aws_apigatewayv2_route": "ingress",
    "aws_apigatewayv2_integration": "ingress",
    "aws_opensearch_domain": "database",
    "aws_opensearchserverless_collection": "database",
    "google_service_account": "iam",
    "google_service_account_iam_member": "iam",
    "google_project_iam_member": "iam",
    "google_storage_bucket": "storage",
    "google_vertex_ai_index": "database",
    "google_vertex_ai_index_endpoint": "database",
    "google_vertex_ai_index_endpoint_deployed_index": "database",
    "azurerm_user_assigned_identity": "iam",
}

PROVIDER_PREFIXES: tuple[tuple[str, Provider], ...] = (
    ("aws_", "aws"),
    ("google_", "gcp"),
    ("azurerm_", "azure"),
)

CATEGORY_BY_PREFIX: tuple[tuple[str, Category], ...] = (
    ("aws_iam_", "iam"),
    ("aws_s3_", "storage"),
    ("aws_db_", "database"),
    ("aws_lb", "ingress"),
)

RelationRule = tuple[Relation, bool]

TYPE_RULES: dict[tuple[str, str], RelationRule] = {
    ("aws_lambda_function_url", "aws_lambda_function"): ("exposes", False),
    ("aws_lambda_permission", "aws_lambda_function"): ("allows", False),
    ("aws_lambda_function", "aws_iam_role"): ("assumes", False),
    ("aws_instance", "aws_iam_instance_profile"): ("assumes", False),
    ("aws_iam_instance_profile", "aws_iam_role"): ("assumes", False),
    ("aws_iam_role_policy", "aws_iam_role"): ("grants", True),
    ("aws_iam_role_policy_attachment", "aws_iam_role"): ("grants", True),
    ("aws_iam_role_policy_attachment", "aws_iam_policy"): ("grants", False),
    ("aws_instance", "aws_security_group"): ("allows", True),
    ("aws_db_instance", "aws_security_group"): ("allows", True),
    ("aws_lb", "aws_security_group"): ("allows", True),
    ("aws_lb_listener", "aws_lb"): ("routes_to", True),
    ("aws_lb_listener", "aws_lb_target_group"): ("routes_to", False),
    ("aws_lb_target_group_attachment", "aws_lb_target_group"): ("routes_to", True),
    ("aws_lb_target_group_attachment", "aws_instance"): ("routes_to", False),
    ("aws_s3_bucket_acl", "aws_s3_bucket"): ("exposes", False),
    ("aws_s3_bucket_policy", "aws_s3_bucket"): ("grants", False),
    ("aws_apigatewayv2_route", "aws_apigatewayv2_integration"): ("routes_to", False),
    ("aws_apigatewayv2_integration", "aws_lambda_function"): ("routes_to", False),
    ("aws_iam_role", "aws_iam_openid_connect_provider"): ("assumes", True),
    ("google_project_iam_member", "google_service_account"): ("grants", True),
    (
        "google_vertex_ai_index_endpoint_deployed_index",
        "google_vertex_ai_index_endpoint",
    ): ("routes_to", True),
    (
        "google_vertex_ai_index_endpoint_deployed_index",
        "google_vertex_ai_index",
    ): ("reads", False),
}

CATEGORY_RULES: dict[tuple[str, str], RelationRule] = {
    ("compute", "storage"): ("reads", False),
    ("compute", "secret"): ("reads", False),
    ("compute", "database"): ("reads", False),
}

DEFAULT_RULE: RelationRule = ("depends_on", False)

VALUE_LINKS: dict[str, tuple[str, ...]] = {
    "bucket": ("aws_s3_bucket",),
    "role": ("aws_iam_role",),
    "policy_arn": ("aws_iam_policy",),
    "function_name": ("aws_lambda_function",),
    "target_function_arn": ("aws_lambda_function",),
    "secret_id": ("aws_secretsmanager_secret",),
    "vpc_security_group_ids": ("aws_security_group",),
    "security_groups": ("aws_security_group",),
    "load_balancer_arn": ("aws_lb",),
    "target_group_arn": ("aws_lb_target_group",),
    "target_id": ("aws_instance",),
    "iam_instance_profile": ("aws_iam_instance_profile",),
}

SERVICE_TARGETS: dict[str, tuple[str, ...]] = {
    "s3": ("aws_s3_bucket",),
    "secretsmanager": ("aws_secretsmanager_secret",),
    "rds": ("aws_db_instance", "aws_rds_cluster"),
    "rds-db": ("aws_db_instance", "aws_rds_cluster"),
    "dynamodb": ("aws_dynamodb_table",),
    "iam": ("aws_iam_role",),
    "kms": ("aws_kms_key",),
    "es": ("aws_opensearch_domain",),
    "aoss": ("aws_opensearchserverless_collection",),
    "storage": ("google_storage_bucket",),
    "aiplatform": ("google_vertex_ai_index", "google_vertex_ai_index_endpoint"),
}

WRITE_VERB_PREFIXES: tuple[str, ...] = ("Put", "Delete", "Create", "Update", "Attach")
WEB_IDENTITY_ACTION = "sts:AssumeRoleWithWebIdentity"
SERVICE_ACCOUNT_SUBJECT_PREFIX = "system:serviceaccount:"
GCP_SA_DOMAIN = ".iam.gserviceaccount.com"
GITHUB_OIDC_HOST = "token.actions.githubusercontent.com"
AI_WILDCARD_ACTIONS: frozenset[str] = frozenset({"bedrock:*", "sagemaker:*"})
GCP_AI_ROLE_PREFIX = "roles/aiplatform."
GCP_BROAD_ROLES: frozenset[str] = frozenset(
    {
        "roles/owner",
        "roles/editor",
        "roles/storage.admin",
        "roles/storage.objectAdmin",
        "roles/iam.serviceAccountTokenCreator",
    }
)
GCP_WIF_ROLE = "roles/iam.workloadIdentityUser"
WIF_ACCOUNT_ATTRIBUTE = "attribute.aws_account/"
WIF_ROLE_ATTRIBUTE = "assumed-role/"
STATE_BUCKET_PATTERN = re.compile(r"(tf|terraform)[-_.]?state", re.IGNORECASE)
S3_CONTROL_TYPES: frozenset[str] = frozenset(
    {
        "aws_s3_bucket",
        "aws_s3_bucket_server_side_encryption_configuration",
        "aws_s3_bucket_versioning",
    }
)


class TerraformPlanError(ValueError):
    """Raised when a payload is not a usable ``terraform show -json`` document."""


@dataclass
class TfResource:
    """A managed resource instance extracted from a plan."""

    address: str
    type: str
    name: str
    values: JSONDict
    refs: set[str] = field(default_factory=set)

    @property
    def base_address(self) -> str:
        """Address without the trailing ``[index]`` instance key."""
        return INDEX_PATTERN.sub("", self.address)

    @property
    def index(self) -> str:
        """The trailing instance key (``[0]``) or an empty string."""
        match = INDEX_PATTERN.search(self.address)
        return str(match.group(0)) if match else ""


# --------------------------------------------------------------------------- #
# Resource extraction
# --------------------------------------------------------------------------- #


def _as_dict(value: object) -> JSONDict:
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _str(values: JSONDict, key: str, default: str) -> str:
    value = values.get(key)
    return value if isinstance(value, str) and value else default


def _int(values: JSONDict, key: str, default: int) -> int:
    value = values.get(key)
    if isinstance(value, bool) or not isinstance(value, int | float | str):
        return default
    try:
        return int(value)
    except ValueError:
        return default


def _iter_module_resources(module: JSONDict) -> Iterator[JSONDict]:
    for resource in _as_list(module.get("resources")):
        yield _as_dict(resource)
    for child in _as_list(module.get("child_modules")):
        yield from _iter_module_resources(_as_dict(child))


def _is_managed(raw: JSONDict) -> bool:
    return raw.get("mode", "managed") == "managed" and bool(raw.get("address"))


def _resource_from(raw: JSONDict, values: object) -> TfResource:
    return TfResource(
        address=str(raw["address"]),
        type=str(raw.get("type", "unknown")),
        name=str(raw.get("name", raw["address"])),
        values=dict(_as_dict(values)),
    )


def _merge_after(resources: dict[str, TfResource], change: JSONDict) -> None:
    after = _as_dict(change.get("change")).get("after")
    if after is None:
        resources.pop(str(change["address"]), None)
        return
    existing = resources.get(str(change["address"]))
    if existing is None:
        resources[str(change["address"])] = _resource_from(change, after)
        return
    clean = {k: v for k, v in _as_dict(after).items() if v is not None}
    existing.values.update(clean)


def extract_resources(plan: JSONDict) -> dict[str, TfResource]:
    """Collect managed resources from planned values and resource changes."""
    resources: dict[str, TfResource] = {}
    root = _as_dict(_as_dict(plan.get("planned_values")).get("root_module"))
    for raw in _iter_module_resources(root):
        if _is_managed(raw):
            resources[str(raw["address"])] = _resource_from(raw, raw.get("values"))
    for raw_change in _as_list(plan.get("resource_changes")):
        change = _as_dict(raw_change)
        if _is_managed(change):
            _merge_after(resources, change)
    return resources


# --------------------------------------------------------------------------- #
# Reference inference (configuration expressions + value links)
# --------------------------------------------------------------------------- #


def _collect_references(node: object) -> Iterator[str]:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "references":
                yield from (str(ref) for ref in _as_list(value))
            else:
                yield from _collect_references(value)
    elif isinstance(node, list):
        for item in node:
            yield from _collect_references(item)


def normalize_reference(ref: str, prefix: str) -> str | None:
    """Reduce a reference expression to a managed resource base address."""
    parts = INDEX_PATTERN.sub("", ref).split(".")
    if len(parts) < 2 or parts[0] in {"var", "local", "data", "module", "each"}:
        return None
    if parts[0] in {"count", "path", "terraform", "self"}:
        return None
    return f"{prefix}{parts[0]}.{INDEX_PATTERN.sub('', parts[1])}"


def _iter_config_modules(
    module: JSONDict, prefix: str
) -> Iterator[tuple[str, JSONDict]]:
    yield prefix, module
    for call_name, call in sorted(_as_dict(module.get("module_calls")).items()):
        child = _as_dict(_as_dict(call).get("module"))
        yield from _iter_config_modules(child, f"{prefix}module.{call_name}.")


def extract_config_references(plan: JSONDict) -> dict[str, set[str]]:
    """Map base resource addresses to the base addresses they reference."""
    refs: dict[str, set[str]] = {}
    root = _as_dict(_as_dict(plan.get("configuration")).get("root_module"))
    for prefix, module in _iter_config_modules(root, ""):
        for raw in _as_list(module.get("resources")):
            resource = _as_dict(raw)
            if not _is_managed(resource):
                continue
            address = f"{prefix}{resource['address']}"
            found = refs.setdefault(address, set())
            for ref in _collect_references(resource.get("expressions")):
                normalized = normalize_reference(ref, prefix)
                if normalized is not None and normalized != address:
                    found.add(normalized)
    return refs


def _resolve_instances(
    source: TfResource, base: str, by_base: dict[str, list[TfResource]]
) -> list[TfResource]:
    candidates = by_base.get(base, [])
    same_index = [c for c in candidates if source.index and c.index == source.index]
    return same_index or candidates


def _identifier_index(resources: dict[str, TfResource]) -> dict[str, str]:
    index: dict[str, str] = {}
    for address in sorted(resources):
        resource = resources[address]
        for key in IDENTIFIER_KEYS:
            value = resource.values.get(key)
            if isinstance(value, str) and value:
                index.setdefault(f"{resource.type}|{value}", address)
    return index


def _value_link_targets(
    resource: TfResource, identifiers: dict[str, str]
) -> Iterator[str]:
    for attr, target_types in VALUE_LINKS.items():
        raw = resource.values.get(attr)
        values = raw if isinstance(raw, list) else [raw]
        for value in values:
            for target_type in target_types:
                hit = identifiers.get(f"{target_type}|{value}")
                if hit is not None:
                    yield hit


def link_references(plan: JSONDict, resources: dict[str, TfResource]) -> None:
    """Populate ``TfResource.refs`` from configuration and attribute values."""
    config_refs = extract_config_references(plan)
    by_base: dict[str, list[TfResource]] = {}
    for address in sorted(resources):
        item = resources[address]
        by_base.setdefault(item.base_address, []).append(item)
    for resource in resources.values():
        for base in sorted(config_refs.get(resource.base_address, set())):
            for target in _resolve_instances(resource, base, by_base):
                resource.refs.add(target.address)
    link_value_references(resources)


def link_value_references(resources: dict[str, TfResource]) -> None:
    """Add refs implied by attribute values matching another resource's id."""
    identifiers = _identifier_index(resources)
    for resource in resources.values():
        resource.refs.update(_value_link_targets(resource, identifiers))
        resource.refs.discard(resource.address)


# --------------------------------------------------------------------------- #
# Classification & risk detection
# --------------------------------------------------------------------------- #


def category_for(resource_type: str) -> Category:
    """Classify a Terraform resource type into a graph category."""
    if resource_type in CATEGORY_BY_TYPE:
        return CATEGORY_BY_TYPE[resource_type]
    for prefix, category in CATEGORY_BY_PREFIX:
        if resource_type.startswith(prefix):
            return category
    return "network"


def provider_for(resource_type: str) -> Provider:
    """Cloud provider of a Terraform resource type (``generic`` when unknown)."""
    for prefix, provider in PROVIDER_PREFIXES:
        if resource_type.startswith(prefix):
            return provider
    return "generic"


def _new_draft(resource: TfResource) -> NodeDraft:
    category = category_for(resource.type)
    exposure: Exposure = "restricted" if category in {"iam", "secret"} else "internal"
    return NodeDraft(
        id=resource.address,
        label=resource.address,
        resource_type=resource.type,
        provider=provider_for(resource.type),
        category=category,
        exposure=exposure,
        metadata={
            "address": resource.address,
            "tf_name": resource.name,
            "resource_name": _resource_name(resource),
        },
    )


def _resource_name(resource: TfResource) -> str:
    for key in ("bucket", "name", "identifier", "function_name"):
        value = resource.values.get(key)
        if isinstance(value, str) and value:
            return value
    return resource.name


def _detect_function_url(draft: NodeDraft, values: JSONDict) -> None:
    auth = _str(values, "authorization_type", "AWS_IAM")
    draft.metadata["authorization_type"] = auth
    if auth == "NONE":
        draft.exposure = "public"
        draft.flag("public_function_url")


def _detect_lambda(draft: NodeDraft, values: JSONDict) -> None:
    draft.metadata["memory_size"] = _int(values, "memory_size", 128)
    architectures = _as_list(values.get("architectures")) or ["x86_64"]
    draft.metadata["architecture"] = str(architectures[0])
    draft.metadata["runtime"] = _str(values, "runtime", "unknown")


def _detect_db(draft: NodeDraft, values: JSONDict) -> None:
    draft.metadata["instance_class"] = _str(values, "instance_class", "db.t3.micro")
    draft.metadata["multi_az"] = values.get("multi_az") is True
    draft.metadata["allocated_storage"] = _int(values, "allocated_storage", 20)
    draft.metadata["engine"] = _str(values, "engine", "postgres")
    if values.get("publicly_accessible") is True:
        draft.exposure = "public"
        draft.flag("public_database")
    if values.get("storage_encrypted") is False:
        draft.flag("unencrypted_storage")


def _ingress_ports(rule: JSONDict) -> list[int]:
    start = _int(rule, "from_port", 0)
    end = _int(rule, "to_port", start)
    if start == 0 and end in {0, 65535}:
        return sorted(SENSITIVE_PORTS)
    return [port for port in sorted(SENSITIVE_PORTS) if start <= port <= end]


def _is_open_rule(rule: JSONDict) -> bool:
    cidrs = _as_list(rule.get("cidr_blocks")) + _as_list(rule.get("ipv6_cidr_blocks"))
    return any(cidr in OPEN_CIDRS for cidr in cidrs)


def _detect_security_group(draft: NodeDraft, values: JSONDict) -> None:
    open_rules = [
        _as_dict(rule)
        for rule in _as_list(values.get("ingress"))
        if _is_open_rule(_as_dict(rule))
    ]
    if not open_rules:
        return
    draft.exposure = "public"
    draft.flag("open_security_group")
    ports = sorted({port for rule in open_rules for port in _ingress_ports(rule)})
    if ports:
        draft.flag("open_database_port")
        draft.metadata["open_sensitive_ports"] = ",".join(str(p) for p in ports)


def _detect_lb(draft: NodeDraft, values: JSONDict) -> None:
    draft.metadata["load_balancer_type"] = _str(
        values, "load_balancer_type", "application"
    )
    if values.get("internal") is not True:
        draft.exposure = "public"
        draft.flag("public_load_balancer")


def _detect_instance(draft: NodeDraft, values: JSONDict) -> None:
    draft.metadata["instance_type"] = _str(values, "instance_type", "t3.medium")
    if values.get("associate_public_ip_address") is True:
        draft.exposure = "public"
        draft.flag("public_instance")


def _detect_bucket(draft: NodeDraft, values: JSONDict) -> None:
    acl = _str(values, "acl", "private")
    draft.metadata["acl"] = acl
    if acl in PUBLIC_ACLS:
        draft.flag("public_bucket")
    if STATE_BUCKET_PATTERN.search(_str(values, "bucket", "")):
        draft.metadata["terraform_state"] = True


def _detect_bucket_acl(draft: NodeDraft, values: JSONDict) -> None:
    acl = _str(values, "acl", "private")
    draft.metadata["acl"] = acl
    if acl in PUBLIC_ACLS:
        draft.exposure = "public"
        draft.flag("public_bucket")


def _detect_pab(draft: NodeDraft, values: JSONDict) -> None:
    protective = all(values.get(key) is True for key in PAB_FLAGS)
    draft.metadata["fully_blocks_public_access"] = protective


def _detect_nat(draft: NodeDraft, values: JSONDict) -> None:
    draft.metadata["connectivity_type"] = _str(values, "connectivity_type", "public")


def _policy_statements(raw: object) -> list[JSONDict]:
    """Allow statements of an IAM policy JSON string or object."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            return []
    statements = [_as_dict(s) for s in _as_list(_as_dict(raw).get("Statement"))]
    return [s for s in statements if s.get("Effect", "Allow") == "Allow"]


def parse_policy_document(raw: object) -> tuple[list[str], list[str]]:
    """Extract (actions, resources) from an IAM policy JSON string or object."""
    actions: list[str] = []
    resources: list[str] = []
    for stmt in _policy_statements(raw):
        actions.extend(_string_list(stmt.get("Action")))
        resources.extend(_string_list(stmt.get("Resource")))
    return sorted(set(actions)), sorted(set(resources))


def _string_list(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    return [str(item) for item in _as_list(value)]


def _detect_policy(draft: NodeDraft, values: JSONDict) -> None:
    actions, resources = parse_policy_document(values.get("policy"))
    draft.metadata["actions"] = ",".join(actions)
    draft.metadata["policy_resources"] = ",".join(resources)
    if any(a == "*" or a.endswith(":*") for a in actions):
        draft.flag("wildcard_iam_action")
    if "*" in resources:
        draft.flag("wildcard_iam_resource")
    if any(a in {"*", "iam:*", "iam:PassRole", "iam:CreateAccessKey"} for a in actions):
        draft.flag("iam_privilege_escalation")
    if AI_WILDCARD_ACTIONS.intersection(actions):
        draft.flag("broad_ai_model_access")


def irsa_trust_subjects(raw: object) -> list[str]:
    """``system:serviceaccount:<ns>:<sa>`` patterns trusted via web identity."""
    subjects: set[str] = set()
    for stmt in _policy_statements(raw):
        if WEB_IDENTITY_ACTION in _string_list(stmt.get("Action")):
            subjects.update(_condition_subjects(_as_dict(stmt.get("Condition"))))
    return sorted(subjects)


def _condition_subjects(condition: JSONDict) -> Iterator[str]:
    for operator in condition.values():
        for key, value in _as_dict(operator).items():
            if not str(key).endswith(":sub"):
                continue
            for subject in _string_list(value):
                if subject.startswith(SERVICE_ACCOUNT_SUBJECT_PREFIX):
                    yield subject


def _detect_role(draft: NodeDraft, values: JSONDict) -> None:
    arn = values.get("arn")
    if isinstance(arn, str) and arn:
        draft.metadata["arn"] = arn
    subjects = irsa_trust_subjects(values.get("assume_role_policy"))
    if subjects:
        draft.metadata["irsa_subjects"] = ",".join(subjects)
    github, github_subjects = github_oidc_subjects(values.get("assume_role_policy"))
    if github:
        _flag_github_trust(draft, github_subjects)


def _is_github_trust(stmt: JSONDict) -> bool:
    federated = _string_list(_as_dict(stmt.get("Principal")).get("Federated"))
    web_identity = WEB_IDENTITY_ACTION in _string_list(stmt.get("Action"))
    return web_identity and any(GITHUB_OIDC_HOST in item for item in federated)


def github_oidc_subjects(raw: object) -> tuple[bool, list[str]]:
    """Whether a trust policy federates GitHub Actions OIDC, and its ``sub`` values."""
    statements = [s for s in _policy_statements(raw) if _is_github_trust(s)]
    subjects = {
        subject
        for stmt in statements
        for operator in _as_dict(stmt.get("Condition")).values()
        for subject in _string_list(_as_dict(operator).get(f"{GITHUB_OIDC_HOST}:sub"))
    }
    return bool(statements), sorted(subjects)


def _flag_github_trust(draft: NodeDraft, subjects: list[str]) -> None:
    """Any GitHub workflow matching a wildcard ``sub`` can assume the role."""
    draft.metadata["github_oidc_subjects"] = ",".join(subjects) or "<unrestricted>"
    if not subjects or any("*" in subject for subject in subjects):
        draft.exposure = "public"
        draft.flag("wildcard_oidc_trust")


def _detect_oidc_provider(draft: NodeDraft, values: JSONDict) -> None:
    draft.metadata["oidc_url"] = _str(values, "url", "")


def _first_block(values: JSONDict, key: str) -> JSONDict:
    """First nested block (Terraform JSON encodes blocks as lists)."""
    raw = values.get(key)
    blocks = _as_list(raw)
    return _as_dict(blocks[0]) if blocks else _as_dict(raw)


def _detect_api_route(draft: NodeDraft, values: JSONDict) -> None:
    auth = _str(values, "authorization_type", "NONE")
    draft.metadata["authorization_type"] = auth
    draft.metadata["route_key"] = _str(values, "route_key", "$default")
    if auth == "NONE":
        draft.exposure = "public"
        draft.flag("unauthenticated_api_route")


def _detect_opensearch(draft: NodeDraft, values: JSONDict) -> None:
    cluster = _first_block(values, "cluster_config")
    advanced = _as_dict(values.get("advanced_options"))
    draft.metadata["instance_type"] = _str(cluster, "instance_type", "unknown")
    draft.metadata["instance_count"] = _int(cluster, "instance_count", 1)
    draft.metadata["volume_size"] = _int(
        _first_block(values, "ebs_options"), "volume_size", 10
    )
    draft.metadata["vector_search"] = str(advanced.get("index.knn")).lower() == "true"
    if not _first_block(values, "vpc_options"):
        draft.exposure = "public"
        draft.flag("public_vector_db")
    if _first_block(values, "encrypt_at_rest").get("enabled") is not True:
        draft.flag("unencrypted_vector_db")


def _detect_vertex_endpoint(draft: NodeDraft, values: JSONDict) -> None:
    public = values.get("public_endpoint_enabled") is True
    draft.metadata["public_endpoint_enabled"] = public
    if public:
        draft.exposure = "public"
        draft.flag("public_vector_db")


def _detect_gcs_bucket(draft: NodeDraft, values: JSONDict) -> None:
    uniform = values.get("uniform_bucket_level_access") is True
    kms_key = _str(_first_block(values, "encryption"), "default_kms_key_name", "")
    draft.metadata["uniform_bucket_level_access"] = uniform
    draft.metadata["cmek"] = bool(kms_key)
    if not kms_key:
        draft.flag("storage_without_cmk")


def gcp_role_action(role: str) -> str:
    """Translate ``roles/<service>.<verb>`` into a ``<service>:<verb>`` action."""
    service, _, verb = role.removeprefix("roles/").partition(".")
    return f"{service}:{verb or '*'}"


def _is_ai_admin_role(role: str) -> bool:
    return role.startswith(GCP_AI_ROLE_PREFIX) and role.lower().endswith("admin")


def _detect_gcp_project_member(draft: NodeDraft, values: JSONDict) -> None:
    """Project-level bindings apply to every matching resource in the project."""
    role = _str(values, "role", "")
    draft.metadata["gcp_role"] = role
    draft.metadata["gcp_member"] = _str(values, "member", "")
    draft.metadata["actions"] = gcp_role_action(role)
    draft.metadata["policy_resources"] = "*"
    if role in GCP_BROAD_ROLES:
        draft.flag("gcp_broad_project_role")
    if _is_ai_admin_role(role):
        draft.flag("broad_ai_model_access")


def is_wildcard_federation_member(member: str) -> bool:
    """A ``principalSet`` trusting a whole pool or a whole AWS account."""
    return member.startswith("principalSet://") and (
        WIF_ACCOUNT_ATTRIBUTE in member or member.endswith("/*")
    )


def _detect_gcp_sa_member(draft: NodeDraft, values: JSONDict) -> None:
    role = _str(values, "role", "")
    member = _str(values, "member", "")
    draft.metadata["gcp_role"] = role
    draft.metadata["gcp_member"] = member
    if role != GCP_WIF_ROLE:
        return
    draft.metadata["workload_identity_member"] = member
    if is_wildcard_federation_member(member):
        draft.flag("wildcard_workload_identity")


def _detect_gcp_service_account(draft: NodeDraft, values: JSONDict) -> None:
    account_id = _str(values, "account_id", "")
    project = _str(values, "project", "")
    email = _str(values, "email", "")
    if account_id and project and not email:
        email = f"{account_id}@{project}{GCP_SA_DOMAIN}"
    for key, value in (
        ("gcp_account_id", account_id),
        ("gcp_project", project),
        ("gcp_email", email),
    ):
        if value:
            draft.metadata[key] = value


def _detect_azure_identity(draft: NodeDraft, values: JSONDict) -> None:
    client_id = _str(values, "client_id", "")
    if client_id:
        draft.metadata["azure_client_id"] = client_id


DETECTORS: dict[str, Callable[[NodeDraft, JSONDict], None]] = {
    "aws_lambda_function_url": _detect_function_url,
    "aws_lambda_function": _detect_lambda,
    "aws_db_instance": _detect_db,
    "aws_rds_cluster": _detect_db,
    "aws_security_group": _detect_security_group,
    "aws_lb": _detect_lb,
    "aws_alb": _detect_lb,
    "aws_instance": _detect_instance,
    "aws_s3_bucket": _detect_bucket,
    "aws_s3_bucket_acl": _detect_bucket_acl,
    "aws_s3_bucket_public_access_block": _detect_pab,
    "aws_nat_gateway": _detect_nat,
    "aws_iam_role_policy": _detect_policy,
    "aws_iam_policy": _detect_policy,
    "aws_iam_role": _detect_role,
    "aws_iam_openid_connect_provider": _detect_oidc_provider,
    "aws_apigatewayv2_route": _detect_api_route,
    "aws_opensearch_domain": _detect_opensearch,
    "google_service_account": _detect_gcp_service_account,
    "google_project_iam_member": _detect_gcp_project_member,
    "google_service_account_iam_member": _detect_gcp_sa_member,
    "google_storage_bucket": _detect_gcs_bucket,
    "google_vertex_ai_index_endpoint": _detect_vertex_endpoint,
    "azurerm_user_assigned_identity": _detect_azure_identity,
}


def classify(resource: TfResource) -> NodeDraft:
    """Build a node draft with category, exposure, flags, and cost metadata."""
    draft = _new_draft(resource)
    detector = DETECTORS.get(resource.type)
    if detector is not None:
        detector(draft, resource.values)
    return draft


def _apply_bucket_guards(
    builder: GraphBuilder, resources: dict[str, TfResource]
) -> None:
    """A bucket is public when its ACL is public or no full PAB protects it."""
    protected = _guarded_buckets(builder, resources)
    for resource in resources.values():
        if resource.type != "aws_s3_bucket":
            continue
        draft = builder.drafts[resource.address]
        draft.metadata["public_access_block"] = resource.address in protected
        if resource.address not in protected:
            draft.flag("public_bucket")
        if "public_bucket" in draft.flags:
            draft.exposure = "public"


def _guarded_buckets(
    builder: GraphBuilder, resources: dict[str, TfResource]
) -> set[str]:
    """Collect PAB-protected buckets and propagate public ACL flags to buckets."""
    protected: set[str] = set()
    for resource in resources.values():
        draft = builder.drafts[resource.address]
        if draft.metadata.get("fully_blocks_public_access") is True:
            protected.update(resource.refs)
        if resource.type == "aws_s3_bucket_acl" and "public_bucket" in draft.flags:
            for ref in resource.refs:
                builder.drafts[ref].flag("public_bucket")
    return protected


def _nested_values(node: object, key: str) -> Iterator[object]:
    """Every value stored under ``key`` at any depth of a JSON-like tree."""
    if isinstance(node, dict):
        for name, value in node.items():
            if name == key:
                yield value
            else:
                yield from _nested_values(value, key)
    elif isinstance(node, list):
        for item in node:
            yield from _nested_values(item, key)


def _uses_kms(values: JSONDict) -> bool:
    algorithms = _nested_values(values, "sse_algorithm")
    return any(str(algorithm).startswith("aws:kms") for algorithm in algorithms)


def _versioning_enabled(values: JSONDict) -> bool:
    modern = _nested_values(values.get("versioning_configuration"), "status")
    legacy = _nested_values(values.get("versioning"), "enabled")
    return any(v == "Enabled" for v in modern) or any(v is True for v in legacy)


def _bucket_controls(resources: dict[str, TfResource]) -> tuple[set[str], set[str]]:
    """Buckets covered by SSE-KMS and by versioning (inline or standalone)."""
    kms: set[str] = set()
    versioned: set[str] = set()
    for resource in resources.values():
        if resource.type not in S3_CONTROL_TYPES:
            continue
        own = resource.type == "aws_s3_bucket"
        targets = {resource.address} if own else resource.refs
        if _uses_kms(resource.values):
            kms.update(targets)
        if _versioning_enabled(resource.values):
            versioned.update(targets)
    return kms, versioned


def _apply_state_bucket_guards(
    builder: GraphBuilder, resources: dict[str, TfResource]
) -> None:
    """Terraform state buckets must be SSE-KMS encrypted and versioned."""
    kms, versioned = _bucket_controls(resources)
    for address in sorted(resources):
        draft = builder.drafts[address]
        if draft.metadata.get("terraform_state") is not True:
            continue
        draft.metadata["sse_kms"] = address in kms
        draft.metadata["versioning"] = address in versioned
        if address not in kms:
            draft.flag("unencrypted_state_bucket")
        if address not in versioned:
            draft.flag("unversioned_state_bucket")


def _federated_roles(member: str, roles: list[NodeDraft]) -> list[NodeDraft]:
    """AWS roles allowed to impersonate a GCP service account via WIF."""
    if is_wildcard_federation_member(member):
        return roles
    return [
        role
        for role in roles
        if member.endswith(f"{WIF_ROLE_ATTRIBUTE}{role.metadata['resource_name']}")
    ]


def _link_workload_identity(
    builder: GraphBuilder, resources: dict[str, TfResource]
) -> None:
    """AWS IAM role -> GCP service account edges from Workload Identity Federation."""
    drafts = [builder.drafts[key] for key in sorted(builder.drafts)]
    roles = [d for d in drafts if d.resource_type == "aws_iam_role"]
    for binding in drafts:
        member = str(binding.metadata.get("workload_identity_member", ""))
        if not member:
            continue
        accounts = sorted(
            ref
            for ref in resources[binding.id].refs
            if resources[ref].type == "google_service_account"
        )
        for role in _federated_roles(member, roles):
            for account in accounts:
                builder.connect(role.id, account, "assumes", "workload identity")


# --------------------------------------------------------------------------- #
# Edge construction
# --------------------------------------------------------------------------- #


def _policy_relation(policy: NodeDraft, target: NodeDraft) -> Relation:
    service_actions = _actions_for(policy, target.resource_type)
    if any(_is_write_action(action) for action in service_actions):
        return "writes"
    return "reads"


def _is_write_action(action: str) -> bool:
    verb = action.split(":")[-1]
    admin = verb.lower().endswith("admin")
    return verb == "*" or admin or verb.startswith(WRITE_VERB_PREFIXES)


def _actions_for(policy: NodeDraft, target_type: str) -> list[str]:
    actions = [a for a in str(policy.metadata.get("actions", "")).split(",") if a]
    return [
        action
        for action in actions
        if action == "*" or target_type in SERVICE_TARGETS.get(action.split(":")[0], ())
    ]


def relation_for(source: NodeDraft, target: NodeDraft) -> RelationRule:
    """Infer the relation (and direction flip) for ``source`` referencing ``target``."""
    rule = TYPE_RULES.get((source.resource_type, target.resource_type))
    if rule is not None:
        return rule
    if source.category == "iam" and target.category in {
        "storage",
        "secret",
        "database",
    }:
        return _policy_relation(source, target), False
    return CATEGORY_RULES.get((source.category, target.category), DEFAULT_RULE)


def _reference_edges(builder: GraphBuilder, resources: dict[str, TfResource]) -> None:
    for address in sorted(resources):
        source = builder.drafts[address]
        for ref in sorted(resources[address].refs):
            target = builder.drafts[ref]
            relation, flipped = relation_for(source, target)
            origin, dest = (target, source) if flipped else (source, target)
            builder.connect(origin.id, dest.id, relation, relation.replace("_", " "))


def _policy_targets(policy: NodeDraft, candidates: list[NodeDraft]) -> list[NodeDraft]:
    resources = str(policy.metadata.get("policy_resources", "")).split(",")
    hits: list[NodeDraft] = []
    for candidate in candidates:
        if not _actions_for(policy, candidate.resource_type):
            continue
        name = str(candidate.metadata["resource_name"])
        if "*" in resources or any(name in resource for resource in resources):
            hits.append(candidate)
    return hits


def _policy_edges(builder: GraphBuilder) -> None:
    """Expand IAM policy statements into permission edges to matching assets."""
    drafts = [builder.drafts[key] for key in sorted(builder.drafts)]
    policies = [d for d in drafts if d.metadata.get("actions")]
    candidates = [d for d in drafts if d.resource_type in _all_service_targets()]
    for policy in policies:
        for target in _policy_targets(policy, candidates):
            relation = _policy_relation(policy, target)
            label = ",".join(_actions_for(policy, target.resource_type))
            builder.connect(policy.id, target.id, relation, label)


def _all_service_targets() -> frozenset[str]:
    return frozenset(t for targets in SERVICE_TARGETS.values() for t in targets)


def parse_terraform_plan(plan: JSONDict) -> tuple[list[GraphNode], list[GraphEdge]]:
    """Parse a ``terraform show -json`` document into a directed resource graph."""
    if not any(
        key in plan for key in ("planned_values", "resource_changes", "configuration")
    ):
        raise TerraformPlanError("payload is not a terraform show -json plan document")
    resources = extract_resources(plan)
    if not resources:
        raise TerraformPlanError("terraform plan contains no managed resources")
    link_references(plan, resources)
    return build_resource_graph(resources)


def build_resource_graph(
    resources: dict[str, TfResource],
) -> tuple[list[GraphNode], list[GraphEdge]]:
    """Classify linked resources and expand policy and reference edges."""
    builder = GraphBuilder()
    for address in sorted(resources):
        builder.add(classify(resources[address]))
    _apply_bucket_guards(builder, resources)
    _apply_state_bucket_guards(builder, resources)
    _policy_edges(builder)
    _reference_edges(builder, resources)
    _link_workload_identity(builder, resources)
    return builder.build()


def parse_terraform_json(payload: str) -> tuple[list[GraphNode], list[GraphEdge]]:
    """Decode a JSON string and parse it as a Terraform plan."""
    try:
        document = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise TerraformPlanError(f"invalid JSON: {exc.msg}") from exc
    if not isinstance(document, dict):
        raise TerraformPlanError("terraform plan JSON must be an object")
    return parse_terraform_plan(document)
