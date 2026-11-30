"""Tests for the deterministic Terraform plan JSON parser."""

import json
from typing import Any

import pytest

from app.engine.graph import NodeDraft, node_flags
from app.engine.scenarios import get_scenario, load_payload
from app.engine.terraform_parser import (
    TerraformPlanError,
    TfResource,
    category_for,
    classify,
    extract_config_references,
    extract_resources,
    parse_policy_document,
    parse_terraform_json,
    parse_terraform_plan,
    relation_for,
)
from app.schemas import GraphEdge, GraphNode

JSONDict = dict[str, Any]
IndexedGraph = tuple[dict[str, GraphNode], dict[tuple[str, str], GraphEdge]]


def _resource(address: str, values: JSONDict) -> JSONDict:
    type_, name = address.split("[")[0].split(".")[-2:]
    return {
        "address": address,
        "mode": "managed",
        "type": type_,
        "name": name,
        "values": values,
    }


def _plan(*resources: JSONDict, config: list[JSONDict] | None = None) -> JSONDict:
    plan: JSONDict = {"planned_values": {"root_module": {"resources": list(resources)}}}
    if config is not None:
        plan["configuration"] = {"root_module": {"resources": config}}
    return plan


def _cfg(address: str, refs: dict[str, list[str]]) -> JSONDict:
    type_, name = address.split(".")
    return {
        "address": address,
        "mode": "managed",
        "type": type_,
        "name": name,
        "expressions": {key: {"references": value} for key, value in refs.items()},
    }


def _index(graph: tuple[list[GraphNode], list[GraphEdge]]) -> IndexedGraph:
    nodes, edges = graph
    return {n.id: n for n in nodes}, {(e.source, e.target): e for e in edges}


@pytest.fixture(scope="module")
def lambda_graph() -> IndexedGraph:
    payload = load_payload(get_scenario("public-s3-overprivileged-lambda"))
    return _index(parse_terraform_json(payload))


def test_lambda_plan_classifies_exposure_and_flags(lambda_graph: IndexedGraph) -> None:
    nodes, _ = lambda_graph
    url = nodes["aws_lambda_function_url.api"]
    assert url.exposure == "public"
    assert url.category == "ingress"
    assert "public_function_url" in node_flags(url)
    bucket = nodes["aws_s3_bucket.exports"]
    assert bucket.exposure == "public"
    assert "public_bucket" in node_flags(bucket)
    policy = nodes["aws_iam_role_policy.lambda_inline"]
    assert {
        "wildcard_iam_action",
        "wildcard_iam_resource",
        "iam_privilege_escalation",
    } <= set(node_flags(policy))
    assert policy.severity == "critical"
    assert nodes["module.data.aws_db_instance.orders"].category == "database"
    assert "data.aws_caller_identity.current" not in nodes


def test_lambda_plan_infers_directed_attack_edges(lambda_graph: IndexedGraph) -> None:
    _, edges = lambda_graph
    policy = "aws_iam_role_policy.lambda_inline"
    expected = {
        ("aws_lambda_function_url.api", "aws_lambda_function.api"): "exposes",
        ("aws_lambda_function.api", "aws_iam_role.lambda_exec"): "assumes",
        ("aws_iam_role.lambda_exec", policy): "grants",
        (policy, "aws_s3_bucket.exports"): "writes",
        (policy, "module.data.aws_secretsmanager_secret.db"): "reads",
        (policy, "module.data.aws_db_instance.orders"): "writes",
        ("aws_s3_bucket_acl.exports", "aws_s3_bucket.exports"): "exposes",
    }
    for key, relation in expected.items():
        assert edges[key].relation == relation
        assert edges[key].is_attack_vector
    version = edges[
        (
            "module.data.aws_secretsmanager_secret_version.db",
            "module.data.aws_secretsmanager_secret.db",
        )
    ]
    assert version.relation == "depends_on"
    assert not version.is_attack_vector


def test_resource_changes_merge_add_and_delete() -> None:
    plan = _plan(_resource("aws_s3_bucket.a", {"bucket": "a"}))
    plan["resource_changes"] = [
        {
            "address": "aws_s3_bucket.a",
            "mode": "managed",
            "type": "aws_s3_bucket",
            "name": "a",
            "change": {"after": {"acl": "public-read", "bucket": None}},
        },
        {
            "address": "aws_lb.new",
            "mode": "managed",
            "type": "aws_lb",
            "name": "new",
            "change": {"after": {"internal": True}},
        },
        {
            "address": "aws_eip.gone",
            "mode": "managed",
            "type": "aws_eip",
            "name": "gone",
            "change": {"after": None},
        },
        {"address": "data.x.y", "mode": "data", "change": {"after": {}}},
    ]
    resources = extract_resources(plan)
    assert sorted(resources) == ["aws_lb.new", "aws_s3_bucket.a"]
    assert resources["aws_s3_bucket.a"].values == {"bucket": "a", "acl": "public-read"}


def test_child_module_configuration_references_are_prefixed() -> None:
    policy_refs = ["aws_iam_role.r.id", "aws_iam_role.r", "var.n", "count.index"]
    policy_refs.append("self")
    plan: JSONDict = {
        "configuration": {
            "root_module": {
                "resources": [
                    _cfg("aws_lambda_function.f", {"role": ["module.iam.role_arn"]}),
                    {"address": "data.aws_x.y", "mode": "data"},
                ],
                "module_calls": {
                    "iam": {
                        "module": {
                            "resources": [
                                _cfg("aws_iam_role_policy.p", {"role": policy_refs})
                            ]
                        }
                    }
                },
            }
        }
    }
    refs = extract_config_references(plan)
    assert refs["module.iam.aws_iam_role_policy.p"] == {"module.iam.aws_iam_role.r"}
    assert refs["aws_lambda_function.f"] == set()


def test_bucket_with_full_public_access_block_is_internal() -> None:
    plan = _plan(
        _resource("aws_s3_bucket.safe", {"bucket": "safe-bucket"}),
        _resource(
            "aws_s3_bucket_public_access_block.safe",
            {
                "bucket": "safe-bucket",
                "block_public_acls": True,
                "block_public_policy": True,
                "ignore_public_acls": True,
                "restrict_public_buckets": True,
            },
        ),
        _resource("aws_s3_bucket.open", {"bucket": "open-bucket", "acl": "private"}),
    )
    nodes, _ = _index(parse_terraform_plan(plan))
    assert nodes["aws_s3_bucket.safe"].exposure == "internal"
    assert nodes["aws_s3_bucket.safe"].metadata["public_access_block"] is True
    assert nodes["aws_s3_bucket.open"].exposure == "public"


def test_bucket_with_public_acl_attribute_is_flagged_once() -> None:
    plan = _plan(_resource("aws_s3_bucket.legacy", {"acl": "public-read-write"}))
    nodes, _ = _index(parse_terraform_plan(plan))
    assert node_flags(nodes["aws_s3_bucket.legacy"]) == ["public_bucket"]


def test_security_group_rules_detect_open_sensitive_ports() -> None:
    open_all = {"from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]}
    https_v6 = {"from_port": 443, "to_port": 443, "ipv6_cidr_blocks": ["::/0"]}
    ssh_private = {"from_port": 22, "to_port": 22, "cidr_blocks": ["10.0.0.0/8"]}
    plan = _plan(
        _resource("aws_security_group.all", {"ingress": [open_all]}),
        _resource("aws_security_group.web", {"ingress": [https_v6]}),
        _resource("aws_security_group.private", {"ingress": [ssh_private]}),
    )
    nodes, _ = _index(parse_terraform_plan(plan))
    everything = nodes["aws_security_group.all"]
    assert "open_database_port" in node_flags(everything)
    assert "5432" in str(everything.metadata["open_sensitive_ports"])
    web = nodes["aws_security_group.web"]
    assert web.exposure == "public"
    assert node_flags(web) == ["open_security_group"]
    assert nodes["aws_security_group.private"].exposure == "internal"


def test_value_links_connect_resources_without_configuration() -> None:
    plan = _plan(
        _resource("aws_iam_role.app", {"name": "app-role"}),
        _resource("aws_iam_instance_profile.app", {"name": "app", "role": "app-role"}),
        _resource(
            "aws_instance.web",
            {
                "instance_type": "t3.micro",
                "associate_public_ip_address": True,
                "iam_instance_profile": "app",
                "vpc_security_group_ids": ["sg-unknown"],
            },
        ),
    )
    nodes, edges = _index(parse_terraform_plan(plan))
    assert nodes["aws_instance.web"].exposure == "public"
    profile_edge = edges[("aws_instance.web", "aws_iam_instance_profile.app")]
    assert profile_edge.relation == "assumes"
    role_edge = edges[("aws_iam_instance_profile.app", "aws_iam_role.app")]
    assert role_edge.relation == "assumes"


def test_indexed_references_pair_by_instance_key() -> None:
    plan = _plan(
        _resource("aws_eip.nat[0]", {}),
        _resource("aws_eip.nat[1]", {}),
        _resource("aws_nat_gateway.az[0]", {}),
        _resource("aws_nat_gateway.az[1]", {}),
        _resource("aws_vpc.main", {}),
        config=[
            _cfg("aws_nat_gateway.az", {"allocation_id": ["aws_eip.nat"]}),
            _cfg("aws_eip.nat", {"vpc": ["aws_vpc.main.id"]}),
        ],
    )
    _, edges = _index(parse_terraform_plan(plan))
    assert ("aws_nat_gateway.az[0]", "aws_eip.nat[0]") in edges
    assert ("aws_nat_gateway.az[0]", "aws_eip.nat[1]") not in edges
    assert ("aws_eip.nat[1]", "aws_vpc.main") in edges


def test_db_detector_handles_public_unencrypted_and_bad_values() -> None:
    plan = _plan(
        _resource(
            "aws_db_instance.legacy",
            {
                "publicly_accessible": True,
                "storage_encrypted": False,
                "allocated_storage": "not-a-number",
                "instance_class": None,
            },
        ),
        _resource("aws_lambda_function.fn", {"memory_size": True}),
        _resource("aws_lb.internal", {"internal": True}),
        _resource("aws_nat_gateway.single", {"connectivity_type": "private"}),
    )
    nodes, _ = _index(parse_terraform_plan(plan))
    db = nodes["aws_db_instance.legacy"]
    assert db.exposure == "public"
    assert {"public_database", "unencrypted_storage"} <= set(node_flags(db))
    assert db.metadata["allocated_storage"] == 20
    assert db.metadata["instance_class"] == "db.t3.micro"
    assert nodes["aws_lambda_function.fn"].metadata["memory_size"] == 128
    assert nodes["aws_lb.internal"].exposure == "internal"
    assert nodes["aws_nat_gateway.single"].metadata["connectivity_type"] == "private"


def test_policy_document_parsing_variants() -> None:
    assert parse_policy_document("{not json") == ([], [])
    actions, resources = parse_policy_document(
        {
            "Statement": [
                {"Effect": "Deny", "Action": "*", "Resource": "*"},
                {"Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::b/*"},
            ]
        }
    )
    assert actions == ["s3:GetObject"]
    assert resources == ["arn:aws:s3:::b/*"]


def test_scoped_policy_targets_only_matching_resources() -> None:
    statement = {
        "Effect": "Allow",
        "Action": ["s3:GetObject"],
        "Resource": ["arn:aws:s3:::reports-bucket/*"],
    }
    policy = json.dumps({"Statement": [statement]})
    plan = _plan(
        _resource("aws_iam_policy.read", {"name": "read", "policy": policy}),
        _resource("aws_s3_bucket.reports", {"bucket": "reports-bucket"}),
        _resource("aws_s3_bucket.other", {"bucket": "other-bucket"}),
        _resource("aws_secretsmanager_secret.s", {"name": "reports-bucket"}),
    )
    _, edges = _index(parse_terraform_plan(plan))
    edge = edges[("aws_iam_policy.read", "aws_s3_bucket.reports")]
    assert edge.relation == "reads"
    assert edge.label == "s3:GetObject"
    assert ("aws_iam_policy.read", "aws_s3_bucket.other") not in edges
    assert ("aws_iam_policy.read", "aws_secretsmanager_secret.s") not in edges


def test_category_and_relation_fallbacks() -> None:
    assert category_for("aws_iam_user") == "iam"
    assert category_for("aws_s3_object") == "storage"
    assert category_for("aws_db_subnet_group") == "database"
    assert category_for("aws_lb_listener_rule") == "ingress"
    assert category_for("google_compute_network") == "network"
    fn = classify(TfResource("aws_lambda_function.f", "aws_lambda_function", "f", {}))
    bucket = classify(TfResource("aws_s3_bucket.b", "aws_s3_bucket", "b", {}))
    vpc = classify(TfResource("aws_vpc.v", "aws_vpc", "v", {}))
    assert relation_for(fn, bucket) == ("reads", False)
    assert relation_for(fn, vpc) == ("depends_on", False)
    generic = classify(TfResource("random_id.x", "random_id", "x", {}))
    assert isinstance(generic, NodeDraft)
    assert generic.provider == "generic"


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ("{broken", "invalid JSON"),
        ("[1, 2]", "must be an object"),
        ('{"hello": "world"}', "not a terraform"),
        ('{"planned_values": {"root_module": {}}}', "no managed resources"),
    ],
)
def test_invalid_terraform_payloads_raise(payload: str, message: str) -> None:
    with pytest.raises(TerraformPlanError, match=message):
        parse_terraform_json(payload)
