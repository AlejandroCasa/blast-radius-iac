"""Tests for the offline FinOps estimator and optimization hints."""

import pytest

from app.engine.finops import (
    HOURS_PER_MONTH,
    NAT_HOURLY,
    apply_costs,
    downsized_class,
    estimate_node_cost,
    optimization_for,
    summarize_finops,
)
from app.engine.graph import NodeDraft, finalize_node
from app.schemas import Category, GraphNode, MetadataValue


def _node(
    node_id: str,
    resource_type: str,
    category: Category = "compute",
    **metadata: MetadataValue,
) -> GraphNode:
    draft = NodeDraft(
        id=node_id,
        label=node_id,
        resource_type=resource_type,
        provider="kubernetes" if category.startswith("k8s") else "aws",
        category=category,
        exposure="internal",
        metadata=dict(metadata),
    )
    return finalize_node(draft)


def test_rds_multi_az_doubles_compute_and_storage() -> None:
    single = _node("a", "aws_db_instance", "database", instance_class="db.r6g.4xlarge")
    multi = _node(
        "b",
        "aws_db_instance",
        "database",
        instance_class="db.r6g.4xlarge",
        multi_az=True,
        allocated_storage=1000,
    )
    assert estimate_node_cost(single) == pytest.approx(1.798 * 730 + 20 * 0.115)
    expected_multi = 1.798 * 730 * 2 + 1000 * 0.115 * 2
    assert estimate_node_cost(multi) == pytest.approx(expected_multi)
    unknown = _node("c", "aws_db_instance", "database", instance_class="db.x9.huge")
    assert estimate_node_cost(unknown) == pytest.approx(0.068 * 730 + 20 * 0.115)


@pytest.mark.parametrize(
    ("resource_type", "category", "metadata", "expected"),
    [
        ("aws_instance", "compute", {"instance_type": "m5.xlarge"}, 140.16),
        ("aws_instance", "compute", {"instance_type": "z9.mega"}, 30.37),
        ("aws_nat_gateway", "network", {}, 37.35),
        ("aws_lb", "ingress", {"load_balancer_type": "network"}, 16.43),
        ("aws_s3_bucket", "storage", {}, 11.5),
        ("aws_eip", "network", {}, 3.65),
        ("aws_secretsmanager_secret", "secret", {}, 0.4),
        ("aws_kms_key", "secret", {}, 1.0),
        ("aws_iam_role", "iam", {}, 0.0),
        ("Service", "ingress", {"service_type": "LoadBalancer"}, 18.25),
        ("Service", "network", {"service_type": "ClusterIP"}, 0.0),
    ],
)
def test_flat_and_simple_cost_models(
    resource_type: str,
    category: Category,
    metadata: dict[str, MetadataValue],
    expected: float,
) -> None:
    node = _node("n", resource_type, category, **metadata)
    assert estimate_node_cost(node) == pytest.approx(expected, abs=0.01)


def test_lambda_cost_discounts_arm64() -> None:
    x86 = _node("x", "aws_lambda_function", memory_size=1024)
    arm = _node("y", "aws_lambda_function", memory_size=1024, architecture="arm64")
    assert estimate_node_cost(x86) == pytest.approx(3.53, abs=0.01)
    assert estimate_node_cost(arm) < estimate_node_cost(x86)
    bad = _node("z", "aws_lambda_function", memory_size="lots")
    assert estimate_node_cost(bad) == pytest.approx(0.62, abs=0.01)


def test_k8s_workload_cost_scales_with_replicas() -> None:
    pod = _node(
        "w",
        "Deployment",
        "k8s_workload",
        replicas=4,
        cpu_request_cores=0.5,
        memory_request_gib=1.0,
    )
    assert estimate_node_cost(pod) == pytest.approx(4 * (0.5 * 23.07 + 3.10))


def test_downsized_class_ladder() -> None:
    assert downsized_class("db.r6g.4xlarge") == "db.r6g.xlarge"
    assert downsized_class("db.r6g.xlarge") == "db.r6g.large"
    assert downsized_class("db.r6g.large") is None
    assert downsized_class("db.m5.2xlarge") == "db.m5.large"
    assert downsized_class("db.custom") is None


def _costed(*nodes: GraphNode) -> list[GraphNode]:
    return apply_costs(list(nodes))


def test_rds_and_nat_hints_report_savings() -> None:
    nodes = _costed(
        _node(
            "db",
            "aws_db_instance",
            "database",
            instance_class="db.r6g.4xlarge",
            multi_az=True,
        ),
        _node("small-db", "aws_db_instance", "database", instance_class="db.t3.micro"),
        _node("nat[0]", "aws_nat_gateway", "network"),
        _node("nat[1]", "aws_nat_gateway", "network"),
    )
    hint, saving = optimization_for(nodes[0], nodes)
    assert "db.r6g.xlarge" in hint and "Multi-AZ" in hint
    assert saving == pytest.approx((1.798 - 0.449) * HOURS_PER_MONTH * 2)
    assert optimization_for(nodes[1], nodes)[1] == 0.0
    assert optimization_for(nodes[2], nodes)[1] == 0.0
    nat_hint, nat_saving = optimization_for(nodes[3], nodes)
    assert "2 NAT Gateways" in nat_hint
    assert nat_saving == pytest.approx(NAT_HOURLY * HOURS_PER_MONTH)


def test_remaining_hints() -> None:
    nodes = _costed(
        _node("ec2", "aws_instance", instance_type="m5.large"),
        _node("fn", "aws_lambda_function", memory_size=512),
        _node("fn-arm", "aws_lambda_function", architecture="arm64"),
        _node("lb-a", "aws_lb", "ingress"),
        _node("lb-b", "aws_lb", "ingress"),
        _node("bucket", "aws_s3_bucket", "storage"),
        _node("svc", "Service", "ingress", service_type="LoadBalancer"),
        _node("big", "Deployment", "k8s_workload", replicas=6),
        _node("tiny", "Deployment", "k8s_workload", replicas=1),
        _node("secret", "aws_secretsmanager_secret", "secret"),
    )
    by_id = {node.id: optimization_for(node, nodes) for node in nodes}
    assert by_id["ec2"][1] == pytest.approx(nodes[0].monthly_cost_usd * 0.28)
    assert by_id["fn"][1] > 0
    assert by_id["fn-arm"][1] == 0.0
    assert by_id["lb-a"][1] == 0.0
    assert by_id["lb-b"][1] == nodes[4].monthly_cost_usd
    assert by_id["bucket"][1] == pytest.approx(11.5 * 0.3)
    assert by_id["svc"][1] == 18.25
    assert by_id["big"][1] > 0
    assert by_id["tiny"][1] == 0.0
    assert "Fixed-price" in by_id["secret"][0]


def test_summarize_finops_orders_drivers_and_categories() -> None:
    nodes = _costed(
        _node("db", "aws_db_instance", "database", instance_class="db.r6g.4xlarge"),
        _node("nat", "aws_nat_gateway", "network"),
        _node("role", "aws_iam_role", "iam"),
        *[_node(f"eip{i}", "aws_eip", "network") for i in range(5)],
    )
    summary = summarize_finops(nodes)
    assert [d.node_id for d in summary.top_cost_drivers][:2] == ["db", "nat"]
    assert len(summary.top_cost_drivers) == 5
    assert summary.cost_by_category["iam"] == 0.0
    assert list(summary.cost_by_category) == sorted(summary.cost_by_category)
    assert summary.total_monthly_cost_usd == pytest.approx(
        sum(n.monthly_cost_usd for n in nodes), abs=0.01
    )
    assert summary.potential_savings_usd > 0
