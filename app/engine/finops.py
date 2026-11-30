"""Deterministic, offline (``$0`` API) monthly FinOps estimator.

Prices are static us-east-1 on-demand list prices (USD) so every estimate is
reproducible without calling AWS Pricing APIs.
"""

from collections.abc import Callable

from app.schemas import FinOpsDriver, FinOpsSummary, GraphNode

HOURS_PER_MONTH = 730.0
TOP_DRIVERS = 5

NAT_HOURLY = 0.045
NAT_DATA_GB = 100.0
NAT_DATA_PER_GB = 0.045
ALB_HOURLY = 0.0225
ALB_LCU_MONTHLY = 5.84
NLB_HOURLY = 0.0225
EIP_MONTHLY = 3.65
SECRET_MONTHLY = 0.40
KMS_MONTHLY = 1.00
S3_ASSUMED_GB = 500.0
S3_GB_MONTH = 0.023
RDS_GP_GB_MONTH = 0.115
LAMBDA_INVOCATIONS = 1_000_000
LAMBDA_AVG_SECONDS = 0.2
LAMBDA_GB_SECOND = 0.0000166667
LAMBDA_REQUEST_PER_MILLION = 0.20
K8S_LB_MONTHLY = 18.25
K8S_VCPU_MONTH = 23.07
K8S_GIB_MONTH = 3.10

RDS_HOURLY: dict[str, float] = {
    "db.t3.micro": 0.017,
    "db.t3.small": 0.034,
    "db.t3.medium": 0.068,
    "db.t3.large": 0.136,
    "db.m5.large": 0.171,
    "db.m5.xlarge": 0.342,
    "db.m5.2xlarge": 0.684,
    "db.m5.4xlarge": 1.368,
    "db.r6g.large": 0.225,
    "db.r6g.xlarge": 0.449,
    "db.r6g.2xlarge": 0.899,
    "db.r6g.4xlarge": 1.798,
    "db.r6g.8xlarge": 3.596,
}

EC2_HOURLY: dict[str, float] = {
    "t3.micro": 0.0104,
    "t3.small": 0.0208,
    "t3.medium": 0.0416,
    "t3.large": 0.0832,
    "m5.large": 0.096,
    "m5.xlarge": 0.192,
    "m5.2xlarge": 0.384,
    "c5.xlarge": 0.17,
    "r6g.xlarge": 0.2016,
}

SIZE_LADDER: tuple[str, ...] = (
    "micro",
    "small",
    "medium",
    "large",
    "xlarge",
    "2xlarge",
    "4xlarge",
    "8xlarge",
)

RDS_RIGHTSIZE_FROM = "2xlarge"
SAVINGS_PLAN_RATE = 0.28
GRAVITON_LAMBDA_RATE = 0.20
S3_TIERING_RATE = 0.30


def _meta_float(node: GraphNode, key: str, default: float) -> float:
    value = node.metadata.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int | float):
        return default
    return float(value)


def _rds_hourly(instance_class: str) -> float:
    return RDS_HOURLY.get(instance_class, RDS_HOURLY["db.t3.medium"])


def _rds_cost(node: GraphNode) -> float:
    instance_class = str(node.metadata.get("instance_class", "db.t3.micro"))
    copies = 2.0 if node.metadata.get("multi_az") is True else 1.0
    compute = _rds_hourly(instance_class) * HOURS_PER_MONTH * copies
    storage = _meta_float(node, "allocated_storage", 20.0) * RDS_GP_GB_MONTH * copies
    return compute + storage


def _ec2_cost(node: GraphNode) -> float:
    instance_type = str(node.metadata.get("instance_type", "t3.medium"))
    return EC2_HOURLY.get(instance_type, EC2_HOURLY["t3.medium"]) * HOURS_PER_MONTH


def _lambda_cost(node: GraphNode) -> float:
    memory_gb = _meta_float(node, "memory_size", 128.0) / 1024
    gb_seconds = LAMBDA_INVOCATIONS * LAMBDA_AVG_SECONDS * memory_gb
    rate = LAMBDA_GB_SECOND
    if node.metadata.get("architecture") == "arm64":
        rate *= 1 - GRAVITON_LAMBDA_RATE
    requests = LAMBDA_INVOCATIONS / 1_000_000 * LAMBDA_REQUEST_PER_MILLION
    return gb_seconds * rate + requests


def _nat_cost(_: GraphNode) -> float:
    return NAT_HOURLY * HOURS_PER_MONTH + NAT_DATA_GB * NAT_DATA_PER_GB


def _lb_cost(node: GraphNode) -> float:
    if node.metadata.get("load_balancer_type") == "network":
        return NLB_HOURLY * HOURS_PER_MONTH
    return ALB_HOURLY * HOURS_PER_MONTH + ALB_LCU_MONTHLY


def _s3_cost(_: GraphNode) -> float:
    return S3_ASSUMED_GB * S3_GB_MONTH


def _flat(amount: float) -> Callable[[GraphNode], float]:
    return lambda _node: amount


def _k8s_service_cost(node: GraphNode) -> float:
    return K8S_LB_MONTHLY if node.metadata.get("service_type") == "LoadBalancer" else 0


def _k8s_workload_cost(node: GraphNode) -> float:
    replicas = _meta_float(node, "replicas", 1.0)
    cpu = _meta_float(node, "cpu_request_cores", 0.25) * K8S_VCPU_MONTH
    memory = _meta_float(node, "memory_request_gib", 0.5) * K8S_GIB_MONTH
    return replicas * (cpu + memory)


COST_MODELS: dict[str, Callable[[GraphNode], float]] = {
    "aws_db_instance": _rds_cost,
    "aws_rds_cluster": _rds_cost,
    "aws_instance": _ec2_cost,
    "aws_lambda_function": _lambda_cost,
    "aws_nat_gateway": _nat_cost,
    "aws_lb": _lb_cost,
    "aws_alb": _lb_cost,
    "aws_s3_bucket": _s3_cost,
    "aws_eip": _flat(EIP_MONTHLY),
    "aws_secretsmanager_secret": _flat(SECRET_MONTHLY),
    "aws_kms_key": _flat(KMS_MONTHLY),
    "Service": _k8s_service_cost,
}


def estimate_node_cost(node: GraphNode) -> float:
    """Monthly USD estimate for a single node (0.0 for free/control-plane)."""
    if node.category == "k8s_workload":
        return round(_k8s_workload_cost(node), 2)
    model = COST_MODELS.get(node.resource_type)
    return round(model(node), 2) if model is not None else 0.0


def apply_costs(nodes: list[GraphNode]) -> list[GraphNode]:
    """Return nodes with ``monthly_cost_usd`` populated deterministically."""
    return [
        node.model_copy(update={"monthly_cost_usd": estimate_node_cost(node)})
        for node in nodes
    ]


# --------------------------------------------------------------------------- #
# Optimization hints
# --------------------------------------------------------------------------- #

Hint = tuple[str, float]


def downsized_class(instance_class: str, steps: int = 2) -> str | None:
    """Return the same-family class ``steps`` sizes smaller, if priced."""
    family, _, size = instance_class.rpartition(".")
    if size not in SIZE_LADDER:
        return None
    index = max(SIZE_LADDER.index(size) - steps, SIZE_LADDER.index("large"))
    candidate = f"{family}.{SIZE_LADDER[index]}"
    if candidate == instance_class or candidate not in RDS_HOURLY:
        return None
    return candidate


def _rds_hint(node: GraphNode, _: list[GraphNode]) -> Hint:
    instance_class = str(node.metadata.get("instance_class", ""))
    size = instance_class.rpartition(".")[2]
    target = downsized_class(instance_class)
    threshold = SIZE_LADDER.index(RDS_RIGHTSIZE_FROM)
    big = size in SIZE_LADDER and SIZE_LADDER.index(size) >= threshold
    copies = 2.0 if node.metadata.get("multi_az") is True else 1.0
    if not big or target is None:
        return "Right-sized; consider Reserved Instances for steady load.", 0.0
    hourly_delta = _rds_hourly(instance_class) - _rds_hourly(target)
    saving = hourly_delta * HOURS_PER_MONTH * copies
    az_note = " Multi-AZ doubles every instance-hour." if copies > 1 else ""
    hint = f"Right-size {instance_class} to {target} after CPU/IOPS review.{az_note}"
    return hint, saving


def _nat_hint(node: GraphNode, nodes: list[GraphNode]) -> Hint:
    nats = sorted(n.id for n in nodes if n.resource_type == "aws_nat_gateway")
    if len(nats) <= 1 or node.id == nats[0]:
        return "Add S3/DynamoDB gateway endpoints to cut NAT data processing.", 0.0
    hint = (
        f"{len(nats)} NAT Gateways: consolidate to one in non-prod or use "
        "VPC endpoints for AWS service traffic."
    )
    return hint, NAT_HOURLY * HOURS_PER_MONTH


def _ec2_hint(node: GraphNode, _: list[GraphNode]) -> Hint:
    return (
        "Cover steady baseline with a Compute Savings Plan (~28%).",
        node.monthly_cost_usd * SAVINGS_PLAN_RATE,
    )


def _lambda_hint(node: GraphNode, _: list[GraphNode]) -> Hint:
    if node.metadata.get("architecture") == "arm64":
        return "Already on Graviton (arm64); tune memory with Power Tuning.", 0.0
    return (
        "Switch to arm64 (Graviton) for ~20% lower GB-second pricing.",
        node.monthly_cost_usd * GRAVITON_LAMBDA_RATE,
    )


def _lb_hint(node: GraphNode, nodes: list[GraphNode]) -> Hint:
    lbs = sorted(n.id for n in nodes if n.resource_type in {"aws_lb", "aws_alb"})
    if len(lbs) > 1 and node.id != lbs[0]:
        return "Consolidate ALBs with host-based routing rules.", node.monthly_cost_usd
    return "Share this ALB across services via listener rules.", 0.0


def _s3_hint(node: GraphNode, _: list[GraphNode]) -> Hint:
    return (
        "Enable S3 Intelligent-Tiering and lifecycle expiration.",
        node.monthly_cost_usd * S3_TIERING_RATE,
    )


def _k8s_service_hint(node: GraphNode, _: list[GraphNode]) -> Hint:
    return (
        "Route through the shared Ingress controller instead of a dedicated LB.",
        node.monthly_cost_usd,
    )


def _k8s_workload_hint(node: GraphNode, _: list[GraphNode]) -> Hint:
    replicas = _meta_float(node, "replicas", 1.0)
    if replicas <= 2:
        return "Set requests from VPA recommendations.", 0.0
    saving = node.monthly_cost_usd * (1 - 2 / replicas) / 2
    return "Use an HPA with minReplicas=2 instead of a fixed replica count.", saving


HINTS: dict[str, Callable[[GraphNode, list[GraphNode]], Hint]] = {
    "aws_db_instance": _rds_hint,
    "aws_rds_cluster": _rds_hint,
    "aws_nat_gateway": _nat_hint,
    "aws_instance": _ec2_hint,
    "aws_lambda_function": _lambda_hint,
    "aws_lb": _lb_hint,
    "aws_alb": _lb_hint,
    "aws_s3_bucket": _s3_hint,
    "Service": _k8s_service_hint,
}


def optimization_for(node: GraphNode, nodes: list[GraphNode]) -> Hint:
    """Return ``(hint, monthly_savings_usd)`` for a costed node."""
    if node.category == "k8s_workload":
        return _k8s_workload_hint(node, nodes)
    handler = HINTS.get(node.resource_type)
    if handler is None:
        return "Fixed-price resource; review whether it is still required.", 0.0
    return handler(node, nodes)


def summarize_finops(nodes: list[GraphNode]) -> FinOpsSummary:
    """Aggregate total cost, per-category spend, top drivers, and savings."""
    by_category: dict[str, float] = {}
    savings = 0.0
    for node in nodes:
        current = by_category.get(node.category, 0.0)
        by_category[node.category] = current + node.monthly_cost_usd
        if node.monthly_cost_usd > 0:
            savings += optimization_for(node, nodes)[1]
    costed = sorted(
        (n for n in nodes if n.monthly_cost_usd > 0),
        key=lambda n: (-n.monthly_cost_usd, n.id),
    )
    drivers = [
        FinOpsDriver(
            node_id=node.id,
            label=node.label,
            resource_type=node.resource_type,
            monthly_cost_usd=node.monthly_cost_usd,
            optimization_hint=optimization_for(node, nodes)[0],
        )
        for node in costed[:TOP_DRIVERS]
    ]
    return FinOpsSummary(
        total_monthly_cost_usd=round(sum(n.monthly_cost_usd for n in nodes), 2),
        cost_by_category={k: round(v, 2) for k, v in sorted(by_category.items())},
        top_cost_drivers=drivers,
        potential_savings_usd=round(savings, 2),
    )
