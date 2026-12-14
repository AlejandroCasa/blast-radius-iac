"""Deterministic, offline (``$0`` API) monthly FinOps estimator.

Prices are static us-east-1 on-demand list prices (USD) loaded from the
versioned ``app/catalogs/finops_pricing.yaml`` catalog, so every estimate is
reproducible without calling AWS Pricing APIs.
"""

from collections.abc import Callable

from app.engine.catalog import (
    EC2_FALLBACK_TYPE,
    OPENSEARCH_FALLBACK_TYPE,
    RDS_FALLBACK_CLASS,
    RIGHTSIZE_FLOOR,
    load_pricing,
)
from app.schemas import FinOpsDriver, FinOpsSummary, GraphNode

_PRICING = load_pricing()
_RATES = _PRICING.rates

TOP_DRIVERS = 5

HOURS_PER_MONTH: float = _RATES.hours_per_month
NAT_HOURLY: float = _RATES.nat_hourly
NAT_DATA_GB: float = _RATES.nat_data_gb
NAT_DATA_PER_GB: float = _RATES.nat_data_per_gb
ALB_HOURLY: float = _RATES.alb_hourly
ALB_LCU_MONTHLY: float = _RATES.alb_lcu_monthly
NLB_HOURLY: float = _RATES.nlb_hourly
EIP_MONTHLY: float = _RATES.eip_monthly
SECRET_MONTHLY: float = _RATES.secret_monthly
KMS_MONTHLY: float = _RATES.kms_monthly
S3_ASSUMED_GB: float = _RATES.s3_assumed_gb
S3_GB_MONTH: float = _RATES.s3_gb_month
RDS_GP_GB_MONTH: float = _RATES.rds_gp_gb_month
LAMBDA_INVOCATIONS: int = _RATES.lambda_invocations
LAMBDA_AVG_SECONDS: float = _RATES.lambda_avg_seconds
LAMBDA_GB_SECOND: float = _RATES.lambda_gb_second
LAMBDA_REQUEST_PER_MILLION: float = _RATES.lambda_request_per_million
K8S_LB_MONTHLY: float = _RATES.k8s_lb_monthly
K8S_VCPU_MONTH: float = _RATES.k8s_vcpu_month
K8S_GIB_MONTH: float = _RATES.k8s_gib_month
K8S_GPU_MONTH: float = _RATES.k8s_gpu_month
GPU_AUTOSCALE_RATE: float = _RATES.gpu_autoscale_rate
OPENSEARCH_GB_MONTH: float = _RATES.opensearch_gb_month
GCS_GB_MONTH: float = _RATES.gcs_gb_month
GPU_MIN_REPLICAS = 2

RDS_HOURLY: dict[str, float] = dict(_PRICING.rds_hourly)
EC2_HOURLY: dict[str, float] = dict(_PRICING.ec2_hourly)
GPU_HOURLY: dict[str, float] = dict(_PRICING.gpu_hourly)
OPENSEARCH_HOURLY: dict[str, float] = dict(_PRICING.opensearch_hourly)
SIZE_LADDER: tuple[str, ...] = _PRICING.size_ladder

RDS_RIGHTSIZE_FROM: str = _PRICING.rds_rightsize_from
SAVINGS_PLAN_RATE: float = _RATES.savings_plan_rate
GRAVITON_LAMBDA_RATE: float = _RATES.graviton_lambda_rate
S3_TIERING_RATE: float = _RATES.s3_tiering_rate


def _meta_float(node: GraphNode, key: str, default: float) -> float:
    value = node.metadata.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int | float):
        return default
    return float(value)


def _rds_hourly(instance_class: str) -> float:
    return RDS_HOURLY.get(instance_class, RDS_HOURLY[RDS_FALLBACK_CLASS])


def _rds_cost(node: GraphNode) -> float:
    instance_class = str(node.metadata.get("instance_class", "db.t3.micro"))
    copies = 2.0 if node.metadata.get("multi_az") is True else 1.0
    compute = _rds_hourly(instance_class) * HOURS_PER_MONTH * copies
    storage = _meta_float(node, "allocated_storage", 20.0) * RDS_GP_GB_MONTH * copies
    return compute + storage


def _ec2_cost(node: GraphNode) -> float:
    instance_type = str(node.metadata.get("instance_type", EC2_FALLBACK_TYPE))
    fallback = EC2_HOURLY[EC2_FALLBACK_TYPE]
    return EC2_HOURLY.get(instance_type, fallback) * HOURS_PER_MONTH


def _lambda_cost(node: GraphNode) -> float:
    memory_gb = _meta_float(node, "memory_size", 128.0) / 1024
    gb_seconds = LAMBDA_INVOCATIONS * LAMBDA_AVG_SECONDS * memory_gb
    rate = LAMBDA_GB_SECOND
    if node.metadata.get("architecture") == "arm64":
        rate *= 1 - GRAVITON_LAMBDA_RATE
    requests = LAMBDA_INVOCATIONS / 1_000_000 * LAMBDA_REQUEST_PER_MILLION
    return gb_seconds * rate + requests


def _nat_cost(node: GraphNode) -> float:
    data_gb = _meta_float(node, "data_processed_gb", NAT_DATA_GB)
    return NAT_HOURLY * HOURS_PER_MONTH + data_gb * NAT_DATA_PER_GB


def _lb_cost(node: GraphNode) -> float:
    if node.metadata.get("load_balancer_type") == "network":
        return NLB_HOURLY * HOURS_PER_MONTH
    return ALB_HOURLY * HOURS_PER_MONTH + ALB_LCU_MONTHLY


def _s3_cost(node: GraphNode) -> float:
    cost = S3_ASSUMED_GB * S3_GB_MONTH
    if node.metadata.get("intelligent_tiering") is True:
        cost *= 1 - S3_TIERING_RATE
    return cost


def _flat(amount: float) -> Callable[[GraphNode], float]:
    return lambda _node: amount


def _k8s_service_cost(node: GraphNode) -> float:
    return K8S_LB_MONTHLY if node.metadata.get("service_type") == "LoadBalancer" else 0


def gpu_month(model: str) -> float:
    """Monthly on-demand price of one accelerator (catalog fallback if unknown)."""
    hourly = GPU_HOURLY.get(model)
    return hourly * HOURS_PER_MONTH if hourly is not None else K8S_GPU_MONTH


def _k8s_workload_cost(node: GraphNode) -> float:
    replicas = _meta_float(node, "replicas", 1.0)
    cpu = _meta_float(node, "cpu_request_cores", 0.25) * K8S_VCPU_MONTH
    memory = _meta_float(node, "memory_request_gib", 0.5) * K8S_GIB_MONTH
    model = str(node.metadata.get("gpu_model", ""))
    gpu = _meta_float(node, "gpu_per_pod", 0.0) * gpu_month(model)
    return replicas * (cpu + memory + gpu)


def _opensearch_cost(node: GraphNode) -> float:
    instance_type = str(node.metadata.get("instance_type", OPENSEARCH_FALLBACK_TYPE))
    fallback = OPENSEARCH_HOURLY[OPENSEARCH_FALLBACK_TYPE]
    hourly = OPENSEARCH_HOURLY.get(instance_type, fallback)
    storage = _meta_float(node, "volume_size", 10.0) * OPENSEARCH_GB_MONTH
    count = _meta_float(node, "instance_count", 1.0)
    return count * (hourly * HOURS_PER_MONTH + storage)


def _gcs_cost(_node: GraphNode) -> float:
    return S3_ASSUMED_GB * GCS_GB_MONTH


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
    "aws_opensearch_domain": _opensearch_cost,
    "google_storage_bucket": _gcs_cost,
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
    index = max(SIZE_LADDER.index(size) - steps, SIZE_LADDER.index(RIGHTSIZE_FLOOR))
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
    if node.metadata.get("intelligent_tiering") is True:
        return "Intelligent-Tiering enabled; add lifecycle expiration rules.", 0.0
    return (
        "Enable S3 Intelligent-Tiering and lifecycle expiration.",
        node.monthly_cost_usd * S3_TIERING_RATE,
    )


def _k8s_service_hint(node: GraphNode, _: list[GraphNode]) -> Hint:
    return (
        "Route through the shared Ingress controller instead of a dedicated LB.",
        node.monthly_cost_usd,
    )


def _k8s_gpu_hint(node: GraphNode) -> Hint:
    replicas = _meta_float(node, "replicas", 1.0)
    model = str(node.metadata.get("gpu_model", "unknown")).upper()
    total = round(replicas * _meta_float(node, "gpu_per_pod", 0.0))
    if node.metadata.get("autoscaled") is True or replicas <= GPU_MIN_REPLICAS:
        return f"Pack {model} inference with MIG / time-slicing; right-size.", 0.0
    idle_share = (1 - GPU_MIN_REPLICAS / replicas) * GPU_AUTOSCALE_RATE
    hint = (
        f"{total}x {model} GPUs pinned by {round(replicas)} fixed replicas: scale on "
        "queue depth (KEDA/HPA, minReplicas=2) and trial L4 / MIG slices."
    )
    return hint, node.monthly_cost_usd * idle_share


def _k8s_workload_hint(node: GraphNode, _: list[GraphNode]) -> Hint:
    if _meta_float(node, "gpu_per_pod", 0.0) > 0:
        return _k8s_gpu_hint(node)
    replicas = _meta_float(node, "replicas", 1.0)
    if replicas <= 2:
        return "Set requests from VPA recommendations.", 0.0
    saving = node.monthly_cost_usd * (1 - 2 / replicas) / 2
    return "Use an HPA with minReplicas=2 instead of a fixed replica count.", saving


def _opensearch_hint(node: GraphNode, _: list[GraphNode]) -> Hint:
    return (
        "Cover steady vector-search nodes with Reserved Instances (~28%).",
        node.monthly_cost_usd * SAVINGS_PLAN_RATE,
    )


def _gcs_hint(node: GraphNode, _: list[GraphNode]) -> Hint:
    return (
        "Enable GCS Autoclass and lifecycle rules for cold corpus objects.",
        node.monthly_cost_usd * S3_TIERING_RATE,
    )


HINTS: dict[str, Callable[[GraphNode, list[GraphNode]], Hint]] = {
    "aws_opensearch_domain": _opensearch_hint,
    "google_storage_bucket": _gcs_hint,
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
