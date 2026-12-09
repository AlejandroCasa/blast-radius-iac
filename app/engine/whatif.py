"""Deterministic What-If remediation simulator.

A *toggle* is a named remediation (restrict ``0.0.0.0/0`` ingress, scope
``iam:*``, attach a ``NetworkPolicy``, right-size RDS, ...). Applying a set of
toggles transforms a copy of the analyzed graph -- clearing risk flags,
downgrading exposure, rewriting cost metadata, dropping eliminated attack-vector
edges, or merging redundant NAT Gateways / load balancers -- and then re-runs
:func:`app.engine.analyzer.analyze_graph`, so the simulated blast radius score,
attack paths, blast impacts, and FinOps summary come from the exact same
authoritative engine as the baseline.

Toggles are always applied in catalog order, so the outcome is independent of
the order (and duplicates) in which they were requested.
"""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

from app.engine.analyzer import Graph, analyze_graph
from app.engine.finops import NAT_DATA_GB, downsized_class, optimization_for
from app.engine.graph import NodeDraft, finalize_node, node_flags
from app.schemas import (
    AnalysisResult,
    Category,
    Exposure,
    GraphEdge,
    GraphNode,
    MetadataValue,
    SourceFormat,
    WhatIfCatalog,
    WhatIfCategory,
    WhatIfResponse,
    WhatIfToggle,
)

APPLIED_KEY = "whatif_applied"
EXPOSURE_FLAGS: frozenset[str] = frozenset(
    {
        "open_security_group",
        "open_database_port",
        "public_bucket",
        "public_database",
        "public_function_url",
        "public_instance",
        "public_load_balancer",
        "public_service",
        "public_ingress",
    }
)
ESCALATION_ACTIONS: frozenset[str] = frozenset(
    {"*", "iam:*", "iam:PassRole", "iam:CreateAccessKey"}
)
RDS_TYPES: frozenset[str] = frozenset({"aws_db_instance", "aws_rds_cluster"})
LB_TYPES: frozenset[str] = frozenset({"aws_lb", "aws_alb"})
NAT_TYPES: frozenset[str] = frozenset({"aws_nat_gateway"})
SCOPED_RESOURCE = "arn:aws:*:*:*:scoped-by-whatif"

Metadata = dict[str, MetadataValue]
EdgeKey = tuple[str, str]


class WhatIfError(ValueError):
    """Raised for unknown toggle ids (mapped to HTTP ``400`` by the API)."""


# --------------------------------------------------------------------------- #
# Mutable simulation workspace
# --------------------------------------------------------------------------- #


@dataclass
class Workspace:
    """Mutable copy of a graph that toggles transform in place."""

    nodes: dict[str, GraphNode]
    edges: dict[EdgeKey, GraphEdge]

    @classmethod
    def of(cls, nodes: Iterable[GraphNode], edges: Iterable[GraphEdge]) -> "Workspace":
        """Index nodes by id and edges by ``(source, target)``."""
        return cls(
            nodes={node.id: node for node in nodes},
            edges={(edge.source, edge.target): edge for edge in edges},
        )

    def sorted_nodes(self) -> list[GraphNode]:
        """Nodes in deterministic id order."""
        return [self.nodes[key] for key in sorted(self.nodes)]

    def sorted_edges(self) -> list[GraphEdge]:
        """Edges in deterministic ``(source, target)`` order."""
        return [self.edges[key] for key in sorted(self.edges)]

    def drop_edges(self, predicate: Callable[[GraphEdge], bool]) -> None:
        """Remove every edge matching ``predicate``."""
        self.edges = {k: e for k, e in self.edges.items() if not predicate(e)}

    def drop_nodes(self, node_ids: Iterable[str]) -> None:
        """Remove nodes and every edge touching them."""
        doomed = set(node_ids)
        for node_id in doomed:
            self.nodes.pop(node_id, None)
        self.drop_edges(lambda e: e.source in doomed or e.target in doomed)

    def merge_into(self, survivor: str, merged: Iterable[str]) -> None:
        """Fold ``merged`` nodes into ``survivor``, rewiring their edges."""
        absorbed = set(merged)
        for node_id in absorbed:
            self.nodes.pop(node_id, None)
        rewired: dict[EdgeKey, GraphEdge] = {}
        for key in sorted(self.edges):
            edge = self.edges[key]
            source = survivor if edge.source in absorbed else edge.source
            target = survivor if edge.target in absorbed else edge.target
            if source != target and (source, target) not in rewired:
                update = {"source": source, "target": target}
                rewired[(source, target)] = edge.model_copy(update=update)
        self.edges = rewired


def remediate_node(
    node: GraphNode,
    toggle_id: str,
    *,
    remove_flags: frozenset[str] = frozenset(),
    exposure: Exposure | None = None,
    category: Category | None = None,
    metadata: Mapping[str, MetadataValue] | None = None,
) -> GraphNode:
    """Rebuild a node with flags cleared, then re-score it like the parsers do."""
    meta: Metadata = {k: v for k, v in node.metadata.items() if k != "risk_flags"}
    meta.update(metadata or {})
    applied = [t for t in str(meta.get(APPLIED_KEY, "")).split(",") if t]
    meta[APPLIED_KEY] = ",".join(sorted({*applied, toggle_id}))
    draft = NodeDraft(
        id=node.id,
        label=node.label,
        resource_type=node.resource_type,
        provider=node.provider,
        category=category or node.category,
        exposure=exposure or node.exposure,
        flags=[flag for flag in node_flags(node) if flag not in remove_flags],
        metadata=meta,
    )
    return finalize_node(draft).model_copy(
        update={"monthly_cost_usd": node.monthly_cost_usd}
    )


# --------------------------------------------------------------------------- #
# Toggle specifications
# --------------------------------------------------------------------------- #

Targets = Callable[[Workspace], list[str]]
Apply = Callable[[Workspace, list[str]], None]
MetadataFor = Callable[[GraphNode], Metadata]
EdgeRule = Callable[[GraphEdge, frozenset[str], Workspace], bool]
NodeFilter = Callable[[GraphNode], bool]


def _no_metadata(_: GraphNode) -> Metadata:
    return {}


def _any_node(_: GraphNode) -> bool:
    return True


@dataclass(frozen=True)
class ToggleSpec:
    """A catalog entry: how to find affected nodes and how to remediate them."""

    id: str
    label: str
    category: WhatIfCategory
    description: str
    targets: Targets
    apply: Apply


@dataclass(frozen=True)
class FlagFix:
    """Declarative remediation that clears risk flags on matching nodes."""

    flags: frozenset[str]
    metadata: MetadataFor = field(default=_no_metadata)
    exposure: Exposure | None = None
    drop_edge: EdgeRule | None = None
    node_filter: NodeFilter = field(default=_any_node)

    def targets(self, ws: Workspace) -> list[str]:
        """Ids of nodes carrying any of the flags (and passing the filter)."""
        return sorted(
            node.id
            for node in ws.nodes.values()
            if self.flags & set(node_flags(node)) and self.node_filter(node)
        )

    def exposure_for(self, node: GraphNode) -> Exposure | None:
        """Downgrade public exposure only once no exposing flag remains."""
        if self.exposure is None or node.exposure != "public":
            return None
        residual = set(node_flags(node)) - self.flags
        return None if residual & EXPOSURE_FLAGS else self.exposure

    def run(self, toggle_id: str, ws: Workspace, node_ids: list[str]) -> None:
        """Remediate every target node, then drop eliminated attack edges."""
        for node_id in node_ids:
            node = ws.nodes[node_id]
            ws.nodes[node_id] = remediate_node(
                node,
                toggle_id,
                remove_flags=self.flags,
                exposure=self.exposure_for(node),
                metadata=self.metadata(node),
            )
        rule = self.drop_edge
        if rule is not None:
            chosen = frozenset(node_ids)
            ws.drop_edges(lambda edge: rule(edge, chosen, ws))


def flag_toggle(
    toggle_id: str,
    label: str,
    category: WhatIfCategory,
    description: str,
    fix: FlagFix,
) -> ToggleSpec:
    """Build a ``ToggleSpec`` backed by a declarative ``FlagFix``."""

    def apply(ws: Workspace, node_ids: list[str]) -> None:
        fix.run(toggle_id, ws, node_ids)

    return ToggleSpec(toggle_id, label, category, description, fix.targets, apply)


def _static(**values: MetadataValue) -> MetadataFor:
    def metadata(_: GraphNode) -> Metadata:
        return dict(values)

    return metadata


def _actions(edge: GraphEdge) -> set[str]:
    return {action.strip() for action in edge.label.split(",")}


def _escalation_edge(edge: GraphEdge, chosen: frozenset[str], _: Workspace) -> bool:
    return edge.source in chosen and bool(_actions(edge) & ESCALATION_ACTIONS)


def _scoped_policy(node: GraphNode) -> Metadata:
    actions = str(node.metadata.get("actions", "")).split(",")
    resources = str(node.metadata.get("policy_resources", "")).split(",")
    return {
        "actions": ",".join(a for a in actions if a and a not in ESCALATION_ACTIONS),
        "policy_resources": ",".join(
            SCOPED_RESOURCE if r == "*" else r for r in resources if r
        ),
    }


def _exposes_edge(edge: GraphEdge, chosen: frozenset[str], _: Workspace) -> bool:
    return edge.source in chosen and edge.relation == "exposes"


def _token_edge(edge: GraphEdge, chosen: frozenset[str], _: Workspace) -> bool:
    return edge.source in chosen and edge.label == "mounts service account token"


def _lateral_pod_edge(edge: GraphEdge, chosen: frozenset[str], ws: Workspace) -> bool:
    source = ws.nodes.get(edge.source)
    return (
        edge.target in chosen
        and source is not None
        and source.category == "k8s_workload"
    )


def _secrets_edge(edge: GraphEdge, chosen: frozenset[str], _: Workspace) -> bool:
    return edge.source in chosen and edge.label == "secrets access"


def _scopable_role(node: GraphNode) -> bool:
    """Built-in ``cluster-admin`` cannot be scoped; revoke its bindings instead."""
    return node.metadata.get("name") != "cluster-admin"


SECURITY_TOGGLES: tuple[ToggleSpec, ...] = (
    flag_toggle(
        "restrict-open-ingress",
        "Restrict 0.0.0.0/0 and ::/0 ingress",
        "security",
        "Replace internet-wide security group rules with VPC-internal CIDRs.",
        FlagFix(
            flags=frozenset({"open_security_group", "open_database_port"}),
            metadata=_static(ingress_scope="vpc-cidr", open_sensitive_ports=""),
            exposure="internal",
        ),
    ),
    flag_toggle(
        "scope-wildcard-iam",
        "Scope wildcard IAM to least privilege",
        "security",
        "Drop iam:* / PassRole escalation grants and pin Resource to explicit ARNs.",
        FlagFix(
            flags=frozenset(
                {
                    "wildcard_iam_action",
                    "wildcard_iam_resource",
                    "iam_privilege_escalation",
                }
            ),
            metadata=_scoped_policy,
            drop_edge=_escalation_edge,
        ),
    ),
    flag_toggle(
        "require-lambda-sigv4",
        "Require SigV4 auth on Lambda Function URLs",
        "security",
        "Switch authorization_type from NONE to AWS_IAM (SigV4-signed callers).",
        FlagFix(
            flags=frozenset({"public_function_url"}),
            metadata=_static(authorization_type="AWS_IAM"),
            exposure="restricted",
        ),
    ),
    flag_toggle(
        "block-public-s3",
        "Block public S3 access",
        "security",
        "Enable all four S3 Public Access Block settings and revoke public ACLs.",
        FlagFix(
            flags=frozenset({"public_bucket"}),
            metadata=_static(acl="private", fully_blocks_public_access=True),
            exposure="internal",
            drop_edge=_exposes_edge,
        ),
    ),
    flag_toggle(
        "encrypt-storage",
        "Enforce storage encryption at rest",
        "security",
        "Set storage_encrypted = true with a customer-managed KMS key.",
        FlagFix(
            flags=frozenset({"unencrypted_storage"}),
            metadata=_static(storage_encrypted=True),
        ),
    ),
    flag_toggle(
        "private-database",
        "Make RDS instances private",
        "security",
        "Set publicly_accessible = false and reach the database via private subnets.",
        FlagFix(
            flags=frozenset({"public_database"}),
            metadata=_static(publicly_accessible=False),
            exposure="internal",
        ),
    ),
    flag_toggle(
        "private-instance",
        "Remove public IPs from EC2 instances",
        "security",
        "Disable associate_public_ip_address and front instances with a load balancer.",
        FlagFix(
            flags=frozenset({"public_instance"}),
            metadata=_static(associate_public_ip_address=False),
            exposure="internal",
        ),
    ),
    flag_toggle(
        "waf-on-alb",
        "Attach AWS WAF to public load balancers",
        "security",
        "Associate a managed-rules WAF web ACL with every internet-facing ALB.",
        FlagFix(
            flags=frozenset({"public_load_balancer"}),
            metadata=_static(waf_web_acl=True),
        ),
    ),
    flag_toggle(
        "attach-network-policy",
        "Attach Kubernetes NetworkPolicy",
        "security",
        "Apply a default-deny NetworkPolicy that only admits the ingress controller.",
        FlagFix(
            flags=frozenset({"missing_network_policy"}),
            metadata=_static(network_policy=True),
            drop_edge=_lateral_pod_edge,
        ),
    ),
    flag_toggle(
        "harden-pod-security",
        "Enforce restricted Pod Security",
        "security",
        "Drop privileged mode and require runAsNonRoot on every container.",
        FlagFix(
            flags=frozenset({"privileged_container", "runs_as_root"}),
            metadata=_static(privileged=False, run_as_non_root=True),
        ),
    ),
    flag_toggle(
        "disable-sa-token-automount",
        "Disable service account token automount",
        "security",
        "Set automountServiceAccountToken: false on workloads that never call the API.",
        FlagFix(
            flags=frozenset({"automount_sa_token"}),
            metadata=_static(automount_service_account_token=False),
            drop_edge=_token_edge,
        ),
    ),
    flag_toggle(
        "scope-rbac-secrets",
        "Scope RBAC wildcards and secret reads",
        "security",
        "Replace '*' verbs/resources and cluster-wide secret reads with named rules.",
        FlagFix(
            flags=frozenset({"rbac_wildcard", "rbac_secrets_access", "cluster_admin"}),
            metadata=_static(secrets_write=False),
            drop_edge=_secrets_edge,
            node_filter=_scopable_role,
        ),
    ),
    flag_toggle(
        "restrict-k8s-public-exposure",
        "Restrict public Kubernetes Ingress / Services",
        "security",
        "Serve through an internal ingress class or internal load balancer only.",
        FlagFix(
            flags=frozenset({"public_ingress", "public_service"}),
            metadata=_static(internal_only=True),
            exposure="internal",
        ),
    ),
)


# --------------------------------------------------------------------------- #
# Structural and FinOps toggles
# --------------------------------------------------------------------------- #


def _cluster_admin_grants(ws: Workspace) -> list[EdgeKey]:
    return sorted(
        key
        for key, edge in ws.edges.items()
        if edge.relation == "grants"
        and "cluster_admin" in node_flags(ws.nodes[edge.target])
        and ws.nodes[edge.source].category == "k8s_rbac"
    )


def _cluster_admin_targets(ws: Workspace) -> list[str]:
    return sorted({source for source, _ in _cluster_admin_grants(ws)})


def _revoke_cluster_admin(ws: Workspace, node_ids: list[str]) -> None:
    chosen = set(node_ids)
    for key in _cluster_admin_grants(ws):
        if key[0] in chosen:
            del ws.edges[key]
    for node_id in node_ids:
        ws.nodes[node_id] = remediate_node(
            ws.nodes[node_id],
            "revoke-cluster-admin",
            metadata={"role_ref": "Role/namespaced-read-only"},
        )


def _shared_ingress_targets(ws: Workspace) -> list[str]:
    return sorted(
        node.id
        for node in ws.nodes.values()
        if node.metadata.get("service_type") == "LoadBalancer"
    )


def _shared_ingress(ws: Workspace, node_ids: list[str]) -> None:
    for node_id in node_ids:
        ws.nodes[node_id] = remediate_node(
            ws.nodes[node_id],
            "shared-ingress",
            remove_flags=frozenset({"public_service"}),
            exposure="internal",
            category="network",
            metadata={"service_type": "ClusterIP"},
        )


def _rds_targets(ws: Workspace) -> list[str]:
    nodes = list(ws.nodes.values())
    return sorted(
        node.id
        for node in nodes
        if node.resource_type in RDS_TYPES and optimization_for(node, nodes)[1] > 0
    )


def _rightsize_rds(ws: Workspace, node_ids: list[str]) -> None:
    for node_id in node_ids:
        node = ws.nodes[node_id]
        current = str(node.metadata.get("instance_class", ""))
        ws.nodes[node_id] = remediate_node(
            node,
            "rightsize-rds",
            metadata={"instance_class": downsized_class(current) or current},
        )


def _of_type(ws: Workspace, types: frozenset[str]) -> list[str]:
    return sorted(n.id for n in ws.nodes.values() if n.resource_type in types)


def _redundant(types: frozenset[str]) -> Targets:
    def targets(ws: Workspace) -> list[str]:
        return _of_type(ws, types)[1:]

    return targets


def _dedicated_eips(ws: Workspace, nat_ids: list[str]) -> list[str]:
    """Elastic IPs referenced only by the NAT Gateways being removed."""
    owners: dict[str, set[str]] = {}
    for edge in ws.edges.values():
        if ws.nodes[edge.target].resource_type == "aws_eip":
            owners.setdefault(edge.target, set()).add(edge.source)
    return sorted(eip for eip, refs in owners.items() if refs <= set(nat_ids))


def _data_gb(node: GraphNode) -> float:
    value = node.metadata.get("data_processed_gb", NAT_DATA_GB)
    return float(value) if isinstance(value, int | float) else NAT_DATA_GB


def _consolidate(toggle_id: str, types: frozenset[str]) -> Apply:
    """Merge redundant resources into the first (by id); NAT keeps all traffic."""

    def apply(ws: Workspace, node_ids: list[str]) -> None:
        survivor = _of_type(ws, types)[0]
        metadata: Metadata = {"consolidated_count": len(node_ids) + 1}
        if types == NAT_TYPES:
            group = [ws.nodes[n] for n in [survivor, *node_ids]]
            metadata["data_processed_gb"] = sum(_data_gb(n) for n in group)
            ws.drop_nodes(_dedicated_eips(ws, node_ids))
        ws.merge_into(survivor, node_ids)
        ws.nodes[survivor] = remediate_node(
            ws.nodes[survivor], toggle_id, metadata=metadata
        )

    return apply


def _metadata_targets(resource_type: str, key: str, goal: MetadataValue) -> Targets:
    def targets(ws: Workspace) -> list[str]:
        return sorted(
            node.id
            for node in ws.nodes.values()
            if node.resource_type == resource_type and node.metadata.get(key) != goal
        )

    return targets


def _set_metadata(toggle_id: str, key: str, goal: MetadataValue) -> Apply:
    def apply(ws: Workspace, node_ids: list[str]) -> None:
        for node_id in node_ids:
            ws.nodes[node_id] = remediate_node(
                ws.nodes[node_id], toggle_id, metadata={key: goal}
            )

    return apply


STRUCTURAL_TOGGLES: tuple[ToggleSpec, ...] = (
    ToggleSpec(
        id="revoke-cluster-admin",
        label="Replace cluster-admin bindings",
        category="security",
        description="Rebind workloads to a namespaced read-only Role instead.",
        targets=_cluster_admin_targets,
        apply=_revoke_cluster_admin,
    ),
    ToggleSpec(
        id="shared-ingress",
        label="Use shared Ingress instead of LoadBalancer Services",
        category="both",
        description="Convert LoadBalancer Services to ClusterIP behind one Ingress.",
        targets=_shared_ingress_targets,
        apply=_shared_ingress,
    ),
    ToggleSpec(
        id="rightsize-rds",
        label="Right-size oversized RDS instances",
        category="finops",
        description="Step oversized instance classes down two sizes in-family.",
        targets=_rds_targets,
        apply=_rightsize_rds,
    ),
    ToggleSpec(
        id="consolidate-nat",
        label="Consolidate redundant NAT Gateways",
        category="finops",
        description="Route egress through one NAT Gateway and release the spare EIPs.",
        targets=_redundant(NAT_TYPES),
        apply=_consolidate("consolidate-nat", NAT_TYPES),
    ),
    ToggleSpec(
        id="consolidate-alb",
        label="Consolidate redundant load balancers",
        category="finops",
        description="Serve every app from one ALB using host-based listener rules.",
        targets=_redundant(LB_TYPES),
        apply=_consolidate("consolidate-alb", LB_TYPES),
    ),
    ToggleSpec(
        id="graviton-lambda",
        label="Switch Lambda to arm64 (Graviton)",
        category="finops",
        description="Run functions on arm64 for lower GB-second pricing.",
        targets=_metadata_targets("aws_lambda_function", "architecture", "arm64"),
        apply=_set_metadata("graviton-lambda", "architecture", "arm64"),
    ),
    ToggleSpec(
        id="s3-intelligent-tiering",
        label="Enable S3 Intelligent-Tiering",
        category="finops",
        description="Move infrequently accessed objects to cheaper tiers.",
        targets=_metadata_targets("aws_s3_bucket", "intelligent_tiering", True),
        apply=_set_metadata("s3-intelligent-tiering", "intelligent_tiering", True),
    ),
)

TOGGLES: tuple[ToggleSpec, ...] = SECURITY_TOGGLES + STRUCTURAL_TOGGLES
TOGGLE_INDEX: dict[str, ToggleSpec] = {spec.id: spec for spec in TOGGLES}
TOGGLE_ORDER: dict[str, int] = {spec.id: index for index, spec in enumerate(TOGGLES)}


# --------------------------------------------------------------------------- #
# Simulation
# --------------------------------------------------------------------------- #


def canonical_toggles(toggle_ids: Iterable[str]) -> list[str]:
    """De-duplicate and sort toggle ids in catalog order; reject unknown ids."""
    requested = set(toggle_ids)
    unknown = sorted(requested - TOGGLE_INDEX.keys())
    if unknown:
        raise WhatIfError(f"unknown what-if toggle(s): {', '.join(unknown)}")
    return sorted(requested, key=TOGGLE_ORDER.__getitem__)


def _workspace(source: AnalysisResult | Graph) -> Workspace:
    if isinstance(source, Graph):
        return Workspace.of(source.nodes.values(), source.edges)
    return Workspace.of(source.nodes, source.edges)


def apply_toggles(ws: Workspace, toggle_ids: Iterable[str]) -> list[str]:
    """Apply toggles in catalog order; return those that changed the graph."""
    applied: list[str] = []
    for toggle_id in canonical_toggles(toggle_ids):
        spec = TOGGLE_INDEX[toggle_id]
        targets = spec.targets(ws)
        if targets:
            spec.apply(ws, targets)
            applied.append(toggle_id)
    return applied


def simulate_whatif(
    source: AnalysisResult | Graph,
    toggle_ids: Iterable[str],
    *,
    scenario_name: str = "custom",
    source_format: SourceFormat = "terraform_json",
) -> AnalysisResult:
    """Apply remediation toggles and re-run the authoritative analysis.

    ``scenario_name`` / ``source_format`` are only used for a bare ``Graph``;
    an ``AnalysisResult`` keeps its own.
    """
    ws = _workspace(source)
    apply_toggles(ws, toggle_ids)
    if isinstance(source, AnalysisResult):
        scenario_name, source_format = source.scenario_name, source.source_format
    return analyze_graph(
        scenario_name, source_format, ws.sorted_nodes(), ws.sorted_edges()
    )


def _cost(result: AnalysisResult) -> float:
    return result.finops.total_monthly_cost_usd


def _savings(baseline: AnalysisResult, simulated: AnalysisResult) -> float:
    return round(_cost(baseline) - _cost(simulated), 2)


def _estimate(baseline: AnalysisResult, spec: ToggleSpec) -> WhatIfToggle | None:
    targets = spec.targets(_workspace(baseline))
    if not targets:
        return None
    simulated = simulate_whatif(baseline, [spec.id])
    return WhatIfToggle(
        id=spec.id,
        label=spec.label,
        category=spec.category,
        description=spec.description,
        affected_node_ids=targets,
        estimated_score_delta=(
            simulated.blast_radius_score - baseline.blast_radius_score
        ),
        estimated_savings_usd=_savings(baseline, simulated),
    )


def list_whatif_toggles(result: AnalysisResult) -> list[WhatIfToggle]:
    """Every toggle that applies to ``result``, with single-toggle estimates."""
    estimates = (_estimate(result, spec) for spec in TOGGLES)
    return [toggle for toggle in estimates if toggle is not None]


def whatif_catalog(
    result: AnalysisResult, toggles: list[WhatIfToggle] | None = None
) -> WhatIfCatalog:
    """Baseline summary plus available toggles (computed unless supplied)."""
    return WhatIfCatalog(
        scenario_name=result.scenario_name,
        baseline_score=result.blast_radius_score,
        baseline_attack_path_count=len(result.attack_paths),
        baseline_monthly_cost_usd=_cost(result),
        available_toggles=list_whatif_toggles(result) if toggles is None else toggles,
    )


def _is_subchain(outer: tuple[str, ...], inner: tuple[str, ...]) -> bool:
    width = len(inner)
    return any(outer[i : i + width] == inner for i in range(len(outer) - width + 1))


def resolved_paths(baseline: AnalysisResult, simulated: AnalysisResult) -> list[str]:
    """Baseline attack-path ids with no surviving (sub-)chain in the simulation.

    A baseline path whose tail is still exploitable from a new entrypoint
    (e.g. the security group hop was closed but the ALB stays public) persists.
    """
    remaining = [tuple(path.nodes) for path in simulated.attack_paths]
    return [
        path.id
        for path in baseline.attack_paths
        if not any(_is_subchain(tuple(path.nodes), chain) for chain in remaining)
    ]


def run_whatif(
    baseline: AnalysisResult,
    toggle_ids: Iterable[str],
    toggles: list[WhatIfToggle] | None = None,
) -> WhatIfResponse:
    """Full What-If comparison of ``baseline`` against the remediated graph.

    Requested toggles that do not apply to the baseline are ignored and omitted
    from ``active_toggles``; unknown ids raise :class:`WhatIfError`.
    """
    requested = canonical_toggles(toggle_ids)
    available = list_whatif_toggles(baseline) if toggles is None else toggles
    applicable = {toggle.id for toggle in available}
    active = [toggle_id for toggle_id in requested if toggle_id in applicable]
    simulated = simulate_whatif(baseline, active)
    return WhatIfResponse(
        scenario_name=baseline.scenario_name,
        baseline_score=baseline.blast_radius_score,
        simulated_score=simulated.blast_radius_score,
        score_delta=simulated.blast_radius_score - baseline.blast_radius_score,
        baseline_attack_path_count=len(baseline.attack_paths),
        simulated_attack_path_count=len(simulated.attack_paths),
        baseline_monthly_cost_usd=_cost(baseline),
        simulated_monthly_cost_usd=_cost(simulated),
        monthly_savings_usd=_savings(baseline, simulated),
        resolved_path_ids=resolved_paths(baseline, simulated),
        available_toggles=available,
        active_toggles=active,
        simulated=simulated,
    )
