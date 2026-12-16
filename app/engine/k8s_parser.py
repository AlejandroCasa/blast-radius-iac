"""Deterministic parser for multi-document Kubernetes YAML manifests."""

import math
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

import yaml

from app.engine.graph import GraphBuilder, NodeDraft
from app.schemas import Category, Exposure, GraphEdge, GraphNode, Relation

JSONDict = dict[str, Any]

CLUSTER_SCOPE = "cluster"
CLUSTER_SCOPED_KINDS: frozenset[str] = frozenset({"ClusterRole", "ClusterRoleBinding"})
WORKLOAD_KINDS: frozenset[str] = frozenset(
    {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "Pod", "CronJob"}
)
READ_VERBS: frozenset[str] = frozenset({"get", "list", "watch", "*"})
WRITE_VERBS: frozenset[str] = frozenset(
    {"create", "update", "patch", "delete", "deletecollection", "*"}
)
CPU_DEFAULT_CORES = 0.25
MEMORY_DEFAULT_GIB = 0.5
WORKLOAD_IDENTITY_ANNOTATIONS: dict[str, str] = {
    "eks.amazonaws.com/role-arn": "irsa_role_arn",
    "iam.gke.io/gcp-service-account": "gcp_service_account",
    "azure.workload.identity/client-id": "azure_client_id",
}
ROLE_ARN_NAME = re.compile(r":role/(?:.*/)?([^/]+)$")
GPU_RESOURCE_KEYS: tuple[str, ...] = ("nvidia.com/gpu", "amd.com/gpu")
GPU_MODEL_LABELS: tuple[str, ...] = (
    "nvidia.com/gpu.product",
    "cloud.google.com/gke-accelerator",
    "karpenter.k8s.aws/instance-gpu-name",
    "accelerator",
)
# Most specific first: ``l40s`` must win over ``l4``.
GPU_MODELS: tuple[str, ...] = ("h100", "a100", "l40s", "a10g", "l4", "t4")
GPU_UNKNOWN_MODEL = "unknown"
GPU_FIXED_REPLICA_LIMIT = 2
AUTOSCALER_KINDS: frozenset[str] = frozenset(
    {"HorizontalPodAutoscaler", "ScaledObject"}
)
MEMORY_UNITS: dict[str, float] = {
    "Ki": 1 / (1024 * 1024),
    "Mi": 1 / 1024,
    "Gi": 1.0,
    "Ti": 1024.0,
    "K": 1e3 / 1024**3,
    "M": 1e6 / 1024**3,
    "G": 1e9 / 1024**3,
}


class KubernetesManifestError(ValueError):
    """Raised when a payload is not a usable Kubernetes manifest set."""


@dataclass
class WorkloadInfo:
    """Pod-level facts needed for edge inference after all docs are read."""

    node_id: str
    namespace: str
    labels: dict[str, str]
    service_account: str
    automount: bool | None
    secret_refs: list[str]


@dataclass
class ParseState:
    """Accumulated graph plus side tables used by post-processing passes."""

    builder: GraphBuilder = field(default_factory=GraphBuilder)
    workloads: list[WorkloadInfo] = field(default_factory=list)
    services: list[tuple[str, str, dict[str, str]]] = field(default_factory=list)
    ingress_backends: list[tuple[str, str, list[str]]] = field(default_factory=list)
    bindings: list[tuple[str, JSONDict]] = field(default_factory=list)
    policies: list[tuple[str, dict[str, str]]] = field(default_factory=list)
    autoscaled: set[tuple[str, str]] = field(default_factory=set)


# --------------------------------------------------------------------------- #
# Generic helpers
# --------------------------------------------------------------------------- #


def _as_dict(value: object) -> JSONDict:
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _labels(value: object) -> dict[str, str]:
    return {str(k): str(v) for k, v in _as_dict(value).items()}


def k8s_id(kind: str, namespace: str, name: str) -> str:
    """Deterministic, URL-path-safe node id for a Kubernetes object."""
    return f"k8s:{kind.lower()}:{namespace}:{name}"


def _namespace_of(doc: JSONDict) -> str:
    if str(doc.get("kind")) in CLUSTER_SCOPED_KINDS:
        return CLUSTER_SCOPE
    return str(_as_dict(doc.get("metadata")).get("namespace") or "default")


def _name_of(doc: JSONDict) -> str:
    return str(_as_dict(doc.get("metadata")).get("name") or "unnamed")


def _draft(
    doc: JSONDict, category: Category, exposure: Exposure = "internal"
) -> NodeDraft:
    kind, namespace, name = str(doc["kind"]), _namespace_of(doc), _name_of(doc)
    return NodeDraft(
        id=k8s_id(kind, namespace, name),
        label=f"{kind}/{name}",
        resource_type=kind,
        provider="kubernetes",
        category=category,
        exposure=exposure,
        metadata={"kind": kind, "name": name, "namespace": namespace},
    )


def _finite_float(
    text: str, default: float, scale: float = 1.0, divisor: float = 1.0
) -> float:
    """``float(text) * scale / divisor``, or ``default`` if malformed/non-finite."""
    try:
        value = float(text) * scale / divisor
    except ValueError:
        return default
    return value if math.isfinite(value) else default


def parse_quantity_cpu(value: object) -> float:
    """Convert a CPU quantity (``500m``, ``2``) to cores."""
    text = str(value).strip()
    if text.endswith("m"):
        return _finite_float(text[:-1], CPU_DEFAULT_CORES, divisor=1000)
    return _finite_float(text, CPU_DEFAULT_CORES)


def parse_quantity_memory(value: object) -> float:
    """Convert a memory quantity (``512Mi``, ``2Gi``, ``1G``) to GiB."""
    text = str(value).strip()
    for suffix in sorted(MEMORY_UNITS, key=len, reverse=True):
        if text.endswith(suffix):
            return _finite_float(
                text[: -len(suffix)], MEMORY_DEFAULT_GIB, scale=MEMORY_UNITS[suffix]
            )
    return _finite_float(text, MEMORY_DEFAULT_GIB, divisor=1024**3)


# --------------------------------------------------------------------------- #
# Document loading
# --------------------------------------------------------------------------- #


def _expand(doc: object) -> Iterator[JSONDict]:
    data = _as_dict(doc)
    if data.get("kind") == "List":
        for item in _as_list(data.get("items")):
            yield from _expand(item)
    elif data.get("kind") and data.get("metadata"):
        yield data


def load_documents(payload: str) -> list[JSONDict]:
    """Safely load every Kubernetes object from a multi-document YAML string."""
    try:
        raw_docs = list(yaml.safe_load_all(payload))
    except yaml.YAMLError as exc:
        raise KubernetesManifestError(f"invalid YAML: {exc}") from exc
    except RecursionError as exc:
        raise KubernetesManifestError("invalid YAML: nesting is too deep") from exc
    return [doc for raw in raw_docs for doc in _expand(raw)]


# --------------------------------------------------------------------------- #
# Per-kind handlers
# --------------------------------------------------------------------------- #


def _ingress_backend_names(spec: JSONDict) -> list[str]:
    backends = [_as_dict(spec.get("defaultBackend")), _as_dict(spec.get("backend"))]
    for rule in _as_list(spec.get("rules")):
        for path in _as_list(_as_dict(_as_dict(rule).get("http")).get("paths")):
            backends.append(_as_dict(_as_dict(path).get("backend")))
    names = [_backend_name(backend) for backend in backends]
    return sorted({name for name in names if name})


def _backend_name(backend: JSONDict) -> str:
    service = _as_dict(backend.get("service"))
    return str(service.get("name") or backend.get("serviceName") or "")


def _handle_ingress(state: ParseState, doc: JSONDict) -> None:
    draft = state.builder.add(_draft(doc, "ingress", "public"))
    spec = _as_dict(doc.get("spec"))
    hosts = [str(_as_dict(r).get("host", "*")) for r in _as_list(spec.get("rules"))]
    draft.metadata["hosts"] = ",".join(hosts) or "*"
    draft.metadata["tls"] = bool(_as_list(spec.get("tls")))
    draft.flag("public_ingress")
    namespace = str(draft.metadata["namespace"])
    state.ingress_backends.append((draft.id, namespace, _ingress_backend_names(spec)))


def _handle_service(state: ParseState, doc: JSONDict) -> None:
    spec = _as_dict(doc.get("spec"))
    service_type = str(spec.get("type") or "ClusterIP")
    public = service_type in {"LoadBalancer", "NodePort"}
    draft = _draft(doc, "ingress" if public else "network")
    draft.metadata["service_type"] = service_type
    if public:
        draft.exposure = "public"
        draft.flag("public_service")
    state.builder.add(draft)
    selector = _labels(spec.get("selector"))
    state.services.append((draft.id, str(draft.metadata["namespace"]), selector))


def _pod_template(doc: JSONDict) -> JSONDict:
    if doc["kind"] == "Pod":
        return doc
    spec = _as_dict(doc.get("spec"))
    if doc["kind"] == "CronJob":
        spec = _as_dict(_as_dict(spec.get("jobTemplate")).get("spec"))
    return _as_dict(spec.get("template"))


def _containers(pod_spec: JSONDict) -> list[JSONDict]:
    containers = _as_list(pod_spec.get("containers"))
    init_containers = _as_list(pod_spec.get("initContainers"))
    return [_as_dict(item) for item in containers + init_containers]


def _secret_refs(pod_spec: JSONDict) -> list[str]:
    refs: set[str] = set()
    for container in _containers(pod_spec):
        for env in _as_list(container.get("env")):
            ref = _as_dict(_as_dict(_as_dict(env).get("valueFrom")).get("secretKeyRef"))
            refs.add(str(ref.get("name", "")))
        for source in _as_list(container.get("envFrom")):
            refs.add(str(_as_dict(_as_dict(source).get("secretRef")).get("name", "")))
    for volume in _as_list(pod_spec.get("volumes")):
        refs.add(str(_as_dict(_as_dict(volume).get("secret")).get("secretName", "")))
    return sorted(ref for ref in refs if ref)


def _container_security(draft: NodeDraft, pod_spec: JSONDict) -> None:
    pod_ctx = _as_dict(pod_spec.get("securityContext"))
    for container in _containers(pod_spec):
        ctx = _as_dict(container.get("securityContext"))
        if ctx.get("privileged") is True:
            draft.flag("privileged_container")
        non_root = ctx.get("runAsNonRoot", pod_ctx.get("runAsNonRoot"))
        if non_root is not True or ctx.get("runAsUser") == 0:
            draft.flag("runs_as_root")


def _resource_requests(draft: NodeDraft, pod_spec: JSONDict) -> None:
    cpu = 0.0
    memory = 0.0
    for container in _containers(pod_spec):
        res_requests = _as_dict(_as_dict(container.get("resources")).get("requests"))
        cpu += parse_quantity_cpu(res_requests.get("cpu", CPU_DEFAULT_CORES))
        memory += parse_quantity_memory(res_requests.get("memory", "512Mi"))
    draft.metadata["cpu_request_cores"] = round(cpu, 3)
    draft.metadata["memory_request_gib"] = round(memory, 3)


def _gpu_quantity(container: JSONDict, key: str) -> int:
    resources = _as_dict(container.get("resources"))
    requested = _as_dict(resources.get("requests"))
    raw = _as_dict(resources.get("limits")).get(key, requested.get(key, 0))
    try:
        return max(int(str(raw)), 0)
    except ValueError:
        return 0


def gpu_model(pod_spec: JSONDict) -> str:
    """Normalized accelerator model from well-known node selector labels."""
    selector = _labels(pod_spec.get("nodeSelector"))
    for label in GPU_MODEL_LABELS:
        value = selector.get(label, "").lower()
        match = next((model for model in GPU_MODELS if model in value), None)
        if match is not None:
            return match
    return GPU_UNKNOWN_MODEL


def _gpu_requests(draft: NodeDraft, pod_spec: JSONDict) -> None:
    gpus = sum(
        _gpu_quantity(container, key)
        for container in _containers(pod_spec)
        for key in GPU_RESOURCE_KEYS
    )
    if gpus:
        draft.metadata["gpu_per_pod"] = gpus
        draft.metadata["gpu_model"] = gpu_model(pod_spec)


def _replicas(doc: JSONDict) -> int:
    if doc["kind"] in {"Pod", "Job", "CronJob"}:
        return 1
    raw = _as_dict(doc.get("spec")).get("replicas", 1)
    return raw if isinstance(raw, int) and not isinstance(raw, bool) else 1


def _handle_workload(state: ParseState, doc: JSONDict) -> None:
    draft = state.builder.add(_draft(doc, "k8s_workload"))
    template = _pod_template(doc)
    pod_spec = _as_dict(template.get("spec"))
    _container_security(draft, pod_spec)
    _resource_requests(draft, pod_spec)
    _gpu_requests(draft, pod_spec)
    draft.metadata["replicas"] = _replicas(doc)
    service_account = str(
        pod_spec.get("serviceAccountName")
        or pod_spec.get("serviceAccount")
        or "default"
    )
    draft.metadata["service_account"] = service_account
    automount = pod_spec.get("automountServiceAccountToken")
    state.workloads.append(
        WorkloadInfo(
            node_id=draft.id,
            namespace=str(draft.metadata["namespace"]),
            labels=_labels(_as_dict(template.get("metadata")).get("labels")),
            service_account=service_account,
            automount=automount if isinstance(automount, bool) else None,
            secret_refs=_secret_refs(pod_spec),
        )
    )


def role_name_from_arn(arn: str) -> str:
    """IAM role name from a role ARN (``arn:aws:iam::1:role/path/name``)."""
    match = ROLE_ARN_NAME.search(arn.strip())
    return match.group(1) if match else ""


def _record_workload_identity(draft: NodeDraft, doc: JSONDict) -> None:
    """Copy IRSA / GKE / Azure workload identity annotations into metadata."""
    annotations = _labels(_as_dict(doc.get("metadata")).get("annotations"))
    for annotation, key in WORKLOAD_IDENTITY_ANNOTATIONS.items():
        value = annotations.get(annotation, "").strip()
        if value:
            draft.metadata[key] = value
    role_name = role_name_from_arn(str(draft.metadata.get("irsa_role_arn", "")))
    if role_name:
        draft.metadata["irsa_role_name"] = role_name


def _handle_service_account(state: ParseState, doc: JSONDict) -> None:
    draft = state.builder.add(_draft(doc, "k8s_rbac"))
    automount = doc.get("automountServiceAccountToken")
    if isinstance(automount, bool):
        draft.metadata["automount_token"] = automount
    _record_workload_identity(draft, doc)


def _rule_sets(rule: JSONDict) -> tuple[set[str], set[str]]:
    verbs = {str(v) for v in _as_list(rule.get("verbs"))}
    resources = {str(r) for r in _as_list(rule.get("resources"))}
    return verbs, resources


def analyze_rbac_rules(draft: NodeDraft, rules: list[Any]) -> None:
    """Flag wildcard, secrets-reading, and cluster-admin-equivalent roles."""
    for raw in rules:
        verbs, resources = _rule_sets(_as_dict(raw))
        if "*" in verbs and "*" in resources:
            draft.flag("rbac_wildcard")
        if resources & {"secrets", "*"} and verbs & READ_VERBS:
            draft.flag("rbac_secrets_access")
            draft.metadata["secrets_write"] = bool(verbs & WRITE_VERBS)
    is_cluster_role = draft.resource_type == "ClusterRole"
    if draft.metadata["name"] == "cluster-admin" or (
        is_cluster_role and "rbac_wildcard" in draft.flags
    ):
        draft.flag("cluster_admin")


def _handle_role(state: ParseState, doc: JSONDict) -> None:
    draft = state.builder.add(_draft(doc, "k8s_rbac", "restricted"))
    analyze_rbac_rules(draft, _as_list(doc.get("rules")))


def _handle_binding(state: ParseState, doc: JSONDict) -> None:
    draft = state.builder.add(_draft(doc, "k8s_rbac", "restricted"))
    role_ref = _as_dict(doc.get("roleRef"))
    draft.metadata["role_ref"] = f"{role_ref.get('kind')}/{role_ref.get('name')}"
    state.bindings.append((draft.id, doc))


def _handle_network_policy(state: ParseState, doc: JSONDict) -> None:
    draft = state.builder.add(_draft(doc, "network"))
    selector = _labels(
        _as_dict(_as_dict(doc.get("spec")).get("podSelector")).get("matchLabels")
    )
    state.policies.append((str(draft.metadata["namespace"]), selector))


def _handle_secret(state: ParseState, doc: JSONDict) -> None:
    draft = state.builder.add(_draft(doc, "secret", "restricted"))
    draft.metadata["secret_type"] = str(doc.get("type") or "Opaque")
    data = _as_dict(doc.get("data"))
    string_data = _as_dict(doc.get("stringData"))
    draft.metadata["key_count"] = len(data) + len(string_data)


def _handle_autoscaler(state: ParseState, doc: JSONDict) -> None:
    """Record HPA / KEDA ``ScaledObject`` targets (no graph node of their own)."""
    target = _as_dict(_as_dict(doc.get("spec")).get("scaleTargetRef"))
    name = str(target.get("name") or "")
    if name:
        state.autoscaled.add((_namespace_of(doc), name))


HANDLERS: dict[str, Callable[[ParseState, JSONDict], None]] = {
    "Ingress": _handle_ingress,
    "Service": _handle_service,
    "ServiceAccount": _handle_service_account,
    "Role": _handle_role,
    "ClusterRole": _handle_role,
    "RoleBinding": _handle_binding,
    "ClusterRoleBinding": _handle_binding,
    "NetworkPolicy": _handle_network_policy,
    "Secret": _handle_secret,
    **{kind: _handle_workload for kind in WORKLOAD_KINDS},
    **{kind: _handle_autoscaler for kind in AUTOSCALER_KINDS},
}


# --------------------------------------------------------------------------- #
# Post-processing passes (edges & isolation)
# --------------------------------------------------------------------------- #


def _selects(selector: dict[str, str], labels: dict[str, str]) -> bool:
    return all(labels.get(key) == value for key, value in selector.items())


def _link_ingresses(state: ParseState) -> None:
    for ingress_id, namespace, backends in state.ingress_backends:
        for backend in backends:
            target = k8s_id("Service", namespace, backend)
            state.builder.connect(ingress_id, target, "routes_to", "routes to")


def _link_services(state: ParseState) -> None:
    for service_id, namespace, selector in state.services:
        if not selector:
            continue
        for workload in state.workloads:
            if workload.namespace == namespace and _selects(selector, workload.labels):
                state.builder.connect(
                    service_id, workload.node_id, "routes_to", "selects pods"
                )


def _ensure_service_account(state: ParseState, namespace: str, name: str) -> str:
    node_id = k8s_id("ServiceAccount", namespace, name)
    state.builder.add(
        NodeDraft(
            id=node_id,
            label=f"ServiceAccount/{name}",
            resource_type="ServiceAccount",
            provider="kubernetes",
            category="k8s_rbac",
            exposure="internal",
            metadata={
                "kind": "ServiceAccount",
                "name": name,
                "namespace": namespace,
                "implicit": True,
            },
        )
    )
    return node_id


def _token_mounted(state: ParseState, workload: WorkloadInfo, sa_id: str) -> bool:
    if workload.automount is not None:
        return workload.automount
    return state.builder.drafts[sa_id].metadata.get("automount_token") is not False


def _link_workloads(state: ParseState) -> None:
    for workload in state.workloads:
        draft = state.builder.drafts[workload.node_id]
        sa_id = _ensure_service_account(
            state, workload.namespace, workload.service_account
        )
        if _token_mounted(state, workload, sa_id):
            draft.flag("automount_sa_token")
            state.builder.connect(
                workload.node_id, sa_id, "assumes", "mounts service account token"
            )
        for secret in workload.secret_refs:
            target = k8s_id("Secret", workload.namespace, secret)
            state.builder.connect(workload.node_id, target, "reads", "mounts secret")


def _ensure_role(state: ParseState, kind: str, namespace: str, name: str) -> str:
    scope = CLUSTER_SCOPE if kind == "ClusterRole" else namespace
    node_id = k8s_id(kind, scope, name)
    if node_id in state.builder.drafts or name != "cluster-admin":
        return node_id
    draft = state.builder.add(
        NodeDraft(
            id=node_id,
            label=f"{kind}/{name}",
            resource_type=kind,
            provider="kubernetes",
            category="k8s_rbac",
            exposure="restricted",
            metadata={"kind": kind, "name": name, "namespace": scope, "builtin": True},
        )
    )
    analyze_rbac_rules(draft, [{"verbs": ["*"], "resources": ["*"]}])
    return node_id


def _link_binding(state: ParseState, binding_id: str, doc: JSONDict) -> None:
    namespace = str(state.builder.drafts[binding_id].metadata["namespace"])
    subject_default_ns = "default" if namespace == CLUSTER_SCOPE else namespace
    role_ref = _as_dict(doc.get("roleRef"))
    role_id = _ensure_role(
        state,
        str(role_ref.get("kind") or "ClusterRole"),
        namespace,
        str(role_ref.get("name") or ""),
    )
    state.builder.connect(binding_id, role_id, "grants", "grants role")
    for raw in _as_list(doc.get("subjects")):
        subject = _as_dict(raw)
        if subject.get("kind") != "ServiceAccount":
            continue
        sa_ns = str(subject.get("namespace") or subject_default_ns)
        sa_id = _ensure_service_account(state, sa_ns, str(subject.get("name")))
        state.builder.connect(sa_id, binding_id, "binds", "bound by")


def _link_bindings(state: ParseState) -> None:
    for binding_id, doc in state.bindings:
        _link_binding(state, binding_id, doc)


def _role_secret_relation(role: NodeDraft) -> Relation:
    return "writes" if role.metadata.get("secrets_write") is True else "reads"


def _link_role_secrets(state: ParseState) -> None:
    drafts = [state.builder.drafts[key] for key in sorted(state.builder.drafts)]
    secrets = [d for d in drafts if d.category == "secret"]
    roles = [d for d in drafts if "rbac_secrets_access" in d.flags]
    for role in roles:
        scope = role.metadata["namespace"]
        for secret in secrets:
            if scope in {CLUSTER_SCOPE, secret.metadata["namespace"]}:
                relation = _role_secret_relation(role)
                state.builder.connect(role.id, secret.id, relation, "secrets access")


def _apply_network_isolation(state: ParseState) -> None:
    for workload in state.workloads:
        isolated = any(
            namespace == workload.namespace and _selects(selector, workload.labels)
            for namespace, selector in state.policies
        )
        draft = state.builder.drafts[workload.node_id]
        draft.metadata["network_policy"] = isolated
        if not isolated:
            draft.flag("missing_network_policy")


def _apply_gpu_guards(state: ParseState) -> None:
    """Fixed, high replica counts of GPU pods burn accelerators around the clock."""
    for workload in state.workloads:
        draft = state.builder.drafts[workload.node_id]
        if "gpu_per_pod" not in draft.metadata:
            continue
        key = (workload.namespace, str(draft.metadata["name"]))
        autoscaled = key in state.autoscaled
        draft.metadata["autoscaled"] = autoscaled
        replicas = int(draft.metadata["replicas"])
        if replicas > GPU_FIXED_REPLICA_LIMIT and not autoscaled:
            draft.flag("gpu_overprovisioned")


def parse_kubernetes_documents(
    documents: list[JSONDict],
) -> tuple[list[GraphNode], list[GraphEdge]]:
    """Build a directed graph from already-loaded Kubernetes objects."""
    state = ParseState()
    for doc in documents:
        handler = HANDLERS.get(str(doc.get("kind")))
        if handler is not None:
            handler(state, doc)
    if not state.builder.drafts:
        raise KubernetesManifestError("no supported Kubernetes objects found")
    _link_ingresses(state)
    _link_services(state)
    _link_workloads(state)
    _link_bindings(state)
    _link_role_secrets(state)
    _apply_network_isolation(state)
    _apply_gpu_guards(state)
    return state.builder.build()


def parse_kubernetes_yaml(payload: str) -> tuple[list[GraphNode], list[GraphEdge]]:
    """Parse a multi-document Kubernetes YAML string into a directed graph."""
    return parse_kubernetes_documents(load_documents(payload))
