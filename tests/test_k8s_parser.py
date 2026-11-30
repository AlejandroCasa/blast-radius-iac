"""Tests for the deterministic Kubernetes multi-document YAML parser."""

import pytest

from app.engine.graph import node_flags
from app.engine.k8s_parser import (
    KubernetesManifestError,
    k8s_id,
    load_documents,
    parse_kubernetes_yaml,
    parse_quantity_cpu,
    parse_quantity_memory,
)
from app.engine.scenarios import get_scenario, load_payload
from app.schemas import GraphEdge, GraphNode

IndexedGraph = tuple[dict[str, GraphNode], dict[tuple[str, str], GraphEdge]]

DEPLOY = k8s_id("Deployment", "reporting", "reporting-api")
SA = k8s_id("ServiceAccount", "reporting", "reporting-sa")
CRB = k8s_id("ClusterRoleBinding", "cluster", "reporting-sa-cluster-admin")
CLUSTER_ADMIN = k8s_id("ClusterRole", "cluster", "cluster-admin")
PROD_SECRET = k8s_id("Secret", "production", "orders-db-credentials")


def _parse(payload: str) -> IndexedGraph:
    nodes, edges = parse_kubernetes_yaml(payload)
    return {n.id: n for n in nodes}, {(e.source, e.target): e for e in edges}


@pytest.fixture(scope="module")
def cluster_graph() -> IndexedGraph:
    return _parse(load_payload(get_scenario("exposed-k8s-pod-cluster-admin")))


def test_scenario_builds_full_escalation_chain(cluster_graph: IndexedGraph) -> None:
    _, edges = cluster_graph
    ingress = k8s_id("Ingress", "reporting", "reporting-public")
    service = k8s_id("Service", "reporting", "reporting-api")
    chain = [
        (ingress, service, "routes_to"),
        (service, DEPLOY, "routes_to"),
        (DEPLOY, SA, "assumes"),
        (SA, CRB, "binds"),
        (CRB, CLUSTER_ADMIN, "grants"),
        (CLUSTER_ADMIN, PROD_SECRET, "writes"),
    ]
    for source, target, relation in chain:
        assert edges[(source, target)].relation == relation
    cache = k8s_id("Secret", "reporting", "reporting-cache-token")
    assert edges[(DEPLOY, cache)].relation == "reads"


def test_scenario_flags_workload_and_builtin_cluster_admin(
    cluster_graph: IndexedGraph,
) -> None:
    nodes, _ = cluster_graph
    deploy = nodes[DEPLOY]
    assert {
        "privileged_container",
        "runs_as_root",
        "automount_sa_token",
        "missing_network_policy",
    } <= set(node_flags(deploy))
    assert deploy.metadata["replicas"] == 4
    assert deploy.metadata["cpu_request_cores"] == 0.5
    admin = nodes[CLUSTER_ADMIN]
    assert admin.metadata["builtin"] is True
    assert "cluster_admin" in node_flags(admin)
    assert admin.severity == "critical"
    assert nodes[k8s_id("Service", "reporting", "reporting-api")].exposure == "public"
    assert nodes[SA].metadata.get("implicit") is None


SECOND_MANIFEST = """
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Service
    metadata: {name: web, namespace: shop}
    spec: {selector: {app: web}}
  - apiVersion: v1
    kind: Service
    metadata: {name: headless, namespace: shop}
    spec: {type: ClusterIP}
---
apiVersion: networking.k8s.io/v1beta1
kind: Ingress
metadata: {name: legacy, namespace: shop}
spec:
  backend: {serviceName: web, servicePort: 80}
  tls: [{hosts: [shop.example]}]
---
apiVersion: v1
kind: Pod
metadata: {name: web, namespace: shop, labels: {app: web}}
spec:
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true}
  containers:
    - name: web
      image: nginx
      envFrom: [{secretRef: {name: shop-env}}]
  volumes: [{name: tls, secret: {secretName: shop-tls}}]
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: report, namespace: shop}
spec:
  jobTemplate:
    spec:
      template:
        metadata: {labels: {app: report}}
        spec:
          serviceAccountName: reporter
          containers:
            - name: r
              image: busybox
              securityContext: {runAsNonRoot: true, runAsUser: 0}
              resources: {requests: {cpu: "2", memory: 256Mi}}
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: cache, namespace: shop}
spec:
  replicas: "three"
  template:
    metadata: {labels: {app: cache}}
    spec: {serviceAccountName: quiet, containers: [{name: c, image: redis}]}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: quiet, namespace: shop}
automountServiceAccountToken: false
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: web-only, namespace: shop}
spec: {podSelector: {matchLabels: {app: web}}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: secret-reader, namespace: shop}
rules:
  - {apiGroups: [""], resources: [secrets], verbs: [get, list]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: reporter-secrets, namespace: shop}
subjects:
  - {kind: ServiceAccount, name: reporter}
  - {kind: User, name: alice}
roleRef: {kind: Role, name: secret-reader}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: dangling, namespace: shop}
roleRef: {kind: Role, name: does-not-exist}
---
apiVersion: v1
kind: Secret
metadata: {name: shop-env, namespace: shop}
data: {A: Yg==}
---
apiVersion: v1
kind: Secret
metadata: {name: other-ns, namespace: billing}
---
kind: ConfigMap
metadata: {name: ignored}
---
just-a-string
"""


def test_mixed_manifest_edges_and_isolation() -> None:
    nodes, edges = _parse(SECOND_MANIFEST)
    pod = k8s_id("Pod", "shop", "web")
    cron = k8s_id("CronJob", "shop", "report")
    stateful = k8s_id("StatefulSet", "shop", "cache")
    reporter = k8s_id("ServiceAccount", "shop", "reporter")
    role = k8s_id("Role", "shop", "secret-reader")
    web_service = k8s_id("Service", "shop", "web")
    assert (k8s_id("Ingress", "shop", "legacy"), web_service) in edges
    assert (web_service, pod) in edges
    assert nodes[pod].metadata["network_policy"] is True
    assert node_flags(nodes[pod]) == []
    assert (pod, k8s_id("Secret", "shop", "shop-env")) in edges
    assert (pod, k8s_id("ServiceAccount", "shop", "default")) not in edges
    assert "runs_as_root" in node_flags(nodes[cron])
    assert nodes[cron].metadata["cpu_request_cores"] == 2.0
    assert nodes[reporter].metadata["implicit"] is True
    assert (cron, reporter) in edges
    assert (reporter, k8s_id("RoleBinding", "shop", "reporter-secrets")) in edges
    assert edges[(role, k8s_id("Secret", "shop", "shop-env"))].relation == "reads"
    assert (role, k8s_id("Secret", "billing", "other-ns")) not in edges
    assert nodes[stateful].metadata["replicas"] == 1
    assert (stateful, k8s_id("ServiceAccount", "shop", "quiet")) not in edges
    assert nodes[k8s_id("Service", "shop", "headless")].exposure == "internal"
    assert nodes[k8s_id("Secret", "shop", "shop-env")].metadata["key_count"] == 1
    assert k8s_id("Role", "shop", "does-not-exist") not in nodes


def test_namespaced_wildcard_role_is_not_cluster_admin() -> None:
    manifest = """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: ns-admin, namespace: team}
rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
"""
    nodes, _ = _parse(manifest)
    flags = node_flags(nodes[k8s_id("Role", "team", "ns-admin")])
    assert "rbac_wildcard" in flags
    assert "cluster_admin" not in flags


@pytest.mark.parametrize(
    ("value", "cores"), [("500m", 0.5), ("2", 2.0), (1, 1.0), ("lots", 0.25)]
)
def test_cpu_quantities(value: object, cores: float) -> None:
    assert parse_quantity_cpu(value) == pytest.approx(cores)


@pytest.mark.parametrize(
    ("value", "gib"),
    [
        ("512Mi", 0.5),
        ("2Gi", 2.0),
        ("1G", 1e9 / 1024**3),
        (str(1024**3), 1.0),
        ("xGi", 0.5),
        ("huge", 0.5),
    ],
)
def test_memory_quantities(value: object, gib: float) -> None:
    assert parse_quantity_memory(value) == pytest.approx(gib)


def test_invalid_yaml_and_empty_manifests_raise() -> None:
    with pytest.raises(KubernetesManifestError, match="invalid YAML"):
        load_documents("a: [unclosed")
    with pytest.raises(KubernetesManifestError, match="no supported"):
        parse_kubernetes_yaml("kind: ConfigMap\nmetadata: {name: x}\n")
