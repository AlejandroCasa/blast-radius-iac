"""Copy-pasteable remediation snippets (Terraform HCL, OPA/Rego, Kubernetes YAML).

Every risk flag emitted by the parsers maps to a ``Remediation`` triple. Snippets
are ``string.Template`` strings rendered with the offending node's metadata
(``$address``, ``$tf_name``, ``$name``, ``$namespace``).
"""

from dataclasses import dataclass
from string import Template

from app.engine.graph import node_flags
from app.schemas import GraphNode


@dataclass(frozen=True)
class Remediation:
    """Remediation snippets for a single risk flag."""

    terraform: str = ""
    rego: str = ""
    k8s: str = ""


_TF_FUNCTION_URL = """# $address: require SigV4-signed callers, not anonymous
resource "aws_lambda_function_url" "$tf_name" {
  # ...keep existing function_name argument...
  authorization_type = "AWS_IAM"
}"""

_REGO_FUNCTION_URL = """deny contains msg if {
  some rc in input.resource_changes
  rc.type == "aws_lambda_function_url"
  rc.change.after.authorization_type == "NONE"
  msg := sprintf("%s: Lambda Function URL must use AWS_IAM auth", [rc.address])
}"""

_TF_LEAST_PRIVILEGE = """# $address: replace wildcard IAM with scoped statements
data "aws_iam_policy_document" "${tf_name}_least_privilege" {
  statement {
    sid       = "ScopedObjectRead"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::example-app-bucket/app/*"]
  }
  statement {
    sid       = "ScopedSecretRead"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = ["arn:aws:secretsmanager:us-east-1:111122223333:secret:app/*"]
  }
}

resource "aws_iam_role_policy" "$tf_name" {
  # ...keep existing role argument...
  policy = data.aws_iam_policy_document.${tf_name}_least_privilege.json
}"""

_REGO_WILDCARD_ACTION = """deny contains msg if {
  some rc in input.resource_changes
  rc.type in {"aws_iam_policy", "aws_iam_role_policy"}
  pattern := `"Action":\\s*(\\[[^\\]]*)?"(\\*|[a-z0-9-]+:\\*)"`
  regex.match(pattern, rc.change.after.policy)
  msg := sprintf("%s: IAM policy grants wildcard actions", [rc.address])
}"""

_REGO_ESCALATION = """deny contains msg if {
  some rc in input.resource_changes
  rc.type in {"aws_iam_policy", "aws_iam_role_policy"}
  pattern := `"(iam:\\*|iam:PassRole|iam:CreateAccessKey|\\*)"`
  regex.match(pattern, rc.change.after.policy)
  msg := sprintf("%s: IAM policy enables privilege escalation", [rc.address])
}"""

_REGO_WILDCARD_RESOURCE = """deny contains msg if {
  some rc in input.resource_changes
  rc.type in {"aws_iam_policy", "aws_iam_role_policy"}
  regex.match(`"Resource":\\s*(\\[[^\\]]*)?"\\*"`, rc.change.after.policy)
  msg := sprintf("%s: IAM policy targets Resource \\"*\\"", [rc.address])
}"""

_TF_PUBLIC_BUCKET = """# $address: block every public ACL and bucket-policy path
resource "aws_s3_bucket_public_access_block" "${tf_name}_guard" {
  bucket                  = $address.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "${tf_name}_owner" {
  bucket = $address.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}"""

_REGO_PUBLIC_BUCKET = """deny contains msg if {
  some rc in input.resource_changes
  rc.type == "aws_s3_bucket"
  not fully_blocked(rc.address)
  msg := sprintf("%s: S3 bucket lacks a full public access block", [rc.address])
}

fully_blocked(address) if {
  some pab in input.configuration.root_module.resources
  pab.type == "aws_s3_bucket_public_access_block"
  some ref in pab.expressions.bucket.references
  startswith(ref, address)
}"""

_TF_PUBLIC_DB = """# $address: keep the database off the public internet
resource "aws_db_instance" "$tf_name" {
  # ...keep existing arguments...
  publicly_accessible = false
  storage_encrypted   = true
  deletion_protection = true
}"""

_REGO_PUBLIC_DB = """deny contains msg if {
  some rc in input.resource_changes
  rc.type in {"aws_db_instance", "aws_rds_cluster"}
  rc.change.after.publicly_accessible == true
  msg := sprintf("%s: database must not be publicly accessible", [rc.address])
}"""

_TF_OPEN_SG = """# $address: replace 0.0.0.0/0 with the application tier only
resource "aws_security_group" "$tf_name" {
  # ...keep existing name/vpc_id...
  ingress {
    description     = "App tier only"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.app.id]
  }
}"""

_REGO_OPEN_SG = """deny contains msg if {
  some rc in input.resource_changes
  rc.type == "aws_security_group"
  some rule in rc.change.after.ingress
  some cidr in rule.cidr_blocks
  cidr == "0.0.0.0/0"
  port := rule.from_port
  msg := sprintf("%s: ingress open to 0.0.0.0/0 on port %v", [rc.address, port])
}"""

_TF_PUBLIC_LB = """# $address: attach a managed WAF in front of the ALB
resource "aws_wafv2_web_acl_association" "${tf_name}_waf" {
  resource_arn = $address.arn
  web_acl_arn  = aws_wafv2_web_acl.edge.arn
}"""

_REGO_PUBLIC_LB = """warn contains msg if {
  some rc in input.resource_changes
  rc.type == "aws_lb"
  rc.change.after.internal == false
  not waf_associated
  msg := sprintf("%s: internet-facing load balancer without WAF", [rc.address])
}

waf_associated if {
  some rc in input.resource_changes
  rc.type == "aws_wafv2_web_acl_association"
}"""

_TF_PUBLIC_INSTANCE = """# $address: reach the instance only via the ALB or SSM
resource "aws_instance" "$tf_name" {
  # ...keep existing arguments...
  associate_public_ip_address = false
  metadata_options {
    http_tokens = "required"
  }
}"""

_REGO_PUBLIC_INSTANCE = """deny contains msg if {
  some rc in input.resource_changes
  rc.type == "aws_instance"
  rc.change.after.associate_public_ip_address == true
  msg := sprintf("%s: EC2 instance must not get a public IP", [rc.address])
}"""

_TF_UNENCRYPTED = """# $address: enforce encryption at rest
resource "aws_db_instance" "$tf_name" {
  # ...keep existing arguments...
  storage_encrypted = true
  kms_key_id        = aws_kms_key.data.arn
}"""

_REGO_UNENCRYPTED = """deny contains msg if {
  some rc in input.resource_changes
  rc.type == "aws_db_instance"
  rc.change.after.storage_encrypted == false
  msg := sprintf("%s: database storage must be encrypted", [rc.address])
}"""

_K8S_DEFAULT_DENY = """# $namespace: default-deny, then allow the ingress controller
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: $namespace
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-ingress-controller-to-$name
  namespace: $namespace
spec:
  podSelector:
    matchLabels:
      app: $name
  policyTypes: ["Ingress"]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ingress-nginx"""

_REGO_NETPOL = """# Evaluate with: conftest test --combine manifests/
deny contains msg if {
  some file in input
  doc := file.contents
  doc.kind in {"Deployment", "StatefulSet", "DaemonSet"}
  not namespace_has_policy(doc.metadata.namespace)
  msg := sprintf("%s/%s: no NetworkPolicy in namespace", [doc.kind, doc.metadata.name])
}

namespace_has_policy(namespace) if {
  some file in input
  file.contents.kind == "NetworkPolicy"
  file.contents.metadata.namespace == namespace
}"""

_K8S_HARDENED_POD = """# $namespace/$name: drop privileges and the API token
apiVersion: apps/v1
kind: Deployment
metadata:
  name: $name
  namespace: $namespace
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: $name
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]"""

_REGO_PRIVILEGED = """deny contains msg if {
  input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Pod"}
  some container in object.get(input.spec, ["template", "spec", "containers"], [])
  container.securityContext.privileged == true
  name := input.metadata.name
  msg := sprintf("%s/%s: privileged container %s", [input.kind, name, container.name])
}"""

_REGO_RUN_AS_ROOT = """deny contains msg if {
  input.kind in {"Deployment", "StatefulSet", "DaemonSet"}
  not input.spec.template.spec.securityContext.runAsNonRoot
  msg := sprintf("%s/%s: pods must set runAsNonRoot", [input.kind, input.metadata.name])
}"""

_REGO_AUTOMOUNT = """deny contains msg if {
  input.kind in {"Deployment", "StatefulSet", "DaemonSet"}
  not input.spec.template.spec.automountServiceAccountToken == false
  name := input.metadata.name
  msg := sprintf("%s/%s: disable automountServiceAccountToken", [input.kind, name])
}"""

_K8S_SCOPED_RBAC = """# Replace cluster-admin with a namespaced, read-only Role
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: app-readonly
  namespace: production
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: app-readonly
  namespace: production
subjects:
  - kind: ServiceAccount
    name: app
    namespace: production
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: app-readonly"""

_REGO_CLUSTER_ADMIN = """deny contains msg if {
  input.kind == "ClusterRoleBinding"
  input.roleRef.name == "cluster-admin"
  some subject in input.subjects
  subject.kind == "ServiceAccount"
  name := input.metadata.name
  msg := sprintf("%s: binds cluster-admin to ServiceAccount %s", [name, subject.name])
}"""

_REGO_RBAC_WILDCARD = """deny contains msg if {
  input.kind in {"Role", "ClusterRole"}
  some rule in input.rules
  "*" in rule.verbs
  msg := sprintf("%s/%s: wildcard RBAC verbs", [input.kind, input.metadata.name])
}"""

_K8S_SECRETS_SCOPE = """# $name: pin secret access to explicit resourceNames
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: $name-scoped-secrets
  namespace: production
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["app-runtime-config"]
    verbs: ["get"]"""

_REGO_SECRETS_SCOPE = """deny contains msg if {
  input.kind in {"Role", "ClusterRole"}
  some rule in input.rules
  some resource in rule.resources
  resource in {"secrets", "*"}
  not rule.resourceNames
  msg := sprintf("%s/%s: unscoped secrets access", [input.kind, input.metadata.name])
}"""

_K8S_INTERNAL_SERVICE = """# $namespace/$name: keep the Service internal (Ingress only)
apiVersion: v1
kind: Service
metadata:
  name: $name
  namespace: $namespace
spec:
  type: ClusterIP"""

_REGO_PUBLIC_SERVICE = """deny contains msg if {
  input.kind == "Service"
  input.spec.type in {"LoadBalancer", "NodePort"}
  msg := sprintf("%s: Service exposed as %s", [input.metadata.name, input.spec.type])
}"""

_K8S_INGRESS_TLS = """# $namespace/$name: enforce TLS and restrict source ranges
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: $name
  namespace: $namespace
  annotations:
    nginx.ingress.kubernetes.io/force-ssl-redirect: "true"
    nginx.ingress.kubernetes.io/whitelist-source-range: "203.0.113.0/24"
spec:
  tls:
    - hosts: ["app.example.com"]
      secretName: $name-tls"""

_REGO_INGRESS_TLS = """deny contains msg if {
  input.kind == "Ingress"
  not input.spec.tls
  msg := sprintf("%s: Ingress must terminate TLS", [input.metadata.name])
}"""

REMEDIATIONS: dict[str, Remediation] = {
    "public_function_url": Remediation(_TF_FUNCTION_URL, _REGO_FUNCTION_URL),
    "wildcard_iam_action": Remediation(_TF_LEAST_PRIVILEGE, _REGO_WILDCARD_ACTION),
    "iam_privilege_escalation": Remediation(_TF_LEAST_PRIVILEGE, _REGO_ESCALATION),
    "wildcard_iam_resource": Remediation(_TF_LEAST_PRIVILEGE, _REGO_WILDCARD_RESOURCE),
    "public_bucket": Remediation(_TF_PUBLIC_BUCKET, _REGO_PUBLIC_BUCKET),
    "public_database": Remediation(_TF_PUBLIC_DB, _REGO_PUBLIC_DB),
    "open_security_group": Remediation(_TF_OPEN_SG, _REGO_OPEN_SG),
    "open_database_port": Remediation(_TF_OPEN_SG, _REGO_OPEN_SG),
    "public_load_balancer": Remediation(_TF_PUBLIC_LB, _REGO_PUBLIC_LB),
    "public_instance": Remediation(_TF_PUBLIC_INSTANCE, _REGO_PUBLIC_INSTANCE),
    "unencrypted_storage": Remediation(_TF_UNENCRYPTED, _REGO_UNENCRYPTED),
    "missing_network_policy": Remediation(rego=_REGO_NETPOL, k8s=_K8S_DEFAULT_DENY),
    "privileged_container": Remediation(rego=_REGO_PRIVILEGED, k8s=_K8S_HARDENED_POD),
    "runs_as_root": Remediation(rego=_REGO_RUN_AS_ROOT, k8s=_K8S_HARDENED_POD),
    "automount_sa_token": Remediation(rego=_REGO_AUTOMOUNT, k8s=_K8S_HARDENED_POD),
    "cluster_admin": Remediation(rego=_REGO_CLUSTER_ADMIN, k8s=_K8S_SCOPED_RBAC),
    "rbac_wildcard": Remediation(rego=_REGO_RBAC_WILDCARD, k8s=_K8S_SCOPED_RBAC),
    "rbac_secrets_access": Remediation(
        rego=_REGO_SECRETS_SCOPE, k8s=_K8S_SECRETS_SCOPE
    ),
    "public_service": Remediation(rego=_REGO_PUBLIC_SERVICE, k8s=_K8S_INTERNAL_SERVICE),
    "public_ingress": Remediation(rego=_REGO_INGRESS_TLS, k8s=_K8S_INGRESS_TLS),
}

TF_K8S_BRIDGE = """# Apply the Kubernetes fix through Terraform (hashicorp/kubernetes)
resource "kubernetes_manifest" "blastradius_remediation" {
  for_each = {
    for idx, doc in split("\\n---\\n", file("${path.module}/remediation.yaml")) :
    idx => yamldecode(doc)
  }
  manifest = each.value
}"""

K8S_NOT_APPLICABLE = "# No Kubernetes objects on this attack path."
REGO_FALLBACK = """warn contains msg if {
  false
  msg := "no policy-relevant risk flags on this path"
}"""


@dataclass(frozen=True)
class PathRemediation:
    """Rendered remediation bundle for a full attack path."""

    terraform: str
    rego: str
    k8s: str


def _context(node: GraphNode) -> dict[str, str]:
    meta = node.metadata
    return {
        "address": str(meta.get("address", node.id)),
        "tf_name": str(meta.get("tf_name", "this")),
        "name": str(meta.get("name", node.label)),
        "namespace": str(meta.get("namespace", "default")),
    }


def _append_unique(bucket: list[str], text: str) -> None:
    if text and text not in bucket:
        bucket.append(text)


def _rego_module(rules: list[str], kubernetes: bool) -> str:
    package = "kubernetes" if kubernetes else "terraform"
    body = "\n\n".join(rules or [REGO_FALLBACK])
    return f"package blastradius.{package}\n\nimport rego.v1\n\n{body}\n"


def remediation_for_path(nodes: list[GraphNode]) -> PathRemediation:
    """Render de-duplicated Terraform, OPA/Rego, and Kubernetes fixes for a path."""
    terraform: list[str] = []
    rego: list[str] = []
    k8s: list[str] = []
    for node in nodes:
        context = _context(node)
        for code in node_flags(node):
            fix = REMEDIATIONS.get(code, Remediation())
            _append_unique(terraform, Template(fix.terraform).safe_substitute(context))
            _append_unique(rego, fix.rego)
            _append_unique(k8s, Template(fix.k8s).safe_substitute(context))
    kubernetes = any(node.provider == "kubernetes" for node in nodes)
    if not terraform:
        terraform = [TF_K8S_BRIDGE if k8s else "# No Terraform changes required."]
    return PathRemediation(
        terraform="\n\n".join(terraform) + "\n",
        rego=_rego_module(rego, kubernetes),
        k8s="\n---\n".join(k8s or [K8S_NOT_APPLICABLE]) + "\n",
    )
