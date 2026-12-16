"""Deterministic property-based fuzzing of the HCL2 and Kubernetes parsers.

Every property asserts the same contract: arbitrary (or adversarially shaped)
input either parses into a well-formed graph or raises a *documented* domain
error (``TerraformPlanError``, ``KubernetesManifestError``, ``ValueError``).
Anything else (``RecursionError``, ``KeyError``, ``TypeError``, ...) is a bug.

Runs are derandomized and capped at 75 examples so CI stays fast and stable.
"""

import math
from collections.abc import Callable
from typing import Any

import pytest
import yaml
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from app.engine.hcl_parser import (
    MAX_NESTING_DEPTH,
    parse_hcl,
    parse_terraform_hcl,
)
from app.engine.k8s_parser import (
    CPU_DEFAULT_CORES,
    GPU_MODEL_LABELS,
    GPU_MODELS,
    GPU_RESOURCE_KEYS,
    MEMORY_DEFAULT_GIB,
    MEMORY_UNITS,
    KubernetesManifestError,
    gpu_model,
    parse_kubernetes_yaml,
    parse_quantity_cpu,
    parse_quantity_memory,
)
from app.engine.terraform_parser import TerraformPlanError
from app.schemas import GraphEdge, GraphNode

FUZZ = settings(
    max_examples=75,
    deadline=None,
    derandomize=True,
    database=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
DOMAIN_ERRORS = (TerraformPlanError, KubernetesManifestError, ValueError)

Graph = tuple[list[GraphNode], list[GraphEdge]]


def assert_parses_or_domain_error(parse: Callable[[str], Graph], payload: str) -> None:
    try:
        nodes, edges = parse(payload)
    except DOMAIN_ERRORS:
        return
    ids = {node.id for node in nodes}
    assert len(ids) == len(nodes), "node ids must be unique"
    for edge in edges:
        assert edge.source in ids and edge.target in ids


# --------------------------------------------------------------------------- #
# HCL2 strategies
# --------------------------------------------------------------------------- #

IDENT = st.from_regex(r"[a-z][a-z0-9_]{0,8}", fullmatch=True)
HCL_TOKENS = st.sampled_from(
    [
        "resource",
        '"aws_s3_bucket"',
        '"b"',
        "{",
        "}",
        "[",
        "]",
        "(",
        ")",
        "=",
        ":",
        ",",
        ".",
        "*",
        "?",
        "!",
        "-",
        "==",
        "&&",
        "=>",
        "...",
        "for",
        "in",
        "if",
        "null",
        "true",
        "1.5e3",
        "0x1F",
        '"${',
        '"%{',
        "${var.x}",
        "<<EOT\nx\nEOT\n",
        "<<-EOT\n  y\n  EOT\n",
        "# c\n",
        "// c\n",
        "/* c */",
        "/*",
        '"\\u00e9"',
        '"\\q"',
        '"unterminated',
        "\n",
        " ",
    ]
)
STRING_ALPHABET = st.characters(exclude_categories=["Cs"], exclude_characters='"\\$%\n')


def _hcl_string() -> st.SearchStrategy[str]:
    literal = st.text(alphabet=STRING_ALPHABET, max_size=12)
    interpolation = st.builds(
        lambda kind, name, attr: f"${{{kind}.{name}.{attr}}}",
        st.sampled_from(["aws_s3_bucket", "aws_iam_role", "var", "local"]),
        IDENT,
        IDENT,
    )
    directive = st.just("%{ if true }on%{ else }off%{ endif }")
    parts = st.lists(st.one_of(literal, interpolation, directive), max_size=4)
    return parts.map(lambda chunks: '"' + "".join(chunks) + '"')


def _compound(inner: st.SearchStrategy[str]) -> st.SearchStrategy[str]:
    functions = st.sampled_from(["jsonencode", "lookup", "upper"])
    return st.one_of(
        st.lists(inner, max_size=3).map(lambda xs: "[" + ", ".join(xs) + "]"),
        st.dictionaries(IDENT, inner, max_size=3).map(
            lambda d: "{" + "\n".join(f"{k} = {v}" for k, v in d.items()) + "}"
        ),
        st.builds(lambda f, x: f"{f}({x})", functions, inner),
        st.builds(lambda x: f'[for s in {x} : upper(s) if s != ""]', inner),
        st.builds(lambda c, a, b: f"{c} ? {a} : {b}", inner, inner, inner),
    )


def _hcl_expression() -> st.SearchStrategy[str]:
    leaves = st.one_of(
        _hcl_string(),
        st.integers(-(10**6), 10**6).map(str),
        st.sampled_from(["true", "false", "null", "1.25"]),
        st.builds(lambda t, n: f"aws_{t}.{n}.arn", IDENT, IDENT),
        st.just("<<EOT\npolicy ${var.x}\nEOT\n"),
    )
    return st.recursive(leaves, _compound, max_leaves=8)


def _hcl_block(depth: int) -> st.SearchStrategy[str]:
    attributes = st.dictionaries(IDENT, _hcl_expression(), max_size=4).map(
        lambda d: "\n".join(f"  {k} = {v}" for k, v in d.items())
    )
    if depth == 0:
        return attributes
    nested = st.lists(
        st.builds(
            lambda name, body: f"  {name} {{\n{body}\n  }}",
            IDENT,
            _hcl_block(depth - 1),
        ),
        max_size=2,
    )
    return st.builds(lambda a, n: a + "\n" + "\n".join(n), attributes, nested)


HCL_DOCUMENT = st.lists(
    st.builds(
        lambda kind, rtype, name, body: f'{kind} "{rtype}" "{name}" {{\n{body}\n}}',
        st.sampled_from(["resource", "resource", "data", "variable", "module"]),
        st.sampled_from(
            ["aws_s3_bucket", "aws_iam_role", "aws_lambda_function", "aws_instance"]
        ),
        IDENT,
        _hcl_block(2),
    ),
    max_size=4,
).map("\n\n".join)


@FUZZ
@given(st.text(max_size=400))
def test_hcl_parser_survives_arbitrary_text(payload: str) -> None:
    assert_parses_or_domain_error(parse_terraform_hcl, payload)


@FUZZ
@given(st.binary(max_size=300))
def test_hcl_parser_survives_arbitrary_bytes(raw: bytes) -> None:
    assert_parses_or_domain_error(
        parse_terraform_hcl, raw.decode("utf-8", errors="replace")
    )


@FUZZ
@given(st.lists(HCL_TOKENS, max_size=40).map("".join))
def test_hcl_parser_survives_token_soup(payload: str) -> None:
    assert_parses_or_domain_error(parse_terraform_hcl, payload)


@FUZZ
@given(HCL_DOCUMENT)
def test_hcl_parser_handles_nested_blocks_and_templates(payload: str) -> None:
    assert_parses_or_domain_error(parse_terraform_hcl, payload)


@FUZZ
@given(st.integers(min_value=1, max_value=4000), st.sampled_from(["[", "("]))
def test_hcl_parser_bounds_nesting_depth(depth: int, opener: str) -> None:
    closer = {"[": "]", "(": ")"}[opener]
    value = f"{opener * depth}1{closer * depth}"
    payload = f'resource "aws_s3_bucket" "b" {{\n  x = {value}\n}}'
    if depth >= MAX_NESTING_DEPTH:
        with pytest.raises(TerraformPlanError, match="nesting exceeds"):
            parse_hcl(payload)
    elif depth <= MAX_NESTING_DEPTH // 2:
        assert parse_hcl(payload).blocks[0].body.attributes["x"] is not None


# --------------------------------------------------------------------------- #
# Kubernetes strategies
# --------------------------------------------------------------------------- #

K8S_NAME = st.from_regex(r"[a-z][a-z0-9-]{0,10}", fullmatch=True)
QUANTITY_NUMBER = st.one_of(
    st.integers(-5, 10**6).map(str),
    st.sampled_from(["1.5", "", "x", "nan", "inf", "-inf", "1e309", "NaN"]),
)
QUANTITY = st.one_of(
    st.builds(
        lambda n, unit: f"{n}{unit}",
        QUANTITY_NUMBER,
        st.sampled_from(["", "m", *MEMORY_UNITS]),
    ),
    st.integers(-10, 10**9),
    st.floats(allow_nan=True, allow_infinity=True),
    st.none(),
    st.booleans(),
)
GPU_LABEL_VALUE = st.one_of(
    st.sampled_from([f"nvidia-{m}" for m in GPU_MODELS] + ["NVIDIA-H100-80GB", ""]),
    st.text(max_size=10),
)
ANY_SCALAR = st.one_of(st.none(), st.booleans(), st.integers(), st.text(max_size=8))
RESOURCE_KEYS = st.sampled_from(["cpu", "memory", *GPU_RESOURCE_KEYS])


def _container() -> st.SearchStrategy[dict[str, Any]]:
    resources = st.fixed_dictionaries(
        {},
        optional={
            "requests": st.dictionaries(RESOURCE_KEYS, QUANTITY, max_size=4),
            "limits": st.one_of(
                st.dictionaries(RESOURCE_KEYS, QUANTITY, max_size=3), ANY_SCALAR
            ),
        },
    )
    security = st.fixed_dictionaries(
        {},
        optional={
            "privileged": ANY_SCALAR,
            "runAsUser": ANY_SCALAR,
            "allowPrivilegeEscalation": ANY_SCALAR,
        },
    )
    return st.fixed_dictionaries(
        {"name": K8S_NAME},
        optional={
            "resources": st.one_of(resources, ANY_SCALAR),
            "securityContext": st.one_of(security, ANY_SCALAR),
        },
    )


def _pod_spec() -> st.SearchStrategy[dict[str, Any]]:
    selector = st.dictionaries(
        st.sampled_from(GPU_MODEL_LABELS), GPU_LABEL_VALUE, max_size=2
    )
    return st.fixed_dictionaries(
        {"containers": st.one_of(st.lists(_container(), max_size=3), ANY_SCALAR)},
        optional={
            "serviceAccountName": st.one_of(K8S_NAME, ANY_SCALAR),
            "nodeSelector": st.one_of(selector, ANY_SCALAR),
            "hostNetwork": ANY_SCALAR,
            "automountServiceAccountToken": ANY_SCALAR,
        },
    )


def _workload_doc(
    kind: str,
    name: str,
    namespace: object,
    replicas: object,
    spec: dict[str, Any],
    labels: dict[str, str],
) -> dict[str, Any]:
    return {
        "apiVersion": "apps/v1",
        "kind": kind,
        "metadata": {"name": name, "namespace": namespace, "labels": labels},
        "spec": {
            "replicas": replicas,
            "selector": {"matchLabels": labels},
            "template": {"metadata": {"labels": labels}, "spec": spec},
        },
    }


def _workload() -> st.SearchStrategy[dict[str, Any]]:
    return st.builds(
        _workload_doc,
        st.sampled_from(["Deployment", "StatefulSet", "DaemonSet", "Pod", "Job"]),
        K8S_NAME,
        st.one_of(K8S_NAME, ANY_SCALAR),
        st.one_of(st.integers(-3, 50), ANY_SCALAR),
        _pod_spec(),
        st.dictionaries(K8S_NAME, K8S_NAME, max_size=2),
    )


def _service_account_doc(name: str, arn: object, automount: object) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {
            "name": name,
            "namespace": "default",
            "annotations": {"eks.amazonaws.com/role-arn": arn},
        },
        "automountServiceAccountToken": automount,
    }


def _service_account() -> st.SearchStrategy[dict[str, Any]]:
    arn = st.builds(lambda n: f"arn:aws:iam::123456789012:role/{n}", K8S_NAME)
    return st.builds(
        _service_account_doc, K8S_NAME, st.one_of(arn, ANY_SCALAR), ANY_SCALAR
    )


def _misc_doc(kind: str, name: str, body: object) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": kind,
        "metadata": {"name": name, "namespace": "default"},
        "spec": body,
        "rules": body,
        "subjects": body,
        "roleRef": body,
        "items": body,
    }


MISC_KINDS = st.sampled_from(
    [
        "Service",
        "Ingress",
        "Role",
        "ClusterRole",
        "RoleBinding",
        "ClusterRoleBinding",
        "NetworkPolicy",
        "Secret",
        "HorizontalPodAutoscaler",
        "List",
        "ConfigMap",
    ]
)
MISC_BODY = st.one_of(
    ANY_SCALAR,
    st.lists(ANY_SCALAR, max_size=3),
    st.dictionaries(st.text(max_size=6), ANY_SCALAR, max_size=3),
)
K8S_DOCUMENTS = st.lists(
    st.one_of(
        _workload(),
        _service_account(),
        st.builds(_misc_doc, MISC_KINDS, K8S_NAME, MISC_BODY),
        ANY_SCALAR,
    ),
    max_size=5,
)
YAML_FRAGMENTS = st.sampled_from(
    [
        "---\n",
        "...\n",
        "- a\n",
        "a: b\n",
        "  c: [1, 2\n",
        "&x a: 1\n",
        "b: *x\n",
        "!!python/object/apply:os.system ['id']\n",
        "kind: List\nitems:\n",
        "%YAML 1.2\n",
        "? k\n: v\n",
        "\t\n",
        "'",
        '"',
    ]
)


@FUZZ
@given(st.text(max_size=400))
def test_k8s_parser_survives_arbitrary_text(payload: str) -> None:
    assert_parses_or_domain_error(parse_kubernetes_yaml, payload)


@FUZZ
@given(st.binary(max_size=300))
def test_k8s_parser_survives_arbitrary_bytes(raw: bytes) -> None:
    assert_parses_or_domain_error(
        parse_kubernetes_yaml, raw.decode("utf-8", errors="replace")
    )


@FUZZ
@given(st.lists(YAML_FRAGMENTS, max_size=25).map("".join))
def test_k8s_parser_survives_multi_document_edge_cases(payload: str) -> None:
    assert_parses_or_domain_error(parse_kubernetes_yaml, payload)


@FUZZ
@given(K8S_DOCUMENTS)
def test_k8s_parser_handles_shaped_manifests(documents: list[Any]) -> None:
    payload = yaml.safe_dump_all(documents, sort_keys=False)
    assert_parses_or_domain_error(parse_kubernetes_yaml, payload)


@FUZZ
@given(QUANTITY)
def test_resource_quantities_are_finite(value: object) -> None:
    for parse in (parse_quantity_cpu, parse_quantity_memory):
        parsed = parse(value)
        assert isinstance(parsed, float)
        assert math.isfinite(parsed)


@FUZZ
@given(st.dictionaries(st.sampled_from([*GPU_MODEL_LABELS, "other"]), GPU_LABEL_VALUE))
def test_gpu_model_is_always_a_known_label(selector: dict[str, str]) -> None:
    assert gpu_model({"nodeSelector": selector}) in {*GPU_MODELS, "unknown"}


# --------------------------------------------------------------------------- #
# Regressions pinned from fuzzing findings
# --------------------------------------------------------------------------- #


def _resource(value: str) -> str:
    return f'resource "aws_s3_bucket" "b" {{\n  x = {value}\n}}'


@pytest.mark.parametrize(
    "payload",
    [
        _resource("[" * 400 + "1" + "]" * 400),
        _resource("(" * 400 + "1" + ")" * 400),
        _resource("-" * 400 + "1"),
        _resource("true ? " * 400 + "1" + " : 2" * 400),
        _resource('"${' * 200 + "1" + '}"' * 200),
        _resource('"${' * 3000 + "1" + '}"' * 3000),
        _resource("<<EOT\n" + '${"' * 3000 + '"}' * 3000 + "\nEOT\n"),
        "a {\n" * 400 + "}\n" * 400,
    ],
)
def test_hcl_deep_nesting_is_a_syntax_error(payload: str) -> None:
    with pytest.raises(TerraformPlanError, match="nesting exceeds"):
        parse_hcl(payload)


def test_hcl_reasonable_nesting_still_parses() -> None:
    depth = MAX_NESTING_DEPTH // 4
    body = parse_hcl(_resource("[" * depth + "1" + "]" * depth))
    assert body.blocks[0].body.attributes["x"] is not None


def test_k8s_deep_yaml_nesting_is_a_manifest_error() -> None:
    with pytest.raises(KubernetesManifestError, match="too deep"):
        parse_kubernetes_yaml("[" * 5000 + "]" * 5000)


@pytest.mark.parametrize(
    "quantity", ["nan", "NaN", "inf", "-inf", "infm", "1e309", "1e309Gi", "nanMi"]
)
def test_non_finite_quantities_fall_back_to_defaults(quantity: str) -> None:
    assert parse_quantity_cpu(quantity) == CPU_DEFAULT_CORES
    assert parse_quantity_memory(quantity) == MEMORY_DEFAULT_GIB


def test_finite_quantities_are_unchanged() -> None:
    assert parse_quantity_cpu("250m") == 250 / 1000
    assert parse_quantity_cpu("2") == 2.0
    assert parse_quantity_memory("512Mi") == 512 * MEMORY_UNITS["Mi"]
    assert parse_quantity_memory(str(2 * 1024**3)) == 2.0
