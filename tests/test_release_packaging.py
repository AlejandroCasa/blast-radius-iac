"""v1.0.0 GA release invariants: version parity, docs, packaging, K8s governance.

The wheel build/smoke tests shell out to a real ``uv`` binary and the policy
tests to a real ``conftest`` binary (``$CONFTEST_BIN``, ``PATH``, or
``~/.local/bin/conftest``); each is skipped only when its binary is absent.
"""

import json
import os
import re
import shutil
import subprocess  # nosec B404 - runs trusted local build/policy binaries
import tomllib
import zipfile
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

import pytest
import yaml

from app import __version__
from app.engine.analyzer import analyze_payload
from app.engine.graph import node_flags
from app.engine.k8s_parser import load_documents

REPO_ROOT = Path(__file__).resolve().parents[1]
APP_DIR = REPO_ROOT / "app"
PYPROJECT = REPO_ROOT / "pyproject.toml"
PLUGIN_JSON = REPO_ROOT / "plugins" / "blast-radius-iac" / "plugin.json"
CHANGELOG = REPO_ROOT / "CHANGELOG.md"
SECURITY = REPO_ROOT / "SECURITY.md"
UV_LOCK = REPO_ROOT / "uv.lock"
K8S_DIR = REPO_ROOT / "k8s"
POLICY_DIR = REPO_ROOT / "policy"
LAMBDA_PLAN = (
    APP_DIR / "engine" / "fixtures" / "public_s3_overprivileged_lambda.tfplan.json"
)
GA_VERSION = "1.0.0"
NON_ROOT_UID = 10001

ASSET_GLOBS = (
    "catalogs/*.yaml",
    "engine/fixtures/*",
    "templates/*",
    "static/**/*",
)

# Flags that a hardened, internal-only cockpit deployment must never raise.
HARDENED_FORBIDDEN_FLAGS = {
    "privileged_container",
    "runs_as_root",
    "automount_sa_token",
    "missing_network_policy",
    "public_service",
    "public_ingress",
    "cluster_admin",
    "rbac_wildcard",
    "rbac_secrets_access",
}


def _find_binary(name: str, env_var: str) -> str | None:
    candidates = (
        os.environ.get(env_var),
        shutil.which(name),
        str(Path.home() / ".local" / "bin" / name),
    )
    for candidate in candidates:
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


CONFTEST = _find_binary("conftest", "CONFTEST_BIN")
UV = _find_binary("uv", "UV_BIN")
needs_conftest = pytest.mark.skipif(CONFTEST is None, reason="conftest not installed")
needs_uv = pytest.mark.skipif(UV is None, reason="uv not installed")


def _run(
    binary: str | None, *args: str, cwd: Path | None = None
) -> subprocess.CompletedProcess[str]:
    assert binary is not None
    return subprocess.run(  # noqa: S603 - fixed binary, test-controlled args
        [binary, *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
        cwd=cwd,
    )


def _pyproject() -> dict[str, Any]:
    with PYPROJECT.open("rb") as handle:
        return tomllib.load(handle)


def _packaged_assets() -> list[Path]:
    files = {
        path
        for pattern in ASSET_GLOBS
        for path in APP_DIR.glob(pattern)
        if path.is_file() and "__pycache__" not in path.parts
    }
    return sorted(files)


def _asset_id(path: Path) -> str:
    return path.relative_to(APP_DIR).as_posix()


def _k8s_documents() -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    for manifest in sorted(K8S_DIR.glob("*.yaml")):
        docs.extend(load_documents(manifest.read_text(encoding="utf-8")))
    return docs


def _workloads() -> list[dict[str, Any]]:
    workloads = [doc for doc in _k8s_documents() if doc.get("kind") == "Deployment"]
    assert workloads
    return workloads


def _containers(doc: dict[str, Any]) -> list[dict[str, Any]]:
    containers = doc["spec"]["template"]["spec"]["containers"]
    assert isinstance(containers, list) and containers
    return containers


# --- Version parity ---------------------------------------------------------


def test_pyproject_version_is_ga() -> None:
    assert _pyproject()["project"]["version"] == GA_VERSION


def test_app_version_matches_pyproject() -> None:
    assert __version__ == _pyproject()["project"]["version"]


def test_plugin_manifest_version_matches() -> None:
    manifest = json.loads(PLUGIN_JSON.read_text(encoding="utf-8"))
    assert manifest["version"] == __version__


def test_uv_lock_records_project_version() -> None:
    lock = tomllib.loads(UV_LOCK.read_text(encoding="utf-8"))
    project = [pkg for pkg in lock["package"] if pkg["name"] == "blast-radius-iac"]
    assert len(project) == 1
    assert project[0]["version"] == __version__


def test_changelog_documents_current_version() -> None:
    text = CHANGELOG.read_text(encoding="utf-8")
    assert "## [Unreleased]" in text
    heading = rf"^## \[{re.escape(__version__)}\] - \d{{4}}-\d{{2}}-\d{{2}}$"
    assert re.search(heading, text, re.MULTILINE)


# --- Release documents ------------------------------------------------------


@pytest.mark.parametrize("path", [CHANGELOG, SECURITY], ids=lambda p: p.name)
def test_release_document_is_present_and_non_empty(path: Path) -> None:
    assert path.is_file()
    text = path.read_text(encoding="utf-8")
    assert len(text.strip()) > 500
    assert text.isascii(), f"{path.name} must be plain en-US ASCII"


def test_changelog_follows_keep_a_changelog() -> None:
    text = CHANGELOG.read_text(encoding="utf-8")
    assert "keepachangelog.com/en/1.1.0" in text
    assert "semver.org" in text
    for heading in ("### Added", "### Security"):
        assert heading in text


def test_security_policy_covers_supported_versions_and_reporting() -> None:
    text = SECURITY.read_text(encoding="utf-8")
    major_minor = ".".join(__version__.split(".")[:2])
    assert f"{major_minor}.x" in text
    for section in ("Supported Versions", "Reporting a Vulnerability", "Scope"):
        assert section in text
    assert "security/advisories" in text


# --- PyPI metadata & package data -------------------------------------------


def test_pyproject_pypi_metadata() -> None:
    data = _pyproject()
    project = data["project"]
    assert project["readme"] == "README.md"
    assert project["requires-python"] == ">=3.12"
    assert project["scripts"] == {"blast-radius": "app.cli:main"}
    assert project["authors"]
    assert project["classifiers"]
    assert {"Repository", "Changelog"} <= set(project["urls"])
    assert data["build-system"]["build-backend"] == "uv_build"
    assert data["tool"]["uv"]["build-backend"]["module-name"] == "app"


def test_runtime_asset_inventory_is_complete() -> None:
    relative = {_asset_id(path) for path in _packaged_assets()}
    assert {
        "catalogs/finops_pricing.yaml",
        "catalogs/heuristics.yaml",
        "catalogs/remediations.yaml",
        "templates/index.html",
        "static/js/app.js",
        "static/css/tokens.css",
    } <= relative
    assert any(name.startswith("engine/fixtures/") for name in relative)


@pytest.mark.parametrize("asset", _packaged_assets(), ids=_asset_id)
def test_runtime_asset_is_discoverable_as_package_data(asset: Path) -> None:
    traversable: Traversable = resources.files("app")
    for part in asset.relative_to(APP_DIR).parts:
        traversable = traversable / part
    assert traversable.is_file()
    assert traversable.read_bytes() == asset.read_bytes()


# --- Wheel build & isolated CLI smoke ---------------------------------------


@pytest.fixture(scope="module")
def built_wheel(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out_dir = tmp_path_factory.mktemp("dist")
    proc = _run(
        UV,
        "build",
        "--wheel",
        "--no-sources",
        "--out-dir",
        str(out_dir),
        cwd=REPO_ROOT,
    )
    assert proc.returncode == 0, proc.stderr
    wheels = list(out_dir.glob(f"blast_radius_iac-{GA_VERSION}-*.whl"))
    assert len(wheels) == 1, proc.stderr
    return wheels[0]


@needs_uv
def test_wheel_contains_every_runtime_asset(built_wheel: Path) -> None:
    with zipfile.ZipFile(built_wheel) as archive:
        names = set(archive.namelist())
    missing = [
        _asset_id(asset)
        for asset in _packaged_assets()
        if f"app/{_asset_id(asset)}" not in names
    ]
    assert missing == []


@needs_uv
def test_wheel_metadata_and_entry_point(built_wheel: Path) -> None:
    with zipfile.ZipFile(built_wheel) as archive:
        names = archive.namelist()
        metadata_name = next(n for n in names if n.endswith(".dist-info/METADATA"))
        entry_name = next(n for n in names if n.endswith("entry_points.txt"))
        metadata = archive.read(metadata_name).decode("utf-8")
        entry_points = archive.read(entry_name).decode("utf-8")
    assert f"Version: {GA_VERSION}" in metadata
    assert "Requires-Python: >=3.12" in metadata
    assert "blast-radius = app.cli:main" in entry_points
    assert not any(n.startswith("tests/") for n in names)


def _wheel_cli(wheel: Path, cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return _run(
        UV,
        "run",
        "--isolated",
        "--no-project",
        "--with",
        str(wheel),
        "--",
        "blast-radius",
        *args,
        cwd=cwd,
    )


@needs_uv
def test_installed_wheel_cli_smoke(built_wheel: Path, tmp_path: Path) -> None:
    """Run the wheel's console script outside the repo, so no source is reused."""
    help_proc = _wheel_cli(built_wheel, tmp_path, "--help")
    assert help_proc.returncode == 0, help_proc.stderr
    assert "export-rego" in help_proc.stdout

    version_proc = _wheel_cli(built_wheel, tmp_path, "--version")
    assert version_proc.stdout.strip() == GA_VERSION

    check_proc = _wheel_cli(
        built_wheel, tmp_path, "check", str(LAMBDA_PLAN), "--output", "json"
    )
    assert check_proc.returncode == 0, check_proc.stderr
    assert json.loads(check_proc.stdout)

    rego_proc = _wheel_cli(
        built_wheel,
        tmp_path,
        "export-rego",
        "--scenario",
        "public-s3-overprivileged-lambda",
    )
    assert rego_proc.returncode == 0, rego_proc.stderr
    assert "import rego.v1" in rego_proc.stdout

    mcp_proc = _wheel_cli(built_wheel, tmp_path, "mcp", "--help")
    assert mcp_proc.returncode == 0, mcp_proc.stderr
    assert "--db-path" in mcp_proc.stdout


# --- Hardened Kubernetes manifests ------------------------------------------


def test_k8s_manifests_exist() -> None:
    names = {path.name for path in K8S_DIR.glob("*.yaml")}
    assert {"deployment.yaml", "service.yaml", "networkpolicy.yaml"} <= names
    kinds = {doc.get("kind") for doc in _k8s_documents()}
    assert {"Deployment", "Service", "NetworkPolicy", "ServiceAccount"} <= kinds


def test_k8s_deployment_pod_security_context() -> None:
    for doc in _workloads():
        pod = doc["spec"]["template"]["spec"]
        ctx = pod["securityContext"]
        assert ctx["runAsNonRoot"] is True
        assert ctx["runAsUser"] == ctx["runAsGroup"] == ctx["fsGroup"] == NON_ROOT_UID
        assert ctx["seccompProfile"] == {"type": "RuntimeDefault"}
        assert pod["automountServiceAccountToken"] is False


def test_k8s_containers_are_hardened() -> None:
    for doc in _workloads():
        for container in _containers(doc):
            ctx = container["securityContext"]
            assert ctx["allowPrivilegeEscalation"] is False
            assert ctx["readOnlyRootFilesystem"] is True
            assert ctx["capabilities"]["drop"] == ["ALL"]
            assert set(container["resources"]["limits"]) >= {"cpu", "memory"}
            for probe in ("livenessProbe", "readinessProbe"):
                assert container[probe]["httpGet"]["path"] == "/health"
            assert container["ports"][0]["containerPort"] == 8080
            assert container["image"] == f"blast-radius-iac:{GA_VERSION}"
            assert container["imagePullPolicy"] == "IfNotPresent"
            env = {item["name"]: item["value"] for item in container["env"]}
            assert env["BLAST_DB_PATH"] == "/data/blast_radius.db"
            mounts = {mount["mountPath"] for mount in container["volumeMounts"]}
            assert {"/tmp", "/data"} <= mounts  # noqa: S108 - emptyDir mounts


def test_k8s_service_is_cluster_internal() -> None:
    services = [doc for doc in _k8s_documents() if doc.get("kind") == "Service"]
    assert services
    for service in services:
        assert service["spec"]["type"] == "ClusterIP"


def test_k8s_manifests_pass_blast_radius_engine() -> None:
    payload = "\n---\n".join(
        path.read_text(encoding="utf-8") for path in sorted(K8S_DIR.glob("*.yaml"))
    )
    result = analyze_payload(payload, "kubernetes_yaml", "blast-radius-iac-self")
    assert result.source_format == "kubernetes_yaml"
    assert result.nodes
    raised = {flag for node in result.nodes for flag in node_flags(node)}
    assert not raised & HARDENED_FORBIDDEN_FLAGS, raised
    assert not [path for path in result.attack_paths if path.severity == "critical"]


# --- OPA/Rego Conftest governance -------------------------------------------


def _conftest_failures(target: Path) -> list[str]:
    proc = _run(
        CONFTEST,
        "test",
        "--no-color",
        "--output",
        "json",
        "-p",
        str(POLICY_DIR),
        str(target),
    )
    assert proc.returncode in (0, 1), proc.stderr
    results = json.loads(proc.stdout)
    assert isinstance(results, list)
    return [
        str(failure["msg"])
        for result in results
        for failure in result.get("failures") or []
    ]


def test_k8s_policy_uses_rego_v1() -> None:
    source = (POLICY_DIR / "k8s.rego").read_text(encoding="utf-8")
    assert "package main" in source
    assert "import rego.v1" in source


@needs_conftest
def test_conftest_passes_hardened_k8s_manifests() -> None:
    assert _conftest_failures(K8S_DIR) == []


INSECURE_DEPLOYMENT: dict[str, Any] = {
    "apiVersion": "apps/v1",
    "kind": "Deployment",
    "metadata": {"name": "insecure", "namespace": "default"},
    "spec": {
        "selector": {"matchLabels": {"app": "insecure"}},
        "template": {
            "metadata": {"labels": {"app": "insecure"}},
            "spec": {
                "containers": [
                    {
                        "name": "web",
                        "image": "registry.example.com/web:latest",
                        "securityContext": {
                            "runAsUser": 0,
                            "privileged": True,
                            "allowPrivilegeEscalation": True,
                        },
                        "resources": {"requests": {"cpu": "100m"}},
                    }
                ]
            },
        },
    },
}

EXPECTED_DENIALS = (
    "runAsNonRoot",
    "readOnlyRootFilesystem",
    "allowPrivilegeEscalation",
    "must not be privileged",
    "drop ALL capabilities",
    "resources.limits.cpu",
    "resources.limits.memory",
    "livenessProbe",
    "readinessProbe",
    "non-latest tag",
)


@needs_conftest
def test_conftest_denies_insecure_deployment(tmp_path: Path) -> None:
    manifest = tmp_path / "insecure.yaml"
    manifest.write_text(yaml.safe_dump(INSECURE_DEPLOYMENT), encoding="utf-8")
    failures = "\n".join(_conftest_failures(manifest))
    for expected in EXPECTED_DENIALS:
        assert expected in failures, expected


@needs_conftest
@pytest.mark.parametrize(
    ("image", "pinned"),
    [
        ("registry.example.com:5000/team/web:1.2.3", True),
        ("web@sha256:" + "a" * 64, True),
        ("registry.example.com:5000/team/web", False),
        ("web", False),
        ("web:latest", False),
    ],
)
def test_conftest_image_pinning(tmp_path: Path, image: str, pinned: bool) -> None:
    doc = json.loads(json.dumps(INSECURE_DEPLOYMENT))
    doc["spec"]["template"]["spec"]["containers"][0]["image"] = image
    manifest = tmp_path / "image.yaml"
    manifest.write_text(yaml.safe_dump(doc), encoding="utf-8")
    flagged = any("non-latest tag" in msg for msg in _conftest_failures(manifest))
    assert flagged is not pinned
