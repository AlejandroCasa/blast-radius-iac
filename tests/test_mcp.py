"""Embedded read-only MCP server: JSON-RPC core, tools, stdio, and HTTP."""

import io
import json
import runpy
import subprocess  # nosec B404 - runs the local interpreter on a fixed module
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel

from app import mcp_http, mcp_stdio
from app.cli import EXIT_OK
from app.cli import main as cli_main
from app.engine.analyzer import analyze_payload
from app.engine.scenarios import analyze_scenario, load_pr_sample
from app.main import app
from app.mcp import LATEST_PROTOCOL_VERSION, TOOLS, McpServer, readonly_store_provider
from app.mcp import server as mcp_server
from app.mcp.server import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
)
from app.mcp.tools import READ_ONLY_ANNOTATIONS, AnalyzeIacInput, Tool, ToolContext
from app.schemas import AnalysisResult
from app.store import SnapshotStore

LAMBDA = "public-s3-overprivileged-lambda"
K8S = "exposed-k8s-pod-cluster-admin"
ENGINE_FIXTURES = Path(__file__).resolve().parents[1] / "app" / "engine" / "fixtures"
TF_JSON = (ENGINE_FIXTURES / "public_s3_overprivileged_lambda.tfplan.json").read_text(
    encoding="utf-8"
)
ORIGIN_NODE = "aws_lambda_function_url.api"
TOOL_NAMES = ["analyze_iac", "simulate_compromise", "diff_plans", "export_rego"]
INIT_PARAMS = {
    "protocolVersion": "2025-06-18",
    "capabilities": {},
    "clientInfo": {"name": "pytest", "version": "1.0"},
}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def rpc(method: str, params: dict[str, Any] | None = None, rid: int = 1) -> Any:
    message: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        message["params"] = params
    return message


def call(server: McpServer, name: str, arguments: Any) -> dict[str, Any]:
    reply = server.handle(rpc("tools/call", {"name": name, "arguments": arguments}))
    assert reply is not None
    return reply


def tool_result(server: McpServer, name: str, arguments: Any) -> dict[str, Any]:
    reply = call(server, name, arguments)
    assert "error" not in reply, reply
    result: dict[str, Any] = reply["result"]
    return result


def error_code(reply: dict[str, Any] | None) -> int:
    assert reply is not None
    code: int = reply["error"]["code"]
    return code


@pytest.fixture
def server() -> McpServer:
    return McpServer()


@pytest.fixture
def snapshot_db(tmp_path: Path) -> tuple[str, str, str]:
    """A populated snapshot DB path plus base/head snapshot ids."""
    sample = load_pr_sample()
    store = SnapshotStore(tmp_path / "mcp.db")
    store.initialize()
    base, _ = store.save(analyze_scenario(K8S), sample.base_payload)
    head, _ = store.save(
        analyze_payload(sample.head_payload, sample.head_format, "head"),
        sample.head_payload,
    )
    return str(store.db_path), base.id, head.id


# --------------------------------------------------------------------------- #
# Lifecycle & protocol
# --------------------------------------------------------------------------- #


def test_initialize_negotiates_supported_version(server: McpServer) -> None:
    reply = server.handle(rpc("initialize", INIT_PARAMS))
    assert reply is not None
    result = reply["result"]
    assert result["protocolVersion"] == "2025-06-18"
    assert result["capabilities"] == {"tools": {"listChanged": False}}
    assert result["serverInfo"]["name"] == "blast-radius-iac"
    assert "read-only" in result["instructions"]


def test_initialize_falls_back_to_latest_and_accepts_older(server: McpServer) -> None:
    older = server.handle(
        rpc("initialize", {**INIT_PARAMS, "protocolVersion": "2025-03-26"})
    )
    future = server.handle(
        rpc("initialize", {**INIT_PARAMS, "protocolVersion": "2099-01-01"})
    )
    assert older is not None and future is not None
    assert older["result"]["protocolVersion"] == "2025-03-26"
    assert future["result"]["protocolVersion"] == LATEST_PROTOCOL_VERSION


def test_initialize_requires_protocol_version(server: McpServer) -> None:
    assert error_code(server.handle(rpc("initialize", {}))) == INVALID_PARAMS


def test_ping_and_notifications(server: McpServer) -> None:
    assert server.handle(rpc("ping")) == {"jsonrpc": "2.0", "id": 1, "result": {}}
    note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    assert server.handle(note) is None
    assert server.handle({"jsonrpc": "2.0", "id": 9, "result": {}}) is None


@pytest.mark.parametrize(
    ("message", "code", "rid"),
    [
        ([rpc("ping")], INVALID_REQUEST, None),
        ({"jsonrpc": "1.0", "id": 1, "method": "ping"}, INVALID_REQUEST, 1),
        ({"jsonrpc": "2.0", "id": True, "method": "ping"}, INVALID_REQUEST, None),
        ({"jsonrpc": "2.0", "id": None, "method": "ping"}, INVALID_REQUEST, None),
        ({"jsonrpc": "2.0", "id": "a", "method": ""}, INVALID_REQUEST, "a"),
        (
            {"jsonrpc": "2.0", "id": 2, "method": "ping", "params": []},
            INVALID_PARAMS,
            2,
        ),
        (rpc("resources/list"), METHOD_NOT_FOUND, 1),
    ],
)
def test_invalid_requests(
    server: McpServer, message: Any, code: int, rid: int | str | None
) -> None:
    reply = server.handle(message)
    assert error_code(reply) == code
    assert reply is not None and reply["id"] == rid


def test_handle_line_parse_errors_and_size_cap(
    server: McpServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    for bad in ("{not json", "[" * 100_000):
        reply = server.handle_line(bad)
        assert reply is not None
        assert json.loads(reply)["error"]["code"] == PARSE_ERROR
    assert server.handle_line(json.dumps({"jsonrpc": "2.0", "method": "x"})) is None
    monkeypatch.setattr(mcp_server, "MAX_MESSAGE_BYTES", 8)
    reply = server.handle_line(json.dumps(rpc("ping")))
    assert reply is not None
    assert json.loads(reply)["error"]["code"] == INVALID_REQUEST


def test_tools_list_schemas_and_annotations(server: McpServer) -> None:
    reply = server.handle(rpc("tools/list"))
    assert reply is not None
    tools = reply["result"]["tools"]
    assert [tool["name"] for tool in tools] == TOOL_NAMES
    for tool in tools:
        assert tool["inputSchema"]["type"] == "object"
        assert tool["inputSchema"]["additionalProperties"] is False
        assert tool["outputSchema"]["type"] == "object"
        annotations = dict(tool["annotations"])
        assert annotations.pop("title") == tool["title"]
        assert annotations == READ_ONLY_ANNOTATIONS
    simulate = tools[1]["inputSchema"]
    assert simulate["required"] == ["node_id"]
    assert set(simulate["properties"]["format"]["enum"]) >= {"auto", "hybrid"}


def test_tools_call_envelope_errors(server: McpServer) -> None:
    unknown = call(server, "drop_database", {})
    assert error_code(unknown) == INVALID_PARAMS
    assert "Unknown tool" in unknown["error"]["message"]
    no_name = server.handle(rpc("tools/call", {"arguments": {}}))
    assert error_code(no_name) == INVALID_PARAMS
    assert error_code(call(server, "analyze_iac", ["x"])) == INVALID_PARAMS


def test_internal_errors_do_not_leak() -> None:
    def explode(_: AnalyzeIacInput, __: ToolContext) -> BaseModel:
        raise RuntimeError("secret stack detail")

    broken = Tool(
        name="analyze_iac",
        title="t",
        description="d",
        input_model=AnalyzeIacInput,
        output_model=AnalysisResult,
        handler=explode,
    )
    reply = call(McpServer(tools=(broken,)), "analyze_iac", {"scenario_id": LAMBDA})
    assert reply["error"] == {"code": INTERNAL_ERROR, "message": "Internal error"}


# --------------------------------------------------------------------------- #
# Tools
# --------------------------------------------------------------------------- #


def test_analyze_iac_scenario_matches_engine(server: McpServer) -> None:
    result = tool_result(server, "analyze_iac", {"scenario_id": LAMBDA})
    expected = analyze_scenario(LAMBDA).model_dump(mode="json")
    assert result["isError"] is False
    assert result["structuredContent"] == expected
    assert result["content"][0]["type"] == "text"
    assert json.loads(result["content"][0]["text"]) == expected


def test_analyze_iac_payload_is_deterministic(server: McpServer) -> None:
    args = {"payload": TF_JSON, "format": "terraform_json"}
    first = tool_result(server, "analyze_iac", args)
    second = tool_result(server, "analyze_iac", args)
    assert first == second
    assert first["structuredContent"]["scenario_name"] == "mcp-analysis"
    assert first["structuredContent"]["source_format"] == "terraform_json"


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"scenario_id": LAMBDA, "payload": TF_JSON},
        {"scenario_id": LAMBDA, "unexpected": 1},
        {"payload": TF_JSON, "format": "pulumi"},
        {"payload": ""},
    ],
)
def test_analyze_iac_invalid_params(server: McpServer, arguments: Any) -> None:
    reply = call(server, "analyze_iac", arguments)
    assert error_code(reply) == INVALID_PARAMS
    assert "analyze_iac" in reply["error"]["message"]
    assert TF_JSON[:40] not in reply["error"]["message"]


def test_analyze_iac_domain_errors(server: McpServer) -> None:
    unknown = tool_result(server, "analyze_iac", {"scenario_id": "nope"})
    assert unknown["isError"] is True
    assert "unknown scenario 'nope'" in unknown["content"][0]["text"]
    assert LAMBDA in unknown["content"][0]["text"]
    broken = tool_result(
        server, "analyze_iac", {"payload": "{bad", "format": "terraform_json"}
    )
    assert broken["isError"] is True
    assert "structuredContent" not in broken


def test_simulate_compromise(server: McpServer) -> None:
    args = {"scenario_id": LAMBDA, "node_id": ORIGIN_NODE}
    result = tool_result(server, "simulate_compromise", args)
    expected = analyze_scenario(LAMBDA).blast_impacts[ORIGIN_NODE]
    assert result["structuredContent"] == expected.model_dump(mode="json")
    inline = tool_result(
        server, "simulate_compromise", {"payload": TF_JSON, "node_id": ORIGIN_NODE}
    )
    assert inline["structuredContent"]["origin_node_id"] == ORIGIN_NODE


def test_simulate_compromise_errors(server: McpServer) -> None:
    missing = tool_result(
        server, "simulate_compromise", {"scenario_id": LAMBDA, "node_id": "ghost"}
    )
    assert missing["isError"] is True
    assert "unknown node 'ghost'" in missing["content"][0]["text"]
    no_node = call(server, "simulate_compromise", {"scenario_id": LAMBDA})
    assert error_code(no_node) == INVALID_PARAMS


def test_diff_plans_inline(server: McpServer) -> None:
    sample = load_pr_sample()
    args = {
        "base_payload": sample.base_payload,
        "head_payload": sample.head_payload,
        "base_format": sample.base_format,
        "head_format": sample.head_format,
        "base_name": "main",
        "head_name": "pr",
    }
    data = tool_result(server, "diff_plans", args)["structuredContent"]
    assert data["base_snapshot_id"] is None
    assert data["base"]["scenario_name"] == "main"
    assert data["diff"]["new_attack_paths"]
    assert data["diff"]["resolved_attack_paths"]


def test_diff_plans_snapshots(snapshot_db: tuple[str, str, str]) -> None:
    db_path, base_id, head_id = snapshot_db
    server = McpServer(store_provider=readonly_store_provider(db_path))
    args = {"base_snapshot_id": base_id, "head_snapshot_id": head_id}
    data = tool_result(server, "diff_plans", args)["structuredContent"]
    assert (data["base_snapshot_id"], data["head_snapshot_id"]) == (base_id, head_id)
    unknown = tool_result(
        server, "diff_plans", {"base_snapshot_id": base_id, "head_snapshot_id": "x"}
    )
    assert unknown["isError"] is True
    assert "unknown snapshot 'x'" in unknown["content"][0]["text"]


def test_diff_plans_without_store_and_bad_modes(
    server: McpServer, tmp_path: Path
) -> None:
    ids = {"base_snapshot_id": "a", "head_snapshot_id": "b"}
    unconfigured = tool_result(server, "diff_plans", ids)
    assert unconfigured["isError"] is True
    assert "not configured" in unconfigured["content"][0]["text"]
    missing_db = McpServer(readonly_store_provider(str(tmp_path / "absent.db")))
    assert tool_result(missing_db, "diff_plans", ids)["isError"] is True
    assert not (tmp_path / "absent.db").exists()
    mixed = {"base_snapshot_id": "a", "head_payload": TF_JSON}
    assert error_code(call(server, "diff_plans", mixed)) == INVALID_PARAMS
    assert error_code(call(server, "diff_plans", {})) == INVALID_PARAMS


def test_diff_plans_corrupt_store_is_tool_error(tmp_path: Path) -> None:
    garbage = tmp_path / "garbage.db"
    garbage.write_bytes(b"definitely not sqlite" * 100)
    server = McpServer(readonly_store_provider(str(garbage)))
    ids = {"base_snapshot_id": "a", "head_snapshot_id": "b"}
    assert tool_result(server, "diff_plans", ids)["isError"] is True


def test_readonly_store_provider_defaults_to_settings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    assert readonly_store_provider()() is None


def test_export_rego_scopes(server: McpServer) -> None:
    full = tool_result(server, "export_rego", {})["structuredContent"]
    assert full["target"] == "all" and full["scenario_id"] is None
    assert [f["filename"] for f in full["files"]] == [
        "terraform.rego",
        "kubernetes.rego",
        "kubernetes_combined.rego",
    ]
    scoped = tool_result(server, "export_rego", {"scenario_id": K8S})
    assert scoped["structuredContent"]["scenario_id"] == K8S
    inline = tool_result(
        server,
        "export_rego",
        {"payload": TF_JSON, "target": "terraform", "scenario_name": "pr-1"},
    )["structuredContent"]
    assert inline["scenario_id"] == "pr-1"
    assert [f["filename"] for f in inline["files"]] == ["terraform.rego"]


def test_export_rego_invalid(server: McpServer) -> None:
    both = {"scenario_id": K8S, "payload": TF_JSON}
    assert error_code(call(server, "export_rego", both)) == INVALID_PARAMS
    assert error_code(call(server, "export_rego", {"target": "x"})) == INVALID_PARAMS
    unknown = tool_result(server, "export_rego", {"scenario_id": "nope"})
    assert unknown["isError"] is True


def test_registry_is_read_only() -> None:
    assert [tool.name for tool in TOOLS] == TOOL_NAMES
    assert all(tool.descriptor()["annotations"]["readOnlyHint"] for tool in TOOLS)


# --------------------------------------------------------------------------- #
# stdio transport
# --------------------------------------------------------------------------- #

SIMULATE_ARGS = {"scenario_id": LAMBDA, "node_id": ORIGIN_NODE}
STDIO_SESSION = "\n".join(
    [
        json.dumps(rpc("initialize", INIT_PARAMS)),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        "",
        json.dumps(rpc("tools/list", rid=2)),
        "garbage",
        json.dumps(
            rpc(
                "tools/call",
                {"name": "simulate_compromise", "arguments": SIMULATE_ARGS},
                rid=3,
            )
        ),
    ]
)


def _assert_stdio_replies(output: str) -> None:
    replies = [json.loads(line) for line in output.splitlines()]
    assert [reply["id"] for reply in replies] == [1, 2, None, 3]
    assert replies[2]["error"]["code"] == PARSE_ERROR
    assert replies[3]["result"]["structuredContent"]["origin_node_id"] == ORIGIN_NODE


def test_stdio_serve_roundtrip() -> None:
    writer = io.StringIO()
    code = mcp_stdio.serve(McpServer(), io.StringIO(STDIO_SESSION + "\n"), writer)
    assert code == mcp_stdio.EXIT_OK
    _assert_stdio_replies(writer.getvalue())


def test_stdio_main_uses_process_streams(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    snapshot_db: tuple[str, str, str],
) -> None:
    db_path, base_id, head_id = snapshot_db
    request = rpc(
        "tools/call",
        {
            "name": "diff_plans",
            "arguments": {"base_snapshot_id": base_id, "head_snapshot_id": head_id},
        },
    )
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(request) + "\n"))
    assert mcp_stdio.main(["--db-path", db_path]) == mcp_stdio.EXIT_OK
    reply = json.loads(capsys.readouterr().out)
    assert reply["result"]["structuredContent"]["head_snapshot_id"] == head_id


def test_stdio_module_entrypoint(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["app.mcp_stdio"])
    monkeypatch.setattr(sys, "stdin", io.StringIO(STDIO_SESSION))
    monkeypatch.delitem(sys.modules, "app.mcp_stdio", raising=False)
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("app.mcp_stdio", run_name="__main__")
    assert excinfo.value.code == mcp_stdio.EXIT_OK
    _assert_stdio_replies(capsys.readouterr().out)


def test_stdio_subprocess_keeps_stdout_protocol_clean() -> None:
    completed = subprocess.run(  # noqa: S603 - fixed argv, local interpreter
        [sys.executable, "-m", "app.mcp_stdio"],
        input=STDIO_SESSION,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
        cwd=Path(__file__).resolve().parents[1],
    )
    _assert_stdio_replies(completed.stdout)


def test_cli_mcp_subcommand(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(STDIO_SESSION))
    assert cli_main(["mcp"]) == EXIT_OK
    _assert_stdio_replies(capsys.readouterr().out)


# --------------------------------------------------------------------------- #
# Streamable HTTP transport
# --------------------------------------------------------------------------- #


@pytest.fixture
def http(snapshot_db: tuple[str, str, str]) -> Iterator[TestClient]:
    db_path = snapshot_db[0]
    configured = McpServer(readonly_store_provider(db_path))
    registry = mcp_http.SessionRegistry()
    app.dependency_overrides[mcp_http.get_mcp_server] = lambda: configured
    app.dependency_overrides[mcp_http.get_session_registry] = lambda: registry
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(mcp_http.get_mcp_server, None)
        app.dependency_overrides.pop(mcp_http.get_session_registry, None)


def _open_session(client: TestClient) -> str:
    response = client.post("/mcp", json=rpc("initialize", INIT_PARAMS))
    assert response.status_code == 200
    assert response.json()["result"]["protocolVersion"] == "2025-06-18"
    return response.headers["mcp-session-id"]


def _headers(session_id: str) -> dict[str, str]:
    return {"Mcp-Session-Id": session_id, "MCP-Protocol-Version": "2025-06-18"}


def test_http_session_lifecycle(http: TestClient) -> None:
    headers = _headers(_open_session(http))
    note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    accepted = http.post("/mcp", json=note, headers=headers)
    assert accepted.status_code == 202 and accepted.content == b""
    listed = http.post("/mcp", json=rpc("tools/list", rid=2), headers=headers)
    assert listed.status_code == 200
    assert listed.headers["content-type"].startswith("application/json")
    assert [t["name"] for t in listed.json()["result"]["tools"]] == TOOL_NAMES
    called = http.post(
        "/mcp",
        json=rpc("tools/call", {"name": "export_rego", "arguments": {}}, rid=3),
        headers=headers,
    )
    assert called.json()["result"]["isError"] is False
    assert http.delete("/mcp", headers=headers).status_code == 204
    assert http.delete("/mcp", headers=headers).status_code == 404
    assert http.post("/mcp", json=rpc("ping"), headers=headers).status_code == 404


def test_http_snapshot_diff_via_configured_store(
    http: TestClient, snapshot_db: tuple[str, str, str]
) -> None:
    _, base_id, head_id = snapshot_db
    headers = _headers(_open_session(http))
    arguments = {"base_snapshot_id": base_id, "head_snapshot_id": head_id}
    response = http.post(
        "/mcp",
        json=rpc("tools/call", {"name": "diff_plans", "arguments": arguments}),
        headers=headers,
    )
    data = response.json()["result"]["structuredContent"]
    assert data["base_snapshot_id"] == base_id


def test_http_session_enforcement(http: TestClient) -> None:
    missing = http.post("/mcp", json=rpc("ping"))
    assert missing.status_code == 400
    assert missing.json()["error"]["code"] == INVALID_REQUEST
    unknown = http.post("/mcp", json=rpc("ping"), headers={"Mcp-Session-Id": "nope"})
    assert unknown.status_code == 404
    assert http.delete("/mcp").status_code == 400


def test_http_failed_initialize_creates_no_session(http: TestClient) -> None:
    response = http.post("/mcp", json=rpc("initialize", {}))
    assert response.status_code == 200
    assert response.json()["error"]["code"] == INVALID_PARAMS
    assert "mcp-session-id" not in response.headers


def test_http_header_validation(http: TestClient) -> None:
    session_id = _open_session(http)
    bad_version = http.post(
        "/mcp",
        json=rpc("ping"),
        headers={"Mcp-Session-Id": session_id, "MCP-Protocol-Version": "1999-01-01"},
    )
    assert bad_version.status_code == 400
    plain = http.post("/mcp", content=b"{}", headers={"Content-Type": "text/plain"})
    assert plain.status_code == 415
    evil = {"Origin": "https://evil.example"}
    assert http.post("/mcp", json=rpc("ping"), headers=evil).status_code == 403
    assert http.delete("/mcp", headers=evil).status_code == 403
    local = {**_headers(session_id), "Origin": "http://localhost:8000"}
    assert http.post("/mcp", json=rpc("ping"), headers=local).status_code == 200


def test_http_rejects_malformed_bodies(http: TestClient) -> None:
    broken = http.post(
        "/mcp", content=b"{oops", headers={"Content-Type": "application/json"}
    )
    assert broken.status_code == 400
    assert broken.json() == {
        "jsonrpc": "2.0",
        "id": None,
        "error": {"code": PARSE_ERROR, "message": "Parse error"},
    }
    headers = _headers(_open_session(http))
    batch = http.post("/mcp", json=[rpc("ping")], headers=headers)
    assert batch.status_code == 400
    assert batch.json()["error"]["code"] == INVALID_REQUEST
    unknown = http.post("/mcp", json=rpc("nope/nope"), headers=headers)
    assert unknown.status_code == 200
    assert unknown.json()["error"]["code"] == METHOD_NOT_FOUND


def test_http_rejects_oversized_bodies(
    http: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mcp_http, "MAX_MESSAGE_BYTES", 16)
    body = json.dumps(rpc("initialize", INIT_PARAMS)).encode()
    json_type = {"Content-Type": "application/json"}
    assert http.post("/mcp", content=body, headers=json_type).status_code == 413

    def chunks() -> Iterator[bytes]:
        yield body[:10]
        yield body[10:]

    streamed = http.post("/mcp", content=chunks(), headers=json_type)
    assert streamed.status_code == 413
    assert "Traceback" not in streamed.text


def test_http_get_is_not_offered(http: TestClient) -> None:
    response = http.get("/mcp")
    assert response.status_code == 405
    assert response.headers["allow"] == "POST, DELETE"


def test_session_registry_is_bounded() -> None:
    registry = mcp_http.SessionRegistry(max_sessions=1)
    first = registry.create("2025-06-18")
    second = registry.create("2025-03-26")
    assert registry.get(first) is None
    assert registry.get(second) == "2025-03-26"
    assert registry.close(second)
    assert not registry.close(second)


def test_default_http_dependencies_are_singletons() -> None:
    assert mcp_http.get_mcp_server() is mcp_http.get_mcp_server()
    assert mcp_http.get_session_registry() is mcp_http.get_session_registry()
