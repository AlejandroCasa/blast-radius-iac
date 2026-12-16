"""JSON-RPC 2.0 and MCP ``2025-03-26`` / ``2025-06-18`` conformance suite.

Every transport-agnostic invariant runs against both the line-delimited
``stdio`` transport (``app.mcp_stdio.serve``) and the Streamable HTTP transport
(``POST /mcp``), so the two can never drift apart. HTTP-only rules (session,
header negotiation, ``Origin`` DNS-rebinding guard, ``GET`` / ``DELETE``) follow.
"""

import io
import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Protocol

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from app import mcp_http, mcp_stdio
from app.main import app
from app.mcp import LATEST_PROTOCOL_VERSION, McpServer
from app.mcp.server import (
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
)

TARGET_VERSION = "2025-03-26"
INIT_PARAMS: dict[str, Any] = {
    "protocolVersion": TARGET_VERSION,
    "capabilities": {},
    "clientInfo": {"name": "conformance", "version": "1.0"},
}
JSON_TYPE = {"Content-Type": "application/json"}
LAMBDA = "public-s3-overprivileged-lambda"


@dataclass(frozen=True)
class Exchange:
    """One request/response round trip; ``reply`` is ``None`` when silent."""

    status: int
    reply: dict[str, Any] | None


class Transport(Protocol):
    name: str

    def send_raw(self, body: str) -> Exchange: ...


class StdioTransport:
    """Drives the real ``serve`` loop with one framed line per message."""

    name = "stdio"

    def __init__(self) -> None:
        self.server = McpServer()

    def send_raw(self, body: str) -> Exchange:
        output = io.StringIO()
        mcp_stdio.serve(self.server, io.StringIO(body + "\n"), output)
        text = output.getvalue()
        assert text.count("\n") <= 1, "one message in, at most one line out"
        if not text:
            return Exchange(status=202, reply=None)
        return Exchange(status=200, reply=json.loads(text))


class HttpTransport:
    """Posts each message to ``/mcp`` inside a ``2025-03-26`` session."""

    name = "http"

    def __init__(self, client: TestClient) -> None:
        self.client = client
        opened = client.post("/mcp", json=rpc("initialize", INIT_PARAMS))
        assert opened.status_code == 200
        self.headers = {
            **JSON_TYPE,
            "Mcp-Session-Id": opened.headers["mcp-session-id"],
            "MCP-Protocol-Version": TARGET_VERSION,
            "Accept": "application/json, text/event-stream",
        }

    def send_raw(self, body: str) -> Exchange:
        response = self.client.post(
            "/mcp", content=body.encode("utf-8"), headers=self.headers
        )
        if response.status_code == 202:
            assert response.content == b""
            return Exchange(status=202, reply=None)
        assert response.headers["content-type"].startswith("application/json")
        return Exchange(status=response.status_code, reply=response.json())


def rpc(method: str, params: Any = None, rid: Any = 1) -> dict[str, Any]:
    message: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        message["params"] = params
    return message


def send(transport: Transport, message: object) -> Exchange:
    return transport.send_raw(json.dumps(message))


def assert_envelope(reply: dict[str, Any] | None) -> dict[str, Any]:
    """JSON-RPC 2.0 response shape: version, id, and exactly one outcome."""
    assert reply is not None
    assert reply["jsonrpc"] == "2.0"
    assert "id" in reply
    assert ("result" in reply) != ("error" in reply)
    if "error" in reply:
        assert isinstance(reply["error"]["code"], int)
        assert isinstance(reply["error"]["message"], str)
    return reply


def error_of(exchange: Exchange) -> tuple[int, Any]:
    reply = assert_envelope(exchange.reply)
    return reply["error"]["code"], reply["id"]


@pytest.fixture
def http_client() -> Iterator[TestClient]:
    server = McpServer()
    registry = mcp_http.SessionRegistry()
    app.dependency_overrides[mcp_http.get_mcp_server] = lambda: server
    app.dependency_overrides[mcp_http.get_session_registry] = lambda: registry
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(mcp_http.get_mcp_server, None)
        app.dependency_overrides.pop(mcp_http.get_session_registry, None)


@pytest.fixture(params=["stdio", "http"])
def transport(request: pytest.FixtureRequest) -> Transport:
    if request.param == "stdio":
        return StdioTransport()
    client: TestClient = request.getfixturevalue("http_client")
    return HttpTransport(client)


# --------------------------------------------------------------------------- #
# JSON-RPC 2.0: request ids
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("rid", [0, -1, 2**53, "", "0", "req-é"])
def test_valid_ids_are_echoed_verbatim(transport: Transport, rid: Any) -> None:
    reply = assert_envelope(send(transport, rpc("ping", rid=rid)).reply)
    assert reply == {"jsonrpc": "2.0", "id": rid, "result": {}}
    assert type(reply["id"]) is type(rid)


@pytest.mark.parametrize("rid", [True, False, None, 1.5, [1], {"a": 1}])
def test_invalid_ids_are_rejected_with_null_id(transport: Transport, rid: Any) -> None:
    exchange = send(transport, rpc("ping", rid=rid))
    assert error_of(exchange) == (INVALID_REQUEST, None)


# --------------------------------------------------------------------------- #
# JSON-RPC 2.0: message structure
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "message",
    [
        [rpc("ping")],
        [],
        [rpc("ping"), rpc("ping", rid=2)],
        "ping",
        42,
        None,
        {"id": 1, "method": "ping"},
        {"jsonrpc": "1.0", "id": 1, "method": "ping"},
        {"jsonrpc": 2.0, "id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "id": 1},
        {"jsonrpc": "2.0", "id": 1, "method": 7},
        {"jsonrpc": "2.0", "id": 1, "method": ""},
    ],
)
def test_batches_and_non_request_objects_are_invalid(
    transport: Transport, message: object
) -> None:
    code, rid = error_of(send(transport, message))
    assert code == INVALID_REQUEST
    assert rid in (None, 1)


@pytest.mark.parametrize(
    "raw", ["{oops", '{"jsonrpc": "2.0", "id": NaN, "method": "ping"}', "[1,"]
)
def test_unparseable_json_is_a_parse_error(transport: Transport, raw: str) -> None:
    assert error_of(transport.send_raw(raw)) == (PARSE_ERROR, None)


def test_non_standard_constants_inside_params_are_rejected(
    transport: Transport,
) -> None:
    raw = '{"jsonrpc":"2.0","id":3,"method":"ping","params":{"x":Infinity}}'
    assert error_of(transport.send_raw(raw)) == (PARSE_ERROR, None)


@pytest.mark.parametrize("params", [[], "x", 1, True])
def test_non_object_params_are_invalid_params(
    transport: Transport, params: Any
) -> None:
    assert error_of(send(transport, rpc("ping", params, rid=4))) == (INVALID_PARAMS, 4)


def test_unknown_method_is_method_not_found(transport: Transport) -> None:
    exchange = send(transport, rpc("resources/list", rid="m"))
    assert error_of(exchange) == (METHOD_NOT_FOUND, "m")
    assert exchange.status == 200


# --------------------------------------------------------------------------- #
# Notifications and client responses are never answered
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "message",
    [
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 1, "reason": "user aborted"},
        },
        {"jsonrpc": "2.0", "method": "notifications/progress", "params": {}},
        {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "nope"}},
        {"jsonrpc": "2.0", "id": 9, "result": {}},
        {"jsonrpc": "2.0", "id": 9, "error": {"code": -1, "message": "no"}},
    ],
)
def test_notifications_and_responses_are_accepted_silently(
    transport: Transport, message: object
) -> None:
    assert send(transport, message) == Exchange(status=202, reply=None)


# --------------------------------------------------------------------------- #
# MCP lifecycle
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("requested", "negotiated"),
    [
        ("2025-03-26", "2025-03-26"),
        ("2025-06-18", "2025-06-18"),
        ("2024-11-05", "2024-11-05"),
        ("2099-01-01", LATEST_PROTOCOL_VERSION),
    ],
)
def test_initialize_negotiates_protocol_version(
    transport: Transport, requested: str, negotiated: str
) -> None:
    params = {**INIT_PARAMS, "protocolVersion": requested}
    result = assert_envelope(send(transport, rpc("initialize", params)).reply)["result"]
    assert result["protocolVersion"] == negotiated
    assert result["capabilities"] == {"tools": {"listChanged": False}}
    assert set(result["serverInfo"]) >= {"name", "version"}


@pytest.mark.parametrize("params", [{}, {"protocolVersion": 20250326}])
def test_initialize_requires_string_protocol_version(
    transport: Transport, params: dict[str, Any]
) -> None:
    exchange = send(transport, rpc("initialize", params, rid=0))
    assert error_of(exchange) == (INVALID_PARAMS, 0)


# --------------------------------------------------------------------------- #
# tools/call argument contracts
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "params",
    [
        {},
        {"name": 5},
        {"name": "drop_database", "arguments": {}},
        {"name": "analyze_iac", "arguments": ["x"]},
        {"name": "analyze_iac", "arguments": "scenario"},
        {"name": "analyze_iac", "arguments": {"scenario_id": LAMBDA, "extra": 1}},
        {"name": "analyze_iac", "arguments": {"scenario_id": 7}},
        {"name": "simulate_compromise", "arguments": {}},
        {"name": "export_rego", "arguments": {"scope": "everything"}},
    ],
)
def test_tools_call_rejects_invalid_arguments(
    transport: Transport, params: dict[str, Any]
) -> None:
    exchange = send(transport, rpc("tools/call", params, rid=11))
    assert error_of(exchange) == (INVALID_PARAMS, 11)


def test_tools_call_domain_failures_are_tool_results(transport: Transport) -> None:
    params = {"name": "analyze_iac", "arguments": {"scenario_id": "nope"}}
    reply = assert_envelope(send(transport, rpc("tools/call", params)).reply)
    result = reply["result"]
    assert result["isError"] is True
    assert result["content"][0]["type"] == "text"


def test_tools_call_success_carries_structured_content(transport: Transport) -> None:
    params = {"name": "analyze_iac", "arguments": {"scenario_id": LAMBDA}}
    result = assert_envelope(send(transport, rpc("tools/call", params)).reply)["result"]
    assert result["isError"] is False
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]


def test_tools_list_ignores_cursor_and_meta(transport: Transport) -> None:
    params = {"cursor": "abc", "_meta": {"progressToken": 1}}
    result = assert_envelope(send(transport, rpc("tools/list", params)).reply)["result"]
    assert "nextCursor" not in result
    assert all("inputSchema" in tool for tool in result["tools"])


# --------------------------------------------------------------------------- #
# Streamable HTTP: status codes, sessions, headers
# --------------------------------------------------------------------------- #


@pytest.fixture
def http(http_client: TestClient) -> HttpTransport:
    return HttpTransport(http_client)


def test_http_maps_client_errors_to_400(http: HttpTransport) -> None:
    assert error_of(http.send_raw("")) == (PARSE_ERROR, None)
    assert http.send_raw("{oops").status == 400
    assert send(http, [rpc("ping")]).status == 400
    assert send(http, rpc("ping", rid=True)).status == 400
    assert send(http, rpc("ping", [], rid=1)).status == 200


def test_http_initialize_returns_session_and_no_session_needed(
    http_client: TestClient,
) -> None:
    response = http_client.post("/mcp", json=rpc("initialize", INIT_PARAMS, rid=0))
    assert response.status_code == 200
    assert response.json()["id"] == 0
    session_id = response.headers["mcp-session-id"]
    assert len(session_id) == 32 and session_id.isascii()
    assert session_id.isprintable()


def test_http_notification_requires_session(http_client: TestClient) -> None:
    note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    assert http_client.post("/mcp", json=note).status_code == 400
    unknown = {"Mcp-Session-Id": "0" * 32}
    assert http_client.post("/mcp", json=note, headers=unknown).status_code == 404


def test_http_protocol_version_header_must_match_session(
    http: HttpTransport,
) -> None:
    mismatched = {**http.headers, "MCP-Protocol-Version": "2025-06-18"}
    response = http.client.post("/mcp", json=rpc("ping"), headers=mismatched)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == INVALID_REQUEST
    unknown = {**http.headers, "MCP-Protocol-Version": "2030-01-01"}
    assert http.client.post("/mcp", json=rpc("ping"), headers=unknown).status_code == (
        400
    )
    omitted = {k: v for k, v in http.headers.items() if k != "MCP-Protocol-Version"}
    assert http.client.post("/mcp", json=rpc("ping"), headers=omitted).status_code == (
        200
    )


@pytest.mark.parametrize(
    ("accept", "expected"),
    [
        ("application/json, text/event-stream", 200),
        ("application/json;q=0.9", 200),
        ("application/*", 200),
        ("*/*", 200),
        ("text/event-stream", 406),
        ("text/html", 406),
    ],
)
def test_http_accept_negotiation(
    http: HttpTransport, accept: str, expected: int
) -> None:
    headers = {**http.headers, "Accept": accept}
    response = http.client.post("/mcp", json=rpc("ping"), headers=headers)
    assert response.status_code == expected


def test_http_missing_accept_header_is_tolerated() -> None:
    # httpx always sends ``Accept``; build the bare ASGI scope directly.
    bare = Request({"type": "http", "method": "POST", "headers": []})
    assert mcp_http._accept_rejection(bare) is None


@pytest.mark.parametrize(
    ("origin", "expected"),
    [
        ("http://localhost:8080", 200),
        ("http://127.0.0.1", 200),
        ("http://[::1]:3000", 200),
        ("https://evil.example", 403),
        ("http://localhost.evil.example", 403),
        ("http://127.0.0.1.nip.io", 403),
        ("null", 403),
        ("http://[::1", 403),
    ],
)
def test_http_origin_guards_against_dns_rebinding(
    http: HttpTransport, origin: str, expected: int
) -> None:
    headers = {**http.headers, "Origin": origin}
    response = http.client.post("/mcp", json=rpc("ping"), headers=headers)
    assert response.status_code == expected
    assert "Traceback" not in response.text
    if expected == 403:
        assert http.client.delete("/mcp", headers=headers).status_code == 403


def test_http_get_is_method_not_allowed(http_client: TestClient) -> None:
    response = http_client.get("/mcp", headers={"Accept": "text/event-stream"})
    assert response.status_code == 405
    assert response.headers["allow"] == "POST, DELETE"


def test_http_delete_session_teardown(http: HttpTransport) -> None:
    session = {"Mcp-Session-Id": http.headers["Mcp-Session-Id"]}
    bad_version = {**session, "MCP-Protocol-Version": "1999-01-01"}
    assert http.client.delete("/mcp", headers=bad_version).status_code == 400
    assert http.client.delete("/mcp").status_code == 400
    assert http.client.delete("/mcp", headers=session).status_code == 204
    assert http.client.delete("/mcp", headers=session).status_code == 404
    after = http.client.post("/mcp", json=rpc("ping"), headers=http.headers)
    assert after.status_code == 404


def test_http_rejects_non_json_content_type(http: HttpTransport) -> None:
    headers = {**http.headers, "Content-Type": "text/plain"}
    response = http.client.post("/mcp", content=b"{}", headers=headers)
    assert response.status_code == 415
