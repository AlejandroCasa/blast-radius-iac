"""Transport-agnostic JSON-RPC 2.0 core of the embedded read-only MCP server.

Implements ``initialize``, ``ping``, ``tools/list`` and ``tools/call`` plus
silent acceptance of client notifications (``notifications/initialized``,
``notifications/cancelled``, ...). Transports (``app.mcp_stdio`` and
``app.mcp_http``) feed decoded messages to :meth:`McpServer.handle` or raw
lines to :meth:`McpServer.handle_line`.
"""

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from app import __version__
from app.mcp.tools import (
    DOMAIN_ERRORS,
    TOOLS,
    InvalidToolArgumentsError,
    JsonObject,
    StoreProvider,
    Tool,
    ToolContext,
    no_store,
)

logger = logging.getLogger("app.mcp")

JSONRPC_VERSION = "2.0"
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-06-18", "2025-03-26", "2024-11-05")
LATEST_PROTOCOL_VERSION = PROTOCOL_VERSIONS[0]
SERVER_NAME = "blast-radius-iac"
SERVER_TITLE = "BlastRadius-IaC (read-only)"
SERVER_INSTRUCTIONS = (
    "Deterministic, offline, read-only IaC security and FinOps analysis. "
    "Use analyze_iac for a full graph analysis, simulate_compromise for a single "
    "node's blast radius, diff_plans to compare a PR's base and head plans, and "
    "export_rego for Conftest policies. No tool modifies any state."
)
# Two 5M-char payloads plus JSON-RPC framing and escaping headroom.
MAX_MESSAGE_BYTES = 12 * 1024 * 1024

RequestId = str | int
Handler = Callable[[JsonObject], JsonObject]


class JsonRpcError(Exception):
    """A JSON-RPC error with a protocol ``code`` and client-safe ``message``."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class RpcRequest:
    """A validated JSON-RPC request or notification (``id`` is ``None``)."""

    method: str
    params: JsonObject
    id: RequestId | None


def canonical_json(document: object) -> str:
    """Deterministic compact JSON (sorted keys, UTF-8 preserved)."""
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def _reject_constant(token: str) -> object:
    raise ValueError(f"non-standard JSON constant: {token}")


def decode_json(raw: str | bytes) -> object:
    """Strict RFC 8259 decode: ``NaN`` / ``Infinity`` are parse errors."""
    return json.loads(raw, parse_constant=_reject_constant)


def encode_message(message: JsonObject) -> str:
    """Single-line ASCII-safe JSON for the wire (never contains a newline)."""
    return json.dumps(message, separators=(",", ":"))


def error_response(request_id: RequestId | None, code: int, message: str) -> JsonObject:
    """A JSON-RPC error response object."""
    return {
        "jsonrpc": JSONRPC_VERSION,
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def negotiate_protocol_version(requested: str) -> str:
    """Echo a supported client version, else offer the latest supported one."""
    return requested if requested in PROTOCOL_VERSIONS else LATEST_PROTOCOL_VERSION


def _is_valid_id(value: object) -> bool:
    return isinstance(value, str | int) and not isinstance(value, bool)


def _request_id(message: dict[str, Any]) -> RequestId | None:
    if "id" not in message:
        return None
    value = message["id"]
    if not _is_valid_id(value):
        raise JsonRpcError(
            INVALID_REQUEST, "Invalid Request: id must be a string or integer"
        )
    return value  # type: ignore[no-any-return]


def parse_request(message: object) -> RpcRequest:
    """Validate a decoded JSON-RPC 2.0 request or notification."""
    if not isinstance(message, dict) or message.get("jsonrpc") != JSONRPC_VERSION:
        raise JsonRpcError(
            INVALID_REQUEST, "Invalid Request: expected a JSON-RPC 2.0 object"
        )
    request_id = _request_id(message)
    method = message.get("method")
    if not isinstance(method, str) or not method:
        raise JsonRpcError(
            INVALID_REQUEST, "Invalid Request: method must be a non-empty string"
        )
    params = message.get("params", {})
    if not isinstance(params, dict):
        raise JsonRpcError(INVALID_PARAMS, "Invalid params: params must be an object")
    return RpcRequest(method=method, params=params, id=request_id)


def salvage_id(message: object) -> RequestId | None:
    """The request id of a malformed message, when it is itself valid."""
    if isinstance(message, dict) and _is_valid_id(message.get("id")):
        return message["id"]  # type: ignore[no-any-return]
    return None


def is_client_response(message: object) -> bool:
    """Whether ``message`` is a JSON-RPC response sent by the client."""
    return (
        isinstance(message, dict)
        and "method" not in message
        and ("result" in message or "error" in message)
    )


def tool_success(output: BaseModel) -> JsonObject:
    """``tools/call`` result carrying canonical JSON text and structured content."""
    data = output.model_dump(mode="json")
    return {
        "content": [{"type": "text", "text": canonical_json(data)}],
        "structuredContent": data,
        "isError": False,
    }


def tool_failure(message: str) -> JsonObject:
    """``tools/call`` result reporting a domain error the model can act on."""
    return {"content": [{"type": "text", "text": message}], "isError": True}


class McpServer:
    """Stateless, deterministic, read-only MCP request handler."""

    def __init__(
        self,
        store_provider: StoreProvider = no_store,
        tools: tuple[Tool[Any], ...] = TOOLS,
    ) -> None:
        self.context = ToolContext(store_provider=store_provider)
        self.tools: dict[str, Tool[Any]] = {tool.name: tool for tool in tools}
        self._descriptors = [tool.descriptor() for tool in tools]
        self._handlers: dict[str, Handler] = {
            "initialize": self._initialize,
            "ping": lambda _: {},
            "tools/list": self._list_tools,
            "tools/call": self._call_tool,
        }

    # -- entrypoints -------------------------------------------------------- #

    def handle_line(self, line: str) -> str | None:
        """Decode one wire message and return the encoded reply (if any)."""
        if len(line.encode("utf-8")) > MAX_MESSAGE_BYTES:
            return encode_message(
                error_response(None, INVALID_REQUEST, "Request too large")
            )
        try:
            message = decode_json(line)
        except (ValueError, RecursionError):
            return encode_message(error_response(None, PARSE_ERROR, "Parse error"))
        reply = self.handle(message)
        return None if reply is None else encode_message(reply)

    def handle(self, message: object) -> JsonObject | None:
        """Reply to a decoded message; ``None`` for notifications and responses."""
        if is_client_response(message):
            return None
        try:
            request = parse_request(message)
        except JsonRpcError as exc:
            return error_response(salvage_id(message), exc.code, exc.message)
        if request.id is None:
            logger.debug("notification received: %s", request.method)
            return None
        return self._respond(request, request.id)

    # -- dispatch ----------------------------------------------------------- #

    def _respond(self, request: RpcRequest, request_id: RequestId) -> JsonObject:
        try:
            result = self._dispatch(request)
        except JsonRpcError as exc:
            return error_response(request_id, exc.code, exc.message)
        except Exception:
            logger.exception("internal error handling %s", request.method)
            return error_response(request_id, INTERNAL_ERROR, "Internal error")
        return {"jsonrpc": JSONRPC_VERSION, "id": request_id, "result": result}

    def _dispatch(self, request: RpcRequest) -> JsonObject:
        handler = self._handlers.get(request.method)
        if handler is None:
            raise JsonRpcError(METHOD_NOT_FOUND, f"Method not found: {request.method}")
        return handler(request.params)

    def _initialize(self, params: JsonObject) -> JsonObject:
        requested = params.get("protocolVersion")
        if not isinstance(requested, str):
            raise JsonRpcError(
                INVALID_PARAMS, "initialize requires a string protocolVersion"
            )
        return {
            "protocolVersion": negotiate_protocol_version(requested),
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {
                "name": SERVER_NAME,
                "title": SERVER_TITLE,
                "version": __version__,
            },
            "instructions": SERVER_INSTRUCTIONS,
        }

    def _list_tools(self, _: JsonObject) -> JsonObject:
        return {"tools": self._descriptors}

    def _resolve_tool(self, params: JsonObject) -> tuple[Tool[Any], JsonObject]:
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str):
            raise JsonRpcError(INVALID_PARAMS, "tools/call requires a string name")
        tool = self.tools.get(name)
        if tool is None:
            raise JsonRpcError(INVALID_PARAMS, f"Unknown tool: {name}")
        if not isinstance(arguments, dict):
            raise JsonRpcError(INVALID_PARAMS, "tools/call arguments must be an object")
        return tool, arguments

    def _call_tool(self, params: JsonObject) -> JsonObject:
        tool, arguments = self._resolve_tool(params)
        try:
            output = tool.call(arguments, self.context)
        except InvalidToolArgumentsError as exc:
            raise JsonRpcError(INVALID_PARAMS, str(exc)) from exc
        except DOMAIN_ERRORS as exc:
            return tool_failure(f"{tool.name} failed: {exc}")
        return tool_success(output)
