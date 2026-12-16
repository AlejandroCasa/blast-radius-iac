"""MCP Streamable HTTP transport mounted at ``/mcp`` (JSON responses only).

* ``POST /mcp`` ``initialize`` creates a session returned in ``Mcp-Session-Id``.
* Every other ``POST /mcp`` requires a known ``Mcp-Session-Id`` (``400`` when
  missing, ``404`` when unknown or closed) and, if sent, a supported
  ``MCP-Protocol-Version`` (``400`` otherwise).
* Requests answer ``200 application/json``; notifications and client responses
  answer ``202 Accepted`` with an empty body.
  A sent ``MCP-Protocol-Version`` must also match the version negotiated for
  the session (``400`` otherwise).
* ``Accept``, when sent, must admit ``application/json`` (``406`` otherwise).
* Bodies are strict RFC 8259 JSON (``NaN`` / ``Infinity`` are parse errors) and
  carry exactly one JSON-RPC object: batches are rejected (MCP ``2025-06-18``).
* ``DELETE /mcp`` closes a session (``204``, or ``404`` when unknown).
* ``GET /mcp`` answers ``405``: this server never opens server-initiated SSE.

Browser ``Origin`` headers are restricted to loopback hosts to block DNS
rebinding (malformed origins are rejected too), request bodies are size-capped,
and failures never leak tracebacks.
"""

import secrets
import threading
from collections import OrderedDict
from functools import lru_cache
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from app.mcp import McpServer, readonly_store_provider
from app.mcp.server import (
    INVALID_REQUEST,
    MAX_MESSAGE_BYTES,
    PARSE_ERROR,
    PROTOCOL_VERSIONS,
    decode_json,
    error_response,
)
from app.mcp.tools import JsonObject

MCP_PATH = "/mcp"
SESSION_HEADER = "Mcp-Session-Id"
PROTOCOL_HEADER = "MCP-Protocol-Version"
MAX_SESSIONS = 1024
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
JSON_MEDIA_RANGES = frozenset({"application/json", "application/*", "*/*"})
CLIENT_ERROR_CODES = frozenset({PARSE_ERROR, INVALID_REQUEST})

router = APIRouter(tags=["mcp"])


class SessionRegistry:
    """Thread-safe, bounded registry of live session ids -> protocol version."""

    def __init__(self, max_sessions: int = MAX_SESSIONS) -> None:
        self._max = max_sessions
        self._sessions: OrderedDict[str, str] = OrderedDict()
        self._lock = threading.Lock()

    def create(self, protocol_version: str) -> str:
        """Register a new session (evicting the oldest beyond capacity)."""
        session_id = secrets.token_hex(16)
        with self._lock:
            self._sessions[session_id] = protocol_version
            while len(self._sessions) > self._max:
                self._sessions.popitem(last=False)
        return session_id

    def get(self, session_id: str) -> str | None:
        """Negotiated protocol version of a live session, or ``None``."""
        with self._lock:
            return self._sessions.get(session_id)

    def close(self, session_id: str) -> bool:
        """Forget a session; ``False`` when it was unknown."""
        with self._lock:
            return self._sessions.pop(session_id, None) is not None


@lru_cache(maxsize=1)
def get_mcp_server() -> McpServer:
    """Process-wide read-only server over the configured snapshot database."""
    return McpServer(store_provider=readonly_store_provider())


@lru_cache(maxsize=1)
def get_session_registry() -> SessionRegistry:
    """Process-wide session registry."""
    return SessionRegistry()


Server = Annotated[McpServer, Depends(get_mcp_server)]
Sessions = Annotated[SessionRegistry, Depends(get_session_registry)]


def rpc_error(http_status: int, code: int, message: str) -> JSONResponse:
    """An HTTP error whose body is a JSON-RPC error with a ``null`` id."""
    return JSONResponse(error_response(None, code, message), status_code=http_status)


def _origin_hostname(origin: str) -> str | None:
    try:
        return urlsplit(origin).hostname
    except ValueError:
        return None


def _origin_rejection(request: Request) -> Response | None:
    origin = request.headers.get("origin")
    if origin is None or _origin_hostname(origin) in LOOPBACK_HOSTS:
        return None
    return rpc_error(status.HTTP_403_FORBIDDEN, INVALID_REQUEST, "Forbidden origin")


def _accept_rejection(request: Request) -> Response | None:
    accept = request.headers.get("accept")
    if accept is None:
        return None
    ranges = {part.split(";")[0].strip().lower() for part in accept.split(",")}
    if ranges & JSON_MEDIA_RANGES:
        return None
    return rpc_error(
        status.HTTP_406_NOT_ACCEPTABLE,
        INVALID_REQUEST,
        "Accept must include application/json",
    )


def _content_type_rejection(request: Request) -> Response | None:
    content_type = request.headers.get("content-type", "")
    if content_type.split(";")[0].strip().lower() == "application/json":
        return None
    return rpc_error(
        status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
        INVALID_REQUEST,
        "Content-Type must be application/json",
    )


def _protocol_rejection(request: Request) -> Response | None:
    version = request.headers.get(PROTOCOL_HEADER)
    if version is None or version in PROTOCOL_VERSIONS:
        return None
    return rpc_error(
        status.HTTP_400_BAD_REQUEST,
        INVALID_REQUEST,
        f"Unsupported {PROTOCOL_HEADER}: {version}",
    )


def _header_rejection(request: Request) -> Response | None:
    checks = (
        _origin_rejection,
        _accept_rejection,
        _content_type_rejection,
        _protocol_rejection,
    )
    for check in checks:
        rejection = check(request)
        if rejection is not None:
            return rejection
    return None


def _session_rejection(request: Request, sessions: SessionRegistry) -> Response | None:
    session_id = request.headers.get(SESSION_HEADER)
    if session_id is None:
        return rpc_error(
            status.HTTP_400_BAD_REQUEST,
            INVALID_REQUEST,
            f"Missing {SESSION_HEADER} header; call initialize first",
        )
    negotiated = sessions.get(session_id)
    if negotiated is None:
        return rpc_error(
            status.HTTP_404_NOT_FOUND, INVALID_REQUEST, "Unknown or expired session"
        )
    version = request.headers.get(PROTOCOL_HEADER)
    if version is not None and version != negotiated:
        return rpc_error(
            status.HTTP_400_BAD_REQUEST,
            INVALID_REQUEST,
            f"{PROTOCOL_HEADER} {version} does not match negotiated {negotiated}",
        )
    return None


async def read_capped_body(
    request: Request, limit: int = MAX_MESSAGE_BYTES
) -> bytes | None:
    """The request body, or ``None`` as soon as it exceeds ``limit`` bytes."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        return None
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > limit:
            return None
    return bytes(body)


def is_initialize_request(message: object) -> bool:
    """Whether ``message`` is an ``initialize`` request (not a notification)."""
    return (
        isinstance(message, dict)
        and message.get("method") == "initialize"
        and "id" in message
    )


def _reply(reply: JsonObject | None, headers: dict[str, str] | None = None) -> Response:
    if reply is None:
        return Response(status_code=status.HTTP_202_ACCEPTED, headers=headers)
    error = reply.get("error")
    client_error = isinstance(error, dict) and error.get("code") in CLIENT_ERROR_CODES
    code = status.HTTP_400_BAD_REQUEST if client_error else status.HTTP_200_OK
    return JSONResponse(reply, status_code=code, headers=headers)


async def _initialize(
    server: McpServer, sessions: SessionRegistry, message: object
) -> Response:
    reply = await run_in_threadpool(server.handle, message)
    result = None if reply is None else reply.get("result")
    if not isinstance(result, dict):
        return _reply(reply)
    session_id = sessions.create(str(result["protocolVersion"]))
    return _reply(reply, {SESSION_HEADER: session_id})


@router.post(MCP_PATH, response_model=None)
async def mcp_post(request: Request, server: Server, sessions: Sessions) -> Response:
    """Streamable HTTP endpoint: one JSON-RPC message per POST."""
    rejection = _header_rejection(request)
    if rejection is not None:
        return rejection
    body = await read_capped_body(request, MAX_MESSAGE_BYTES)
    if body is None:
        return rpc_error(
            status.HTTP_413_CONTENT_TOO_LARGE,
            INVALID_REQUEST,
            "Request too large",
        )
    try:
        message = decode_json(body)
    except (ValueError, RecursionError):
        return rpc_error(status.HTTP_400_BAD_REQUEST, PARSE_ERROR, "Parse error")
    if is_initialize_request(message):
        return await _initialize(server, sessions, message)
    session_rejection = _session_rejection(request, sessions)
    if session_rejection is not None:
        return session_rejection
    return _reply(await run_in_threadpool(server.handle, message))


@router.delete(MCP_PATH, response_model=None)
def mcp_delete(request: Request, sessions: Sessions) -> Response:
    """Terminate a session."""
    rejection = _origin_rejection(request) or _protocol_rejection(request)
    if rejection is not None:
        return rejection
    session_id = request.headers.get(SESSION_HEADER)
    if session_id is None:
        return rpc_error(
            status.HTTP_400_BAD_REQUEST,
            INVALID_REQUEST,
            f"Missing {SESSION_HEADER} header",
        )
    if not sessions.close(session_id):
        return rpc_error(status.HTTP_404_NOT_FOUND, INVALID_REQUEST, "Unknown session")
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(MCP_PATH, response_model=None)
def mcp_get() -> Response:
    """No server-initiated SSE stream is offered."""
    return Response(
        status_code=status.HTTP_405_METHOD_NOT_ALLOWED,
        headers={"Allow": "POST, DELETE"},
    )
