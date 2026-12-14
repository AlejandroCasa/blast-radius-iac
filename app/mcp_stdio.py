"""Line-delimited JSON-RPC MCP transport over ``stdin``/``stdout``.

``stdout`` carries protocol messages only; diagnostics go to ``stderr``.

Run with ``uv run python -m app.mcp_stdio`` or ``blast-radius mcp``.
"""

import argparse
import logging
import sys
from collections.abc import Sequence
from typing import TextIO

from app.mcp import McpServer, readonly_store_provider

EXIT_OK = 0


def serve(server: McpServer, reader: TextIO, writer: TextIO) -> int:
    """Answer each non-blank line of ``reader`` until EOF."""
    for line in reader:
        if not line.strip():
            continue
        reply = server.handle_line(line)
        if reply is not None:
            writer.write(reply + "\n")
            writer.flush()
    return EXIT_OK


def configure_logging() -> None:
    """Route diagnostics to ``stderr`` so ``stdout`` stays protocol-clean."""
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def run(db_path: str | None = None) -> int:
    """Serve MCP over the process ``stdin``/``stdout``."""
    configure_logging()
    server = McpServer(store_provider=readonly_store_provider(db_path))
    return serve(server, sys.stdin, sys.stdout)


def main(argv: Sequence[str] | None = None) -> int:
    """``python -m app.mcp_stdio [--db-path PATH]``."""
    parser = argparse.ArgumentParser(
        prog="python -m app.mcp_stdio",
        description="Read-only BlastRadius-IaC MCP server over stdio.",
    )
    parser.add_argument(
        "--db-path", help="existing SQLite snapshot database (read-only)"
    )
    return run(parser.parse_args(argv).db_path)


if __name__ == "__main__":
    raise SystemExit(main())
