"""SQLite (WAL) persistence for analysis snapshots, indexed by payload SHA-256.

Each operation opens a short-lived connection so the store is safe to share
across FastAPI's worker threads; WAL mode lets readers proceed during writes.
"""

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from app.config import get_settings
from app.schemas import AnalysisResult, SnapshotDetail, SnapshotSummary, SourceFormat

BUSY_TIMEOUT_MS = 5000
SNAPSHOT_ID_PREFIX = "snap-"
SNAPSHOT_ID_HEX_CHARS = 16
DEFAULT_LIST_LIMIT = 50

CONNECTION_PRAGMAS: tuple[str, ...] = (
    "PRAGMA journal_mode=WAL;",
    "PRAGMA foreign_keys=ON;",
    f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS};",
)

SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS snapshots (
        id TEXT PRIMARY KEY,
        payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64),
        scenario_name TEXT NOT NULL,
        source_format TEXT NOT NULL,
        blast_radius_score INTEGER NOT NULL,
        monthly_cost_usd REAL NOT NULL,
        attack_path_count INTEGER NOT NULL,
        result_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    "CREATE UNIQUE INDEX IF NOT EXISTS ix_snapshots_payload_sha256 "
    "ON snapshots (payload_sha256)",
    "CREATE INDEX IF NOT EXISTS ix_snapshots_created_at ON snapshots (created_at)",
)

INSERT_SQL = (
    "INSERT INTO snapshots (id, payload_sha256, scenario_name, source_format, "
    "blast_radius_score, monthly_cost_usd, attack_path_count, result_json, "
    "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
    "ON CONFLICT (payload_sha256) DO NOTHING"
)
SELECT_DETAIL_BY_ID = (
    "SELECT id, payload_sha256, scenario_name, source_format, blast_radius_score, "
    "monthly_cost_usd, attack_path_count, created_at, result_json "
    "FROM snapshots WHERE id = ?"
)
SELECT_DETAIL_BY_SHA = (
    "SELECT id, payload_sha256, scenario_name, source_format, blast_radius_score, "
    "monthly_cost_usd, attack_path_count, created_at, result_json "
    "FROM snapshots WHERE payload_sha256 = ?"
)
SELECT_RECENT = (
    "SELECT id, payload_sha256, scenario_name, source_format, blast_radius_score, "
    "monthly_cost_usd, attack_path_count, created_at "
    "FROM snapshots ORDER BY created_at DESC, rowid DESC LIMIT ?"
)


def normalize_payload(payload: str) -> str:
    """Canonical form: sorted compact JSON when parseable, else trimmed text.

    JSON canonicalization makes the hash insensitive to whitespace and key order
    in Terraform plans; YAML keeps its text (with normalized line endings) since
    comments and ordering may be semantically meaningful to reviewers.
    """
    try:
        document = json.loads(payload)
    except ValueError:
        lines = payload.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        return "\n".join(line.rstrip() for line in lines).strip()
    return json.dumps(document, sort_keys=True, separators=(",", ":"))


def payload_sha256(payload: str, source_format: SourceFormat) -> str:
    """SHA-256 hex digest of the source format plus the normalized payload."""
    material = f"{source_format}\n{normalize_payload(payload)}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def snapshot_id_for(digest: str) -> str:
    """Deterministic snapshot id derived from the payload digest."""
    return f"{SNAPSHOT_ID_PREFIX}{digest[:SNAPSHOT_ID_HEX_CHARS]}"


def _summary_from_row(row: sqlite3.Row) -> SnapshotSummary:
    return SnapshotSummary(
        id=row["id"],
        payload_sha256=row["payload_sha256"],
        scenario_name=row["scenario_name"],
        source_format=row["source_format"],
        blast_radius_score=row["blast_radius_score"],
        monthly_cost_usd=row["monthly_cost_usd"],
        attack_path_count=row["attack_path_count"],
        created_at=datetime.fromisoformat(row["created_at"]),
    )


def _detail_from_row(row: sqlite3.Row) -> SnapshotDetail:
    summary = _summary_from_row(row)
    result = AnalysisResult.model_validate_json(row["result_json"])
    return SnapshotDetail(**summary.model_dump(), result=result)


class SnapshotStore:
    """Persist and query analysis snapshots in a local SQLite WAL database."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a configured connection; commit on success, roll back on error."""
        with closing(sqlite3.connect(self.db_path, timeout=5.0)) as conn:
            conn.row_factory = sqlite3.Row
            for pragma in CONNECTION_PRAGMAS:
                conn.execute(pragma)
            with conn:
                yield conn

    def initialize(self) -> None:
        """Create the database directory, schema, and indexes (idempotent)."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            for statement in SCHEMA_STATEMENTS:
                conn.execute(statement)

    def save(self, result: AnalysisResult, payload: str) -> tuple[SnapshotDetail, bool]:
        """Persist ``result`` keyed by payload digest.

        Returns ``(snapshot, created)``; ``created`` is ``False`` when an
        identical payload (same normalized content and source format) was
        already stored, in which case the original snapshot is returned.
        """
        digest = payload_sha256(payload, result.source_format)
        row = (
            snapshot_id_for(digest),
            digest,
            result.scenario_name,
            result.source_format,
            result.blast_radius_score,
            result.finops.total_monthly_cost_usd,
            len(result.attack_paths),
            result.model_dump_json(),
            datetime.now(UTC).isoformat(timespec="microseconds"),
        )
        with self.connect() as conn:
            created = conn.execute(INSERT_SQL, row).rowcount == 1
            stored = conn.execute(SELECT_DETAIL_BY_SHA, (digest,)).fetchone()
        return _detail_from_row(stored), created

    def get(self, snapshot_id: str) -> SnapshotDetail | None:
        """Fetch a snapshot by id, or ``None``."""
        return self._fetch_one(SELECT_DETAIL_BY_ID, snapshot_id)

    def get_by_sha256(self, digest: str) -> SnapshotDetail | None:
        """Fetch a snapshot by payload SHA-256 digest, or ``None``."""
        return self._fetch_one(SELECT_DETAIL_BY_SHA, digest)

    def list_recent(self, limit: int = DEFAULT_LIST_LIMIT) -> list[SnapshotSummary]:
        """Most recent snapshots first."""
        with self.connect() as conn:
            rows = conn.execute(SELECT_RECENT, (limit,)).fetchall()
        return [_summary_from_row(row) for row in rows]

    def _fetch_one(self, query: str, key: str) -> SnapshotDetail | None:
        with self.connect() as conn:
            row = conn.execute(query, (key,)).fetchone()
        return None if row is None else _detail_from_row(row)


@lru_cache(maxsize=1)
def get_snapshot_store() -> SnapshotStore:
    """Process-wide store bound to ``Settings.db_path`` (schema initialized)."""
    store = SnapshotStore(get_settings().db_path)
    store.initialize()
    return store
