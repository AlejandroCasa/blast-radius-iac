"""SQLite WAL snapshot store: pragmas, SHA-256 dedup, retrieval, and listing."""

import json
import sqlite3
from pathlib import Path

import pytest

from app.config import get_settings
from app.engine.scenarios import analyze_scenario, get_scenario, load_payload
from app.schemas import AnalysisResult
from app.store import (
    SnapshotStore,
    get_snapshot_store,
    normalize_payload,
    payload_sha256,
    snapshot_id_for,
)

K8S_ID = "exposed-k8s-pod-cluster-admin"
TF_ID = "multi-az-rds-nat-cost-spike"


def _scenario(scenario_id: str) -> tuple[AnalysisResult, str]:
    return analyze_scenario(scenario_id), load_payload(get_scenario(scenario_id))


@pytest.fixture
def store(tmp_path: Path) -> SnapshotStore:
    snapshot_store = SnapshotStore(tmp_path / "nested" / "snapshots.db")
    snapshot_store.initialize()
    return snapshot_store


def test_connection_pragmas_enable_wal_fk_and_busy_timeout(
    store: SnapshotStore,
) -> None:
    with store.connect() as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000


def test_schema_indexes_payload_sha256_uniquely(store: SnapshotStore) -> None:
    initialize_again = SnapshotStore(store.db_path)
    initialize_again.initialize()
    with store.connect() as conn:
        indexes = {
            row["name"]: row["unique"]
            for row in conn.execute("PRAGMA index_list('snapshots')")
        }
    assert indexes["ix_snapshots_payload_sha256"] == 1
    assert "ix_snapshots_created_at" in indexes


def test_normalize_payload_canonicalizes_json_and_text() -> None:
    assert normalize_payload('{ "b": 1,\n "a": 2 }') == '{"a":2,"b":1}'
    assert normalize_payload("kind: Pod  \r\nname: x\r\n\n") == "kind: Pod\nname: x"


def test_payload_sha256_is_format_aware_and_whitespace_insensitive() -> None:
    digest = payload_sha256('{"a": 1}', "terraform_json")
    assert len(digest) == 64
    assert digest == payload_sha256('{\n  "a" : 1\n}\n', "terraform_json")
    assert digest != payload_sha256('{"a": 1}', "kubernetes_yaml")
    assert snapshot_id_for(digest) == f"snap-{digest[:16]}"


def test_save_persists_and_round_trips_full_result(store: SnapshotStore) -> None:
    result, payload = _scenario(TF_ID)
    snapshot, created = store.save(result, payload)
    assert created is True
    assert snapshot.payload_sha256 == payload_sha256(payload, "terraform_json")
    assert snapshot.id == snapshot_id_for(snapshot.payload_sha256)
    assert snapshot.blast_radius_score == result.blast_radius_score
    assert snapshot.monthly_cost_usd == result.finops.total_monthly_cost_usd
    assert snapshot.attack_path_count == len(result.attack_paths)
    assert snapshot.created_at.tzinfo is not None
    assert snapshot.result == result
    assert store.get(snapshot.id) == snapshot
    assert store.get_by_sha256(snapshot.payload_sha256) == snapshot


def test_save_deduplicates_identical_normalized_payload(store: SnapshotStore) -> None:
    result, payload = _scenario(TF_ID)
    first, _ = store.save(result, payload)
    reformatted = json.dumps(json.loads(payload), indent=4)
    renamed = result.model_copy(update={"scenario_name": "pr-42"})
    second, created = store.save(renamed, reformatted)
    assert created is False
    assert second == first
    assert len(store.list_recent()) == 1


def test_get_returns_none_for_unknown_keys(store: SnapshotStore) -> None:
    assert store.get("snap-missing") is None
    assert store.get_by_sha256("0" * 64) is None


def test_list_recent_orders_newest_first_and_limits(store: SnapshotStore) -> None:
    tf_snapshot, _ = store.save(*_scenario(TF_ID))
    k8s_snapshot, _ = store.save(*_scenario(K8S_ID))
    listed = store.list_recent()
    assert [item.id for item in listed] == [k8s_snapshot.id, tf_snapshot.id]
    assert [item.id for item in store.list_recent(limit=1)] == [k8s_snapshot.id]


def test_failed_transaction_rolls_back(store: SnapshotStore) -> None:
    with pytest.raises(sqlite3.IntegrityError), store.connect() as conn:
        conn.execute(
            "INSERT INTO snapshots VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("snap-x", "short", "n", "terraform_json", 1, 1.0, 0, "{}", "t"),
        )
    assert store.list_recent() == []


def test_get_snapshot_store_uses_settings_db_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "settings.db"
    monkeypatch.setenv("BLAST_DB_PATH", str(db_path))
    get_settings.cache_clear()
    get_snapshot_store.cache_clear()
    try:
        store = get_snapshot_store()
        assert store.db_path == db_path
        assert db_path.exists()
        assert get_snapshot_store() is store
    finally:
        get_settings.cache_clear()
        get_snapshot_store.cache_clear()
