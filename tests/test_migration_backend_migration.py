import sqlite3
import json
import os
from pathlib import Path

from migration_backend.rotate_collector_key import rotate_keyring
from migration_backend.sqlite_migration import deterministic_uuid, timestamp


def test_deterministic_uuid_is_stable():
    assert deterministic_uuid("incident", "OT-1") == deterministic_uuid("incident", "OT-1")
    assert deterministic_uuid("incident", "OT-1") != deterministic_uuid("incident", "OT-2")


def test_timestamp_normalization():
    assert timestamp("2026-01-02 03:04:05").tzinfo is not None


def test_read_only_sqlite_source(tmp_path: Path):
    database = tmp_path / "source.db"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE incidents (incident_id TEXT)")
    connection.execute("INSERT INTO incidents VALUES ('OT-1')")
    connection.commit()
    connection.close()

    read_connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    assert read_connection.execute("SELECT incident_id FROM incidents").fetchone()[0] == "OT-1"
    read_connection.close()


def test_key_rotation_retains_previous(tmp_path: Path):
    keyring = tmp_path / "collector_keys.json"
    keyring.write_text(json.dumps({"collector-a": {"active": "old-secret"}}), encoding="utf-8")
    new_secret = rotate_keyring(keyring, "collector-a")
    document = json.loads(keyring.read_text(encoding="utf-8"))
    assert document["collector-a"]["active"] == new_secret
    assert document["collector-a"]["previous"] == "old-secret"
    if os.name != "nt":
        assert keyring.stat().st_mode & 0o777 == 0o600
