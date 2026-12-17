"""Read-only SQLite/CSV export to PostgreSQL migration utility."""
from __future__ import annotations

import argparse
import csv
import hashlib
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from migration_backend.database import postgres_connection


def timestamp(value: object) -> datetime:
    parsed = pd.to_datetime(value, errors="coerce", utc=True)
    if pd.isna(parsed):
        raise ValueError(f"invalid timestamp: {value}")
    return parsed.to_pydatetime()


def deterministic_uuid(namespace: str, source_id: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"ot-sentinel:{namespace}:{source_id}"))


def table_count(connection: sqlite3.Connection, table: str) -> int:
    return int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def migrate(sqlite_path: Path, sensor_csv: Path | None = None) -> dict:
    if not sqlite_path.exists():
        raise FileNotFoundError(sqlite_path)
    sqlite_connection = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
    sqlite_connection.row_factory = sqlite3.Row

    source_counts = {
        "incidents": table_count(sqlite_connection, "incidents"),
        "audit_log": table_count(sqlite_connection, "audit_log"),
        "incident_evidence": table_count(sqlite_connection, "incident_evidence"),
    }

    with postgres_connection() as postgres:
        postgres.execute("SELECT 1")
        incident_map: dict[str, str] = {}
        for row in sqlite_connection.execute("SELECT * FROM incidents"):
            source_id = str(row["incident_id"])
            target_id = deterministic_uuid("incident", source_id)
            incident_map[source_id] = target_id
            postgres.execute(
                """
                INSERT INTO incidents
                    (id, source_sqlite_id, event_key, created_at, last_updated, severity,
                     title, source, description, status, assigned_to, investigation_notes,
                     event_count, correlated_events, mitre_tactic, mitre_technique,
                     priority_score, priority, risk_explanation, original_event_ids,
                     correlation_evidence, false_positive_reason, false_positive_analyst,
                     false_positive_reviewed_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (source_sqlite_id) DO UPDATE SET
                    event_key=EXCLUDED.event_key,
                    last_updated=EXCLUDED.last_updated,
                    severity=EXCLUDED.severity,
                    title=EXCLUDED.title,
                    source=EXCLUDED.source,
                    description=EXCLUDED.description,
                    status=EXCLUDED.status,
                    assigned_to=EXCLUDED.assigned_to,
                    investigation_notes=EXCLUDED.investigation_notes
                """,
                (
                    target_id, source_id, row["event_key"], timestamp(row["created_at"]),
                    timestamp(row["last_updated"]), row["severity"], row["title"],
                    row["source"], row["description"], row["status"], row["assigned_to"],
                    row["investigation_notes"], row["event_count"], row["correlated_events"],
                    row["mitre_tactic"], row["mitre_technique"], row["priority_score"],
                    row["priority"], row["risk_explanation"], row["original_event_ids"],
                    row["correlation_evidence"], row["false_positive_reason"],
                    row["false_positive_analyst"],
                    timestamp(row["false_positive_reviewed_at"]) if row["false_positive_reviewed_at"] else None,
                ),
            )

        for row in sqlite_connection.execute("SELECT * FROM incident_evidence"):
            source_incident = str(row["incident_id"])
            if source_incident not in incident_map:
                raise RuntimeError(f"orphan evidence incident: {source_incident}")
            postgres.execute(
                """
                INSERT INTO incident_evidence
                    (id, source_sqlite_id, incident_id, evidence_type, title, description,
                     source, occurred_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (source_sqlite_id) DO NOTHING
                """,
                (
                    deterministic_uuid("evidence", str(row["evidence_id"])),
                    str(row["evidence_id"]), incident_map[source_incident],
                    row["evidence_type"], row["title"], row["description"], row["source"],
                    timestamp(row["timestamp"]),
                ),
            )

        for row in sqlite_connection.execute("SELECT * FROM audit_log"):
            source_incident = str(row["incident_id"])
            if source_incident not in incident_map:
                raise RuntimeError(f"orphan audit incident: {source_incident}")
            postgres.execute(
                """
                INSERT INTO audit_log
                    (id, source_sqlite_id, incident_id, occurred_at, action, old_value,
                     new_value, analyst, details, previous_hash, record_hash)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (source_sqlite_id) DO NOTHING
                """,
                (
                    deterministic_uuid("audit", str(row["audit_id"])),
                    str(row["audit_id"]), incident_map[source_incident],
                    timestamp(row["timestamp"]), row["action"], row["old_value"],
                    row["new_value"], row["analyst"], row["details"],
                    row["previous_hash"], row["record_hash"],
                ),
            )

        sensor_source = sensor_csv
        sensor_count = 0
        if sensor_source and sensor_source.exists():
            with sensor_source.open("r", encoding="utf-8-sig", newline="") as csv_file:
                for row in csv.DictReader(csv_file):
                    fingerprint = "|".join(
                        str(row.get(column, ""))
                        for column in ("Timestamp", "Temperature", "Pressure", "Motor_Status", "Alert")
                    )
                    source_id = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()
                    postgres.execute(
                        """
                        INSERT INTO sensor_readings
                            (id, source_id, occurred_at, temperature, pressure, motor_status, alert)
                        VALUES (%s,%s,%s,%s,%s,%s,%s)
                        ON CONFLICT (source_id) DO NOTHING
                        """,
                        (
                            deterministic_uuid("sensor", source_id), source_id,
                            timestamp(row["Timestamp"]), float(row["Temperature"]),
                            float(row["Pressure"]), row["Motor_Status"], row.get("Alert", "NORMAL"),
                        ),
                    )
                    sensor_count += 1

        target_counts = {
            "incidents": postgres.execute("SELECT COUNT(*) FROM incidents").fetchone()[0],
            "audit_log": postgres.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0],
            "incident_evidence": postgres.execute("SELECT COUNT(*) FROM incident_evidence").fetchone()[0],
            "sensor_readings": postgres.execute("SELECT COUNT(*) FROM sensor_readings").fetchone()[0],
        }
    sqlite_connection.close()
    return {"source": source_counts, "target": target_counts, "sensor_csv_rows": sensor_count}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sqlite", type=Path, required=True)
    parser.add_argument("--sensor-csv", type=Path)
    arguments = parser.parse_args()
    report = migrate(arguments.sqlite, arguments.sensor_csv)
    print(report)


if __name__ == "__main__":
    main()
