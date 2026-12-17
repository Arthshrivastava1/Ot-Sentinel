"""PostgreSQL repository adapter."""
from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Iterator


class DatabaseConfigurationError(RuntimeError):
    pass


@contextmanager
def postgres_connection() -> Iterator[object]:
    try:
        import psycopg
    except ImportError as error:
        raise DatabaseConfigurationError("psycopg is not installed") from error

    database_url = os.getenv("DATABASE_URL") or os.getenv("POSTGRES_URL")
    if not database_url:
        raise DatabaseConfigurationError("DATABASE_URL or POSTGRES_URL is required")
    with psycopg.connect(database_url) as connection:
        yield connection


class PostgresRepository:
    def apply_schema(self) -> None:
        schema_path = os.path.join(os.path.dirname(__file__), "sql", "001_initial.sql")
        with open(schema_path, "r", encoding="utf-8") as schema_file:
            schema = schema_file.read()
        with postgres_connection() as connection:
            connection.execute(schema)

    def list_sensor_readings(self, limit: int = 500) -> list[dict]:
        limit = max(1, min(limit, 5000))
        with postgres_connection() as connection:
            rows = connection.execute(
                """
                SELECT occurred_at, temperature, pressure, motor_status, alert
                FROM sensor_readings
                ORDER BY occurred_at DESC
                LIMIT %s
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "Timestamp": row[0].isoformat(),
                "Temperature": row[1],
                "Pressure": row[2],
                "Motor_Status": row[3],
                "Alert": row[4],
            }
            for row in reversed(rows)
        ]

    def list_incidents(self, limit: int = 500) -> list[dict]:
        limit = max(1, min(limit, 5000))
        with postgres_connection() as connection:
            rows = connection.execute(
                """
                SELECT id::text, source_sqlite_id, event_key, created_at, last_updated,
                       severity, title, source, description, status, assigned_to,
                       investigation_notes, event_count, correlated_events,
                       mitre_tactic, mitre_technique, priority_score, priority,
                       risk_explanation, original_event_ids, correlation_evidence
                FROM incidents
                ORDER BY created_at DESC
                LIMIT %s
                """,
                (limit,),
            ).fetchall()
        names = [
            "id", "source_sqlite_id", "event_key", "created_at", "last_updated",
            "severity", "title", "source", "description", "status", "assigned_to",
            "investigation_notes", "event_count", "correlated_events",
            "mitre_tactic", "mitre_technique", "priority_score", "priority",
            "risk_explanation", "original_event_ids", "correlation_evidence",
        ]
        result = []
        for row in rows:
            item = dict(zip(names, row))
            for key in ("created_at", "last_updated"):
                if item[key] is not None:
                    item[key] = item[key].isoformat()
            result.append(item)
        return result

    def insert_collector_readings(self, collector_id: str, readings: list[dict]) -> int:
        import uuid

        with postgres_connection() as connection:
            with connection.cursor() as cursor:
                for reading in readings:
                    cursor.execute(
                        """
                        INSERT INTO sensor_readings
                            (id, source_id, occurred_at, temperature, pressure,
                             motor_status, alert, collector_id)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (source_id) DO NOTHING
                        """,
                        (
                            str(uuid.uuid4()),
                            reading.get("source_id"),
                            reading["timestamp"],
                            reading["temperature"],
                            reading["pressure"],
                            reading["motor_status"],
                            reading.get("alert", "NORMAL"),
                            collector_id,
                        ),
                    )
        return len(readings)


class PostgresReplayStore:
    def accept(self, collector_id: str, nonce: str, request_digest: str) -> bool:
        with postgres_connection() as connection:
            inserted = connection.execute(
                """
                INSERT INTO collector_replay (collector_id, nonce, request_digest)
                VALUES (%s, %s, %s)
                ON CONFLICT (collector_id, nonce) DO NOTHING
                RETURNING nonce
                """,
                (collector_id, nonce, request_digest),
            ).fetchone()
        return inserted is not None
