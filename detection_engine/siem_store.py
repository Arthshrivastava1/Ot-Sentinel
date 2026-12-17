"""
SQLite persistence for OT SENTINEL SIEM incidents.
Educational local simulation only.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import sqlite3
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, Optional

import pandas as pd


INCIDENT_COLUMNS = [
    "Incident_ID", "Created_At", "Last_Updated", "Severity", "Title",
    "Source", "Description", "Status", "Assigned_To", "Investigation_Notes",
    "Event_Key", "Event_Count", "Correlated_Events", "MITRE_Tactic",
    "MITRE_Technique", "Priority_Score", "Priority", "Risk_Explanation",
    "Original_Event_IDS", "Correlation_Evidence", "False_Positive_Reason",
    "False_Positive_Analyst", "False_Positive_Reviewed_At",
]


class SIEMStore:
    def __init__(self, db_file: Optional[Path] = None, csv_file: Optional[Path] = None,
                 audit_csv_file: Optional[Path] = None):
        base_dir = Path(__file__).resolve().parent.parent
        db_dir = base_dir / "data"
        db_dir.mkdir(parents=True, exist_ok=True)
        configured_db = os.getenv("OT_SENTINEL_DB_PATH")
        self.db_file = Path(db_file or configured_db or db_dir / "ot_sentinel.db")
        self.db_file.parent.mkdir(parents=True, exist_ok=True)
        self.csv_file = Path(csv_file) if csv_file else base_dir / "plc_simulation" / "siem_incidents.csv"
        self.audit_csv_file = Path(audit_csv_file) if audit_csv_file else base_dir / "plc_simulation" / "siem_audit_log.csv"
        self._initialize()
        self.migrate_csv()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_file, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self.connect() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    last_updated TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'MEDIUM',
                    title TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT '',
                    description TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'Open',
                    assigned_to TEXT NOT NULL DEFAULT 'Unassigned',
                    investigation_notes TEXT NOT NULL DEFAULT '',
                    event_key TEXT NOT NULL UNIQUE,
                    event_count INTEGER NOT NULL DEFAULT 1,
                    correlated_events TEXT NOT NULL DEFAULT '',
                    mitre_tactic TEXT NOT NULL DEFAULT 'Unknown',
                    mitre_technique TEXT NOT NULL DEFAULT 'No technique inferred from sensor data',
                    priority_score INTEGER NOT NULL DEFAULT 0,
                    priority TEXT NOT NULL DEFAULT 'Low',
                    risk_explanation TEXT NOT NULL DEFAULT '',
                    original_event_ids TEXT NOT NULL DEFAULT '',
                    correlation_evidence TEXT NOT NULL DEFAULT '',
                    false_positive_reason TEXT NOT NULL DEFAULT '',
                    false_positive_analyst TEXT NOT NULL DEFAULT '',
                    false_positive_reviewed_at TEXT NOT NULL DEFAULT ''
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    audit_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    old_value TEXT NOT NULL DEFAULT '',
                    new_value TEXT NOT NULL DEFAULT '',
                    analyst TEXT NOT NULL DEFAULT 'System',
                    details TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
                )
            """)
            audit_columns = {row[1] for row in connection.execute("PRAGMA table_info(audit_log)").fetchall()}
            if "previous_hash" not in audit_columns:
                connection.execute("ALTER TABLE audit_log ADD COLUMN previous_hash TEXT NOT NULL DEFAULT ''")
            if "record_hash" not in audit_columns:
                connection.execute("ALTER TABLE audit_log ADD COLUMN record_hash TEXT NOT NULL DEFAULT ''")

            connection.execute("""
                CREATE TABLE IF NOT EXISTS incident_evidence (
                    evidence_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    evidence_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'OT-SENTINEL',
                    timestamp TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
                )
            """)

            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at)"
            )
            audit_columns = {row[1] for row in connection.execute("PRAGMA table_info(audit_log)").fetchall()}
            if "previous_hash" not in audit_columns:
                connection.execute("ALTER TABLE audit_log ADD COLUMN previous_hash TEXT NOT NULL DEFAULT ''")
            if "record_hash" not in audit_columns:
                connection.execute("ALTER TABLE audit_log ADD COLUMN record_hash TEXT NOT NULL DEFAULT ''")

            connection.execute("""
                CREATE TABLE IF NOT EXISTS incident_evidence (
                    evidence_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    evidence_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'OT-SENTINEL',
                    timestamp TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
                )
            """)
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_incident ON audit_log(incident_id, timestamp)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_evidence_incident ON incident_evidence(incident_id)"
            )

            legacy_rows = connection.execute("""
                SELECT audit_id, timestamp, incident_id, action, old_value, new_value, analyst, details
                FROM audit_log WHERE record_hash = '' OR previous_hash = ''
                ORDER BY timestamp ASC, audit_id ASC
            """).fetchall()
            previous_hash = "GENESIS"
            all_hashed = connection.execute("""
                SELECT record_hash FROM audit_log WHERE record_hash <> ''
                ORDER BY timestamp ASC, audit_id ASC LIMIT 1
            """).fetchone()
            if all_hashed:
                previous_hash = all_hashed[0]
            for row in legacy_rows:
                values = {
                    "timestamp": row["timestamp"], "incident_id": row["incident_id"],
                    "action": row["action"], "old_value": row["old_value"],
                    "new_value": row["new_value"], "analyst": row["analyst"],
                    "details": row["details"],
                }
                record_hash = self._hash_record(previous_hash, values)
                connection.execute("""
                    UPDATE audit_log SET previous_hash = ?, record_hash = ? WHERE audit_id = ?
                """, (previous_hash, record_hash, row["audit_id"]))
                previous_hash = record_hash
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_evidence_incident ON incident_evidence(incident_id)"
            )

    @staticmethod
    def now() -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    @staticmethod
    def _hash_record(previous_hash: str, values: dict) -> str:
        payload = {
            "previous_hash": previous_hash,
            "timestamp": values.get("timestamp", ""),
            "incident_id": values.get("incident_id", ""),
            "action": values.get("action", ""),
            "old_value": values.get("old_value", ""),
            "new_value": values.get("new_value", ""),
            "analyst": values.get("analyst", ""),
            "details": values.get("details", ""),
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

    def append_audit(self, incident_id: str, action: str, old_value="", new_value="",
                     analyst="System", details="") -> str:
        with self.connect() as connection:
            previous = connection.execute("""
                SELECT record_hash FROM audit_log
                WHERE record_hash <> ''
                ORDER BY timestamp DESC, audit_id DESC LIMIT 1
            """).fetchone()
            previous_hash = previous["record_hash"] if previous else "GENESIS"
            timestamp = self.now()
            values = {
                "timestamp": timestamp, "incident_id": incident_id, "action": action,
                "old_value": str(old_value), "new_value": str(new_value),
                "analyst": analyst or "System", "details": str(details),
            }
            record_hash = self._hash_record(previous_hash, values)
            audit_id = "AUD-" + uuid.uuid4().hex
            connection.execute("""
                INSERT INTO audit_log
                (audit_id, timestamp, incident_id, action, old_value, new_value, analyst, details, previous_hash, record_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (audit_id, timestamp, incident_id, action, str(old_value), str(new_value),
                  analyst or "System", str(details), previous_hash, record_hash))
        return audit_id

    def add_evidence(self, incident_id: str, evidence_type: str, title: str,
                     description: str, source="OT-SENTINEL") -> str:
        evidence_id = "EVD-" + uuid.uuid4().hex[:16]
        with self.connect() as connection:
            connection.execute("""
                INSERT INTO incident_evidence
                (evidence_id, incident_id, evidence_type, title, description, source, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (evidence_id, incident_id, evidence_type, title, description, source, self.now()))
        return evidence_id

    def list_evidence(self, incident_id: str) -> pd.DataFrame:
        with self.connect() as connection:
            rows = connection.execute("""
                SELECT * FROM incident_evidence WHERE incident_id = ? ORDER BY timestamp ASC
            """, (incident_id,)).fetchall()
        if not rows:
            return pd.DataFrame(columns=["Evidence_ID", "Incident_ID", "Evidence_Type", "Title", "Description", "Source", "Timestamp"])
        frame = pd.DataFrame([dict(row) for row in rows])
        frame = frame.rename(columns={
            "evidence_id": "Evidence_ID", "incident_id": "Incident_ID",
            "evidence_type": "Evidence_Type", "title": "Title",
            "description": "Description", "source": "Source", "timestamp": "Timestamp",
        })
        return frame[["Evidence_ID", "Incident_ID", "Evidence_Type", "Title", "Description", "Source", "Timestamp"]]

    def verify_audit_integrity(self, incident_id: Optional[str] = None) -> Dict:
        with self.connect() as connection:
            if incident_id:
                rows = connection.execute("""
                    SELECT * FROM audit_log WHERE incident_id = ? ORDER BY timestamp ASC, audit_id ASC
                """, (incident_id,)).fetchall()
            else:
                rows = connection.execute("""
                    SELECT * FROM audit_log ORDER BY timestamp ASC, audit_id ASC
                """).fetchall()

        valid = 0
        invalid = 0
        previous = "GENESIS"
        for row in rows:
            values = {
                "timestamp": row["timestamp"], "incident_id": row["incident_id"],
                "action": row["action"], "old_value": row["old_value"],
                "new_value": row["new_value"], "analyst": row["analyst"],
                "details": row["details"],
            }
            expected = self._hash_record(row["previous_hash"] or previous, values)
            if row["record_hash"] and row["record_hash"] == expected:
                valid += 1
            else:
                invalid += 1
            previous = row["record_hash"] or previous
        return {"valid": valid, "invalid": invalid, "total": len(rows), "status": "Verified" if invalid == 0 else "Review required"}

    def migrate_csv(self) -> int:
        """Import legacy CSV rows once; existing database IDs and keys win."""
        if not self.csv_file.exists():
            return 0
        try:
            frame = pd.read_csv(self.csv_file)
        except Exception:
            return 0

        imported = 0
        for _, row in frame.iterrows():
            incident_id = str(row.get("Incident_ID", "")).strip()
            event_key = str(row.get("Event_Key", "")).strip()
            if not incident_id:
                incident_id = "OT-" + uuid.uuid4().hex[:8].upper()
            if not event_key:
                event_key = f"LEGACY|{incident_id}"

            values = {
                "incident_id": incident_id,
                "created_at": str(row.get("Created_At", "") or self.now()),
                "last_updated": str(row.get("Last_Updated", "") or self.now()),
                "severity": str(row.get("Severity", "MEDIUM") or "MEDIUM").upper(),
                "title": str(row.get("Title", "Legacy incident") or "Legacy incident"),
                "source": str(row.get("Source", "PLC-01") or "PLC-01"),
                "description": str(row.get("Description", "Migrated from existing incident CSV") or "Migrated from existing incident CSV"),
                "status": str(row.get("Status", "Open") or "Open"),
                "assigned_to": str(row.get("Assigned_To", "Unassigned") or "Unassigned"),
                "investigation_notes": str(row.get("Investigation_Notes", "") or ""),
                "event_key": event_key,
                "event_count": int(row.get("Event_Count", 1) or 1),
                "correlated_events": str(row.get("Correlated_Events", row.get("Title", "")) or ""),
                "mitre_tactic": str(row.get("MITRE_Tactic", "Unknown") or "Unknown"),
                "mitre_technique": str(row.get("MITRE_Technique", "No technique inferred from sensor data") or "No technique inferred from sensor data"),
                "priority_score": int(row.get("Priority_Score", 0) or 0),
                "priority": str(row.get("Priority", "P4 - Low") or "P4 - Low"),
                "risk_explanation": str(row.get("Risk_Explanation", "Migrated legacy score") or "Migrated legacy score"),
                "original_event_ids": str(row.get("Original_Event_IDS", "") or ""),
                "correlation_evidence": str(row.get("Correlation_Evidence", "") or ""),
                "false_positive_reason": str(row.get("False_Positive_Reason", "") or ""),
                "false_positive_analyst": str(row.get("False_Positive_Analyst", "") or ""),
                "false_positive_reviewed_at": str(row.get("False_Positive_Reviewed_At", "") or ""),
            }
            try:
                with self.connect() as connection:
                    columns = ", ".join(values.keys())
                    placeholders = ", ".join("?" for _ in values)
                    cursor = connection.execute(
                        f"INSERT OR IGNORE INTO incidents ({columns}) VALUES ({placeholders})",
                        tuple(values.values()),
                    )
                    if cursor.rowcount:
                        imported += 1
                        connection.execute("""
                            INSERT INTO audit_log
                            (audit_id, timestamp, incident_id, action, old_value, new_value, analyst, details)
                            VALUES (?, ?, ?, 'INCIDENT_CREATED', 'LEGACY_MIGRATION', 'Migrated', 'System', 'Imported from existing SIEM incident CSV')
                        """, ("AUD-" + uuid.uuid4().hex[:16], self.now(), incident_id))
            except (sqlite3.Error, ValueError):
                continue

        if self.audit_csv_file.exists():
            try:
                audit_frame = pd.read_csv(self.audit_csv_file)
                for _, row in audit_frame.iterrows():
                    incident_id = str(row.get("Incident_ID", "")).strip()
                    if not incident_id:
                        continue
                    with self.connect() as connection:
                        exists = connection.execute(
                            "SELECT 1 FROM incidents WHERE incident_id = ?", (incident_id,)
                        ).fetchone()
                        if exists:
                            connection.execute("""
                                INSERT OR IGNORE INTO audit_log
                                (audit_id, timestamp, incident_id, action, old_value, new_value, analyst, details)
                                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """, (
                                str(row.get("Audit_ID", "AUD-" + uuid.uuid4().hex)),
                                str(row.get("Timestamp", self.now())), incident_id,
                                str(row.get("Action", "LEGACY_AUDIT")),
                                str(row.get("Old_Value", "")), str(row.get("New_Value", "")),
                                str(row.get("Analyst", "System")), str(row.get("Details", "")),
                            ))
            except Exception:
                pass
        return imported

    def create_incident(self, candidate: dict) -> tuple[bool, str]:
        event_key = str(candidate.get("Event_Key", "")).strip()
        if not event_key:
            return False, "Missing event key"

        values = {
            "incident_id": "OT-" + uuid.uuid4().hex[:8].upper(),
            "created_at": str(candidate.get("Created_At", self.now()) or self.now()),
            "last_updated": self.now(),
            "severity": str(candidate.get("Severity", "MEDIUM")).upper(),
            "title": str(candidate.get("Title", "Correlated sensor incident")),
            "source": str(candidate.get("Source", "PLC-01")),
            "description": str(candidate.get("Description", "Simulated sensor correlation")),
            "status": str(candidate.get("Status", "Open")),
            "assigned_to": str(candidate.get("Assigned_To", "Unassigned")),
            "investigation_notes": str(candidate.get("Investigation_Notes", "")),
            "event_key": event_key,
            "event_count": int(candidate.get("Event_Count", 1)),
            "correlated_events": str(candidate.get("Correlated_Events", "")),
            "mitre_tactic": str(candidate.get("MITRE_Tactic", "Unknown")),
            "mitre_technique": str(candidate.get("MITRE_Technique", "No technique inferred from sensor data")),
            "priority_score": int(candidate.get("Priority_Score", 0)),
            "priority": str(candidate.get("Priority", "P4 - Low")),
            "risk_explanation": str(candidate.get("Risk_Explanation", "")),
            "original_event_ids": str(candidate.get("Original_Event_IDS", "")),
            "correlation_evidence": str(candidate.get("Correlation_Evidence", "")),
        }
        try:
            with self.connect() as connection:
                columns = ", ".join(values.keys())
                placeholders = ", ".join("?" for _ in values)
                cursor = connection.execute(
                    f"INSERT OR IGNORE INTO incidents ({columns}) VALUES ({placeholders})",
                    tuple(values.values()),
                )
                if not cursor.rowcount:
                    return False, event_key
                incident_id = values["incident_id"]
            self.append_audit(incident_id, "INCIDENT_CREATED", "", values["status"], "System", values["title"])
            return True, incident_id
        except sqlite3.Error:
            return False, event_key

    def update_incident(self, incident_id: str, status: str, assigned_to: str,
                        notes: str, false_positive_reason: str,
                        analyst: str) -> bool:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            if row is None:
                return False

            timestamp = self.now()
            new_assigned = assigned_to.strip() or "Unassigned"
            new_notes = notes.strip()
            new_reason = false_positive_reason.strip() if status == "False Positive" else ""
            if status == "False Positive" and not new_reason:
                raise ValueError("A false-positive reason is required")

            connection.execute("""
                UPDATE incidents SET
                    status = ?, assigned_to = ?, investigation_notes = ?,
                    false_positive_reason = ?,
                    false_positive_analyst = ?, false_positive_reviewed_at = ?,
                    last_updated = ?
                WHERE incident_id = ?
            """, (
                status, new_assigned, new_notes, new_reason,
                analyst.strip() or "Analyst" if status == "False Positive" else "",
                timestamp if status == "False Positive" else "",
                timestamp, incident_id,
            ))

            changes = [
                ("STATUS_CHANGED", row["status"], status, ""),
                ("ASSIGNEE_CHANGED", row["assigned_to"], new_assigned, ""),
                ("INVESTIGATION_NOTES_UPDATED", row["investigation_notes"], new_notes, ""),
                ("FALSE_POSITIVE_DECISION", row["false_positive_reason"], new_reason, ""),
            ]
            audit_jobs = []
            for action, old_value, new_value, details in changes:
                if str(old_value) != str(new_value):
                    audit_jobs.append((action, str(old_value), str(new_value), details))
            if status == "Resolved" and row["status"] != "Resolved":
                audit_jobs.append(("RESOLUTION_ACTION", row["status"], "Resolved", "Incident marked resolved"))

        for action, old_value, new_value, details in audit_jobs:
            self.append_audit(
                incident_id, action, old_value, new_value,
                analyst.strip() or "Analyst", details,
            )
        return True

    def list_incidents(self) -> pd.DataFrame:
        with self.connect() as connection:
            rows = connection.execute("SELECT * FROM incidents ORDER BY created_at DESC").fetchall()
        if not rows:
            return pd.DataFrame(columns=[column.lower() for column in INCIDENT_COLUMNS])
        frame = pd.DataFrame([dict(row) for row in rows])
        rename = {name.lower(): name for name in INCIDENT_COLUMNS}
        frame = frame.rename(columns=rename)
        for column in INCIDENT_COLUMNS:
            if column not in frame.columns:
                frame[column] = ""
        return frame[INCIDENT_COLUMNS]

    def get_audit(self, incident_id: Optional[str] = None) -> pd.DataFrame:
        with self.connect() as connection:
            if incident_id:
                rows = connection.execute("""
                    SELECT * FROM audit_log WHERE incident_id = ?
                    ORDER BY timestamp ASC
                """, (incident_id,)).fetchall()
            else:
                rows = connection.execute("""
                    SELECT * FROM audit_log ORDER BY timestamp ASC
                """).fetchall()
        if not rows:
            return pd.DataFrame(columns=["Audit_ID", "Timestamp", "Incident_ID", "Action", "Old_Value", "New_Value", "Analyst", "Details"])
        frame = pd.DataFrame([dict(row) for row in rows])
        frame = frame.rename(columns={
            "audit_id": "Audit_ID", "timestamp": "Timestamp",
            "incident_id": "Incident_ID", "action": "Action",
            "old_value": "Old_Value", "new_value": "New_Value",
            "analyst": "Analyst", "details": "Details",
        })
        return frame[["Audit_ID", "Timestamp", "Incident_ID", "Action", "Old_Value", "New_Value", "Analyst", "Details"]]

    def export_incidents_csv(self, path: Path) -> Path:
        self.list_incidents().to_csv(path, index=False)
        return path
