"""Ephemeral demonstration API for Vercel. No real OT data or persistence."""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
from fastapi import FastAPI

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from detection_engine.advanced_engine import anomaly_findings, sensor_health
from detection_engine.correlation_engine import analyze_sensor_data

app = FastAPI(title="OT SENTINEL Demo", version="1.0.0")

DEMO_ROWS = [
    {"Timestamp": "2026-12-17 12:00:00", "Temperature": 68.2, "Pressure": 6.1, "Motor_Status": "RUNNING", "Alert": "NORMAL"},
    {"Timestamp": "2026-12-17 12:03:00", "Temperature": 76.4, "Pressure": 8.4, "Motor_Status": "RUNNING", "Alert": "HIGH TEMPERATURE"},
    {"Timestamp": "2026-12-17 12:06:00", "Temperature": 82.1, "Pressure": 9.2, "Motor_Status": "STOPPED", "Alert": "HIGH TEMPERATURE"},
]


def demo_frame() -> pd.DataFrame:
    frame = pd.DataFrame(DEMO_ROWS)
    frame["Timestamp"] = pd.to_datetime(frame["Timestamp"], errors="coerce")
    return frame


@app.get("/api/v1/health")
def health() -> dict:
    return {"status": "ok", "demo": True, "persistent": False}


@app.get("/api/v1/overview")
def overview() -> dict:
    frame = demo_frame()
    health = sensor_health(frame)
    anomalies = anomaly_findings(frame)
    events, incidents = analyze_sensor_data(frame)
    latest = frame.iloc[-1].to_dict()
    latest["Timestamp"] = frame.iloc[-1]["Timestamp"].strftime("%Y-%m-%d %H:%M:%S")
    event_records = events.copy()
    event_records["Timestamp"] = pd.to_datetime(event_records["Timestamp"], errors="coerce").dt.strftime("%Y-%m-%d %H:%M:%S")
    incident_records = incidents.copy()
    if not incident_records.empty:
        for column in ("Start_Time", "End_Time"):
            if column in incident_records:
                incident_records[column] = pd.to_datetime(incident_records[column], errors="coerce").dt.strftime("%Y-%m-%d %H:%M:%S")
    return {
        "demo": True,
        "persistent": False,
        "latest": latest,
        "sensor_count": len(frame),
        "health": health,
        "anomalies": anomalies,
        "events": event_records.to_dict(orient="records"),
        "incidents": incident_records.to_dict(orient="records"),
    }
