import os
import shutil
from pathlib import Path
from typing import Optional

import pandas as pd
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse

from detection_engine.siem_store import SIEMStore

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "plc_simulation"
STATIC_DIR = BASE_DIR / "static"


def _database_path() -> Path:
    configured = os.getenv("OT_SENTINEL_DB_PATH")
    if configured:
        return Path(configured)

    bundled = BASE_DIR / "data" / "ot_sentinel.db"
    if os.getenv("VERCEL"):
        ephemeral = Path("/tmp") / "ot_sentinel.db"
        if not ephemeral.exists() and bundled.exists():
            shutil.copy2(bundled, ephemeral)
        return ephemeral
    return bundled


store = SIEMStore(db_file=_database_path())
app = FastAPI(
    title="OT SENTINEL",
    description="Educational local OT cybersecurity monitoring dashboard.",
    version="2.0.0",
)


@app.get("/health")
def health():
    return {"status": "ok", "mode": "simulation", "platform": "vercel" if os.getenv("VERCEL") else "local"}


@app.get("/api/sensors")
def sensors():
    sensor_file = DATA_DIR / "sensor_data.csv"
    if not sensor_file.exists():
        return {"records": [], "latest": None, "total": 0, "alerts": 0}

    frame = pd.read_csv(sensor_file)
    frame.columns = frame.columns.astype(str).str.strip()
    for column in ("Timestamp", "Temperature", "Pressure", "Motor_Status", "Alert"):
        if column not in frame.columns:
            frame[column] = None

    frame["Timestamp"] = pd.to_datetime(frame["Timestamp"], errors="coerce")
    frame["Temperature"] = pd.to_numeric(frame["Temperature"], errors="coerce")
    frame["Pressure"] = pd.to_numeric(frame["Pressure"], errors="coerce")
    frame = frame.dropna(subset=["Timestamp", "Temperature", "Pressure"])
    frame = frame.sort_values("Timestamp")

    latest = frame.iloc[-1].to_dict() if not frame.empty else None
    if latest:
        latest["Timestamp"] = frame.iloc[-1]["Timestamp"].isoformat()

    alerts = int(
        frame["Alert"].fillna("NORMAL").astype(str).str.upper().ne("NORMAL").sum()
    )
    records = frame.tail(100).copy()
    records["Timestamp"] = records["Timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")

    return {
        "records": records.to_dict(orient="records"),
        "latest": latest,
        "total": int(len(frame)),
        "alerts": alerts,
    }


@app.get("/api/incidents")
def incidents(
    severity: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
):
    frame = store.list_incidents()
    if frame.empty:
        return []
    if severity:
        frame = frame[frame["Severity"].astype(str).str.upper() == severity.upper()]
    if status:
        frame = frame[frame["Status"].astype(str).str.lower() == status.lower()]
    if search:
        query = search.lower()
        searchable = (
            frame["Incident_ID"].astype(str)
            + " "
            + frame["Title"].astype(str)
            + " "
            + frame["Source"].astype(str)
            + " "
            + frame["Description"].astype(str)
        ).str.lower()
        frame = frame[searchable.str.contains(query, na=False)]
    return frame.sort_values("Created_At", ascending=False).to_dict(orient="records")


@app.post("/api/incidents/{incident_id}")
def update_incident(incident_id: str, payload: dict):
    status = str(payload.get("status", "Open"))
    assigned_to = str(payload.get("assigned_to", "Unassigned"))
    notes = str(payload.get("notes", ""))
    false_positive_reason = str(payload.get("false_positive_reason", ""))
    analyst = str(payload.get("analyst", "Analyst"))

    if status == "False Positive" and not false_positive_reason.strip():
        raise HTTPException(status_code=400, detail="A false-positive reason is required")

    try:
        updated = store.update_incident(
            incident_id,
            status,
            assigned_to,
            notes,
            false_positive_reason,
            analyst,
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    if not updated:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"status": "ok", "incident_id": incident_id}


@app.get("/api/audit")
def audit(incident_id: Optional[str] = Query(default=None)):
    return store.get_audit(incident_id).to_dict(orient="records")


@app.get("/api/incidents.csv")
def incidents_csv():
    return PlainTextResponse(
        store.list_incidents().to_csv(index=False),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=ot_sentinel_incidents.csv"},
    )


@app.get("/", response_class=HTMLResponse)
def dashboard():
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="Dashboard static file not found")
    return HTMLResponse(index_file.read_text(encoding="utf-8"))
