import os
import random
import shutil
from datetime import datetime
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
plc_state = {
    "status": "STOPPED",
    "simulation_mode": "normal",
    "last_action": "Initialized",
    "last_action_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
}
runtime_alerts = []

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


def _sensor_frame(limit: Optional[int] = None):
    sensor_file = DATA_DIR / "sensor_data.csv"
    if not sensor_file.exists():
        return pd.DataFrame(columns=["Timestamp", "Temperature", "Pressure", "Motor_Status", "Alert"])
    frame = pd.read_csv(sensor_file)
    frame.columns = frame.columns.astype(str).str.strip()
    for column in ("Timestamp", "Temperature", "Pressure", "Motor_Status", "Alert"):
        if column not in frame.columns:
            frame[column] = None
    frame["Timestamp"] = pd.to_datetime(frame["Timestamp"], errors="coerce")
    frame["Temperature"] = pd.to_numeric(frame["Temperature"], errors="coerce")
    frame["Pressure"] = pd.to_numeric(frame["Pressure"], errors="coerce")
    frame["Motor_Status"] = frame["Motor_Status"].fillna("UNKNOWN").astype(str).str.upper()
    frame["Alert"] = frame["Alert"].fillna("NORMAL").astype(str).str.upper()
    frame = frame.dropna(subset=["Timestamp", "Temperature", "Pressure"]).sort_values("Timestamp")
    if limit:
        frame = frame.tail(limit)
    return frame


@app.get("/api/threats")
def threats():
    frame = _sensor_frame()
    findings = []
    if frame.empty:
        return {"findings": [], "history": [], "rules": ["Temperature > 75 C", "Pressure > 8 Bar", "Motor stopped"]}

    for index, row in frame.iterrows():
        timestamp = row["Timestamp"].strftime("%Y-%m-%d %H:%M:%S")
        if float(row["Temperature"]) > 75:
            findings.append({
                "id": f"THR-{index}-T", "timestamp": timestamp, "severity": "HIGH",
                "type": "Temperature threshold", "description": f"Temperature {float(row['Temperature']):.2f} C exceeded 75 C",
                "score": min(100, 45 + int((float(row["Temperature"])-75)*2)), "status": "Open",
            })
        if float(row["Pressure"]) > 8:
            findings.append({
                "id": f"THR-{index}-P", "timestamp": timestamp, "severity": "HIGH",
                "type": "Pressure threshold", "description": f"Pressure {float(row['Pressure']):.2f} Bar exceeded 8 Bar",
                "score": min(100, 45 + int((float(row["Pressure"])-8)*10)), "status": "Open",
            })
        if str(row["Motor_Status"]).upper() == "STOPPED":
            findings.append({
                "id": f"THR-{index}-M", "timestamp": timestamp, "severity": "MEDIUM",
                "type": "Motor stoppage", "description": "Motor state was STOPPED in the simulated PLC",
                "score": 35, "status": "Open",
            })

    severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    findings.sort(key=lambda item: (severity_rank.get(item["severity"], 0), item["timestamp"]), reverse=True)
    return {"findings": findings[-100:], "history": findings[-100:], "rules": ["Temperature > 75 C", "Pressure > 8 Bar", "Motor stopped"]}


@app.get("/api/alerts")
def alerts(severity: Optional[str] = Query(default=None), status: Optional[str] = Query(default=None)):
    frame = _sensor_frame()
    derived = []
    if not frame.empty:
        for index, row in frame.iterrows():
            timestamp = row["Timestamp"].strftime("%Y-%m-%d %H:%M:%S")
            if float(row["Temperature"]) > 75:
                derived.append({"id": f"ALT-{index}-T", "timestamp": timestamp, "severity": "HIGH", "title": "High temperature", "description": f"{float(row['Temperature']):.2f} C exceeded the 75 C demo threshold", "status": "Open"})
            if float(row["Pressure"]) > 8:
                derived.append({"id": f"ALT-{index}-P", "timestamp": timestamp, "severity": "CRITICAL", "title": "High pressure", "description": f"{float(row['Pressure']):.2f} Bar exceeded the 8 Bar demo threshold", "status": "Open"})
            if str(row["Motor_Status"]).upper() == "STOPPED":
                derived.append({"id": f"ALT-{index}-M", "timestamp": timestamp, "severity": "MEDIUM", "title": "Motor stopped", "description": "PLC-01 reported STOPPED motor status", "status": "Open"})

    for alert in runtime_alerts:
        match = next((item for item in derived if item["id"] == alert["id"]), None)
        if match:
            match.update(alert)

    if severity:
        derived = [item for item in derived if item["severity"].upper() == severity.upper()]
    if status:
        derived = [item for item in derived if item["status"].lower() == status.lower()]
    derived.sort(key=lambda item: item["timestamp"], reverse=True)
    return derived[-200:]


@app.post("/api/alerts/{alert_id}")
def update_alert(alert_id: str, payload: dict):
    status = str(payload.get("status", "Acknowledged"))
    if status not in ("Open", "Acknowledged", "Resolved"):
        raise HTTPException(status_code=400, detail="Invalid alert status")
    analyst = str(payload.get("analyst", "Analyst"))
    update = {"id": alert_id, "status": status, "analyst": analyst, "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    runtime_alerts[:] = [item for item in runtime_alerts if item["id"] != alert_id]
    runtime_alerts.append(update)
    return update


@app.get("/api/plc")
def plc_status():
    latest = _sensor_frame(1)
    record = latest.iloc[-1].to_dict() if not latest.empty else {}
    if record:
        record["Timestamp"] = latest.iloc[-1]["Timestamp"].strftime("%Y-%m-%d %H:%M:%S")
    return {**plc_state, "latest_reading": record}


@app.post("/api/plc")
def plc_action(payload: dict):
    action = str(payload.get("action", "")).lower()
    mode = str(payload.get("mode", "normal")).lower()
    if action == "start":
        plc_state["status"] = "RUNNING"
    elif action == "stop":
        plc_state["status"] = "STOPPED"
    elif action == "generate":
        if mode == "abnormal":
            temperature = round(random.uniform(76, 96), 2)
            pressure = round(random.uniform(8.1, 11), 2)
        else:
            temperature = round(random.uniform(35, 74), 2)
            pressure = round(random.uniform(2, 7.9), 2)
        motor_status = random.choice(["RUNNING", "STOPPED"] if mode == "abnormal" else ["RUNNING", "RUNNING", "RUNNING", "STOPPED"])
        alert = "HIGH TEMPERATURE" if temperature > 75 else ("HIGH PRESSURE" if pressure > 8 else "NORMAL")
        row = pd.DataFrame([{"Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "Temperature": temperature, "Pressure": pressure, "Motor_Status": motor_status, "Alert": alert}])
        sensor_file = DATA_DIR / "sensor_data.csv"
        try:
            row.to_csv(sensor_file, mode="a", header=not sensor_file.exists(), index=False)
        except OSError:
            pass
        plc_state["status"] = motor_status
    else:
        raise HTTPException(status_code=400, detail="Action must be start, stop, or generate")

    if mode in ("normal", "abnormal"):
        plc_state["simulation_mode"] = mode
    plc_state["last_action"] = action
    plc_state["last_action_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return plc_status()


@app.get("/api/network")
def network():
    return {
        "devices": [
            {"name": "PLC-01", "ip": "192.168.1.10", "type": "Programmable Logic Controller", "status": "SIMULATED ONLINE", "indicator": "Normal"},
            {"name": "HMI-01", "ip": "192.168.1.20", "type": "Human Machine Interface", "status": "SIMULATED ONLINE", "indicator": "Normal"},
            {"name": "SCADA-01", "ip": "192.168.1.30", "type": "Supervisory Control and Data Acquisition", "status": "SIMULATED ONLINE", "indicator": "Normal"},
            {"name": "ENG-WS-01", "ip": "192.168.1.40", "type": "Engineering workstation", "status": "SIMULATED ONLINE", "indicator": "Normal"},
        ],
        "traffic": [],
        "scan_performed": False,
    }


@app.get("/api/events")
def event_history(severity: Optional[str] = Query(default=None), search: Optional[str] = Query(default=None)):
    frame = _sensor_frame()
    events = []
    if not frame.empty:
        for index, row in frame.iterrows():
            alert = str(row["Alert"])
            event_severity = "HIGH" if alert != "NORMAL" else "LOW"
            events.append({
                "timestamp": row["Timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                "event": "Sensor alert" if alert != "NORMAL" else "Normal sensor reading",
                "severity": event_severity,
                "description": f"Temperature {float(row['Temperature']):.2f} C | Pressure {float(row['Pressure']):.2f} Bar | Motor {row['Motor_Status']}",
            })
    if severity:
        events = [item for item in events if item["severity"].upper() == severity.upper()]
    if search:
        query = search.lower()
        events = [item for item in events if query in " ".join(str(value).lower() for value in item.values())]
    events.sort(key=lambda item: item["timestamp"], reverse=True)
    return events[-500:]


@app.get("/api/events.csv")
def events_csv():
    events = event_history(severity=None, search=None)
    frame = pd.DataFrame(events)
    return PlainTextResponse(
        frame.to_csv(index=False),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=ot_sentinel_event_logs.csv"},
    )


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
