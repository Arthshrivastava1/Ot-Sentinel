import io
import os
import random
import shutil
from datetime import datetime
from pathlib import Path
from typing import Optional

import pandas as pd
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse, Response

from detection_engine.siem_store import SIEMStore
from detection_engine.advanced_engine import (
    anomaly_findings,
    executive_summary,
    incident_trends,
    load_sensor_frame,
    motor_maintenance,
    sensor_health,
)
from detection_engine.correlation_engine import analyze_sensor_data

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


try:
    store = SIEMStore(db_file=_database_path())
except Exception:
    class _FallbackStore:
        def __init__(self):
            self.incidents = pd.DataFrame(columns=[
                "Incident_ID", "Created_At", "Last_Updated", "Severity", "Title",
                "Source", "Description", "Status", "Assigned_To", "Investigation_Notes",
                "Event_Key", "Event_Count", "Correlated_Events", "MITRE_Tactic",
                "MITRE_Technique", "Priority_Score", "Priority", "Risk_Explanation",
                "Original_Event_IDS", "Correlation_Evidence", "False_Positive_Reason",
                "False_Positive_Analyst", "False_Positive_Reviewed_At",
            ])
            csv_file = DATA_DIR / "siem_incidents.csv"
            if csv_file.exists():
                try:
                    self.incidents = pd.read_csv(csv_file)
                except Exception:
                    pass
            self.audit = pd.DataFrame(columns=["Audit_ID", "Timestamp", "Incident_ID", "Action", "Old_Value", "New_Value", "Analyst", "Details"])
            self.evidence = pd.DataFrame(columns=["Evidence_ID", "Incident_ID", "Evidence_Type", "Title", "Description", "Source", "Timestamp"])

        def list_incidents(self):
            return self.incidents.copy()

        def get_audit(self, incident_id=None):
            if incident_id:
                return self.audit[self.audit["Incident_ID"].astype(str) == str(incident_id)].copy()
            return self.audit.copy()

        def create_incident(self, candidate):
            event_key = str(candidate.get("Event_Key", "")).strip()
            if not event_key:
                return False, "Missing event key"
            if "Event_Key" in self.incidents.columns:
                known = set(self.incidents["Event_Key"].astype(str).tolist())
                if event_key in known:
                    return False, event_key
            incident_id = "OT-" + __import__("uuid").uuid4().hex[:8].upper()
            row = {
                "Incident_ID": incident_id,
                "Created_At": str(candidate.get("Created_At", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))),
                "Last_Updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "Severity": str(candidate.get("Severity", "MEDIUM")).upper(),
                "Title": str(candidate.get("Title", "Simulated incident")),
                "Source": str(candidate.get("Source", "PLC-01")),
                "Description": str(candidate.get("Description", "Simulated sensor finding")),
                "Status": "Open",
                "Assigned_To": "Unassigned",
                "Investigation_Notes": "",
                "Event_Key": event_key,
                "Event_Count": int(candidate.get("Event_Count", 1)),
                "Correlated_Events": str(candidate.get("Correlated_Events", "")),
                "MITRE_Tactic": str(candidate.get("MITRE_Tactic", "Unknown")),
                "MITRE_Technique": str(candidate.get("MITRE_Technique", "No technique inferred")),
                "Priority_Score": int(candidate.get("Priority_Score", 0)),
                "Priority": str(candidate.get("Priority", "P4 - Low")),
                "Risk_Explanation": str(candidate.get("Risk_Explanation", "")),
                "Original_Event_IDS": str(candidate.get("Original_Event_IDS", "")),
                "Correlation_Evidence": str(candidate.get("Correlation_Evidence", "")),
                "False_Positive_Reason": "",
                "False_Positive_Analyst": "",
                "False_Positive_Reviewed_At": "",
            }
            self.incidents = pd.concat([self.incidents, pd.DataFrame([row])], ignore_index=True)
            return True, incident_id

        def update_incident(self, incident_id, status, assigned_to, notes, false_positive_reason, analyst):
            if status == "False Positive" and not false_positive_reason.strip():
                raise ValueError("A false-positive reason is required")
            match = self.incidents["Incident_ID"].astype(str) == str(incident_id)
            if not match.any():
                return False
            index = self.incidents.index[match][0]
            self.incidents.at[index, "Status"] = status
            self.incidents.at[index, "Assigned_To"] = assigned_to.strip() or "Unassigned"
            self.incidents.at[index, "Investigation_Notes"] = notes.strip()
            self.incidents.at[index, "False_Positive_Reason"] = false_positive_reason.strip() if status == "False Positive" else ""
            self.incidents.at[index, "Last_Updated"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            return True

        def add_evidence(self, incident_id, evidence_type, title, description, source="OT-SENTINEL"):
            evidence_id = "EVD-" + __import__("uuid").uuid4().hex[:16]
            row = {"Evidence_ID": evidence_id, "Incident_ID": incident_id, "Evidence_Type": evidence_type, "Title": title, "Description": description, "Source": source, "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
            self.evidence = pd.concat([self.evidence, pd.DataFrame([row])], ignore_index=True)
            return evidence_id

        def list_evidence(self, incident_id):
            return self.evidence[self.evidence["Incident_ID"].astype(str) == str(incident_id)].copy()

        def verify_audit_integrity(self, incident_id=None):
            return {"valid": 0, "invalid": 0, "total": 0, "status": "Unavailable", "reason": "Persistent SQLite audit unavailable; CSV fallback active."}

    store = _FallbackStore()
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
    deduplicated = {}
    for item in derived:
        key = f'{item["severity"]}|{item["title"]}|{item["timestamp"][:16]}'
        if key not in deduplicated:
            deduplicated[key] = item
    derived = list(deduplicated.values())
    derived.sort(key=lambda item: item["timestamp"], reverse=True)
    return derived[-200:]


@app.post("/api/alerts/{alert_id}")
def update_alert(alert_id: str, payload: dict):
    status = str(payload.get("status", "Acknowledged"))
    if status not in ("Open", "Acknowledged", "Resolved", "Escalated"):
        raise HTTPException(status_code=400, detail="Invalid alert status")
    analyst = str(payload.get("analyst", "Analyst"))
    update = {"id": alert_id, "status": status, "analyst": analyst, "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    runtime_alerts[:] = [item for item in runtime_alerts if item["id"] != alert_id]
    runtime_alerts.append(update)
    return update


@app.get("/api/config")
def simulation_config():
    return {
        "temperature_threshold": 75.0,
        "pressure_threshold": 8.0,
        "correlation_window_minutes": 5,
        "anomaly_method": "Local z-score with configured threshold rules",
    }


@app.get("/api/plc-devices")
def plc_devices():
    devices = [
        {"name": "PLC-01", "location": "Process Line A", "status": plc_state["status"], "mode": plc_state["simulation_mode"], "protocol": "Modbus TCP", "health": "Available"},
        {"name": "PLC-02", "location": "Process Line B", "status": "RUNNING", "mode": "normal", "protocol": "EtherNet/IP", "health": "Available"},
        {"name": "PLC-03", "location": "Utilities", "status": "STOPPED", "mode": "maintenance", "protocol": "EtherNet/IP", "health": "Maintenance"},
    ]
    return devices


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
            {"name": "PLC-01", "ip": "192.168.1.10", "mac": "02:00:00:00:01:10", "type": "Programmable Logic Controller", "protocol": "Modbus TCP", "status": "SIMULATED ONLINE", "indicator": "Normal", "connections": ["HMI-01", "SCADA-01", "Sensor-Gateway-01"]},
            {"name": "PLC-02", "ip": "192.168.1.11", "mac": "02:00:00:00:01:11", "type": "Programmable Logic Controller", "protocol": "EtherNet/IP", "status": "SIMULATED ONLINE", "indicator": "Normal", "connections": ["SCADA-01", "Motor-Sensor-01"]},
            {"name": "HMI-01", "ip": "192.168.1.20", "mac": "02:00:00:00:01:20", "type": "Human Machine Interface", "protocol": "OPC UA / HTTPS", "status": "SIMULATED ONLINE", "indicator": "Normal", "connections": ["PLC-01", "SCADA-01"]},
            {"name": "SCADA-01", "ip": "192.168.1.30", "mac": "02:00:00:00:01:30", "type": "Supervisory Control and Data Acquisition", "protocol": "OPC UA", "status": "SIMULATED ONLINE", "indicator": "Normal", "connections": ["PLC-01", "PLC-02", "HMI-01"]},
            {"name": "ENG-WS-01", "ip": "192.168.1.40", "mac": "02:00:00:00:01:40", "type": "Engineering workstation", "protocol": "RDP / HTTPS", "status": "SIMULATED ONLINE", "indicator": "Normal", "connections": ["HMI-01", "SCADA-01"]},
            {"name": "Sensor-Gateway-01", "ip": "192.168.1.50", "mac": "02:00:00:00:01:50", "type": "Sensor gateway", "protocol": "Modbus TCP", "status": "SIMULATED ONLINE", "indicator": "Normal", "connections": ["PLC-01"]},
            {"name": "Motor-Sensor-01", "ip": "192.168.1.51", "mac": "02:00:00:00:01:51", "type": "Motor vibration sensor", "protocol": "Modbus TCP", "status": "SIMULATED ONLINE", "indicator": "Normal", "connections": ["PLC-02"]},
        ],
        "traffic": [],
        "scan_performed": False,
        "simulated_protocols": ["Modbus TCP", "EtherNet/IP", "OPC UA", "RDP", "HTTPS"],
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


@app.get("/api/overview")
def advanced_overview():
    frame = _sensor_frame()
    incidents_frame = store.list_incidents()
    anomalies = anomaly_findings(frame)
    summary = executive_summary(frame, incidents_frame)
    uptime = round((1.0 - (len(frame[frame["Motor_Status"] == "STOPPED"]) / max(1, len(frame))) / 3) * 100, 1) if not frame.empty else 100.0
    return {
        "summary": summary,
        "health": sensor_health(frame),
        "anomalies": anomalies[:30],
        "trends": incident_trends(frame),
        "uptime_percent": uptime,
        "asset_health": {
            "PLC-01": "Running" if plc_state["status"] == "RUNNING" else "Stopped",
            "HMI-01": "Available",
            "SCADA-01": "Available",
        },
    }


@app.get("/api/live-analytics")
def live_analytics():
    frame = _sensor_frame()
    temperature = _series_statistics(frame["Temperature"]) if not frame.empty else {"mean": 0.0, "std": 0.0, "median": 0.0}
    pressure = _series_statistics(frame["Pressure"]) if not frame.empty else {"mean": 0.0, "std": 0.0, "median": 0.0}
    latest = frame.iloc[-1].to_dict() if not frame.empty else None
    if latest:
        latest["Timestamp"] = frame.iloc[-1]["Timestamp"].strftime("%Y-%m-%d %H:%M:%S")
    return {
        "latest": latest,
        "temperature_baseline": temperature,
        "pressure_baseline": pressure,
        "anomalies": anomaly_findings(frame)[:20],
        "thresholds": {"temperature": 75.0, "pressure": 8.0},
    }


def _series_statistics(series):
    clean = pd.to_numeric(series, errors="coerce").dropna()
    if clean.empty:
        return {"mean": 0.0, "std": 0.0, "median": 0.0}
    return {"mean": round(float(clean.mean()), 2), "std": round(float(clean.std()) if len(clean) > 1 else 0.0, 2), "median": round(float(clean.median()), 2)}


@app.get("/api/motor-advanced")
def motor_advanced():
    frame = _sensor_frame()
    return motor_maintenance(frame)


@app.get("/api/topology")
def topology():
    device_response = network()
    nodes = []
    edges = []
    for device in device_response["devices"]:
        nodes.append({"id": device["name"], "label": device["name"], "type": device["type"], "ip": device["ip"], "protocol": device["protocol"], "status": device["status"]})
        for target in device["connections"]:
            edges.append({"source": device["name"], "target": target, "protocol": device["protocol"]})
    return {"nodes": nodes, "edges": edges, "protocols": device_response["simulated_protocols"]}


@app.post("/api/incidents/{incident_id}/evidence")
def add_incident_evidence(incident_id: str, payload: dict):
    evidence_id = store.add_evidence(
        incident_id,
        str(payload.get("evidence_type", "Analyst note")),
        str(payload.get("title", "Investigation evidence")),
        str(payload.get("description", "")),
        str(payload.get("source", "OT-SENTINEL")),
    )
    return {"status": "ok", "evidence_id": evidence_id}


@app.get("/api/incidents/{incident_id}/evidence")
def incident_evidence(incident_id: str):
    return store.list_evidence(incident_id).to_dict(orient="records")


@app.get("/api/audit-integrity")
def audit_integrity(incident_id: Optional[str] = Query(default=None)):
    return store.verify_audit_integrity(incident_id)


@app.get("/api/incidents/{incident_id}/report.pdf")
def incident_report_pdf(incident_id: str):
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.pdfgen import canvas
    except ImportError:
        raise HTTPException(status_code=503, detail="PDF reporting dependency is not installed")

    frame = store.list_incidents()
    match = frame[frame["Incident_ID"].astype(str) == incident_id]
    if match.empty:
        raise HTTPException(status_code=404, detail="Incident not found")
    incident = match.iloc[0]
    evidence = store.list_evidence(incident_id)
    output = io.BytesIO()
    pdf = canvas.Canvas(output, pagesize=letter)
    width, height = letter
    y = height - 50
    pdf.setTitle(f"OT SENTINEL Incident Report - {incident_id}")
    pdf.setFont("Helvetica-Bold", 16)
    pdf.drawString(50, y, "OT SENTINEL Incident Report")
    y -= 24
    pdf.setFont("Helvetica", 9)
    pdf.drawString(50, y, "Educational local simulation only - not confirmed real cyberattack evidence")
    y -= 30

    report_fields = [
        ("Incident ID", incident_id), ("Created", incident["Created_At"]),
        ("Severity", incident["Severity"]), ("Status", incident["Status"]),
        ("Priority", f'{incident["Priority"]} ({incident["Priority_Score"]}/100)'),
        ("Assigned analyst", incident["Assigned_To"]), ("Title", incident["Title"]),
    ]
    for label, value in report_fields:
        pdf.setFont("Helvetica-Bold", 9)
        pdf.drawString(50, y, f"{label}: ")
        pdf.setFont("Helvetica", 9)
        pdf.drawString(130, y, str(value)[:78])
        y -= 18

    y -= 8
    pdf.setFont("Helvetica-Bold", 10)
    pdf.drawString(50, y, "Description")
    y -= 16
    pdf.setFont("Helvetica", 9)
    text = str(incident["Description"])
    for start in range(0, len(text), 95):
        pdf.drawString(50, y, text[start:start + 95])
        y -= 14

    y -= 12
    pdf.setFont("Helvetica-Bold", 10)
    pdf.drawString(50, y, "Evidence")
    y -= 16
    pdf.setFont("Helvetica", 9)
    if evidence.empty:
        pdf.drawString(50, y, "No evidence records added.")
    else:
        for _, row in evidence.iterrows():
            line = f'{row["Timestamp"]} - {row["Title"]}: {row["Description"]}'
            for start in range(0, len(line), 95):
                pdf.drawString(50, y, line[start:start + 95])
                y -= 13

    pdf.save()
    return Response(
        content=output.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={incident_id}_report.pdf"},
    )


@app.get("/api/audit.json")
def audit_json():
    return Response(
        store.get_audit().to_json(orient="records", indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=ot_sentinel_audit.json"},
    )


@app.get("/api/events.json")
def events_json():
    return Response(
        pd.DataFrame(event_history(severity=None, search=None)).to_json(orient="records", indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=ot_sentinel_events.json"},
    )


@app.get("/api/incidents.json")
def incidents_json():
    return Response(
        store.list_incidents().to_json(orient="records", indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=ot_sentinel_incidents.json"},
    )


@app.get("/api/incidents")
def incidents(
    severity: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
):
    try:
        sensor_frame = _sensor_frame()
        _, correlated = analyze_sensor_data(sensor_frame)
        for _, item in correlated.iterrows():
            store.create_incident({
                "Event_Key": str(item["Event_Key"]),
                "Created_At": str(item["Start_Time"]),
                "Severity": str(item["Severity"]),
                "Title": "CORRELATED: " + str(item["Correlated_Events"]),
                "Source": str(item["Source"]),
                "Description": str(item["Description"]),
                "Event_Count": int(item["Event_Count"]),
                "Correlated_Events": str(item["Correlated_Events"]),
                "MITRE_Tactic": str(item["MITRE_Tactic"]),
                "MITRE_Technique": str(item["MITRE_Technique"]),
                "Priority_Score": int(item["Priority_Score"]),
                "Priority": str(item["Priority"]),
                "Risk_Explanation": str(item["Risk_Explanation"]),
                "Original_Event_IDS": str(item["Original_Event_IDS"]),
                "Correlation_Evidence": str(item["Correlation_Evidence"]),
            })
    except Exception:
        pass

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
