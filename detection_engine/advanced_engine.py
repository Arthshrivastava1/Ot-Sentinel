"""Explainable advanced analytics for OT SENTINEL educational simulation data."""
from pathlib import Path
from typing import Dict, List

import pandas as pd

TEMPERATURE_THRESHOLD = 75.0
PRESSURE_THRESHOLD = 8.0


def load_sensor_frame(data_file: Path) -> pd.DataFrame:
    if not data_file.exists():
        return pd.DataFrame(columns=["Timestamp", "Temperature", "Pressure", "Motor_Status", "Alert"])
    frame = pd.read_csv(data_file)
    frame.columns = frame.columns.astype(str).str.strip()
    for column in ("Timestamp", "Temperature", "Pressure", "Motor_Status", "Alert"):
        if column not in frame.columns:
            frame[column] = None
    frame["Timestamp"] = pd.to_datetime(frame["Timestamp"], errors="coerce")
    frame["Temperature"] = pd.to_numeric(frame["Temperature"], errors="coerce")
    frame["Pressure"] = pd.to_numeric(frame["Pressure"], errors="coerce")
    frame["Motor_Status"] = frame["Motor_Status"].fillna("UNKNOWN").astype(str).str.upper()
    frame["Alert"] = frame["Alert"].fillna("NORMAL").astype(str).str.upper()
    return frame.dropna(subset=["Timestamp", "Temperature", "Pressure"]).sort_values("Timestamp").reset_index(drop=True)


def _series_statistics(series: pd.Series) -> Dict[str, float]:
    clean = pd.to_numeric(series, errors="coerce").dropna()
    if clean.empty:
        return {"mean": 0.0, "std": 0.0, "median": 0.0}
    std = float(clean.std()) if len(clean) > 1 else 0.0
    return {"mean": float(clean.mean()), "std": std, "median": float(clean.median())}


def sensor_health(frame: pd.DataFrame) -> Dict:
    if frame.empty:
        return {"score": 100, "status": "No data", "availability": 0.0, "communication": "Unknown", "summary": "No valid sensor history is available."}

    latest = frame.iloc[-1]
    abnormal = int((pd.to_numeric(frame["Temperature"], errors="coerce") > TEMPERATURE_THRESHOLD).sum())
    abnormal += int((pd.to_numeric(frame["Pressure"], errors="coerce") > PRESSURE_THRESHOLD).sum())
    stopped = int((frame["Motor_Status"] == "STOPPED").sum())
    abnormal_ratio = (abnormal + stopped) / max(1, len(frame) * 3)
    score = max(0, 100 - int(abnormal_ratio * 100))

    last_timestamp = pd.to_datetime(latest["Timestamp"])
    now = pd.Timestamp.now()
    age_seconds = max(0.0, (now - last_timestamp).total_seconds())
    communication = "Fresh" if age_seconds <= 15 * 60 else ("Delayed" if age_seconds <= 24 * 60 * 60 else "Stale")
    status = "Stable" if score >= 80 else ("Attention" if score >= 55 else "Degraded")
    summary = (
        f"Health score {score}/100. {abnormal} threshold observations and {stopped} stopped-motor records "
        f"were found in {len(frame)} sensor readings. Communication status is {communication.lower()}."
    )
    return {"score": score, "status": status, "availability": round(100.0 - abnormal_ratio * 100, 1), "communication": communication, "summary": summary}


def anomaly_findings(frame: pd.DataFrame) -> List[Dict]:
    findings: List[Dict] = []
    if frame.empty:
        return findings

    temperature_stats = _series_statistics(frame["Temperature"])
    pressure_stats = _series_statistics(frame["Pressure"])

    for index, row in frame.tail(100).iterrows():
        timestamp = pd.to_datetime(row["Timestamp"]).strftime("%Y-%m-%d %H:%M:%S")
        temperature = float(row["Temperature"])
        pressure = float(row["Pressure"])

        temperature_z = (temperature - temperature_stats["mean"]) / temperature_stats["std"] if temperature_stats["std"] else 0.0
        pressure_z = (pressure - pressure_stats["mean"]) / pressure_stats["std"] if pressure_stats["std"] else 0.0

        if temperature > TEMPERATURE_THRESHOLD:
            score = min(100, 55 + int(max(0.0, temperature_z) * 12) + int((temperature - TEMPERATURE_THRESHOLD) * 2))
            findings.append({
                "id": f"ANOM-T-{index}", "timestamp": timestamp, "severity": "HIGH",
                "type": "Temperature threshold and statistical deviation",
                "confidence": min(99, score), "risk_score": score,
                "mitre_tactic": "Impact (contextual)", "mitre_technique": "Loss of Availability (conceptual)",
                "evidence": f"Temperature {temperature:.2f} C exceeded 75 C; z-score {temperature_z:.2f}.",
                "explanation": "The value crossed a configured threshold and is statistically outside the local baseline.",
            })
        if pressure > PRESSURE_THRESHOLD:
            score = min(100, 60 + int(max(0.0, pressure_z) * 12) + int((pressure - PRESSURE_THRESHOLD) * 8))
            findings.append({
                "id": f"ANOM-P-{index}", "timestamp": timestamp, "severity": "CRITICAL",
                "type": "Pressure threshold and statistical deviation",
                "confidence": min(99, score), "risk_score": score,
                "mitre_tactic": "Impact (contextual)", "mitre_technique": "No technique inferred from sensor data",
                "evidence": f"Pressure {pressure:.2f} Bar exceeded 8 Bar; z-score {pressure_z:.2f}.",
                "explanation": "The pressure value exceeded the configured rule and local statistical baseline.",
            })
        if str(row["Motor_Status"]).upper() == "STOPPED":
            findings.append({
                "id": f"ANOM-M-{index}", "timestamp": timestamp, "severity": "MEDIUM",
                "type": "Motor stoppage", "confidence": 70, "risk_score": 35,
                "mitre_tactic": "Impact (contextual)", "mitre_technique": "Loss of Availability (conceptual)",
                "evidence": "The simulated motor status was STOPPED.",
                "explanation": "The stopped state may indicate downtime or an operational abnormality in the simulation.",
            })
    return sorted(findings, key=lambda item: item["timestamp"], reverse=True)


def executive_summary(frame: pd.DataFrame, incidents: pd.DataFrame) -> Dict:
    health = sensor_health(frame)
    critical = int((incidents["Severity"].astype(str).str.upper() == "CRITICAL").sum()) if not incidents.empty else 0
    open_count = int((incidents["Status"].astype(str).str.lower() == "open").sum()) if not incidents.empty else 0

    if critical:
        headline = f"{critical} critical-severity simulation incident(s) require attention."
    elif open_count:
        headline = f"{open_count} open simulation incident(s) remain under investigation."
    else:
        headline = "No open simulation incidents require immediate investigation."

    return {
        "headline": headline,
        "health": health,
        "critical_incidents": critical,
        "open_incidents": open_count,
        "explanation": "Executive summary is generated from local sensor thresholds and persistent SIEM incident state.",
    }


def motor_maintenance(frame: pd.DataFrame) -> Dict:
    if frame.empty:
        return {"risk": 0, "status": "Unknown", "runtime_hours": 0.0, "downtime_hours": 0.0, "explanation": "No motor history available."}

    stopped = frame[frame["Motor_Status"] == "STOPPED"]
    running = frame[frame["Motor_Status"] == "RUNNING"]
    stopped_ratio = len(stopped) / len(frame)
    temp_mean = float(pd.to_numeric(frame["Temperature"], errors="coerce").mean())
    risk = min(100, int(stopped_ratio * 55 + max(0.0, temp_mean - 55) * 0.8))
    status = "Low risk" if risk < 35 else ("Monitor" if risk < 65 else "Maintenance attention")

    span_hours = max(0.0, (frame["Timestamp"].max() - frame["Timestamp"].min()).total_seconds() / 3600)
    downtime = span_hours * stopped_ratio
    runtime = span_hours - downtime
    explanation = f"Historical stopped ratio is {stopped_ratio:.1%}; mean temperature is {temp_mean:.2f} C."
    latest_temp = float(pd.to_numeric(frame["Temperature"], errors="coerce").tail(1).iloc[0]) if not frame.empty else 0.0
    rpm = max(0, int(1750 - (stopped_ratio * 900)))
    vibration = round(0.8 + stopped_ratio * 2.4 + max(0.0, latest_temp - 75) * 0.04, 2)
    return {
        "risk": risk, "status": status,
        "runtime_hours": round(runtime, 2), "downtime_hours": round(downtime, 2),
        "rpm": rpm, "vibration_mm_s": vibration,
        "maintenance_history": [
            {"timestamp": frame.iloc[-1]["Timestamp"].strftime("%Y-%m-%d %H:%M:%S"), "action": "Historical operating assessment", "result": status}
        ],
        "explanation": explanation,
    }


def incident_trends(frame: pd.DataFrame) -> List[Dict]:
    if frame.empty:
        return []
    work = frame.copy()
    work["Hour"] = pd.to_datetime(work["Timestamp"], errors="coerce")
    work = work.dropna(subset=["Hour"])
    work["Bucket"] = work["Hour"].dt.strftime("%Y-%m-%d %H:00")
    counts = work.groupby("Bucket").size().reset_index(name="count")
    counts = counts.sort_values("Bucket")
    return counts.to_dict(orient="records")
