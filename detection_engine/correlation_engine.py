"""
OT SENTINEL - ADVANCED SIEM CORRELATION ENGINE
Educational OT cybersecurity simulation only.
Correlates simulated sensor events; it does not confirm real cyberattacks.
"""
from pathlib import Path
import pandas as pd

CORRELATION_WINDOW_MINUTES = 5
TEMPERATURE_THRESHOLD = 75
PRESSURE_THRESHOLD = 8

EVENT_COLUMNS = [
    "Event_ID", "Timestamp", "Event_Type", "Severity", "Description", "Source",
    "Sensor_Value", "Threshold", "Deviation"
]


def load_sensor_data(data_file=None):
    """Load and normalize the simulated PLC sensor CSV."""
    if data_file is None:
        base_dir = Path(__file__).resolve().parent.parent
        data_file = base_dir / "plc_simulation" / "sensor_data.csv"
    data_file = Path(data_file)
    if not data_file.exists():
        raise FileNotFoundError(f"Sensor data not found: {data_file}")

    df = pd.read_csv(data_file)
    required = ["Timestamp", "Temperature", "Pressure", "Motor_Status"]
    missing = [column for column in required if column not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    df["Timestamp"] = pd.to_datetime(df["Timestamp"], errors="coerce")
    df["Temperature"] = pd.to_numeric(df["Temperature"], errors="coerce")
    df["Pressure"] = pd.to_numeric(df["Pressure"], errors="coerce")
    df["Motor_Status"] = (
        df["Motor_Status"].fillna("UNKNOWN").astype(str).str.strip().str.upper()
    )
    return (
        df.dropna(subset=["Timestamp", "Temperature", "Pressure"])
        .sort_values("Timestamp")
        .reset_index(drop=True)
    )


def generate_security_events(df):
    """Convert each sensor row into zero or more rule-based events."""
    events = []
    if df is None or df.empty:
        return pd.DataFrame(columns=EVENT_COLUMNS)

    for sensor_index, (_, row) in enumerate(df.iterrows(), start=1):
        timestamp = pd.to_datetime(row["Timestamp"], errors="coerce")
        if pd.isna(timestamp):
            continue
        base_id = timestamp.strftime("%Y%m%d%H%M%S")
        if float(row["Temperature"]) > TEMPERATURE_THRESHOLD:
            temperature = float(row["Temperature"])
            events.append({
                "Event_ID": f"EVT-{base_id}-{sensor_index:05d}-T",
                "Timestamp": timestamp, "Event_Type": "HIGH TEMPERATURE",
                "Severity": "HIGH",
                "Description": f"Temperature {temperature:.2f} °C exceeded {TEMPERATURE_THRESHOLD} °C.",
                "Source": "PLC-01", "Sensor_Value": temperature,
                "Threshold": TEMPERATURE_THRESHOLD,
                "Deviation": round(temperature - TEMPERATURE_THRESHOLD, 2),
            })
        if float(row["Pressure"]) > PRESSURE_THRESHOLD:
            pressure = float(row["Pressure"])
            events.append({
                "Event_ID": f"EVT-{base_id}-{sensor_index:05d}-P",
                "Timestamp": timestamp, "Event_Type": "HIGH PRESSURE",
                "Severity": "HIGH",
                "Description": f"Pressure {pressure:.2f} Bar exceeded {PRESSURE_THRESHOLD} Bar.",
                "Source": "PLC-01", "Sensor_Value": pressure,
                "Threshold": PRESSURE_THRESHOLD,
                "Deviation": round(pressure - PRESSURE_THRESHOLD, 2),
            })
        if str(row["Motor_Status"]).strip().upper() == "STOPPED":
            events.append({
                "Event_ID": f"EVT-{base_id}-{sensor_index:05d}-M",
                "Timestamp": timestamp, "Event_Type": "MOTOR STOPPED",
                "Severity": "MEDIUM",
                "Description": "Industrial motor status is STOPPED.",
                "Source": "PLC-01", "Sensor_Value": 0,
                "Threshold": "RUNNING", "Deviation": 0,
            })
    return pd.DataFrame(events, columns=EVENT_COLUMNS)


def _severity_for(event_types):
    event_types = set(event_types)
    if {"HIGH TEMPERATURE", "HIGH PRESSURE"}.issubset(event_types):
        return "CRITICAL"
    if "MOTOR STOPPED" in event_types and len(event_types) >= 2:
        return "HIGH"
    return "HIGH"


def correlate_events(events, window_minutes=CORRELATION_WINDOW_MINUTES):
    """Correlate distinct event types and repeated violations in rolling windows."""
    columns = [
        "Incident_ID", "Start_Time", "End_Time", "Severity", "Event_Count",
        "Correlated_Events", "Description", "Source", "Event_Key",
        "MITRE_Tactic", "MITRE_Technique", "Priority_Score", "Priority",
        "Risk_Explanation", "Original_Event_IDS", "Correlation_Evidence",
    ]
    if events is None or events.empty:
        return pd.DataFrame(columns=columns)

    work = events.copy()
    work["Timestamp"] = pd.to_datetime(work["Timestamp"], errors="coerce")
    work = work.dropna(subset=["Timestamp"]).sort_values("Timestamp").reset_index(drop=True)
    window = pd.Timedelta(minutes=max(1, int(window_minutes)))
    incidents = []
    start = 0

    while start < len(work):
        anchor = work.loc[start, "Timestamp"]
        end = start
        while end < len(work) and work.loc[end, "Timestamp"] - anchor <= window:
            end += 1

        group = work.iloc[start:end].copy()
        event_types = sorted(group["Event_Type"].astype(str).unique().tolist())
        repeated_types = (
            group["Event_Type"].astype(str).value_counts()
            .loc[lambda counts: counts > 1]
            .to_dict()
        )
        if len(event_types) >= 2:
            severity = _severity_for(event_types)
            start_time = group["Timestamp"].min()
            end_time = group["Timestamp"].max()
            type_text = ", ".join(event_types)
            event_key = (
                f"CORRELATED|{start_time.strftime('%Y-%m-%d %H:%M:%S')}|"
                f"{end_time.strftime('%Y-%m-%d %H:%M:%S')}|{type_text}"
            )
            mitre_tactic, mitre_technique = mitre_mapping(event_types)

            max_deviation = 0.0
            deviations = []
            for _, event in group.iterrows():
                try:
                    value = float(event["Deviation"])
                    if value > max_deviation:
                        max_deviation = value
                    if value > 0:
                        deviations.append(float(value))
                except (TypeError, ValueError):
                    pass

            score, priority, explanation = priority_score(
                severity,
                len(event_types),
                len(group),
                repeated_types,
                max_deviation,
            )
            evidence_parts = [
                f"{len(group)} events within {int(window_minutes)} minutes",
                f"{len(event_types)} distinct event types",
            ]
            if repeated_types:
                evidence_parts.append(
                    "Repeated: " + ", ".join(
                        f"{name} ({count}x)" for name, count in sorted(repeated_types.items())
                    )
                )
            if max_deviation > 0:
                evidence_parts.append(f"Maximum threshold deviation: {max_deviation:.2f}")

            incidents.append({
                "Incident_ID": f"OT-CORR-{len(incidents) + 1:04d}",
                "Start_Time": start_time,
                "End_Time": end_time,
                "Severity": severity,
                "Event_Count": int(len(group)),
                "Correlated_Events": type_text,
                "Description": (
                    f"{len(group)} simulated sensor events across {len(event_types)} "
                    f"event types occurred within {int(window_minutes)} minutes. "
                    "This is a local simulation result, not confirmation of a cyberattack."
                ),
                "Source": ", ".join(sorted(group["Source"].astype(str).unique())),
                "Event_Key": event_key,
                "MITRE_Tactic": mitre_tactic,
                "MITRE_Technique": mitre_technique,
                "Priority_Score": score,
                "Priority": priority,
                "Risk_Explanation": explanation,
                "Original_Event_IDS": "|".join(group["Event_ID"].astype(str).tolist()),
                "Correlation_Evidence": "; ".join(evidence_parts),
            })
        start = end

    return pd.DataFrame(incidents, columns=columns)


def mitre_mapping(event_types):
    """
    Illustrative ATT&CK for ICS context labels only.
    Sensor threshold events do not establish an ATT&CK technique or intrusion.
    """
    kinds = set(event_types)
    if {"HIGH TEMPERATURE", "HIGH PRESSURE"}.issubset(kinds):
        return ("Impact (contextual)", "No technique inferred from sensor data")
    if "MOTOR STOPPED" in kinds:
        return ("Impact (contextual)", "Loss of Availability (conceptual)")
    return ("Unknown", "No technique inferred from sensor data")


def priority_score(severity, distinct_event_types=1, event_count=1,
                   repeated_types=None, max_deviation=0.0):
    """Return an explainable local-demo score and configurable priority label."""
    repeated_types = repeated_types or {}
    base = {"CRITICAL": 65, "HIGH": 45, "MEDIUM": 25, "LOW": 10}.get(
        str(severity).upper(), 10
    )
    diversity = min(20, max(0, distinct_event_types - 1) * 10)
    repetition = min(15, sum(max(0, int(count) - 1) for count in repeated_types.values()) * 3)
    deviation_score = min(15, int(float(max_deviation) / 5))
    operational = 10 if "MOTOR STOPPED" in repeated_types or distinct_event_types >= 3 else 0
    score = min(100, base + diversity + repetition + deviation_score + operational)

    if score >= 80:
        priority = "P1 - Urgent"
    elif score >= 60:
        priority = "P2 - High"
    elif score >= 35:
        priority = "P3 - Medium"
    else:
        priority = "P4 - Low"

    explanation = (
        f"Base severity {base}; event diversity +{diversity}; repetition +{repetition}; "
        f"threshold deviation +{deviation_score}; operational impact +{operational}. "
        "Demo score only; not a validated real-world risk assessment."
    )
    return int(score), priority, explanation


def analyze_sensor_data(df, window_minutes=CORRELATION_WINDOW_MINUTES):
    """Convenience API used by app.py."""
    events = generate_security_events(df)
    incidents = correlate_events(events, window_minutes=window_minutes)
    return events, incidents


def generate_incident_report(incidents, report_dir=None):
    if report_dir is None:
        report_dir = Path(__file__).resolve().parent.parent / "reports"
    report_dir = Path(report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    report_file = report_dir / "siem_incident_report.csv"
    incidents.to_csv(report_file, index=False)
    return report_file


def run_correlation_engine():
    df = load_sensor_data()
    events, incidents = analyze_sensor_data(df)
    print("=" * 58)
    print("OT SENTINEL - SIEM CORRELATION ENGINE")
    print("=" * 58)
    print(f"Sensor records loaded: {len(df)}")
    print(f"Security events generated: {len(events)}")
    print(f"Correlated incidents: {len(incidents)}")
    if not incidents.empty:
        print(incidents.to_string(index=False))
    report_file = generate_incident_report(incidents)
    print(f"Report saved: {report_file}")


if __name__ == "__main__":
    try:
        run_correlation_engine()
    except Exception as error:
        print(f"ENGINE ERROR: {error}")