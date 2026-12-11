import streamlit as st
import pandas as pd
from pathlib import Path
from datetime import datetime
import random
import sys
import uuid
from streamlit_autorefresh import st_autorefresh

# =====================================================
# OT SENTINEL - ADVANCED OT CYBERSECURITY LAB
# Local educational simulation only
# =====================================================

st.set_page_config(
    page_title="OT SENTINEL | Industrial SOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

SOC_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;600;700&family=IBM+Plex+Mono:wght@500&display=swap');
:root {
  --soc-bg: #07111f;
  --soc-panel: #0d1a2b;
  --soc-panel-2: #102238;
  --soc-border: #1d344d;
  --soc-text: #dce8f5;
  --soc-muted: #91a8bf;
  --soc-cyan: #39d0d8;
  --soc-blue: #4d8cff;
  --soc-green: #38c793;
  --soc-orange: #f2ad4b;
  --soc-red: #ef6679;
}
html, body, [class*="css"] { font-family: 'Manrope', sans-serif; }
[data-testid="stAppViewContainer"] { background: linear-gradient(135deg, #07111f 0%, #091829 70%, #0b1727 100%); }
[data-testid="stHeader"] { background: rgba(7,17,31,.96); border-bottom: 1px solid var(--soc-border); }
[data-testid="stToolbar"] { right: 1rem; }
[data-testid="stSidebar"] { background: linear-gradient(180deg, #091426 0%, #07111f 100%); border-right: 1px solid var(--soc-border); }
[data-testid="stSidebar"] > div:first-child { padding-top: 1.25rem; }
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p { color: var(--soc-muted); }
[data-testid="stSidebar"] [role="radiogroup"] label { border: 1px solid transparent; border-radius: 6px; margin: 2px 0; padding: 7px 8px; }
[data-testid="stSidebar"] [role="radiogroup"] label:hover { background: #102238; border-color: #1d344d; }
[data-testid="stSidebar"] [role="radiogroup"] label[data-selected="true"] { background: linear-gradient(90deg, rgba(57,208,216,.16), rgba(77,140,255,.06)); border-color: rgba(57,208,216,.28); }
.block-container { max-width: 1500px; padding-top: 1.4rem; padding-bottom: 3rem; }
h1, h2, h3 { color: var(--soc-text) !important; letter-spacing: 0; }
h1 { font-size: 2rem !important; font-weight: 700; }
h2 { font-size: 1.35rem !important; }
h3 { font-size: 1.05rem !important; }
[data-testid="stCaptionContainer"] { color: var(--soc-muted); }
hr { border-color: var(--soc-border); }
[data-testid="stMetric"] { background: var(--soc-panel); border: 1px solid var(--soc-border); border-radius: 8px; padding: 14px 16px; box-shadow: 0 8px 22px rgba(0,0,0,.12); }
[data-testid="stMetric"] label { color: var(--soc-muted); font-size: .78rem; text-transform: uppercase; }
[data-testid="stMetric"] [data-testid="stMetricValue"] { color: var(--soc-text); font-family: 'IBM Plex Mono', monospace; }
[data-testid="stDataFrame"] { border: 1px solid var(--soc-border); border-radius: 8px; overflow: hidden; }
[data-testid="stForm"] { background: var(--soc-panel); border: 1px solid var(--soc-border); border-radius: 8px; padding: 1.2rem; }
[data-testid="stTextInput"] input, [data-testid="stTextArea"] textarea, [data-testid="stSelectbox"] div[data-baseweb="select"] { background: #091524 !important; border-color: var(--soc-border) !important; color: var(--soc-text) !important; }
.stButton > button, [data-testid="baseButton-primary"] { border-radius: 6px; border: 1px solid rgba(57,208,216,.38); background: linear-gradient(135deg, #173d55, #163552); color: #edfaff; font-weight: 700; }
.stButton > button:hover, [data-testid="baseButton-primary"]:hover { border-color: var(--soc-cyan); color: white; }
[data-testid="stAlert"] { border-radius: 8px; border: 1px solid var(--soc-border); background: var(--soc-panel); }
[data-testid="stExpander"] { background: var(--soc-panel); border: 1px solid var(--soc-border); border-radius: 8px; }
.soc-card { background: linear-gradient(145deg, rgba(16,34,56,.98), rgba(11,25,43,.98)); border: 1px solid var(--soc-border); border-radius: 8px; padding: 16px 18px; min-height: 118px; box-shadow: 0 10px 24px rgba(0,0,0,.14); }
.soc-card-label { color: var(--soc-muted); font-size: .72rem; font-weight: 700; text-transform: uppercase; letter-spacing: .08em; }
.soc-card-value { color: var(--soc-text); font-family: 'IBM Plex Mono', monospace; font-size: 1.7rem; font-weight: 500; margin-top: 8px; }
.soc-card-detail { color: var(--soc-muted); font-size: .78rem; margin-top: 5px; }
.soc-accent-cyan { border-top: 2px solid var(--soc-cyan); }
.soc-accent-blue { border-top: 2px solid var(--soc-blue); }
.soc-accent-green { border-top: 2px solid var(--soc-green); }
.soc-accent-orange { border-top: 2px solid var(--soc-orange); }
.soc-accent-red { border-top: 2px solid var(--soc-red); }
.soc-section { background: var(--soc-panel); border: 1px solid var(--soc-border); border-radius: 8px; padding: 16px; }
.soc-status { display: inline-flex; align-items: center; gap: 7px; color: var(--soc-green); font-size: .78rem; font-weight: 700; text-transform: uppercase; }
.soc-status-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--soc-green); box-shadow: 0 0 10px var(--soc-green); }
</style>
"""
st.markdown(SOC_CSS, unsafe_allow_html=True)

def soc_card(label, value, detail="", accent="cyan"):
    st.markdown(
        f'<div class="soc-card soc-accent-{accent}"><div class="soc-card-label">{label}</div>'
        f'<div class="soc-card-value">{value}</div><div class="soc-card-detail">{detail}</div></div>',
        unsafe_allow_html=True,
    )

def soc_page_header(title, subtitle, eyebrow="OT SENTINEL / OPERATIONS"):
    st.markdown(f'<div class="soc-card-label">{eyebrow}</div>', unsafe_allow_html=True)
    st.markdown(f"## {title}")
    st.caption(subtitle)
    st.divider()

# Automatically rerun the dashboard every 3 seconds.
# This reloads the latest readings from sensor_data.csv.
st_autorefresh(
    interval=3000,
    key="ot_sentinel_refresh"
)

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "plc_simulation"
CSV_FILE = DATA_DIR / "sensor_data.csv"
INCIDENT_FILE = DATA_DIR / "siem_incidents.csv"

DATA_DIR.mkdir(parents=True, exist_ok=True)

# =====================================================
# DATA HANDLING
# =====================================================

REQUIRED_COLUMNS = [
    "Timestamp",
    "Temperature",
    "Pressure",
    "Motor_Status",
    "Alert"
]


def generate_sensor_reading():
    """Generate one simulated industrial sensor reading."""

    temperature = round(random.uniform(30, 90), 2)
    pressure = round(random.uniform(1, 10), 2)
    motor_status = random.choice(["RUNNING", "STOPPED"])

    if temperature > 75:
        alert = "HIGH TEMPERATURE"
    elif pressure > 8:
        alert = "HIGH PRESSURE"
    else:
        alert = "NORMAL"

    return {
        "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Temperature": temperature,
        "Pressure": pressure,
        "Motor_Status": motor_status,
        "Alert": alert
    }


def load_data():
    if not CSV_FILE.exists():
        return pd.DataFrame(columns=REQUIRED_COLUMNS)

    try:
        data = pd.read_csv(CSV_FILE)
    except Exception as error:
        st.error(f"Unable to read sensor CSV: {error}")
        return pd.DataFrame(columns=REQUIRED_COLUMNS)

    data.columns = data.columns.astype(str).str.strip()

    # Normalize common column-name variations
    aliases = {
        "timestamp": "Timestamp",
        "temperature": "Temperature",
        "pressure": "Pressure",
        "motor_status": "Motor_Status",
        "alert": "Alert"
    }

    data = data.rename(columns=aliases)

    for column in REQUIRED_COLUMNS:
        if column not in data.columns:
            data[column] = None

    data["Timestamp"] = pd.to_datetime(
        data["Timestamp"], errors="coerce"
    )

    data["Temperature"] = pd.to_numeric(
        data["Temperature"], errors="coerce"
    )

    data["Pressure"] = pd.to_numeric(
        data["Pressure"], errors="coerce"
    )

    data["Motor_Status"] = (
        data["Motor_Status"]
        .fillna("UNKNOWN")
        .astype(str)
        .str.strip()
        .str.upper()
    )

    data["Alert"] = (
        data["Alert"]
        .fillna("NORMAL")
        .astype(str)
        .str.strip()
        .str.upper()
    )

    data = data.dropna(
        subset=["Timestamp", "Temperature", "Pressure"]
    )

    return data.sort_values("Timestamp").reset_index(drop=True)


def save_simulated_reading():
    reading = pd.DataFrame([generate_sensor_reading()])

    reading.to_csv(
        CSV_FILE,
        mode="a",
        header=not CSV_FILE.exists(),
        index=False
    )


# =====================================================
# SIEM INCIDENT MANAGEMENT - CORRELATION / AUDIT / TRIAGE
# =====================================================

if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from detection_engine.correlation_engine import analyze_sensor_data, mitre_mapping, priority_score
from detection_engine.siem_store import SIEMStore

SIEM_STORE = SIEMStore()

INCIDENT_FILE = DATA_DIR / "siem_incidents.csv"
AUDIT_FILE = DATA_DIR / "siem_audit_log.csv"

INCIDENT_COLUMNS = [
    "Incident_ID", "Created_At", "Last_Updated", "Severity", "Title",
    "Source", "Description", "Status", "Assigned_To", "Investigation_Notes",
    "Event_Key", "Event_Count", "Correlated_Events", "MITRE_Tactic",
    "MITRE_Technique", "Priority_Score", "Priority", "False_Positive_Reason"
]

AUDIT_COLUMNS = [
    "Audit_ID", "Timestamp", "Incident_ID", "Action", "Old_Value",
    "New_Value", "Analyst", "Details"
]


def load_incidents():
    if not INCIDENT_FILE.exists():
        return pd.DataFrame(columns=INCIDENT_COLUMNS)
    try:
        data = pd.read_csv(INCIDENT_FILE)
    except Exception as error:
        st.error(f"Unable to read SIEM incident file: {error}")
        return pd.DataFrame(columns=INCIDENT_COLUMNS)
    for column in INCIDENT_COLUMNS:
        if column not in data.columns:
            data[column] = ""
    return data[INCIDENT_COLUMNS].fillna("")


def save_incidents(incidents):
    incidents.reindex(columns=INCIDENT_COLUMNS).to_csv(INCIDENT_FILE, index=False)


def load_audit_log():
    if not AUDIT_FILE.exists():
        return pd.DataFrame(columns=AUDIT_COLUMNS)
    try:
        data = pd.read_csv(AUDIT_FILE)
    except Exception:
        return pd.DataFrame(columns=AUDIT_COLUMNS)
    for column in AUDIT_COLUMNS:
        if column not in data.columns:
            data[column] = ""
    return data[AUDIT_COLUMNS].fillna("")


def append_audit(incident_id, action, old_value="", new_value="",
                 analyst="System", details=""):
    """Append one audit row; existing rows are never rewritten by this app."""
    row = pd.DataFrame([{
        "Audit_ID": uuid.uuid4().hex,
        "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Incident_ID": str(incident_id),
        "Action": str(action),
        "Old_Value": str(old_value),
        "New_Value": str(new_value),
        "Analyst": str(analyst or "System"),
        "Details": str(details),
    }], columns=AUDIT_COLUMNS)
    row.to_csv(AUDIT_FILE, mode="a", header=not AUDIT_FILE.exists(), index=False)


def _legacy_candidates(threat_data):
    candidates = []
    if threat_data.empty:
        return candidates
    for _, event in threat_data.iterrows():
        ts = pd.to_datetime(event["Timestamp"], errors="coerce")
        ts_text = ts.strftime("%Y-%m-%d %H:%M:%S") if pd.notna(ts) else str(event["Timestamp"])
        event_name = str(event["Event"])
        source = "PLC-01"
        candidates.append({
            "Event_Key": f"{ts_text}|{event_name}|{source}",
            "Created_At": ts_text,
            "Severity": str(event["Severity"]).upper(),
            "Title": event_name,
            "Source": source,
            "Description": str(event["Description"]),
            "Event_Count": 1,
            "Correlated_Events": event_name,
            "MITRE_Tactic": "Unknown",
            "MITRE_Technique": "No technique inferred from sensor data",
        })
    return candidates


def sync_incidents_from_threats(threat_data, sensor_data):
    """Deduplicate and persist rule-based and correlated simulation incidents."""
    candidates = _legacy_candidates(threat_data)

    try:
        _, correlated = analyze_sensor_data(sensor_data)
        for _, item in correlated.iterrows():
            candidates.append({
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
                "Risk_Explanation": str(item.get("Risk_Explanation", "Explainable demo score not recorded")),
                "Original_Event_IDS": str(item.get("Original_Event_IDS", "")),
                "Correlation_Evidence": str(item.get("Correlation_Evidence", "")),
            })
    except Exception as error:
        st.warning(f"Correlation engine could not run: {error}")

    for candidate in candidates:
        severity = str(candidate["Severity"])
        if "Priority_Score" not in candidate:
            distinct = len(str(candidate.get("Correlated_Events", "")).split(", "))
            score_result = priority_score(
                severity, distinct, int(candidate.get("Event_Count", 1))
            )
            if len(score_result) == 3:
                score, priority, explanation = score_result
            else:
                score, priority = score_result
                explanation = "Demo risk score calculated from severity and correlated event count."
            candidate["Priority_Score"] = score
            candidate["Priority"] = priority
            candidate["Risk_Explanation"] = explanation
        SIEM_STORE.create_incident(candidate)

    return SIEM_STORE.list_incidents()


def update_incident(incident_id, status, assigned_to, notes,
                    false_positive_reason="", analyst="Analyst"):
    if status == "False Positive" and not false_positive_reason.strip():
        return "REASON_REQUIRED"
    try:
        return SIEM_STORE.update_incident(
            str(incident_id), status, assigned_to, notes,
            false_positive_reason, analyst,
        )
    except ValueError:
        return "REASON_REQUIRED"


def severity_rank(value):
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(str(value).upper(), 0)



df = load_data()


# =====================================================
# SECURITY / THREAT RULES
# =====================================================

def detect_threats(data):
    results = []

    if data.empty:
        return pd.DataFrame(
            columns=["Timestamp", "Severity", "Event", "Description"]
        )

    for _, row in data.iterrows():

        if row["Temperature"] > 75:
            results.append({
                "Timestamp": row["Timestamp"],
                "Severity": "HIGH",
                "Event": "HIGH TEMPERATURE",
                "Description": "Temperature exceeded demo threshold."
            })

        if row["Pressure"] > 8:
            results.append({
                "Timestamp": row["Timestamp"],
                "Severity": "HIGH",
                "Event": "HIGH PRESSURE",
                "Description": "Pressure exceeded demo threshold."
            })

        if row["Motor_Status"] == "STOPPED":
            results.append({
                "Timestamp": row["Timestamp"],
                "Severity": "MEDIUM",
                "Event": "MOTOR STOPPED",
                "Description": "Motor is currently stopped."
            })

    return pd.DataFrame(results)


def get_alert_records(data):
    if data.empty:
        return data.copy()

    return data[
        data["Alert"].fillna("NORMAL").astype(str).str.strip().str.upper()
        != "NORMAL"
    ].copy()


threats = detect_threats(df)
alert_records = get_alert_records(df)


# =====================================================
# SIDEBAR
# =====================================================

st.sidebar.markdown('<div class="soc-card-label">OT SENTINEL</div>', unsafe_allow_html=True)
st.sidebar.markdown("### Industrial SOC")
st.sidebar.markdown('<div class="soc-status"><span class="soc-status-dot"></span>Simulation online</div>', unsafe_allow_html=True)
st.sidebar.caption("Educational OT monitoring environment")

page_label = st.sidebar.radio(
    "Navigation",
    [
        "◫ Overview",
        "◉ Live Monitoring",
        "▣ PLC Simulator",
        "⚙ Motor Monitoring",
        "△ Threat Detection",
        "! Security Alerts",
        "≡ SIEM Incident Dashboard",
        "⌘ Network Monitoring",
        "▤ Event Logs",
    ]
)
page = page_label.split(" ", 1)[1]

st.sidebar.divider()
st.sidebar.divider()
st.sidebar.caption("ENVIRONMENT")
st.sidebar.info("Mode: Local Simulation")

st.sidebar.caption("Data file:")
st.sidebar.caption(str(CSV_FILE))

if st.sidebar.button("↻ Refresh dashboard", use_container_width=True):
    st.rerun()

st.sidebar.divider()
st.sidebar.caption("OT SENTINEL | Portfolio Lab")


# =====================================================
# HEADER
# =====================================================

soc_page_header(
    "OT SENTINEL",
    "Industrial control system telemetry, detection, and SIEM operations",
)

st.caption(
    "Monitor simulated industrial sensors, "
    "review alerts and learn OT cybersecurity concepts."
)

st.divider()


# =====================================================
# EMPTY DATA HANDLING
# =====================================================

if df.empty:
    st.warning("No valid sensor records found in sensor_data.csv.")

    if st.button("Generate First Simulated Reading"):
        save_simulated_reading()
        st.rerun()

    st.stop()


latest = df.iloc[-1]

temperature = float(latest["Temperature"])
pressure = float(latest["Pressure"])
motor_status = str(latest["Motor_Status"])


# =====================================================
# OVERVIEW
# =====================================================

if page == "Overview":

    soc_page_header(
        "Security Overview",
        "Current operational state and sensor telemetry across the simulated OT environment",
        "SOC / LIVE ENVIRONMENT",
    )

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        soc_card("Temperature", f"{temperature:.2f} °C", "Live simulated reading", "orange")
    with c2:
        soc_card("Pressure", f"{pressure:.2f} Bar", "Live simulated reading", "cyan")
    with c3:
        motor_accent = "green" if motor_status == "RUNNING" else "red" if motor_status == "STOPPED" else "orange"
        soc_card("Motor state", motor_status, "PLC-01 simulated asset", motor_accent)
    with c4:
        alert_accent = "red" if len(alert_records) else "green"
        soc_card("Sensor alerts", len(alert_records), "Threshold records in history", alert_accent)

    st.divider()

    st.subheader("Temperature telemetry")

    temp_data = df[
        ["Timestamp", "Temperature"]
    ].dropna().sort_values("Timestamp")

    if not temp_data.empty:
        with st.container(border=True):
            st.line_chart(
                temp_data.set_index("Timestamp"),
                y_label="Temperature (°C)",
                color="#f2ad4b",
            )

    st.subheader("Pressure telemetry")

    pressure_data = df[
        ["Timestamp", "Pressure"]
    ].dropna().sort_values("Timestamp")

    if not pressure_data.empty:
        with st.container(border=True):
            st.line_chart(
                pressure_data.set_index("Timestamp"),
                y_label="Pressure (Bar)",
                color="#39d0d8",
            )

    st.divider()

    left, right = st.columns(2)

    with left:
        st.subheader("🚨 Recent Alerts")

        if alert_records.empty:
            st.success("No sensor threshold alerts.")
        else:
            st.dataframe(
                alert_records.tail(10).sort_values(
                    "Timestamp", ascending=False
                ),
                use_container_width=True,
                hide_index=True
            )

    with right:
        st.subheader("⚙️ Motor Status")

        if motor_status == "RUNNING":
            st.success("Motor is RUNNING")
        elif motor_status == "STOPPED":
            st.warning("Motor is STOPPED")
        else:
            st.info("Motor status is UNKNOWN")

    st.subheader("🏭 Recent Industrial Sensor Data")

    st.dataframe(
        df.tail(10).sort_values(
            "Timestamp", ascending=False
        ),
        use_container_width=True,
        hide_index=True
    )


# =====================================================
# LIVE MONITORING
# =====================================================

elif page == "Live Monitoring":

    soc_page_header(
        "Live Sensor Monitoring",
        "Latest available simulated readings and historical sensor telemetry",
        "MONITORING / PLC-01",
    )

    st.info(
        "Showing the latest available readings from the CSV file. "
        "This page does not automatically poll a real PLC."
    )

    c1, c2, c3 = st.columns(3)

    with c1:
        soc_card("Temperature", f"{temperature:.2f} °C", "Latest reading", "orange")
    with c2:
        soc_card("Pressure", f"{pressure:.2f} Bar", "Latest reading", "cyan")
    with c3:
        soc_card("Motor", motor_status, "PLC-01", "green" if motor_status == "RUNNING" else "red")

    st.subheader("Temperature history")

    with st.container(border=True):
        st.line_chart(
            df.set_index("Timestamp")["Temperature"],
            y_label="Temperature (°C)",
            color="#f2ad4b",
        )

    st.subheader("Pressure history")

    with st.container(border=True):
        st.line_chart(
            df.set_index("Timestamp")["Pressure"],
            y_label="Pressure (Bar)",
            color="#39d0d8",
        )

    st.subheader("Sensor Records")

    st.dataframe(
        df.sort_values("Timestamp", ascending=False),
        use_container_width=True,
        hide_index=True
    )


# =====================================================
# PLC SIMULATOR
# =====================================================

elif page == "PLC Simulator":

    soc_page_header("PLC Simulator", "Generate and inspect simulated industrial sensor readings", "SIMULATION / PLC-01")

    st.warning(
        "Simulation only. No physical PLC is connected or controlled."
    )

    st.write(
        "A PLC (Programmable Logic Controller) controls "
        "industrial machines and processes."
    )

    st.subheader("Generate Sensor Data")

    if st.button("➕ Generate New PLC Reading", type="primary"):
        save_simulated_reading()
        st.success("New simulated reading saved.")
        st.rerun()

    st.subheader("Latest Simulated PLC Values")

    st.json({
        "Temperature": temperature,
        "Pressure": pressure,
        "Motor_Status": motor_status,
        "Alert": str(latest["Alert"]),
        "Timestamp": str(latest["Timestamp"])
    })

    st.subheader("PLC Data History")

    st.dataframe(
        df.tail(20),
        use_container_width=True,
        hide_index=True
    )


# =====================================================
# MOTOR MONITORING
# =====================================================

elif page == "Motor Monitoring":

    soc_page_header("Motor Monitoring", "Simulated motor state and status history", "MONITORING / MOTOR-01")

    c1, c2 = st.columns(2)

    c1.metric("Current Motor Status", motor_status)
    c2.metric("Total Sensor Records", len(df))

    if motor_status == "RUNNING":
        st.success("Motor is running in the simulation.")
    elif motor_status == "STOPPED":
        st.warning("Motor is stopped in the simulation.")
    else:
        st.info("Motor status is unknown.")

    st.subheader("Motor Status History")

    st.dataframe(
        df[["Timestamp", "Motor_Status"]].tail(30),
        use_container_width=True,
        hide_index=True
    )

    st.caption("No physical motor is being controlled.")


# =====================================================
# THREAT DETECTION
# =====================================================

elif page == "Threat Detection":

    soc_page_header("Threat Detection Engine", "Threshold-based simulated OT detection rules", "DETECTION / SENSOR RULES")

    st.info(
        "This beginner-level engine uses sensor threshold rules. "
        "It does not identify or confirm cyberattacks."
    )

    st.markdown("""
    **Current demo rules**

    - Temperature above 75 °C → HIGH
    - Pressure above 8 Bar → HIGH
    - Motor stopped → MEDIUM
    """)

    if threats.empty:
        st.info("No threshold events detected in the current simulated sensor history.")
    else:
        st.dataframe(
            threats.sort_values(
                "Timestamp", ascending=False
            ),
            use_container_width=True,
            hide_index=True
        )

    st.subheader("Detection Summary")

    if not threats.empty:
        with st.container(border=True):
            st.bar_chart(threats["Event"].value_counts(), color="#ef6679")


# =====================================================
# SECURITY ALERTS
# =====================================================

elif page == "Security Alerts":

    soc_page_header("Security Alerts", "Sensor records that exceeded configured simulation thresholds", "ALERTS / SENSOR DATA")

    if alert_records.empty:
        st.info("No sensor alert records are present in the current CSV history.")
    else:
        st.warning(
            f"{len(alert_records)} sensor alert records found."
        )

        st.dataframe(
            alert_records.sort_values(
                "Timestamp", ascending=False
            ),
            use_container_width=True,
            hide_index=True
        )

        st.subheader("Alert Type Summary")

        st.bar_chart(
            alert_records["Alert"].value_counts()
        )


# =====================================================
# SIEM INCIDENT DASHBOARD
# =====================================================

elif page == "SIEM Incident Dashboard":

    soc_page_header(
        "SIEM Incident Operations",
        "Rule-based incident triage, correlation evidence, investigation, and audit operations",
        "SOC / INCIDENT MANAGEMENT",
    )
    st.caption(
        "Rule-based incident triage and investigation for the local OT simulation. "
        "Sensor events are not proof of a cyberattack."
    )

    incidents = sync_incidents_from_threats(threats, df)

    total = len(incidents)
    open_count = int((incidents["Status"] == "Open").sum()) if total else 0
    investigating_count = int((incidents["Status"] == "Investigating").sum()) if total else 0
    resolved_count = int((incidents["Status"] == "Resolved").sum()) if total else 0
    false_positive_count = int((incidents["Status"] == "False Positive").sum()) if total else 0
    urgent_count = int(incidents["Priority"].astype(str).str.startswith(("P1", "P2")).sum()) if total else 0
    critical_count = int((incidents["Severity"] == "CRITICAL").sum()) if total else 0
    high_count = int((incidents["Severity"] == "HIGH").sum()) if total else 0
    medium_count = int((incidents["Severity"] == "MEDIUM").sum()) if total else 0
    low_count = int((incidents["Severity"] == "LOW").sum()) if total else 0
    correlated_count = int(incidents["Event_Key"].astype(str).str.startswith("CORRELATED|").sum()) if total else 0
    try:
        average_risk = round(pd.to_numeric(incidents["Priority_Score"], errors="coerce").fillna(0).mean(), 1)
    except Exception:
        average_risk = 0

    k1, k2, k3, k4, k5 = st.columns(5)
    with k1:
        soc_card("Total incidents", total, "Persistent SIEM records", "blue")
    with k2:
        soc_card("Open", open_count, "Awaiting investigation", "cyan")
    with k3:
        soc_card("Investigating", investigating_count, "Analyst assigned work", "orange")
    with k4:
        soc_card("Resolved", resolved_count, "Completed investigations", "green")
    with k5:
        soc_card("P1 / P2 priority", urgent_count, "Elevated demo priority", "red")

    k6, k7, k8, k9, k10 = st.columns(5)
    with k6:
        soc_card("Critical", critical_count, "CRITICAL severity", "red")
    with k7:
        soc_card("High", high_count, "HIGH severity", "orange")
    with k8:
        soc_card("Medium", medium_count, "MEDIUM severity", "blue")
    with k9:
        soc_card("Low", low_count, "LOW severity", "green")
    with k10:
        soc_card("False positive", false_positive_count, "Reviewed and suppressed", "cyan")

    st.caption(
        f"Correlated incidents: {correlated_count} | Average demo risk score: {average_risk}/100"
    )
    st.divider()

    if incidents.empty:
        st.success("No incidents found. Generate simulated PLC readings to create test events.")
    else:
        f1, f2, f3 = st.columns(3)
        severity_filter = f1.selectbox(
            "Severity", ["All", "CRITICAL", "HIGH", "MEDIUM", "LOW"],
            key="siem_severity_filter_v2"
        )
        status_filter = f2.selectbox(
            "Status", ["All", "Open", "Investigating", "Resolved", "False Positive"],
            key="siem_status_filter_v2"
        )
        priority_filter = f3.selectbox(
            "Priority", ["All", "P1 - Urgent", "P2 - High", "P3 - Medium", "P4 - Low"],
            key="siem_priority_filter"
        )
        search_text = st.text_input(
            "Search incident", placeholder="ID, event, source or MITRE label...",
            key="siem_search_v2"
        )

        filtered = incidents.copy()
        if severity_filter != "All":
            filtered = filtered[filtered["Severity"].astype(str).str.upper() == severity_filter]
        if status_filter != "All":
            filtered = filtered[filtered["Status"].astype(str) == status_filter]
        if priority_filter != "All":
            filtered = filtered[filtered["Priority"].astype(str) == priority_filter]
        if search_text.strip():
            query = search_text.strip().lower()
            searchable = (
                filtered["Incident_ID"].astype(str) + " " +
                filtered["Title"].astype(str) + " " +
                filtered["Source"].astype(str) + " " +
                filtered["Description"].astype(str) + " " +
                filtered["MITRE_Tactic"].astype(str) + " " +
                filtered["MITRE_Technique"].astype(str) + " " +
                filtered["Risk_Explanation"].astype(str) + " " +
                filtered["Correlation_Evidence"].astype(str)
            ).str.lower()
            filtered = filtered[searchable.str.contains(query, na=False)]

        display_columns = [
            "Incident_ID", "Created_At", "Severity", "Priority",
            "Priority_Score", "Title", "Status", "Assigned_To"
        ]
        incident_table = filtered[display_columns].sort_values("Created_At", ascending=False)
        with st.container(border=True):
            st.dataframe(
                incident_table,
                use_container_width=True,
                hide_index=True,
                column_config={
                    "Incident_ID": st.column_config.TextColumn("Incident ID", width="small"),
                    "Created_At": st.column_config.TextColumn("Created", width="medium"),
                    "Severity": st.column_config.TextColumn("Severity", width="small"),
                    "Priority": st.column_config.TextColumn("Priority", width="medium"),
                    "Priority_Score": st.column_config.ProgressColumn("Risk / 100", min_value=0, max_value=100, format="%d"),
                    "Status": st.column_config.TextColumn("Status", width="medium"),
                    "Assigned_To": st.column_config.TextColumn("Analyst", width="medium"),
                },
            )
        st.caption(
            f"Showing {len(filtered)} of {total} stored incidents. "
            "Legacy incident IDs and stored history are retained."
        )

        st.divider()
        st.subheader("Incident investigation")
        options = filtered["Incident_ID"].astype(str).tolist()
        if not options:
            st.info("No incidents match these filters.")
        else:
            selected_id = st.selectbox("Select incident", options, key="siem_selected_incident_v2")
            selected = incidents[incidents["Incident_ID"].astype(str) == selected_id].iloc[0]

            left, right = st.columns(2)
            with left:
                st.markdown(f"**Incident ID:** `{selected['Incident_ID']}`")
                st.markdown(f"**Title:** {selected['Title']}")
                st.markdown(f"**Severity:** {selected['Severity']}")
                st.markdown(f"**Source:** {selected['Source']}")
                st.markdown(f"**Created:** {selected['Created_At']}")
            with right:
                st.markdown(f"**Status:** {selected['Status']}")
                st.markdown(f"**Assigned analyst:** {selected['Assigned_To']}")
                st.markdown(f"**Priority:** {selected['Priority']} ({selected['Priority_Score']}/100)")
                st.markdown(f"**Last updated:** {selected['Last_Updated']}")

            st.markdown("**Event details**")
            st.write(selected["Description"])
            st.write(f"**Correlated events:** {selected['Correlated_Events']}")
            st.write(f"**Event count:** {selected['Event_Count']}")
            st.markdown("**MITRE ATT&CK for ICS context (illustrative)**")
            st.write(f"Tactic: {selected['MITRE_Tactic']}")
            st.write(f"Technique: {selected['MITRE_Technique']}")
            st.markdown("**Correlation evidence**")
            st.write(str(selected.get("Correlation_Evidence", "No evidence recorded")))
            st.markdown("**Explainable demo risk score**")
            st.write(str(selected.get("Risk_Explanation", "No score explanation recorded")))
            st.caption(f"Original event IDs: {selected.get('Original_Event_IDS', 'Not recorded')}")
            st.caption(
                "These are contextual learning labels only. The available sensor data "
                "cannot establish an adversary technique or confirm malicious activity."
            )

            with st.container(border=True):
                st.markdown("#### Investigation update")
            with st.form("siem_update_incident_form_v2"):
                status_values = ["Open", "Investigating", "Resolved", "False Positive"]
                current_status = selected["Status"] if selected["Status"] in status_values else "Open"
                new_status = st.selectbox(
                    "Status", status_values, index=status_values.index(current_status)
                )
                new_assignee = st.text_input(
                    "Assigned analyst",
                    value="" if selected["Assigned_To"] == "Unassigned" else str(selected["Assigned_To"]),
                    placeholder="Enter analyst name"
                )
                new_notes = st.text_area(
                    "Investigation notes",
                    value=str(selected["Investigation_Notes"]),
                    placeholder="Record findings, validation steps and next actions..."
                )
                false_reason = st.text_area(
                    "False-positive reason (required only when status is False Positive)",
                    value=str(selected["False_Positive_Reason"]),
                    placeholder="Explain why this event is considered benign..."
                )
                analyst_name = st.text_input("Updated by", value="Analyst")
                submitted = st.form_submit_button("💾 Save Investigation Update", type="primary")

            if submitted:
                result = update_incident(
                    selected_id, new_status, new_assignee, new_notes,
                    false_reason, analyst_name
                )
                if result == "REASON_REQUIRED":
                    st.error("Please provide a reason before marking this incident as False Positive.")
                elif result:
                    st.success("Incident updated. An audit entry was appended.")
                    st.rerun()
                else:
                    st.error("Incident could not be found. Refresh and try again.")

            st.markdown("#### Append-only investigation timeline")
            audit = SIEM_STORE.get_audit(selected_id)
            incident_audit = audit[audit["Incident_ID"].astype(str) == selected_id]
            if incident_audit.empty:
                st.info("No investigation actions have been recorded yet.")
            else:
                st.dataframe(
                    incident_audit.sort_values("Timestamp", ascending=False),
                    use_container_width=True, hide_index=True
                )

    st.divider()
    st.subheader("📊 Incident Analytics")
    if not incidents.empty:
        a, b = st.columns(2)
        with a:
            st.markdown("**Incidents by severity**")
            st.bar_chart(incidents["Severity"].value_counts())
        with b:
            st.markdown("**Incidents by status**")
            st.bar_chart(incidents["Status"].value_counts())

        trend = incidents.copy()
        trend["Created_At"] = pd.to_datetime(trend["Created_At"], errors="coerce")
        trend = trend.dropna(subset=["Created_At"])
        if not trend.empty:
            c1, c2 = st.columns(2)
            with c1:
                st.markdown("**Incident trend**")
                st.line_chart(trend.set_index("Created_At")["Incident_ID"].resample("D").count())
            with c2:
                audit_all = SIEM_STORE.get_audit()
                if not audit_all.empty:
                    st.markdown("**Analyst activity**")
                    st.bar_chart(audit_all["Analyst"].value_counts())

        report = incidents.drop(columns=["Event_Key"], errors="ignore").to_csv(index=False).encode("utf-8")
        st.download_button(
            "⬇️ Download SIEM Incident Report", report,
            "ot_sentinel_siem_incidents.csv", "text/csv"
        )

    audit_all = SIEM_STORE.get_audit()
    st.download_button(
        "⬇️ Download Investigation Audit Log",
        audit_all.to_csv(index=False).encode("utf-8"),
        "ot_sentinel_audit_log.csv", "text/csv"
    )

# =====================================================
# NETWORK MONITORING
# =====================================================

elif page == "Network Monitoring":

    soc_page_header("OT Network View", "Fictional asset inventory for the local industrial simulation", "NETWORK / SIMULATION")

    st.warning(
        "All devices below are fictional demo entries. "
        "No real network scanning is performed."
    )

    devices = pd.DataFrame([
        {
            "Device": "PLC-01",
            "IP Address": "192.168.1.10",
            "Device Type": "PLC Simulator",
            "Status": "SIMULATED ONLINE"
        },
        {
            "Device": "HMI-01",
            "IP Address": "192.168.1.20",
            "Device Type": "HMI Simulator",
            "Status": "SIMULATED ONLINE"
        },
        {
            "Device": "SCADA-01",
            "IP Address": "192.168.1.30",
            "Device Type": "SCADA Simulator",
            "Status": "SIMULATED ONLINE"
        },
        {
            "Device": "ENG-WS-01",
            "IP Address": "192.168.1.40",
            "Device Type": "Engineering Workstation",
            "Status": "SIMULATED ONLINE"
        }
    ])

    st.subheader("Industrial Network Devices")

    st.dataframe(
        devices,
        use_container_width=True,
        hide_index=True
    )

    c1, c2 = st.columns(2)

    c1.metric("Demo Devices", len(devices))
    c2.metric("Simulated Online", len(devices))

    st.subheader("OT Network Components")

    st.markdown("""
    - **PLC:** Programmable Logic Controller
    - **HMI:** Human Machine Interface
    - **SCADA:** Supervisory Control and Data Acquisition
    - **Engineering Workstation:** Used for engineering and configuration
    """)


# =====================================================
# EVENT LOGS
# =====================================================

elif page == "Event Logs":

    soc_page_header("Event Log Console", "Chronological simulated sensor and alert activity", "OPERATIONS / EVENT STREAM")

    logs = df.copy()

    logs["Event"] = logs.apply(
        lambda row: (
            f"Sensor Alert: {row['Alert']}"
            if row["Alert"] != "NORMAL"
            else f"Normal Reading | Motor: {row['Motor_Status']}"
        ),
        axis=1
    )

    logs = logs[
        ["Timestamp", "Event", "Temperature", "Pressure"]
    ].sort_values(
        "Timestamp", ascending=False
    )

    st.dataframe(
        logs,
        use_container_width=True,
        hide_index=True
    )

    csv_data = logs.to_csv(index=False).encode("utf-8")

    st.download_button(
        "⬇️ Download Event Logs",
        data=csv_data,
        file_name="ot_sentinel_event_logs.csv",
        mime="text/csv"
    )


# =====================================================
# FOOTER
# =====================================================

st.divider()

st.caption(
    "OT SENTINEL | Industrial OT Security Monitoring Lab | "
    "Local Simulation Only"
)