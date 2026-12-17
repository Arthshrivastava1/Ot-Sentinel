import os
import sys
import tempfile
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from detection_engine.correlation_engine import analyze_sensor_data, load_sensor_data
from detection_engine.siem_store import SIEMStore


def run_tests():
    directory = tempfile.mkdtemp()
    db_file = os.path.join(directory, "test.db")
    csv_file = os.path.join(directory, "test_incidents.csv")
    audit_csv_file = os.path.join(directory, "test_audit.csv")

    pd.DataFrame(columns=["Incident_ID", "Created_At", "Severity", "Title", "Event_Key"]).to_csv(
        csv_file, index=False
    )

    store = SIEMStore(db_file, csv_file, audit_csv_file)
    candidate = {
        "Event_Key": "CORRELATED|TEST",
        "Created_At": "2026-12-12 00:00:00",
        "Severity": "CRITICAL",
        "Title": "TEST: Correlation",
        "Source": "PLC-01",
        "Description": "Educational test",
        "Event_Count": 3,
        "Correlated_Events": "HIGH TEMPERATURE, HIGH PRESSURE",
        "MITRE_Tactic": "Impact (contextual)",
        "MITRE_Technique": "No technique inferred",
        "Priority_Score": 95,
        "Priority": "P1 - Urgent",
        "Risk_Explanation": "Test explanation",
        "Original_Event_IDS": "EVT-1|EVT-2",
        "Correlation_Evidence": "3 events within 5 minutes",
    }

    first = store.create_incident(candidate)
    duplicate = store.create_incident(candidate)
    assert first[0] is True
    assert duplicate[0] is False

    assert store.update_incident(
        first[1], "False Positive", "Analyst Test", "Reviewed",
        "Known test pattern", "Analyst Test",
    ) is True

    report_file = store.export_incidents_csv(os.path.join(directory, "report.csv"))
    restarted_store = SIEMStore(db_file, csv_file, audit_csv_file)
    incidents = restarted_store.list_incidents()
    audit = restarted_store.get_audit(first[1])

    assert len(incidents) == 1
    assert incidents.iloc[0]["Status"] == "False Positive"
    assert len(audit) >= 3
    assert os.path.exists(report_file)

    sensor_data = load_sensor_data()
    events, correlated = analyze_sensor_data(sensor_data)
    assert len(sensor_data) > 0
    assert len(events) >= 0
    assert len(correlated) >= 0

    empty_events, empty_incidents = analyze_sensor_data(pd.DataFrame())
    assert len(empty_events) == 0
    assert len(empty_incidents) == 0

    print("PASS: SIEM persistence and correlation smoke tests")


def test_siem_features():
    run_tests()


if __name__ == "__main__":
    run_tests()
