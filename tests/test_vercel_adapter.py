import os
import sys
import tempfile
from pathlib import Path

TEST_DATABASE_DIRECTORY = tempfile.TemporaryDirectory(prefix="ot_sentinel_vercel_test_")
os.environ["OT_SENTINEL_DB_PATH"] = str(Path(TEST_DATABASE_DIRECTORY.name) / "ot_sentinel.db")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from fastapi.testclient import TestClient

from app import app


client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_dashboard():
    response = client.get("/")
    assert response.status_code == 200
    assert "OT SENTINEL" in response.text
    assert response.text.count("overviewData = await responses[7].json()") == 1
    for module_name in (
        "Live monitoring", "PLC simulator", "Motor monitoring", "Threat detection",
        "Security alerts", "SIEM incidents", "Network monitoring", "Event logs",
    ):
        assert module_name in response.text


def test_sensor_api():
    response = client.get("/api/sensors")
    assert response.status_code == 200
    payload = response.json()
    assert "records" in payload
    assert "latest" in payload


def test_incident_api():
    response = client.get("/api/incidents")
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_incident_csv():
    response = client.get("/api/incidents.csv")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")


def test_all_restored_module_routes():
    routes = [
        "/api/threats",
        "/api/alerts",
        "/api/plc",
        "/api/network",
        "/api/events",
        "/api/events.csv",
        "/api/audit",
        "/api/motor-advanced",
    ]
    for route in routes:
        response = client.get(route)
        assert response.status_code == 200, route


def test_plc_actions():
    response = client.post("/api/plc", json={"action": "start", "mode": "normal"})
    assert response.status_code == 200
    assert response.json()["status"] in ("RUNNING", "STOPPED")


def test_alert_action():
    alerts = client.get("/api/alerts").json()
    if alerts:
        response = client.post(f"/api/alerts/{alerts[0]['id']}", json={"status": "Acknowledged", "analyst": "Test Analyst"})
        assert response.status_code == 200


def test_advanced_routes():
    routes = [
        "/api/overview",
        "/api/live-analytics",
        "/api/motor-advanced",
        "/api/topology",
        "/api/audit-integrity",
        "/api/incidents.json",
        "/api/plc-devices",
        "/api/config",
    ]
    for route in routes:
        response = client.get(route)
        assert response.status_code == 200, route


def test_evidence_and_pdf():
    incidents = client.get("/api/incidents").json()
    if not incidents:
        return
    incident_id = incidents[0]["Incident_ID"]
    evidence_response = client.post(
        f"/api/incidents/{incident_id}/evidence",
        json={"evidence_type": "Analyst note", "title": "Test evidence", "description": "Validated through automated smoke testing", "source": "Test suite"},
    )
    assert evidence_response.status_code == 200
    evidence = client.get(f"/api/incidents/{incident_id}/evidence")
    assert evidence.status_code == 200
    report = client.get(f"/api/incidents/{incident_id}/report.pdf")
    assert report.status_code == 200
    assert report.headers["content-type"].startswith("application/pdf")


if __name__ == "__main__":
    test_health()
    test_dashboard()
    test_sensor_api()
    test_incident_api()
    test_incident_csv()
    test_all_restored_module_routes()
    test_plc_actions()
    test_alert_action()
    test_advanced_routes()
    test_evidence_and_pdf()
    print("PASS: Vercel advanced adapter HTTP smoke tests")
