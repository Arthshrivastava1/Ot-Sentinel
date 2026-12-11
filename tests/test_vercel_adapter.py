import sys
from pathlib import Path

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


if __name__ == "__main__":
    test_health()
    test_dashboard()
    test_sensor_api()
    test_incident_api()
    test_incident_csv()
    print("PASS: Vercel adapter HTTP smoke tests")
