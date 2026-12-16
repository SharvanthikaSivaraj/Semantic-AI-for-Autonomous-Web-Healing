from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_logs_all():
    assert len(client.get("/logs").json()["logs"]) == 4
