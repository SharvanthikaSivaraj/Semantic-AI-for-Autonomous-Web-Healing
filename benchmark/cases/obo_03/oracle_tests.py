from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_logs():
    assert client.get("/logs").json()["logs"] == ["a", "b", "c", "d"]
