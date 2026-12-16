from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_ping():
    assert client.get("/ping").json() == {"ok": True}
