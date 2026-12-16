from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_missing_name_returns_4xx():
    resp = client.post("/items", json={})
    assert resp.status_code in (400, 422)
