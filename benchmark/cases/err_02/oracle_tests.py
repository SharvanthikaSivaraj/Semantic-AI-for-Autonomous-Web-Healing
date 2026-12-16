from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_pop():
    r1 = client.post("/pop")
    assert r1.status_code in (200, 404)
    assert client.post("/pop").status_code == 404
