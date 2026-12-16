from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_tax():
    assert client.get("/tax", params={"amount": 100}).json()["tax"] == 8.0
