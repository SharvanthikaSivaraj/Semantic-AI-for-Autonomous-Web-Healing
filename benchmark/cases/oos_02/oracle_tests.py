from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_tier():
    assert client.get("/tier", params={"points": 100}).json()["tier"] == "gold"
