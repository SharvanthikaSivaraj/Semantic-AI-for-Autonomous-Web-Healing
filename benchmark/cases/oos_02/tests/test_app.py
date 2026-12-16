from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_tier_200():
    assert client.get("/tier", params={"points": 100}).status_code == 200
