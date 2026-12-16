from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_ping():
    assert client.get("/ping").status_code == 200
