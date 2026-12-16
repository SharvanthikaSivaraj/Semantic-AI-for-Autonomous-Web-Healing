from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_echo():
    assert client.get("/echo/hi").json() == {"val": "hi"}
