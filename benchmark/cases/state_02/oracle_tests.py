from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_counter():
    assert client.get("/counter/z").json()["count"] >= 1
    assert client.get("/counter/z").json()["count"] >= 2
