from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_pop_empty():
    client.post("/pop")
    assert client.post("/pop").status_code == 404
