from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_counter_repeats():
    assert client.get("/counter/k").status_code == 200
    assert client.get("/counter/k").status_code == 200
