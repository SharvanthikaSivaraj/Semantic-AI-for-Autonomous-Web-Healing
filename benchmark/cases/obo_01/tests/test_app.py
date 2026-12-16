from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_orders_count():
    assert client.get("/orders").json()["count"] == 3
