from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_orders():
    data = client.get("/orders").json()
    assert data["count"] == 3
    assert data["items"] == [10, 20, 30]
