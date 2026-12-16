from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_create_item():
    assert client.post("/items", json={"name": "book"}).json() == {"name": "book"}
    assert client.post("/items", json={}).status_code in (400, 422)
