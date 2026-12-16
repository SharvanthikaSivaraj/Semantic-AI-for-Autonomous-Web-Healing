from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_existing_and_missing():
    assert client.get("/users/1").json() == {"name": "Alice"}
    assert client.get("/users/999").status_code == 404
    assert client.get("/users/0").status_code == 404
