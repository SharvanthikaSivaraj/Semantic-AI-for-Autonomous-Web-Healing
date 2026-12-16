from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_existing_user():
    assert client.get("/users/1").status_code == 200

def test_missing_user():
    assert client.get("/users/999").status_code == 404
