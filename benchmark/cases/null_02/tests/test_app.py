from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_missing_profile():
    assert client.get("/profiles/42/email").status_code == 404
