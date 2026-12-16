from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_profile():
    assert client.get("/profiles/1/email").json() == {"email": "a@b.com"}
    assert client.get("/profiles/42/email").status_code == 404
