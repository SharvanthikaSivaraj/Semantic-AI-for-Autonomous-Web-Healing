from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_missing_tag():
    assert client.get("/tags/99/len").status_code == 404
