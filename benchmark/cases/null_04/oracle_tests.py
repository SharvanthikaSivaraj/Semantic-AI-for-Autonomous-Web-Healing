from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_tag():
    assert client.get("/tags/1/len").json() == {"length": 5}
    assert client.get("/tags/99/len").status_code == 404
