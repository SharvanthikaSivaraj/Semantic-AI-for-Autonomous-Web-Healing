from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_scores():
    assert client.get("/scores").json() == {"total": 30}
