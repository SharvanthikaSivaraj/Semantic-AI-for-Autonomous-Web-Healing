from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_cfg():
    assert client.get("/cfg/env").json() == {"value": "prod"}
    assert client.get("/cfg/missing").status_code == 404
