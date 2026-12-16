from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_missing_cfg_key():
    assert client.get("/cfg/missing").status_code == 404
