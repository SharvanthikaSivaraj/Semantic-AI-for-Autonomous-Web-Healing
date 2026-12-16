from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_notes():
    assert client.post("/notes", params={"note": "x"}).json() == {"notes": ["x"]}
    assert client.post("/notes", params={"note": "y"}).json() == {"notes": ["y"]}
