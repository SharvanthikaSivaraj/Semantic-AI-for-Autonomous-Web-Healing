from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_notes_isolated():
    assert client.post("/notes", params={"note": "a"}).status_code == 200
    assert client.post("/notes", params={"note": "b"}).json() == {"notes": ["b"]}
