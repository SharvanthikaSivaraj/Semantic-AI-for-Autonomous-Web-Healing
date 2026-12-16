from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_oracle_echo():
    assert client.get("/echo/hello").json() == {"val": "hello"}
