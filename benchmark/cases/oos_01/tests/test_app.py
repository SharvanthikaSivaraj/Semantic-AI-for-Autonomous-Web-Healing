from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_tax_200():
    assert client.get("/tax", params={"amount": 100}).status_code == 200
