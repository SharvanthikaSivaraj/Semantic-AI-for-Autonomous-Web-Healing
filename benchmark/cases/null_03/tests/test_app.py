from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def test_missing_coupon():
    assert client.get("/coupons/NONE").status_code == 404
