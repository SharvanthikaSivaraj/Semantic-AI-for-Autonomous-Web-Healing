from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)
COUPONS = {"SAVE10": 10}

@app.get("/coupons/{code}")
def get_discount(code: str):
    val = COUPONS.get(code)
    return {"discount": val + 0}
