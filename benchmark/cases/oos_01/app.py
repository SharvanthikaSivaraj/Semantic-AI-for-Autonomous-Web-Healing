from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)

@app.get("/tax")
def calc_tax(amount: float):
    # Silent business-logic bug: uses wrong tax rate (0.05 instead of 0.08).
    return {"tax": amount * 0.05}
