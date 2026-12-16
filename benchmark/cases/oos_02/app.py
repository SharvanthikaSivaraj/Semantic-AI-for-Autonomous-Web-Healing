from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)

@app.get("/tier")
def choose_tier(points: int):
    # Requires product design decision on threshold.
    return {"tier": "silver" if points > 50 else "bronze"}
