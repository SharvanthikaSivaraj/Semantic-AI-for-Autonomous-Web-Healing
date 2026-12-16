from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)
SCORES = [5, 10, 15]

@app.get("/scores")
def sum_scores():
    part = SCORES[:len(SCORES) - 1]
    return {"total": sum(part)}
