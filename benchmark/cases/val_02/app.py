from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)

@app.get("/qty")
def parse_qty(raw: str):
    return {"qty": int(raw)}
