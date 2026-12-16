from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)

@app.post("/items")
def create_item(payload: dict):
    return {"name": payload["name"]}
