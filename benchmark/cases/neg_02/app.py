from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)

@app.get("/echo/{val}")
def echo_item(val: str):
    return {"val": val}
