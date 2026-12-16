from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)

@app.get("/divide")
def divide_vals(a: float, b: float):
    return {"result": a / b}
