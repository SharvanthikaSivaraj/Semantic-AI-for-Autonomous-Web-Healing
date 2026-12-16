from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)
STACK = ["a"]

@app.post("/pop")
def pop_item():
    return {"item": STACK.pop()}
