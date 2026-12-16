from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)
TAGS = {1: "alpha"}

@app.get("/tags/{tid}/len")
def get_tag_len(tid: int):
    tag = TAGS.get(tid)
    return {"length": len(tag)}
