from fastapi import FastAPI
import json
from agent import attach

app = FastAPI()
attach(app)

@app.get("/decode")
def parse_json_body(raw: str):
    return {"data": json.loads(raw)}
