from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)
CFG = {"env": "prod"}

@app.get("/cfg/{key}")
def get_config_key(key: str):
    return {"value": CFG[key]}
