from fastapi import FastAPI
import requests
from agent import attach

app = FastAPI()
attach(app)

@app.get("/upstream")
def fetch_status():
    r = requests.get("https://example.com/status")
    return {"status": r.status_code}
