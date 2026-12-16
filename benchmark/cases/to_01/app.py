from fastapi import FastAPI
import httpx
from agent import attach

app = FastAPI()
attach(app)

@app.get("/ping")
def ping_upstream():
    r = httpx.get("https://example.com")
    return {"status": r.status_code}
