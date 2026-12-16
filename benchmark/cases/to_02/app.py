from fastapi import FastAPI
import httpx
from agent import attach

app = FastAPI()
attach(app)

@app.post("/webhook")
def post_webhook():
    r = httpx.post("https://example.com/hook")
    return {"status": r.status_code}
