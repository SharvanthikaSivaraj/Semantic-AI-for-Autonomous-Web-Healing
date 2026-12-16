from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)
LOGS = ["a", "b", "c", "d"]

@app.get("/logs")
def recent_logs():
    selected = LOGS[:len(LOGS) - 1]
    return {"logs": selected}
