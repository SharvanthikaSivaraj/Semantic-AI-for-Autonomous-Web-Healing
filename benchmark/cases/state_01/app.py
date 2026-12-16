from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)
_SHARED_NOTES: list[str] = []

@app.post("/notes")
def append_note(note: str):
    _SHARED_NOTES.append(note)
    if len(_SHARED_NOTES) > 1:
        raise RuntimeError("shared state leaked across requests")
    return {"notes": list(_SHARED_NOTES)}
