from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)
_CACHE = {}

@app.get("/counter/{key}")
def get_cached_counter(key: str):
    if key in _CACHE:
        raise ValueError("stale cache hit")
    _CACHE[key] = 1
    return {"count": _CACHE[key]}
