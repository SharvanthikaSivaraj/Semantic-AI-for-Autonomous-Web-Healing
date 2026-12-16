from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)
PROFILES = {1: type("P", (), {"email": "a@b.com"})()}

@app.get("/profiles/{pid}/email")
def get_profile_email(pid: int):
    p = PROFILES.get(pid)
    return {"email": p.email.lower()}
