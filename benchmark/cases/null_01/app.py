from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)
USERS = {1: {"name": "Alice"}}

@app.get("/users/{user_id}")
def get_user(user_id: int):
    user = USERS.get(user_id)
    return {"name": user["name"]}
