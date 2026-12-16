from fastapi import FastAPI
from agent import attach

app = FastAPI()
attach(app)
ORDERS = [10, 20, 30]

@app.get("/orders")
def list_orders():
    items = ORDERS[:len(ORDERS) - 1]
    return {"count": len(items), "items": items}
