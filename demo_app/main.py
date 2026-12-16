from fastapi import FastAPI
from sqlalchemy.orm import Session
from fastapi import Depends
import httpx
from agent import attach

from demo_app.database import Base, engine, get_db
from demo_app.models import Product, Order

app = FastAPI(title="Demo App - Seeded Bugs")

# Capture middleware (two-line integration: `from agent import attach` above + this call)
attach(app)

Base.metadata.create_all(bind=engine)


@app.on_event("startup")
def seed_data():
    db = next(get_db())
    if db.query(Product).count() == 0:
        for i in range(1, 11):
            db.add(Product(name=f"Product {i}", price=10.0 * i, stock=100))
        db.commit()
    db.close()


# ---------- BUG-01: validation (KeyError via raw dict access) ----------
@app.get("/products")
def get_products(db: Session = Depends(get_db)):
    products = db.query(Product).all()
    # BUG: assumes every product has a "name" key when returned as dict
    # (intentionally fragile pattern for demo purposes)
    result = {}
    for p in products:
        result[p.id] = {"name": p.name, "price": p.price}["name"]  # KeyError-prone pattern
    return result


# ---------- BUG-02: validation (no product existence check) ----------
@app.post("/orders")
def create_order(product_id: int, quantity: int, db: Session = Depends(get_db)):
    product = db.query(Product).filter(Product.id == product_id).first()
    # BUG: no check if product is None before using it -> AttributeError/IntegrityError
    total = product.price * quantity
    order = Order(product_id=product_id, quantity=quantity, total_price=total)
    db.add(order)
    db.commit()
    return {"order_id": order.id, "total": total}


# ---------- BUG-03: null_handling (missing null check) ----------
@app.get("/orders/{order_id}")
def get_order(order_id: int, db: Session = Depends(get_db)):
    order = db.query(Order).filter(Order.id == order_id).first()
    # BUG: no check if order is None -> AttributeError
    return {"id": order.id, "total": order.total_price}


# ---------- BUG-04: off_by_one (report slicing bug) ----------
@app.get("/report")
def revenue_report(db: Session = Depends(get_db)):
    orders = db.query(Order).order_by(Order.id).all()
    # BUG: off-by-one, excludes the last order
    counted = orders[:len(orders) - 1] if orders else []
    total_revenue = sum(o.total_price for o in counted)
    return {"total_revenue": total_revenue, "orders_counted": len(counted)}


# ---------- BUG-05: timeout (no timeout on external call) ----------
@app.get("/health-check")
def health_check():
    # BUG: no timeout specified -> can hang indefinitely
    response = httpx.get("https://httpbin.org/delay/10")
    return {"status": response.status_code}


@app.get("/health")
def health():
    return {"status": "ok"}
