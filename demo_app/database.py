import os

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

# Writable location is configurable so the app can run on a read-only root filesystem (Compose: /data).
DATABASE_URL = "sqlite:///" + os.getenv("DEMO_DB_PATH", "./demo_app/demo.db")

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
