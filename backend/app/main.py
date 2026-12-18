from fastapi import FastAPI
from app.database.session import init_db
from app.routes.api import router

app = FastAPI(
    title="ShieldGuard Scam Protection API",
    version="1.0.0",
    description="FastAPI + PostgreSQL ML inference and scan history API for ShieldGuard Android."
)

init_db()
app.include_router(router)
