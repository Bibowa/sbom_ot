"""FastAPI application: startup (migrations, scheduler), API routers, built UI."""
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from .api import routers
from .config.settings import SCHEDULER_ENABLED, STATIC_DIR
from .db import init_db
from .sync import scheduler


@asynccontextmanager
async def lifespan(app):
    init_db()
    if SCHEDULER_ENABLED:
        scheduler.start()
    yield
    scheduler.stop()


app = FastAPI(title="sbom_ot", lifespan=lifespan)
for r in routers:
    app.include_router(r)

# built Svelte UI (docker image); in dev use `npm run dev` with its /api proxy
if os.path.isdir(STATIC_DIR):
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="ui")
