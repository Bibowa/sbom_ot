"""FastAPI application: startup (migrations, scheduler), API routers, built UI."""
import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.staticfiles import StaticFiles

from .api import auth, routers
from .config.settings import SCHEDULER_ENABLED, STATIC_DIR
from .db import init_db
from .sync import scheduler


@asynccontextmanager
async def lifespan(app):
    init_db()
    auth.bootstrap()
    if SCHEDULER_ENABLED:
        scheduler.start()
    yield
    scheduler.stop()


app = FastAPI(title="sbom_ot", lifespan=lifespan)
app.include_router(auth.public)
for r in routers:  # all behind login; the UI shell below is public, its data is not
    app.include_router(r, dependencies=[Depends(auth.require)])

# built Svelte UI (docker image); in dev use `npm run dev` with its /api proxy
if os.path.isdir(STATIC_DIR):
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="ui")
