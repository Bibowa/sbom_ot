"""Running version (baked into the image by the release workflow) and the latest GitHub release.
The app only tells: updating means replacing its own container, which scripts/update.ps1 does from the host."""
import re
import time

from fastapi import APIRouter

from ..config.settings import APP_VERSION, GITHUB_REPO
from ..feeds import http

router = APIRouter(prefix="/api")
CHECK_EVERY = 6 * 3600  # seconds; GitHub allows 60 unauthenticated calls an hour per IP
_cache = {"at": 0.0, "release": None}


def _parts(tag):
    return tuple(int(n) for n in re.findall(r"\d+", tag or ""))


def newer(latest, current):
    """v1.10.0 > v1.9.2; a dev build (no digits) never asks to update."""
    return bool(_parts(current)) and _parts(latest) > _parts(current)


def latest_release():
    if APP_VERSION == "dev" or not GITHUB_REPO:  # local builds and the tests: no network call
        return None
    if time.time() - _cache["at"] > CHECK_EVERY:
        _cache["at"] = time.time()
        try:
            r = http.client.get(f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest", timeout=10)
            r.raise_for_status()
            j = r.json()
            _cache["release"] = {"tag": j["tag_name"], "url": j["html_url"], "published_at": j.get("published_at")}
        except Exception:  # offline, rate limit, no release yet: just no news
            pass
    return _cache["release"]


@router.get("/version")
def version():
    rel = latest_release()
    return {"current": APP_VERSION, "latest": rel and rel["tag"], "url": rel and rel["url"],
            "update_available": bool(rel) and newer(rel["tag"], APP_VERSION)}
