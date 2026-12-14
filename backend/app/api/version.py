"""Running version (baked into the image by the release workflow), the latest GitHub release, and the update:
the app cannot replace its own container, so it leaves the tag in UPDATES_DIR/request for the updater service
(scripts/updater.sh), which reports back in UPDATES_DIR/status.json."""
import json
import re
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException

from ..config.settings import APP_VERSION, GITHUB_REPO, UPDATES_DIR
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


def _updater():
    """None without the updater service, else its last status ({state: idle|running|done|failed, tag, message})."""
    d = Path(UPDATES_DIR)
    if not d.is_dir():
        return None
    try:
        st = json.loads((d / "status.json").read_text())
    except (OSError, ValueError):
        st = {"state": "idle"}
    if (d / "request").exists():
        st = {"state": "running", "message": "In attesa dell'updater"}
    return st


@router.get("/version")
def version():
    rel = latest_release()
    return {"current": APP_VERSION, "latest": rel and rel["tag"], "url": rel and rel["url"],
            "update_available": bool(rel) and newer(rel["tag"], APP_VERSION), "updater": _updater()}


@router.post("/version/update")
def start_update():
    v = version()
    if not v["update_available"]:
        raise HTTPException(400, "Nessuna versione più recente da installare")
    if v["updater"] is None:
        raise HTTPException(400, "Servizio updater non attivo (docker-compose.yml)")
    if v["updater"].get("state") == "running":
        raise HTTPException(409, "Aggiornamento già in corso")
    (Path(UPDATES_DIR) / "request").write_text(v["latest"])
    return version()
