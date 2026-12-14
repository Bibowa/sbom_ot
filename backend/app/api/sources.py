"""Vulnerability sources: list, detail, settings, group members, sync now / stop, sync log.
Sources cannot be added or removed: the set is fixed (config/sources.py); groups gain members from their list."""
from fastapi import APIRouter, HTTPException
from sqlalchemy import select, update

from ..config.sources import GROUP_TYPES
from ..db import Session, Source, SyncLog, active_source_ids, family
from ..services import sources
from ..sync import runner, scheduler
from .deps import get_or_404
from .schemas import KeyIn, MembersIn, SourceUpdate

router = APIRouter(prefix="/api")


@router.get("/sources")
def list_sources():
    """Top-level sources (groups summarise their members)."""
    with Session() as s:
        return sources.overview(s)


@router.get("/sources/{sid}")
def source_detail(sid: int):
    with Session() as s:
        return sources.detail(s, get_or_404(s, Source, sid))


@router.put("/sources/{sid}")
def update_source(sid: int, body: SourceUpdate):
    with Session() as s:
        src = get_or_404(s, Source, sid)
        try:
            return sources.update(s, src, body.model_dump(exclude_none=True))
        except sources.Invalid as e:
            raise HTTPException(e.status, str(e))


@router.post("/sources/{sid}/check-key")
def check_key(sid: int, body: KeyIn):
    """Verify an NVD API key with NVD without saving it."""
    with Session() as s:
        try:
            sources.check_key(get_or_404(s, Source, sid), body.api_key, strict=True)
        except sources.Invalid as e:
            raise HTTPException(e.status, str(e))
    return {"ok": True}


@router.post("/sources/{sid}/members")
def set_members(sid: int, body: MembersIn):
    """Enable/disable members of a group in one go (all, or the given ids)."""
    with Session() as s:
        if get_or_404(s, Source, sid).type not in GROUP_TYPES:
            raise HTTPException(400, "Non è una fonte gruppo")
        q = update(Source).where(Source.parent_id == sid)
        if body.ids is not None:
            q = q.where(Source.id.in_(body.ids))
        changed = s.execute(q.values(enabled=body.enabled)).rowcount
        s.commit()
    return {"changed": changed}


@router.post("/sources/{sid}/refresh-members")
def refresh_members(sid: int):
    """Read the group's list now (aggregator / OSV ecosystems) and add the new members, without syncing."""
    with Session() as s:
        src = get_or_404(s, Source, sid)
        if src.type not in GROUP_TYPES:
            raise HTTPException(400, "Non è una fonte gruppo")
    try:
        return {"added": runner.refresh_members(src)}
    except Exception as e:
        raise HTTPException(502, f"Elenco dei membri non leggibile: {e}")


@router.post("/sources/sync-all")
def sync_all():
    """Queue every enabled top-level source (groups bring their members) not already running or queued."""
    with Session() as s:
        ids = s.scalars(select(Source.id).where(Source.enabled, Source.parent_id.is_(None), Source.status != "in coda")).all()
    ids = [i for i in ids if i != runner.running["id"]]
    for i in ids:
        scheduler.request(i)
    return {"queued": ids}


@router.post("/sources/{sid}/sync")
def sync_source(sid: int):
    with Session() as s:
        src = get_or_404(s, Source, sid)
        if src.id not in active_source_ids(s):
            raise HTTPException(400, "Fonte disabilitata (o il suo gruppo è disabilitato): abilitala per sincronizzarla")
    if runner.is_running(sid):
        raise HTTPException(409, "Sincronizzazione già in corso")
    scheduler.request(sid)
    return {"queued": sid}


@router.post("/sources/{sid}/stop")
def stop_source(sid: int):
    with Session() as s:
        get_or_404(s, Source, sid)
    result = runner.stop_source(sid)
    if not result:
        raise HTTPException(409, "La fonte non è in esecuzione né in coda")
    return {"result": result}


@router.get("/sync-log")
def sync_log(source_id: int | None = None, limit: int = 100):
    """Sync executions, newest first; source_id of a group includes its members' own runs."""
    with Session() as s:
        q = select(SyncLog).order_by(SyncLog.started_at.desc(), SyncLog.id.desc()).limit(min(max(limit, 1), 500))
        if source_id:
            q = q.where(SyncLog.source_id.in_(family(s, source_id)))
        return [sources.log_row(x) for x in s.scalars(q)]
