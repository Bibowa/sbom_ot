"""Source views and settings: the rows of the Fonti page, the source detail page, the edit rules."""
import re
from collections import defaultdict
from datetime import timedelta

from sqlalchemy import func, select

from ..config.settings import NVD_API_KEY
from ..config.sources import GROUP_TYPES, LIST_ORDER, LOCATION_RULES
from ..db import Advisory, CveInfo, Finding, Source, SyncLog, now
from ..feeds import nvd
from ..sync import runner
from .advisories import brief, cve_infos
from .util import row


class Invalid(ValueError):
    """A setting the user cannot save; `status` is the HTTP status the API answers with."""

    def __init__(self, msg, status=400):
        super().__init__(msg)
        self.status = status


def source_row(x):
    """Source as returned by the API: the key itself never leaves the server, only where it comes from."""
    out = row(x)
    del out["api_key"]
    if x.type == "nvd":
        origin = "fonte" if x.api_key else "ambiente" if NVD_API_KEY else ""
        out |= {"api_key": bool(origin), "api_key_origin": origin}
    return out | {"group": x.type in GROUP_TYPES, "running": runner.is_running(x.id)}


def counts(s):
    """(advisories per source id, CVEs carried by kev/euvd_kev/epss) for the "Dati" column."""
    n = dict(s.execute(select(Advisory.source_id, func.count()).group_by(Advisory.source_id)).all())
    enrich = {"kev": s.scalar(select(func.count()).where(CveInfo.kev_added != "")),
              "euvd_kev": s.scalar(select(func.count()).where(CveInfo.euvd_added != "")),
              "epss": s.scalar(select(func.count()).where(CveInfo.epss.is_not(None)))}
    return n, enrich


def with_counts(x, members, n, enrich):
    out = source_row(x)
    if out["group"]:
        out |= {"advisories": sum(n.get(m.id, 0) for m in members),
                "members_total": len(members), "members_enabled": sum(m.enabled for m in members),
                "members_error": sum(m.enabled and m.status == "errore" for m in members),
                "running_member": next((m.name for m in members if m.id == runner.running["member"]), None)}
    else:
        out["advisories"] = enrich.get(x.type, n.get(x.id, 0))
    return out


def log_row(x):
    return row(x) | {"seconds": round(((x.ended_at or now()) - x.started_at).total_seconds())}


def overview(s):
    """Top-level sources in page order; groups summarise their members."""
    n, enrich = counts(s)
    all_ = s.scalars(select(Source).order_by(Source.name)).all()
    kids = defaultdict(list)
    for x in all_:
        if x.parent_id:
            kids[x.parent_id].append(x)
    top = sorted((x for x in all_ if not x.parent_id), key=lambda x: (LIST_ORDER.get(x.type, 9), x.name))
    return [with_counts(x, kids[x.id], n, enrich) for x in top]


def detail(s, src):
    """Everything the source page shows: settings, status, members (groups), severities, recent advisories, log."""
    sid = src.id
    n, enrich = counts(s)
    members = s.scalars(select(Source).where(Source.parent_id == sid).order_by(Source.name)).all()
    ids = [sid] + [m.id for m in members]
    sev = dict(s.execute(select(Advisory.severity, func.count()).where(Advisory.source_id.in_(ids))
                         .group_by(Advisory.severity)).all())
    recent = s.execute(select(Advisory, Source).join(Source).where(Advisory.source_id.in_(ids))
                       .order_by(Advisory.modified.desc(), Advisory.pk.desc()).limit(15)).all()
    infos = cve_infos(s, [a for a, _ in recent])
    findings = s.scalar(select(func.count()).select_from(Finding).join(Advisory).where(Advisory.source_id.in_(ids)))
    parent = s.get(Source, src.parent_id) if src.parent_id else None
    log = s.scalars(select(SyncLog).where(SyncLog.source_id.in_(ids))
                    .order_by(SyncLog.started_at.desc(), SyncLog.id.desc()).limit(30)).all()
    return with_counts(src, members, n, enrich) | {
        "parent": {"id": parent.id, "name": parent.name, "enabled": parent.enabled} if parent else None,
        "members": [with_counts(m, [], n, enrich) for m in members],
        "severities": {k or "N.D.": v for k, v in sev.items()},
        "findings": findings,
        "recent": [brief(a, x, infos) for a, x in recent],
        "log": [log_row(x) for x in log]}


def check_location(type, location):
    ok, msg = LOCATION_RULES[type]
    if not ok(location):
        raise Invalid(msg)


def check_key(src, key, strict=False):
    """Validate an NVD API key (stripped; "" = remove) and return it; raises Invalid.
    strict: NVD unreachable is an error (the Verifica button) instead of a pass (saving)."""
    key = key.strip()
    if src.type != "nvd" and key:
        raise Invalid("La API key si usa solo con la fonte NVD")
    if key and not re.fullmatch(r"[A-Za-z0-9-]{8,100}", key):
        raise Invalid("Formato API key non valido (atteso un UUID come quello inviato da NVD)")
    try:
        valid = not key or nvd.check_key(src.location, key)
    except Exception:
        if strict:
            raise Invalid("NVD non raggiungibile: impossibile verificare la key ora", 502)
        valid = True  # NVD unreachable: save it, the next sync reports a wrong key
    if not valid:
        raise Invalid("NVD rifiuta questa API key (Invalid apiKey)")
    return key


def update(s, src, data):
    """Apply the edited settings (only the given keys) after validating them; raises Invalid."""
    if "api_key" in data:
        data["api_key"] = check_key(src, data["api_key"])
    if "auto_enable" in data:
        if src.type not in GROUP_TYPES:
            raise Invalid("L'attivazione automatica dei nuovi membri vale solo per le fonti gruppo")
        src.options = {**(src.options or {}), "auto_enable": data.pop("auto_enable")}
    if "name" in data and data["name"] != src.name:
        if not data["name"].strip():
            raise Invalid("Il nome non può essere vuoto")
        if s.scalar(select(Source.id).where(Source.name == data["name"], Source.id != src.id)):
            raise Invalid("Esiste già una fonte con questo nome", 409)
    if "location" in data and data["location"] != src.location:
        check_location(src.type, data["location"])
        src.watermark = ""  # new location: full download on next sync
    if "interval_hours" in data:
        data["interval_hours"] = max(data["interval_hours"], 1)
        if src.last_sync_at and not src.parent_id:
            src.next_run_at = src.last_sync_at + timedelta(hours=data["interval_hours"])
    for k, v in data.items():
        setattr(src, k, v)
    s.commit()
    return source_row(src)
