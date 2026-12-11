"""Running one sync: status and watermark of the source row, sync_log entry, groups and their members, stop."""
import traceback
from datetime import timedelta

from sqlalchemy import delete, select, update

from ..config.settings import SYNC_LOG_DAYS
from ..config.sources import ENRICH_TYPES, GROUP_TYPES
from ..db import Session, Source, SyncLog, now
from ..feeds import csaf, http, osv
from ..services.scan import scan_latest
from .store import progress
from .tasks import SYNC

current = {"id": None}  # the source whose row receives live messages (a group's member while it syncs)
running = {"id": None, "member": None}  # source run by the scheduler; member of a group being synced


# ---------------------------------------------------------------- groups (csaf_agg, osv_group)


def refresh_members(group):
    """Add the members the group's list has and the DB has not (aggregator providers/publishers, OSV
    ecosystems). New members are enabled if the group option auto_enable is on. Returns how many were added."""
    member_type = GROUP_TYPES[group.type]
    if group.type == "csaf_agg":
        found = csaf.aggregator_members(group.location)
    else:
        found = [(f"OSV {e}", e) for e in osv.ecosystems(group.location)]
    auto = bool((group.options or {}).get("auto_enable"))
    added = 0
    with Session() as s:
        known = set(s.scalars(select(Source.location).where(Source.parent_id == group.id)))
        names = set(s.scalars(select(Source.name)))
        for name, loc in found:
            if loc in known:
                continue
            known.add(loc)
            loose = s.scalar(select(Source).where(Source.location == loc, Source.type == member_type,
                                                  Source.parent_id.is_(None)))
            if loose:  # same feed already present as a standalone source: it joins the group, data kept
                loose.parent_id, loose.category = group.id, group.category
                continue
            while name in names:
                name += " (membro)"
            names.add(name)
            s.add(Source(name=name[:100], type=member_type, category=group.category, location=loc, enabled=auto,
                         parent_id=group.id, interval_hours=group.interval_hours))
            added += 1
        s.commit()
    return added


def sync_group(group):
    """Refresh the member list, then sync every enabled member in turn; each member keeps its own status,
    watermark and advisories. A stop interrupts the whole group."""
    progress(group.id, "aggiornamento elenco membri…")
    added = refresh_members(group)
    with Session() as s:
        members = s.scalars(select(Source).where(Source.parent_id == group.id, Source.enabled).order_by(Source.name)).all()
    ok, errors = 0, []
    for i, m in enumerate(members, 1):
        progress(group.id, f"membro {i}/{len(members)}: {m.name}…")
        values = run_member(m)
        if values["status"] == "interrotto":
            raise http.Cancelled(f"interrotta dall'utente durante «{m.name}», {ok} membri completati")
        if values["status"] == "ok":
            ok += 1
        else:
            errors.append(f"{m.name}: {values['message'][:150]}")
    msg = f"{len(members)} membri attivi: {ok} ok"
    if errors:
        msg += f", {len(errors)} in errore ({'; '.join(errors[:5])}{'…' if len(errors) > 5 else ''})"
    if added:
        msg += f" · {added} nuovi membri dall'elenco"
    if members and not ok:
        raise RuntimeError(msg)  # every member failed: the group is in error
    return "", msg


SYNC.update({g: sync_group for g in GROUP_TYPES})


# ---------------------------------------------------------------- one run


def _sync_values(src):
    """Run the sync of one source and turn the outcome into values for its row."""
    try:
        watermark, msg = SYNC[src.type](src)
        return dict(status="ok", message=msg, watermark=watermark, last_success_at=now())
    except http.Cancelled as e:
        return dict(status="interrotto", message=str(e))
    except Exception as e:
        traceback.print_exc()
        return dict(status="errore", message=f"{type(e).__name__}: {e}"[:1000])


def _save(source_id, values, schedule):
    with Session() as s:
        src = s.get(Source, source_id)
        for k, v in values.items():
            setattr(src, k, v)
        # members are synced by their group: no schedule of their own
        src.next_run_at = now() + timedelta(hours=max(src.interval_hours, 1)) if schedule else None
        s.commit()


def _start(source_id):
    with Session() as s:
        src = s.get(Source, source_id)
        src.status, src.message, src.last_sync_at = "in corso", "avvio…", now()
        s.commit()
        return src


def run_member(m):
    """Sync one member inside its group's run (no own log entry: the group's entry summarises)."""
    prev, current["id"], running["member"] = current["id"], m.id, m.id
    try:
        values = _sync_values(_start(m.id))
        _save(m.id, values, schedule=False)
        return values
    finally:
        current["id"], running["member"] = prev, None


def run(source_id):
    """Sync one source now (a group: its members too), recording status, watermark, next run and a sync_log entry."""
    http.cancel.clear()
    for p in http.hosts.values():
        p.reset()

    def notify(msg):  # throttling events, shown live on the row of the source being downloaded
        with Session() as s:
            s.execute(update(Source).where(Source.id == current["id"]).values(message=msg[:1000]))
            s.commit()

    http.notify, current["id"] = notify, source_id
    with Session() as s:
        src = s.get(Source, source_id)
        parent = s.get(Source, src.parent_id) if src.parent_id else None
        log = SyncLog(source_id=src.id, source_name=f"{parent.name} › {src.name}" if parent else src.name,
                      trigger="manuale" if src.status == "in coda" else "pianificato")
        s.add(log)
        s.execute(delete(SyncLog).where(SyncLog.started_at < now() - timedelta(days=SYNC_LOG_DAYS)))
        s.commit()
    src = _start(source_id)
    try:
        values = _sync_values(src)
    finally:
        http.cancel.clear()
        http.notify, current["id"] = None, None
    if pace := http.pace_summary():  # requests and throttling per host, kept in the sync log
        values["message"] = f"{values['message']} · {pace}"[:4000]
    if values["status"] == "ok" and src.type not in ENRICH_TYPES:
        values["message"] = f"{values['message']} · {rescan()}"[:4000]
    _save(source_id, values, schedule=src.parent_id is None)
    with Session() as s:
        s.execute(update(SyncLog).where(SyncLog.id == log.id)
                  .values(ended_at=now(), status=values["status"], message=values["message"]))
        s.commit()


def rescan():
    """New advisories may hit components already in the inventory: rescan the newest revision of every object."""
    try:
        with Session() as s:
            n, new = scan_latest(s)
        return f"riscansione inventario: {n} oggetti, {new} nuove corrispondenze"
    except Exception as e:  # the sync itself went fine: report, do not fail it
        traceback.print_exc()
        return f"riscansione inventario fallita: {type(e).__name__}: {e}"


def is_running(source_id):
    return source_id in (running["id"], running["member"])


def stop_source(source_id):
    """Stop a running sync (at its next download/progress step) or take a queued one off the queue.
    Stopping a member that its group is syncing stops the whole group run.
    Returns 'stopping', 'dequeued' or None if there was nothing to stop."""
    if is_running(source_id):
        http.cancel.set()
        return "stopping"
    with Session() as s:
        src = s.get(Source, source_id)
        if src and src.status == "in coda":
            src.status, src.message = "annullato", "rimossa dalla coda"
            src.next_run_at = None if src.parent_id else (src.last_sync_at or now()) + timedelta(hours=max(src.interval_hours, 1))
            s.commit()
            return "dequeued"
    return None
