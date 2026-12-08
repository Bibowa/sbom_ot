"""Background scheduler: one thread runs the due sources one at a time (same idea as Dependency-Track's
mirror tasks); the API queues manual runs with request()."""
import threading
from datetime import timedelta

from sqlalchemy import and_, or_, select, update

from ..db import Session, Source, SyncLog, active_source_ids, now
from . import runner

_wake = threading.Event()
_stop = threading.Event()


def due_source():
    """Next source to run: an enabled top-level source whose time has come, or a group member queued by
    hand ("Sincronizza ora" on the member) whose group is enabled."""
    with Session() as s:
        active = active_source_ids(s)
        q = (select(Source.id).where(Source.enabled, or_(
                and_(Source.parent_id.is_(None), or_(Source.next_run_at.is_(None), Source.next_run_at <= now())),
                and_(Source.parent_id.is_not(None), Source.status == "in coda")))
             .order_by(Source.next_run_at.is_not(None), Source.next_run_at, Source.id))
        return next((i for i in s.scalars(q) if i in active), None)


def loop():
    # ponytail: one source at a time in one thread; enough for one app container
    while not _stop.is_set():
        sid = due_source()
        if sid is None:
            _wake.wait(30)
            _wake.clear()
            continue
        runner.running["id"] = sid
        try:
            runner.run(sid)
        finally:
            runner.running["id"] = None


def start():
    with Session() as s:  # a sync cut by a restart is rescheduled
        s.execute(update(Source).where(Source.status == "in corso")
                  .values(status="interrotto", message="riavvio durante la sincronizzazione", next_run_at=None))
        s.execute(update(SyncLog).where(SyncLog.status == "in corso")
                  .values(status="interrotto", message="riavvio dell'applicazione", ended_at=now()))
        s.commit()
    _stop.clear()
    threading.Thread(target=loop, name="mirror-scheduler", daemon=True).start()


def stop():
    _stop.set()
    _wake.set()


def request(source_id):
    """Run a source as soon as the scheduler is free."""
    with Session() as s:
        s.execute(update(Source).where(Source.id == source_id).values(next_run_at=now() - timedelta(days=3650),
                                                                      status="in coda", message=""))
        s.commit()
    _wake.set()
