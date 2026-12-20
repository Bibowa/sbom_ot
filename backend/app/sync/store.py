"""Writes of the mirror: advisories (with their CPE/package/CVE rows), per-CVE data, source progress."""
import threading

from sqlalchemy import delete, select, text, update
from sqlalchemy.dialects.postgresql import insert as _insert

from ..db import Advisory, AdvisoryCpe, AdvisoryCve, AdvisoryPkg, CveInfo, Finding, Session, Source
from ..feeds import http

ADV_COLS = ("id", "title", "description", "severity", "cvss", "vector", "cwes", "cves", "published", "modified",
            "url", "references", "remediation", "remediations", "products")
write_lock = threading.Lock()  # one writer at a time: sync thread and API requests share the advisory tables


def save_advisories(source_id, advs):
    """Upsert a batch for one source; replaces its CPE/package rows; drops rejected/withdrawn ones."""
    rows = {}
    for a in advs:
        rows[a["id"]] = a  # a repeated id in one batch: last wins
    rejected = [i for i, a in rows.items() if a.get("rejected")]
    rows = [a for a in rows.values() if not a.get("rejected")]
    with write_lock, Session() as s:
        if rejected:
            pks = select(Advisory.pk).where(Advisory.source_id == source_id, Advisory.id.in_(rejected))
            for t in (Finding, AdvisoryCpe, AdvisoryPkg, AdvisoryCve):
                s.execute(delete(t).where(t.advisory_pk.in_(pks)))
            s.execute(delete(Advisory).where(Advisory.source_id == source_id, Advisory.id.in_(rejected)))
        for i in range(0, len(rows), 500):  # stay under the bind-parameter limit
            chunk = rows[i:i + 500]
            values = [{"source_id": source_id, **{c: a.get(c, [] if c in ("cwes", "cves", "references", "remediations", "products") else
                                                     None if c == "cvss" else "") for c in ADV_COLS}}
                      for a in chunk]
            stmt = _insert(Advisory).values(values)
            stmt = stmt.on_conflict_do_update(index_elements=["source_id", "id"],
                                              set_={c: stmt.excluded[c] for c in ADV_COLS if c != "id"})
            pk = dict((i, p) for p, i in s.execute(stmt.returning(Advisory.pk, Advisory.id)))
            pks = list(pk.values())
            s.execute(delete(AdvisoryCpe).where(AdvisoryCpe.advisory_pk.in_(pks)))
            s.execute(delete(AdvisoryPkg).where(AdvisoryPkg.advisory_pk.in_(pks)))
            s.execute(delete(AdvisoryCve).where(AdvisoryCve.advisory_pk.in_(pks)))
            cpes = [{"advisory_pk": pk[a["id"]], **c} for a in chunk for c in a.get("cpes", [])]
            pkgs = [{"advisory_pk": pk[a["id"]], **p} for a in chunk for p in a.get("pkgs", [])]
            cves = [{"advisory_pk": pk[a["id"]], "cve": c[:30]} for a in chunk for c in dict.fromkeys(a.get("cves") or [])]
            for t, rows_ in ((AdvisoryCpe, cpes), (AdvisoryPkg, pkgs), (AdvisoryCve, cves)):
                if rows_:
                    s.execute(t.__table__.insert(), rows_)
        s.commit()
    return len(rows), len(rejected)


def save_cve_info(rows, cols):
    """Upsert only `cols` of CveInfo, leaving the other source's columns alone."""
    with write_lock, Session() as s:
        for i in range(0, len(rows), 2000):
            http.check_cancel()  # stop -> rollback, the previous scores stay
            stmt = _insert(CveInfo).values(rows[i:i + 2000])
            s.execute(stmt.on_conflict_do_update(index_elements=["cve"], set_={c: stmt.excluded[c] for c in cols}))
        s.commit()
        # fresh statistics: with stale ones the planner takes "in KEV" for 400k rows and the filters scan (measured 4 s)
        s.execute(text("ANALYZE cve_info"))
        s.commit()


def clear_cve_info(flag_col, current, blank):
    """CVEs flagged by `flag_col` (non-empty) but no longer in the source's list: reset to `blank`.
    Returns how many were reset."""
    with write_lock, Session() as s:
        gone = [c for c in s.scalars(select(CveInfo.cve).where(flag_col != "")) if c not in current]
        for i in range(0, len(gone), 500):
            s.execute(update(CveInfo).where(CveInfo.cve.in_(gone[i:i + 500])).values(blank))
        s.commit()
    return len(gone)


def progress(source_id, msg):
    """Show a progress message on the source row. Every progress step is also a stop point."""
    http.check_cancel()
    with Session() as s:
        s.execute(update(Source).where(Source.id == source_id).values(message=msg))
        s.commit()


def set_watermark(source_id, wm):
    with Session() as s:
        s.execute(update(Source).where(Source.id == source_id).values(watermark=wm))
        s.commit()
