"""One sync function per source type: download through feeds/, write through store.py.
Each takes the Source row and returns (new watermark, message for the row and the log)."""
import hashlib
import json
import os
from urllib.parse import urlsplit

from sqlalchemy import select

from ..db import Advisory, AdvisoryCpe, CveInfo, Session, Source, now
from ..feeds import csaf, cve_info, hms, http, nvd, osv
from ..matching import cpe
from .store import clear_cve_info, progress, save_advisories, save_cve_info, set_watermark


def sync_nvd(src):
    """Full download the first time, then incremental. The full download records "full|<start>|<index>"
    after every page, so a restart resumes from that page; the final watermark is the start time,
    so CVEs changed during the download are picked up by the next incremental sync."""
    full = not src.watermark or src.watermark.startswith("full|")
    if full:
        _, started, offset = src.watermark.split("|") if src.watermark else ("", now().isoformat() + "+00:00", "0")
        offset = int(offset)
    else:
        started, offset = now().isoformat() + "+00:00", 0
    label = "download completo" + (f" (ripreso da {offset})" if offset else "") if full else "aggiornamento"
    saved = gone = 0
    for page, done, total in nvd.pages(src.location, "" if full else src.watermark, offset, src.api_key):
        n, r = save_advisories(src.id, page)
        saved, gone = saved + n, gone + r
        if full:
            set_watermark(src.id, f"full|{started}|{done}")
        progress(src.id, f"{label}: {done}/{total} CVE")
    return started, f"{saved} CVE aggiornate, {gone} rimosse (rejected)"


# ---------------------------------------------------------------- per-CVE enrichment (cve_info columns)

KEV_CLEAR = dict(kev_added="", kev_due="", kev_ransomware=False, kev_action="")  # blank values, by source type
EUVD_CLEAR = dict(euvd_added="", euvd_sources="")  # euvd_id is kept: it is only an identifier
EPSS_CLEAR = dict(epss=None, epss_pct=None)


def sync_kev(src):
    progress(src.id, "download catalogo KEV…")
    r, etag = http.download_if_changed(src.location, src.watermark)
    if r is None:
        return etag, "catalogo invariato"
    rows = cve_info.parse_kev(r.json())
    save_cve_info(rows, KEV_CLEAR)
    gone = clear_cve_info(CveInfo.kev_added, {x["cve"] for x in rows}, KEV_CLEAR)  # rare, e.g. a wrong entry
    return etag, f"{len(rows)} CVE sfruttate attivamente, {gone} rimosse"


def sync_euvd_kev(src):
    """ENISA EUVD KEV dump. No ETag/Last-Modified: an unchanged file is recognised by its hash."""
    progress(src.id, "download dump KEV ENISA…")
    raw = http.get(src.location).content
    digest = hashlib.sha256(raw).hexdigest()[:32]
    if digest == src.watermark:
        return digest, "dump invariato"
    rows = cve_info.parse_euvd_kev(json.loads(raw))
    save_cve_info(rows, dict(euvd_id="", **EUVD_CLEAR))
    gone = clear_cve_info(CveInfo.euvd_added, {x["cve"] for x in rows}, EUVD_CLEAR)
    eu = sum("eukev" in x["euvd_sources"] for x in rows)
    return digest, f"{len(rows)} CVE sfruttate ({eu} nell'EU KEV di ENISA), {gone} rimosse"


def sync_epss(src):
    progress(src.id, "download punteggi EPSS…")
    r, etag = http.download_if_changed(src.location, src.watermark)
    if r is None:
        return etag, "punteggi invariati"
    date, rows = cve_info.parse_epss(r.content)
    progress(src.id, f"salvataggio {len(rows)} punteggi…")
    # ponytail: CVEs dropped from a later EPSS file keep their last score; EPSS never drops published CVEs
    save_cve_info(rows, EPSS_CLEAR)
    return etag, f"{len(rows)} punteggi EPSS del {date[:10]}"


# ---------------------------------------------------------------- vendor and open-source advisories


def sync_csaf(src):
    progress(src.id, "lettura feed del provider…")
    pace = http.hosts[urlsplit(src.location).netloc]

    def report(done, total, failed):
        msg = f"download {done}/{total} documenti" + (f", {failed} non scaricati" if failed else "")
        if pace.throttled:
            msg += (f" · il portale ha limitato {pace.throttled} volte (429), "
                    f"ritmo attuale 1 richiesta ogni {pace.gap:.1f} s")
        progress(src.id, msg)

    advs, newest, failed = csaf.fetch(src.location, src.watermark, report)
    n, _ = save_advisories(src.id, advs)  # also on stop: keep what was downloaded
    if http.cancel.is_set():
        set_watermark(src.id, newest)
        raise http.Cancelled(f"interrotta dall'utente, {n} advisory salvati")
    return newest, f"{n} advisory aggiornati" + (f", {failed} documenti non scaricati (ripresi al prossimo sync)" if failed else "")


def sync_osv(src):
    progress(src.id, "download export…")
    path, etag = osv.download(src.location, src.watermark)
    if path is None:
        return etag, "export invariato"
    saved = 0
    try:
        for batch, done, total in osv.batches(path):
            saved += save_advisories(src.id, batch)[0]
            progress(src.id, f"import {done}/{total} advisory")
    finally:
        os.unlink(path)
    return etag, f"{saved} advisory aggiornati"


def sync_hms(src):
    """HMS Networks page of PDF advisories: downloads only the PDFs not seen yet (a new PDF version has a new
    url). Adds the HMS cpe bases NVD knows for the advisory's CVEs, so it also matches by cpe."""
    progress(src.id, "lettura elenco advisory HMS…")
    entries = hms.entries(src.location)
    with Session() as s:
        known = set(s.scalars(select(Advisory.url).where(Advisory.source_id == src.id)))
    todo = [e for e in entries if e["url"] not in known]
    advs, failed = [], 0
    try:
        for i, e in enumerate(todo, 1):
            try:
                advs.append(hms.parse(http.get(e["url"]).content, e))
            except http.Cancelled:
                raise
            except Exception as ex:  # one unreadable PDF must not stop the sync; retried next time
                print("HMS skip", e["url"], ex)
                failed += 1
            progress(src.id, f"download {i}/{len(todo)} PDF" + (f", {failed} non letti" if failed else ""))
    except http.Cancelled:
        pass
    cves = {c for a in advs for c in a["cves"]}
    if cves:
        with Session() as s:
            q = (select(Advisory.id, AdvisoryCpe.base).join(AdvisoryCpe).join(Source)
                 .where(Source.type == "nvd", Advisory.id.in_(cves)))
            bases = {}
            for cve, base in s.execute(q):
                if hms.VENDORS.search(cpe.vendor(base)):
                    bases.setdefault(cve, set()).add(base)
        for a in advs:
            a["products"] += [{"m": "", "c": b, "n": ""} for b in sorted(set().union(*[bases.get(c, set()) for c in a["cves"]]))]
    n, _ = save_advisories(src.id, advs)
    if http.cancel.is_set():
        raise http.Cancelled(f"interrotta dall'utente, {n} advisory salvati")
    newest = max((e["published"] for e in entries), default="")
    return newest, (f"{len(entries)} advisory in elenco, {n} nuovi o aggiornati"
                    + (f", {failed} PDF non letti (ripresi al prossimo sync)" if failed else ""))


# groups (csaf_agg, osv_group) are synced by runner.sync_group
SYNC = {"nvd": sync_nvd, "csaf": sync_csaf, "osv": sync_osv, "hms": sync_hms,
        "kev": sync_kev, "euvd_kev": sync_euvd_kev, "epss": sync_epss}
