"""Advisory views: KEV/EPSS priority, the brief shape the UI lists, the search of the advisories page, detail."""
import re

from sqlalchemy import Text, case, func, or_, select, union
from sqlalchemy.orm import aliased

from ..config.sources import GROUP_TYPES
from ..db import Advisory, AdvisoryCpe, AdvisoryCve, AdvisoryPkg, Component, CveInfo, Finding, Product, Release, Source
from .util import chunks, row


def advisory_cves(a):
    return set(a.cves or []) | ({a.id} if a.id.startswith("CVE-") else set())


def cve_infos(s, advisories):
    """{cve: CveInfo} for the CVEs of these advisories (KEV/EPSS enrichment)."""
    cves = sorted(set().union(*(advisory_cves(a) for a in advisories))) if advisories else []
    return {i.cve: i for part in chunks(cves) for i in s.scalars(select(CveInfo).where(CveInfo.cve.in_(part)))}


def priority(a, infos):
    """KEV flags (CISA, ENISA EU KEV) and highest EPSS over the advisory's CVEs."""
    rows = [infos[c] for c in advisory_cves(a) if c in infos]
    kev = sorted((i for i in rows if i.kev_added), key=lambda i: i.kev_added)
    eu = sorted((i for i in rows if "eukev" in i.euvd_sources), key=lambda i: i.euvd_added)
    epss = max((i for i in rows if i.epss is not None), key=lambda i: i.epss, default=None)
    return {"kev": bool(kev), "kev_due": kev[0].kev_due if kev else "",
            "eukev": bool(eu), "eukev_added": eu[0].euvd_added if eu else "",
            "euvd_ids": sorted({i.euvd_id for i in rows if i.euvd_id}),
            "epss": epss.epss if epss else None, "epss_pct": epss.epss_pct if epss else None}


def brief(a, src, infos=None):
    """An advisory as the lists show it (findings, advisories page, source page)."""
    return {"pk": a.pk, "id": a.id, "title": a.title, "severity": a.severity, "cvss": a.cvss, "url": a.url,
            "cves": a.cves, "published": a.published, "modified": a.modified,
            "source": src.name, "source_id": src.id, "source_type": src.type, "category": src.category,
            "group": src.parent.name if src.parent else "", "group_id": src.parent_id,
            **priority(a, infos or {})}


def has_cve(*conds):
    """The advisory id or one of its listed CVEs (CSAF, GHSA aliases, HMS) satisfies one of `conds` on CveInfo.
    Written as a union of joins, one per condition: OR-ed conditions or IN-subqueries degrade to full scans (measured)."""
    a2 = aliased(Advisory)
    parts = []
    for cond in conds:
        parts += [select(a2.pk).join(CveInfo, CveInfo.cve == a2.id).where(cond),
                  select(AdvisoryCve.advisory_pk).join(CveInfo, CveInfo.cve == AdvisoryCve.cve).where(cond)]
    return Advisory.pk.in_(union(*parts))


def search(s, q="", scope="id_title", source_id=None, category="", type="", severity="", kev=False, eukev=False,
           epss_min=None, cvss_min=None, cvss_max=None, published_from="", published_to="", cwe="", vector="",
           with_findings=False, sort="modified", dir="desc", page=1, size=50):
    """Mirror browser, see api/advisories.py for the parameters. Returns the page as the API answers it."""
    size = min(max(size, 1), 200)
    flt = []
    if kev:  # exploited according to CISA KEV or to the ENISA dump (which also carries CISA's entries)
        flt.append(has_cve(CveInfo.kev_added != "", CveInfo.euvd_added != ""))
    if eukev:  # ENISA's own EU KEV list
        flt.append(has_cve(CveInfo.euvd_sources.like("%eukev%")))
    if epss_min is not None:
        flt.append(has_cve(CveInfo.epss >= epss_min))
    for word in q.split():  # every word must match
        like = f"%{word}%"
        cols = [Advisory.id.ilike(like), Advisory.title.ilike(like)]
        if scope == "all":
            cols += [Advisory.description.ilike(like), func.cast(Advisory.cves, Text).ilike(like)]
        flt.append(or_(*cols))
    if source_id:  # a group: its members' advisories
        flt.append(or_(Advisory.source_id == source_id, Source.parent_id == source_id))
    if category:
        flt.append(Source.category == category)
    if type:
        flt.append(Source.type.in_([type, *[g for g, m in GROUP_TYPES.items() if m == type]]))
    if severity:
        flt.append(Advisory.severity.in_(["" if v == "N.D." else v for v in severity.split(",")]))
    if cvss_min is not None:
        flt.append(Advisory.cvss >= cvss_min)
    if cvss_max is not None:
        flt.append(Advisory.cvss <= cvss_max)
    if published_from:
        flt.append(Advisory.published >= published_from)
    if published_to:
        flt.append(Advisory.published < published_to + "~")  # "~" sorts after any time suffix of that day
    if cwe:
        n = re.sub(r"\D", "", cwe)
        flt.append(func.cast(Advisory.cwes, Text).like(f'%"CWE-{n}"%'))
    for part in vector.upper().split():
        flt.append(Advisory.vector.like(f"%{part}%"))
    if with_findings:
        flt.append(Advisory.pk.in_(select(Finding.advisory_pk)))
    col = {"published": Advisory.published, "cvss": Advisory.cvss, "epss": CveInfo.epss, "id": Advisory.id,
           "severity": case({"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}, value=Advisory.severity, else_=0),
           "title": Advisory.title, "source": Source.name}.get(sort, Advisory.modified)
    order = col.asc().nulls_last() if dir == "asc" else col.desc().nulls_last()
    total = s.scalar(select(func.count()).select_from(Advisory).join(Source).where(*flt))
    stmt = select(Advisory, Source).join(Source)
    if sort == "epss":
        stmt = stmt.outerjoin(CveInfo, CveInfo.cve == Advisory.id)
    page_rows = s.execute(stmt.where(*flt).order_by(order, Advisory.pk)
                          .offset((max(page, 1) - 1) * size).limit(size)).all()
    pks = [a.pk for a, _ in page_rows]
    nf = dict(s.execute(select(Finding.advisory_pk, func.count()).where(Finding.advisory_pk.in_(pks))
                        .group_by(Finding.advisory_pk)).all()) if pks else {}
    infos = cve_infos(s, [a for a, _ in page_rows])
    return {"total": total, "page": page, "size": size,
            "items": [brief(a, src, infos) | {"findings": nf.get(a.pk, 0)} for a, src in page_rows]}


def summary(s):
    by_cat = s.execute(select(Source.category, func.count()).select_from(Advisory).join(Source)
                       .group_by(Source.category)).all()
    by_sev = s.execute(select(Advisory.severity, func.count()).group_by(Advisory.severity)).all()
    return {"categories": {c or "—": n for c, n in by_cat}, "severities": {v or "N.D.": n for v, n in by_sev}}


def detail(s, a):
    """Everything the advisory page shows: data, KEV/EPSS per CVE, CPE/package matches, same id elsewhere, findings."""
    pk = a.pk
    cpes = s.scalars(select(AdvisoryCpe).where(AdvisoryCpe.advisory_pk == pk).limit(500)).all()
    pkgs = s.scalars(select(AdvisoryPkg).where(AdvisoryPkg.advisory_pk == pk).limit(200)).all()
    related = s.execute(select(Advisory, Source).join(Source).where(
        Advisory.pk != pk, or_(Advisory.id == a.id, Advisory.id.in_(a.cves or [""])))).all()
    fs = s.execute(select(Finding, Component, Release, Product).select_from(Finding)
                   .join(Component, Finding.component_id == Component.id)
                   .join(Release, Component.release_id == Release.id)
                   .join(Product, Release.product_id == Product.id)
                   .where(Finding.advisory_pk == pk)).all()
    infos = cve_infos(s, [a] + [x for x, _ in related])
    return row(a) | brief(a, a.source, infos) | {
        "cve_info": [row(infos[c]) for c in sorted(advisory_cves(a)) if c in infos],
        "cpe_matches": [row(c) for c in cpes],
        "packages": [row(p) | {"versions": p.versions[:100], "n_versions": len(p.versions)} for p in pkgs],
        "related": [brief(x, src, infos) for x, src in related],
        "findings": [{"id": f.id, "status": f.status, "matched_by": f.matched_by, "justification": f.justification,
                      "component": f"{c.name} {c.version}".strip(), "component_id": c.id,
                      "release_id": r.id, "product_id": p.id,
                      "release": f"{p.name} v{r.version}"} for f, c, r, p in fs]}
