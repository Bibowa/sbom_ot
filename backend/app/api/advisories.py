"""Advisories of the local mirror: search, summary, detail."""
from fastapi import APIRouter

from ..db import Advisory, Component, Session
from ..services import advisories, remedy
from .deps import get_or_404

router = APIRouter(prefix="/api/advisories")


@router.get("")
def list_advisories(q: str = "", scope: str = "id_title", source_id: int | None = None, category: str = "",
                    type: str = "", severity: str = "", kev: bool = False, eukev: bool = False, epss_min: float | None = None,
                    cvss_min: float | None = None, cvss_max: float | None = None, published_from: str = "",
                    published_to: str = "", cwe: str = "", vector: str = "", with_findings: bool = False,
                    sort: str = "modified", dir: str = "desc", page: int = 1, size: int = 50):
    """Mirror browser. severity: one or more, comma separated (N.D. = the source gave none). scope of q:
    id_title | all (also description and CVE list). vector: CVSS vector parts that must all be present,
    e.g. "AV:N PR:N". dates: YYYY-MM-DD, inclusive. kev: CISA KEV or ENISA dump; eukev: ENISA's EU KEV."""
    with Session() as s:
        return advisories.search(s, q=q, scope=scope, source_id=source_id, category=category, type=type,
                                 severity=severity, kev=kev, eukev=eukev, epss_min=epss_min, cvss_min=cvss_min,
                                 cvss_max=cvss_max, published_from=published_from, published_to=published_to,
                                 cwe=cwe, vector=vector, with_findings=with_findings, sort=sort, dir=dir,
                                 page=page, size=size)


@router.get("/summary")
def advisories_summary():
    with Session() as s:
        return advisories.summary(s)


@router.get("/{pk}")
def advisory_detail(pk: int, component: int | None = None):
    """component: the page was opened from it -> its own remedies apart from the other products'."""
    with Session() as s:
        a = get_or_404(s, Advisory, pk)
        out = advisories.detail(s, a)
        if component:
            out["for_component"] = remedy.for_advisory(s, get_or_404(s, Component, component), a)
        return out
