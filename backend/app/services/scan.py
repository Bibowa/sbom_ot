"""Matching of a release's components against the local mirror, and CPE suggestions for a component."""
from collections import defaultdict

from sqlalchemy import select

from ..config.sources import VENDOR_TYPES
from ..db import Advisory, AdvisoryCpe, AdvisoryPkg, Component, Finding, Product, Source, active_source_ids, now
from ..feeds import nvd
from ..matching import cpe
from ..matching.purl import purl_key
from ..matching.vendor_index import VendorIndex
from ..matching.versions import cpe_version_matches, pkg_version_matches
from . import notify
from .util import chunks


def vendor_index(s, active=None):
    """Index over the product lists of the active vendor sources (CSAF, HMS)."""
    active = active_source_ids(s) if active is None else active
    return VendorIndex(s.scalars(select(Advisory).join(Source).where(Source.id.in_(active), Source.type.in_(VENDOR_TYPES))))


def scan(s, r, comps=None, prune=False, tell_customer=False):
    """Match the components of release r (or only `comps` of it) against the local mirror of the enabled sources:
    NVD (cpe + version ranges), OSV (purl + versions), vendor advisories (cpe, order number, name). Adds the new findings.
    prune: after a component was edited, drop its untriaged findings that no longer match (triaged ones are kept).
    tell_customer: put the new findings in the draft notification of the object's customer."""
    only = comps is not None
    comps = r.components if comps is None else comps
    hits = {}  # (component id, advisory pk) -> matched_by

    active = active_source_ids(s)  # enabled sources whose group (if any) is enabled too
    index = vendor_index(s, active)
    for c in comps:
        for pk, how in index.match(c).items():
            hits.setdefault((c.id, pk), how)

    by_base = defaultdict(list)
    for c in comps:
        if c.cpe:
            for b in cpe.bases(c.cpe):
                by_base[b].append(c)
    for part in chunks(by_base):
        q = select(AdvisoryCpe).join(Advisory).where(Advisory.source_id.in_(active), AdvisoryCpe.base.in_(part))
        for m in s.scalars(q):
            for c in by_base[m.base]:
                if cpe_version_matches(cpe.version(c.cpe) or c.version, m):
                    hits.setdefault((c.id, m.advisory_pk), "cpe")

    by_pkg = defaultdict(list)
    for c in comps:
        k, v = purl_key(c.purl)
        if k:
            by_pkg[k].append((c, v or c.version))
    for part in chunks(by_pkg):
        q = select(AdvisoryPkg).join(Advisory).where(Advisory.source_id.in_(active), AdvisoryPkg.key.in_(part))
        for m in s.scalars(q):
            for c, v in by_pkg[m.key]:
                if pkg_version_matches(v, m.versions, m.ranges):
                    hits.setdefault((c.id, m.advisory_pk), "purl")

    existing = set(s.execute(select(Finding.component_id, Finding.advisory_pk).join(Component)
                             .where(Component.release_id == r.id)).all())
    new = [Finding(component_id=c, advisory_pk=a, matched_by=how) for (c, a), how in hits.items() if (c, a) not in existing]
    s.add_all(new)
    if tell_customer:
        notify.collect(s, r.product, new)
    pruned = 0
    if prune:
        for c in comps:
            for f in list(c.findings):
                if (c.id, f.advisory_pk) not in hits and f.status == "in_triage":
                    s.delete(f)
                    pruned += 1
    if not only:  # a single component's rescan does not describe the whole revision
        r.scan_status = f"{now():%Y-%m-%d %H:%M} UTC · {len(hits)} corrispondenze, {len(new)} nuove"
    s.commit()
    return {"matches": len(hits), "new": len(new), "pruned": pruned, "scan_status": r.scan_status}


def scan_latest(s):
    """Rescan the newest SBOM revision of every inventory object, e.g. after a sync brought new advisories.
    Only here customers are notified: after an import or an edit the findings are new to the app, not to the world.
    Returns (revisions scanned, new findings)."""
    latest = [max(p.releases, key=lambda r: r.created_at) for p in s.scalars(select(Product)) if p.releases]
    return len(latest), sum(scan(s, r, tell_customer=True)["new"] for r in latest)


def cpe_suggestions(s, c):
    """Vendor order-number hits first (vendor-authoritative), then NVD dictionary search."""
    out = vendor_index(s).cpe_candidates(c.model) if c.model else []
    key = s.scalar(select(Source.api_key).where(Source.type == "nvd", Source.api_key != "").limit(1)) or ""
    try:
        out += nvd.cpe_candidates(c.vendor, c.name, key=key)
    except Exception as e:
        out.append({"cpe": "", "source": "error", "info": f"NVD non raggiungibile: {e}"})
    for x in out:
        if x["cpe"]:
            x["cpe_full"] = cpe.with_version(x["cpe"], c.version)
    return out
