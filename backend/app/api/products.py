"""Products (inventory objects: machine, plant, software), releases (SBOM import/export, diff, scan), components (CPE) and findings (triage)."""
import json

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from sqlalchemy import func, select

from ..db import OPEN_STATUSES, STATUSES, Advisory, Component, Customer, Device, Finding, Product, ProductDocument, Release, Session, now
from ..matching import cpe
from ..services import advisories, sbom
from ..services import cpe_auto, remedy, twin
from ..services import devices as device_engine
from ..services import scan as scanning
from ..services.util import row
from .deps import get_or_404
from .documents import documents_of, set_documents
from .schemas import ComponentIn, ComponentNew, FindingIn, ProductIn

router = APIRouter(prefix="/api")

# ---------------------------------------------------------------- products & releases


KINDS = ("macchina", "impianto", "software")


def summaries(s, rids):
    """release id -> components, open findings by severity, resolved findings."""
    out = {r: {"components": 0, "open": {}, "resolved": 0} for r in rids}
    for rid, n in s.execute(select(Component.release_id, func.count()).where(Component.release_id.in_(rids))
                            .group_by(Component.release_id)):
        out[rid]["components"] = n
    q = (select(Component.release_id, Finding.status, Advisory.severity, func.count()).select_from(Finding)
         .join(Component).join(Advisory).where(Component.release_id.in_(rids))
         .group_by(Component.release_id, Finding.status, Advisory.severity))
    for rid, status, sev, n in s.execute(q):
        if status in OPEN_STATUSES:
            out[rid]["open"][sev or "N.D."] = out[rid]["open"].get(sev or "N.D.", 0) + n
        else:
            out[rid]["resolved"] += n
    return out


def releases_of(s, p):
    """Releases newest first, each with its summary."""
    rs = sorted(p.releases, key=lambda r: r.created_at, reverse=True)
    sums = summaries(s, [r.id for r in rs])
    return [row(r) | sums[r.id] for r in rs]


def check(s, p: ProductIn):
    if not p.name.strip():
        raise HTTPException(400, "Il nome è obbligatorio")
    if p.kind not in KINDS:
        raise HTTPException(400, f"Tipo ammesso: {', '.join(KINDS)}")
    if p.customer_id is not None:
        get_or_404(s, Customer, p.customer_id)


@router.get("/products")
def list_products():
    with Session() as s:
        docs = {pid: {"required": n, "uploaded": up} for pid, n, up in s.execute(
            select(ProductDocument.product_id, func.count(), func.count().filter(ProductDocument.file_name != ""))
            .group_by(ProductDocument.product_id))}
        names = dict(s.execute(select(Customer.id, Customer.name)).all())
        return [row(p) | {"customer": names.get(p.customer_id, ""), "releases": releases_of(s, p), "documents": docs.get(p.id, {"required": 0, "uploaded": 0})}
                for p in s.scalars(select(Product).order_by(Product.name))]


@router.post("/products")
def create_product(p: ProductIn):
    with Session() as s:
        check(s, p)
        if s.scalar(select(Product).where(Product.name == p.name)):
            raise HTTPException(409, "Esiste già un oggetto con questo nome")
        obj = Product(**p.model_dump(exclude={"documents"}))
        s.add(obj)
        set_documents(s, obj, p.documents or [])
        s.commit()
        return row(obj)


@router.get("/products/{pid}")
def product_detail(pid: int):
    with Session() as s:
        p = get_or_404(s, Product, pid)
        c = s.get(Customer, p.customer_id) if p.customer_id else None
        return row(p) | {"customer": c.name if c else "", "releases": releases_of(s, p), "documents": documents_of(p)}


@router.put("/products/{pid}")
def update_product(pid: int, body: ProductIn):
    with Session() as s:
        check(s, body)
        p = get_or_404(s, Product, pid)
        if s.scalar(select(Product).where(Product.name == body.name, Product.id != pid)):
            raise HTTPException(409, "Esiste già un oggetto con questo nome")
        for k, v in body.model_dump(exclude={"documents"}).items():
            setattr(p, k, v)
        if body.documents is not None:
            set_documents(s, p, body.documents)
        s.commit()
        return row(p)


@router.delete("/products/{pid}")
def delete_product(pid: int):
    with Session() as s:
        s.delete(get_or_404(s, Product, pid))
        s.commit()


@router.post("/products/{pid}/releases")
async def import_release(pid: int, version: str = Form(...), file: UploadFile = File(...), merge: bool = Form(False)):
    """New revision from an SBOM; with merge=true the SBOM is added to the existing revision `version`
    (an object scanned in parts, e.g. two PRONETA scans): components already there (same bom-ref) are skipped."""
    try:
        fmt, comps = sbom.parse(json.loads(await file.read()))
    except (ValueError, json.JSONDecodeError) as e:
        raise HTTPException(400, f"SBOM non valida: {e}")
    with Session() as s:
        get_or_404(s, Product, pid)
        r = s.scalar(select(Release).where(Release.product_id == pid, Release.version == version))
        if r and not merge:
            raise HTTPException(409, "Revisione già esistente: scegli \"aggiungi alla revisione\" per unire le SBOM")
        if not r:
            r = Release(product_id=pid, version=version, sbom_format=fmt)
            s.add(r)
        have = {identity(c): c for c in r.components}
        new, objs = [], []  # objs[i]: the component of comps[i], new or already in the revision
        for c in comps:
            parent = c.pop("parent", None)
            if identity(c) not in have:
                have[identity(c)] = Component(**c)
                new.append(have[identity(c)])
            objs.append((have[identity(c)], parent))
        r.components.extend(new)
        s.flush()
        for o, parent in objs:  # nesting of the SBOM: device -> firmware, modules
            if parent is not None and o in new:
                o.parent_id = objs[parent][0].id
        devices = device_engine.reconcile(s, new)  # link its devices to the catalog
        s.commit()
        return row(r) | {"components": len(r.components), "added": len(new), "skipped": len(comps) - len(new),
                         "devices": devices}


def identity(c):
    """Same component inside a revision: its bom-ref, else name, version, order number, vendor and type."""
    g = c.get if isinstance(c, dict) else lambda k: getattr(c, k)
    return g("ref") or (g("type"), g("vendor"), g("name"), g("version"), g("model"))


@router.delete("/releases/{rid}")
def delete_release(rid: int):
    with Session() as s:
        s.delete(get_or_404(s, Release, rid))
        s.commit()


@router.get("/releases/{rid}")
def release_detail(rid: int):
    with Session() as s:
        r = get_or_404(s, Release, rid)
        per = {}  # component id -> {"open": {severity: n}, "findings": total}
        q = (select(Finding.component_id, Finding.status, Advisory.severity, func.count()).select_from(Finding)
             .join(Component).join(Advisory).where(Component.release_id == rid)
             .group_by(Finding.component_id, Finding.status, Advisory.severity))
        for cid, status, sev, n in s.execute(q):
            c = per.setdefault(cid, {"open": {}, "findings": 0})
            c["findings"] += n
            if status in OPEN_STATUSES:
                c["open"][sev or "N.D."] = c["open"].get(sev or "N.D.", 0) + n
        empty = {"open": {}, "findings": 0}
        names = dict(s.execute(select(Device.id, Device.name).where(
            Device.id.in_({c.device_id for c in r.components if c.device_id}))).all())
        return row(r) | {"product": row(r.product), "components": [
            row(c) | per.get(c.id, empty) | {"open_findings": sum(per.get(c.id, empty)["open"].values()),
                                             "device_name": names.get(c.device_id, "")}
            for c in r.components]}


@router.get("/releases/{a}/diff/{b}")
def release_diff(a: int, b: int):
    """Components added/removed/changed version between two releases (identical devices told apart by their tag).
    Not by bom-ref: many tools generate a new one at every export."""
    def comps(rid):
        return {(c.vendor, f"{c.name} ({c.tag})" if c.tag else c.name): c.version for c in get_or_404(s, Release, rid).components}
    with Session() as s:
        old, new = comps(a), comps(b)
    return {"added": [{"vendor": k[0], "name": k[1], "version": new[k]} for k in new.keys() - old.keys()],
            "removed": [{"vendor": k[0], "name": k[1], "version": old[k]} for k in old.keys() - new.keys()],
            "changed": [{"vendor": k[0], "name": k[1], "from": old[k], "to": new[k]}
                        for k in old.keys() & new.keys() if old[k] != new[k]]}


@router.get("/releases/{rid}/export")
def export(rid: int):
    with Session() as s:
        return sbom.export_cdx(get_or_404(s, Release, rid))


@router.post("/releases/{rid}/scan")
def scan(rid: int):
    with Session() as s:
        return scanning.scan(s, get_or_404(s, Release, rid))


# ---------------------------------------------------------------- components & CPE


COMPONENT_TYPES = ("device", "firmware", "operating-system", "application", "library", "framework", "container", "file")


def set_cpe(c, value, source):
    """Validate and store a CPE; a CPE without version (cpe:2.3:part:vendor:product) takes the component's."""
    if value and (not value.startswith("cpe:2.3:") or len(value.split(":")) < 5):
        raise HTTPException(400, "CPE non valida: atteso cpe:2.3:part:vendor:product[:version…]")
    c.cpe = cpe.with_version(value, c.version) if value.count(":") == 4 else value
    c.cpe_source = source if value and source in ("manual", "nvd", "csaf", "auto:nvd", "auto:csaf") else ""


@router.post("/releases/{rid}/components")
def add_component(rid: int, body: ComponentNew):
    """Add a component by hand (a device or software the SBOM misses) and match it right away."""
    if not body.name.strip():
        raise HTTPException(400, "Il nome è obbligatorio")
    if body.type not in COMPONENT_TYPES:
        raise HTTPException(400, f"Tipo ammesso: {', '.join(COMPONENT_TYPES)}")
    with Session() as s:
        r = get_or_404(s, Release, rid)
        c = Component(release_id=r.id, **body.model_dump(exclude={"cpe", "cpe_source"}))
        set_cpe(c, body.cpe.strip(), body.cpe_source)
        s.add(c)
        s.flush()
        device_engine.reconcile(s, [c])
        s.commit()
        res = scanning.scan(s, r, [c])
        return row(c) | {"new_findings": res["new"]}


@router.delete("/components/{cid}")
def delete_component(cid: int):
    with Session() as s:
        s.delete(get_or_404(s, Component, cid))
        s.commit()


@router.post("/components/{cid}/cpe-auto")
def cpe_auto_assign(cid: int, nvd: bool = False):
    """Look for the component's CPE in the sources and assign it when unambiguous (see services/cpe_auto.py).
    Called one component at a time by the page, which shows progress; nvd=true also asks the online dictionary."""
    with Session() as s:
        c = get_or_404(s, Component, cid)
        if c.cpe:
            return {"status": "skipped", "cpe": c.cpe, "candidates": []}
        return cpe_auto.auto_assign(s, c, nvd)


@router.get("/cpe-suggestions")
def cpe_suggestions_for(name: str, vendor: str = "", version: str = "", model: str = ""):
    """CPE candidates for a component not saved yet (manual add form)."""
    with Session() as s:
        return scanning.cpe_suggestions(s, Component(name=name, vendor=vendor, version=version, model=model))


@router.put("/components/{cid}")
def update_component(cid: int, body: ComponentIn):
    with Session() as s:
        c = get_or_404(s, Component, cid)
        if body.name is not None and not body.name.strip():
            raise HTTPException(400, "Il nome è obbligatorio")
        other, changed = twin.find(c), [c]  # device <-> its firmware
        if body.version is not None and body.version.strip() != c.version:
            twin.set_version(c, body.version.strip())
            if other:
                twin.set_version(other, c.version)
                changed.append(other)
        for k in ("type", "vendor", "name", "tag"):
            if getattr(body, k) is not None:
                setattr(c, k, getattr(body, k).strip())
        if body.cpe is not None:
            set_cpe(c, body.cpe, body.cpe_source)
        if body.purl is not None:
            c.purl = body.purl
        if body.model is not None:
            c.model = body.model
        s.commit()
        res = scanning.scan(s, c.release, changed, prune=True)  # identifiers changed: match again
        return row(c) | {"new_findings": res["new"], "removed_findings": res["pruned"]}


@router.get("/components/{cid}")
def component_detail(cid: int):
    with Session() as s:
        c = get_or_404(s, Component, cid)
        dev, other = s.get(Device, c.device_id) if c.device_id else None, twin.find(c)
        return row(c) | {"release": row(c.release), "product": row(c.release.product),
                         "twin": {k: getattr(other, k) for k in ("id", "name", "version", "cpe")} if other else None,
                         "device": {k: getattr(dev, k) for k in ("id", "name", "uid", "photo_type", "photo_at")} if dev else None,
                         "findings": findings_out(s, c.findings)}


@router.get("/components/{cid}/remediation")
def remediation(cid: int):
    """Remediation plan from the findings in status affected (services/remedy.py)."""
    with Session() as s:
        return remedy.plan(s, get_or_404(s, Component, cid))


@router.get("/components/{cid}/patched")
def patched(cid: int):
    """Open findings the installed version already fixes (after an SBOM update or a firmware change)."""
    with Session() as s:
        c = get_or_404(s, Component, cid)
        return [{"finding_id": f.id, "advisory": f.advisory.id, "fix": v} for f, (v, _) in remedy.patched(s, c)]


@router.post("/components/{cid}/patched/resolve")
def resolve_patched(cid: int):
    """Mark them Risolta (fixed), with the version that fixes them as justification."""
    with Session() as s:
        c = get_or_404(s, Component, cid)
        done = remedy.patched(s, c)
        for f, (v, inclusive) in done:
            f.status, f.resolved_at = "fixed", now()
            f.justification = (f"Corretta dalla versione installata {c.version}: l'advisory indica "
                               f"{'la versione ' + v + ' o successiva' if inclusive else 'una versione successiva a ' + v}.")
        s.commit()
        return {"resolved": len(done)}


@router.post("/components/{cid}/remediation/ai")
def remediation_ai(cid: int):
    """The plan rewritten as a guide by the local model; slow on CPU (tens of seconds)."""
    with Session() as s:
        c = get_or_404(s, Component, cid)
        p = remedy.plan(s, c)
    try:
        return remedy.explain(c, p)
    except RuntimeError as e:
        raise HTTPException(503, str(e))


@router.get("/components/{cid}/cpe-suggestions")
def cpe_suggestions(cid: int):
    with Session() as s:
        return scanning.cpe_suggestions(s, get_or_404(s, Component, cid))


# ---------------------------------------------------------------- findings


@router.get("/releases/{rid}/findings")
def findings(rid: int):
    with Session() as s:
        return findings_out(s, s.scalars(select(Finding).join(Component).where(Component.release_id == rid)).all())


@router.get("/portfolio/findings")
def portfolio_findings():
    """Findings of the latest revision of every object (dashboard charts and filters)."""
    with Session() as s:
        latest = {}
        for r in s.scalars(select(Release)):
            if r.product_id not in latest or r.created_at > latest[r.product_id].created_at:
                latest[r.product_id] = r
        fs = s.scalars(select(Finding).join(Component).where(Component.release_id.in_([r.id for r in latest.values()]))).all()
        return [x | {"product_id": f.component.release.product_id, "product": f.component.release.product.name,
                     "kind": f.component.release.product.kind, "component_type": f.component.type}
                for f, x in zip(fs, findings_out(s, fs))]


def findings_out(s, fs):
    infos = advisories.cve_infos(s, [f.advisory for f in fs])
    return [row(f) | {"component": f"{f.component.name} {f.component.version}".strip(),
                      "advisory": advisories.brief(f.advisory, f.advisory.source, infos)} for f in fs]


@router.put("/findings/{fid}")
def triage(fid: int, body: FindingIn):
    if body.status not in STATUSES:
        raise HTTPException(400, f"Stato ammesso: {', '.join(STATUSES)}")
    if body.status in ("not_affected", "false_positive") and not body.justification.strip():
        raise HTTPException(400, "Serve una giustificazione per chiudere il finding")
    with Session() as s:
        f = get_or_404(s, Finding, fid)
        if (f.status in OPEN_STATUSES) != (body.status in OPEN_STATUSES):
            f.resolved_at = None if body.status in OPEN_STATUSES else now()
        f.status, f.justification = body.status, body.justification
        s.commit()
        return row(f)
