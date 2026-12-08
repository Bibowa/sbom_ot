"""Products, releases (SBOM import/export, diff, scan), components (CPE) and findings (triage)."""
import json

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from sqlalchemy import func, select

from ..db import OPEN_STATUSES, STATUSES, Component, Finding, Product, Release, Session
from ..matching import cpe
from ..services import advisories, sbom
from ..services import scan as scanning
from ..services.util import row
from .deps import get_or_404
from .schemas import ComponentIn, FindingIn, ProductIn

router = APIRouter(prefix="/api")

# ---------------------------------------------------------------- products & releases


@router.get("/products")
def list_products():
    with Session() as s:
        return [row(p) | {"releases": [row(r) for r in p.releases]} for p in s.scalars(select(Product).order_by(Product.name))]


@router.post("/products")
def create_product(p: ProductIn):
    with Session() as s:
        if s.scalar(select(Product).where(Product.name == p.name)):
            raise HTTPException(409, "Prodotto già esistente")
        obj = Product(**p.model_dump())
        s.add(obj)
        s.commit()
        return row(obj)


@router.delete("/products/{pid}")
def delete_product(pid: int):
    with Session() as s:
        s.delete(get_or_404(s, Product, pid))
        s.commit()


@router.post("/products/{pid}/releases")
async def import_release(pid: int, version: str = Form(...), file: UploadFile = File(...)):
    try:
        fmt, comps = sbom.parse(json.loads(await file.read()))
    except (ValueError, json.JSONDecodeError) as e:
        raise HTTPException(400, f"SBOM non valida: {e}")
    with Session() as s:
        get_or_404(s, Product, pid)
        if s.scalar(select(Release).where(Release.product_id == pid, Release.version == version)):
            raise HTTPException(409, "Versione già esistente")
        r = Release(product_id=pid, version=version, sbom_format=fmt, components=[Component(**c) for c in comps])
        s.add(r)
        s.commit()
        return row(r) | {"components": len(comps)}


@router.delete("/releases/{rid}")
def delete_release(rid: int):
    with Session() as s:
        s.delete(get_or_404(s, Release, rid))
        s.commit()


@router.get("/releases/{rid}")
def release_detail(rid: int):
    with Session() as s:
        r = get_or_404(s, Release, rid)
        counts = dict(s.execute(select(Finding.component_id, func.count()).join(Component)
                                .where(Component.release_id == rid, Finding.status.in_(OPEN_STATUSES))
                                .group_by(Finding.component_id)).all())
        return row(r) | {"product": row(r.product),
                         "components": [row(c) | {"open_findings": counts.get(c.id, 0)} for c in r.components]}


@router.get("/releases/{a}/diff/{b}")
def release_diff(a: int, b: int):
    """Components added/removed/changed version between two releases."""
    with Session() as s:
        old = {(c.vendor, c.name): c.version for c in get_or_404(s, Release, a).components}
        new = {(c.vendor, c.name): c.version for c in get_or_404(s, Release, b).components}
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


@router.put("/components/{cid}")
def update_component(cid: int, body: ComponentIn):
    with Session() as s:
        c = get_or_404(s, Component, cid)
        if body.cpe is not None:
            if body.cpe and (not body.cpe.startswith("cpe:2.3:") or len(body.cpe.split(":")) < 5):
                raise HTTPException(400, "CPE non valida: atteso cpe:2.3:part:vendor:product[:version…]")
            c.cpe = cpe.with_version(body.cpe, c.version) if body.cpe.count(":") == 4 else body.cpe
            c.cpe_source = body.cpe_source if body.cpe and body.cpe_source in ("manual", "nvd", "csaf") else ""
        if body.purl is not None:
            c.purl = body.purl
        if body.model is not None:
            c.model = body.model
        s.commit()
        return row(c)


@router.get("/components/{cid}/cpe-suggestions")
def cpe_suggestions(cid: int):
    with Session() as s:
        return scanning.cpe_suggestions(s, get_or_404(s, Component, cid))


# ---------------------------------------------------------------- findings


@router.get("/releases/{rid}/findings")
def findings(rid: int):
    with Session() as s:
        fs = s.scalars(select(Finding).join(Component).where(Component.release_id == rid)).all()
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
        f.status, f.justification = body.status, body.justification
        s.commit()
        return row(f)
