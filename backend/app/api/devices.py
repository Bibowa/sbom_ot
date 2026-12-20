"""Device catalog (identifier, description, vendor, order number, photo) and its links to the SBOM components:
matching engine in services/devices.py, manual review here."""
from fastapi import APIRouter, File, HTTPException, UploadFile
from sqlalchemy import func, select

from ..db import Component, Device, Product, Release, Session, now
from ..services import devices as engine
from ..services.util import row
from .deps import download, get_or_404, read
from .schemas import DeviceIn, DeviceLinkIn

router = APIRouter(prefix="/api")

# raster only: an SVG served from our origin could run scripts
PHOTO_TYPES = ("image/jpeg", "image/png", "image/webp", "image/gif")


def out(d):
    return {k: v for k, v in row(d).items() if k != "photo"}


def check(s, body: DeviceIn, did=None):
    """Validates the body and returns its uid: the given one (unique), else generated from order number or vendor + name."""
    if not body.name.strip():
        raise HTTPException(400, "Il nome è obbligatorio")
    if body.cpe and (not body.cpe.startswith("cpe:2.3:") or len(body.cpe.split(":")) < 5):
        raise HTTPException(400, "CPE non valida: atteso cpe:2.3:part:vendor:product[:version…]")
    if not body.uid.strip():
        return engine.unique_uid(s, engine.default_uid(body.name, body.vendor, body.model), did)
    if engine.unique_uid(s, body.uid, did) != body.uid.strip()[:95]:
        raise HTTPException(409, f"Identificativo già usato da un altro dispositivo: {body.uid.strip()}")
    return body.uid.strip()


def link_out(c):
    p = c.release.product
    return {"component_id": c.id, "component": f"{c.name} {c.version}".strip(), "vendor": c.vendor, "model": c.model,
            "device_status": c.device_status, "release_id": c.release_id, "release": c.release.version,
            "product_id": p.id, "product": p.name}


@router.get("/devices")
def list_devices():
    with Session() as s:
        return [out(d) for d in s.scalars(select(Device).order_by(func.lower(Device.vendor), func.lower(Device.name)))]


@router.post("/devices")
def create_device(body: DeviceIn):
    with Session() as s:
        d = Device(**body.model_dump() | {"uid": check(s, body)})
        s.add(d)
        s.flush()
        engine.reconcile(s, engine.pending(s))  # a new device can resolve pending components
        s.commit()
        return out(d)


@router.get("/devices/{did}")
def device_detail(did: int):
    """The device and the components linked to it, in every object and revision."""
    with Session() as s:
        d = get_or_404(s, Device, did)
        comps = s.scalars(select(Component).join(Release).join(Product).where(Component.device_id == did)
                          .order_by(Product.name, Release.version)).all()
        return out(d) | {"used_in": [link_out(c) for c in comps]}


@router.put("/devices/{did}")
def update_device(did: int, body: DeviceIn):
    with Session() as s:
        d = get_or_404(s, Device, did)
        uid = check(s, body, did)
        for k, v in body.model_dump().items():
            setattr(d, k, v)
        d.uid = uid
        s.flush()
        engine.reconcile(s, engine.pending(s))
        s.commit()
        return out(d)


@router.delete("/devices/{did}")
def delete_device(did: int):
    """Its components go back to the engine (they may match another device, else they are new)."""
    with Session() as s:
        d = get_or_404(s, Device, did)
        comps = s.scalars(select(Component).where(Component.device_id == did)).all()
        for c in comps:
            c.device_id, c.device_status = None, ""
        s.delete(d)
        s.flush()
        engine.reconcile(s, comps)
        s.commit()


# ---------------------------------------------------------------- matching: components <-> catalog


@router.post("/components/{cid}/device")
def device_from_component(cid: int):
    """New catalog device from a component (name, vendor, order number, CPE without version), linked to it.
    A component already linked returns its device."""
    with Session() as s:
        c = get_or_404(s, Component, cid)
        if c.device_id:
            return out(s.get(Device, c.device_id)) | {"created": False}
        if c.type != "device":
            raise HTTPException(400, "Solo un componente di tipo dispositivo può creare un dispositivo")
        d = engine.create_from(s, c)
        s.commit()
        return out(d) | {"created": True}


@router.put("/components/{cid}/device")
def link_device(cid: int, body: DeviceLinkIn):
    """Manual decision: link to a device, or ignore (not a catalog device), or give it back to the engine."""
    with Session() as s:
        c = get_or_404(s, Component, cid)
        if body.action == "link":
            c.device_id, c.device_status = get_or_404(s, Device, body.device_id).id, "manual"
        elif body.action == "ignore":
            c.device_id, c.device_status = None, "ignored"
        elif body.action == "reset":
            c.device_id, c.device_status = None, ""
            engine.reconcile(s, [c])
        else:
            raise HTTPException(400, "Azione ammessa: link, ignore, reset")
        s.commit()
        return {"device_id": c.device_id, "device_status": c.device_status}


@router.get("/device-review")
def review():
    """Components to decide on (review: duplicates or similar names; new: not in the catalog), with candidates."""
    with Session() as s:
        devices = engine.catalog(s)
        todo = engine.pending(s)
        engine.reconcile(s, [c for c in todo if not c.device_status], devices)  # imported before the engine existed
        s.commit()
        res = []
        for c in todo:
            if c.device_status in ("review", "new"):
                _, _, cands = engine.candidates(c, devices)
                res.append(link_out(c) | {"candidates": [out(d) | {"reason": why} for d, why in cands]})
        return res


@router.post("/device-review/rerun")
def rerun():
    """Run the engine again on every pending component (after catalog changes made elsewhere)."""
    with Session() as s:
        counts = engine.reconcile(s, engine.pending(s))
        s.commit()
        return counts


@router.post("/device-review/create-new")
def create_new():
    with Session() as s:
        n = engine.create_new(s)
        s.commit()
        return {"created": n}


@router.post("/devices/{did}/photo")
async def upload_photo(did: int, file: UploadFile = File(...)):
    _, ctype, data = await read(file)
    if ctype not in PHOTO_TYPES:
        raise HTTPException(400, "Foto ammessa: JPEG, PNG, WebP o GIF")
    with Session() as s:
        d = get_or_404(s, Device, did)
        d.photo_type, d.photo, d.photo_at = ctype, data, now()
        s.commit()
        return out(d)


@router.get("/devices/{did}/photo")
def get_photo(did: int):
    with Session() as s:
        d = get_or_404(s, Device, did)
        if not d.photo_type:
            raise HTTPException(404, "Nessuna foto")
        return download(f"device-{did}", d.photo_type, d.photo, inline=True)


@router.delete("/devices/{did}/photo")
def delete_photo(did: int):
    with Session() as s:
        d = get_or_404(s, Device, did)
        d.photo_type, d.photo, d.photo_at = "", None, None
        s.commit()
