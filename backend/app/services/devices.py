"""Device matching engine: links the `device` components of the SBOMs to the device catalog (Device).

Per component, first rule that decides:
  1. code: the component's order number equals a device's order number or unique identifier -> one = auto,
     several = review
  2. name: same normalized name (devices with another order number are other variants, never candidates);
     one with no vendor conflict = auto, else review
  3. similar name (difflib ratio >= SIMILAR) -> review, with the candidates
  4. nothing -> new (a device to create)
Status auto/manual/ignored is kept: the engine only touches components still pending (PENDING)."""
import re
from difflib import SequenceMatcher

from sqlalchemy import func, select

from ..db import Component, Device
from ..matching import cpe
from ..matching.normalize import key

PENDING = ("", "new", "review")
SIMILAR = 0.8  # ponytail: difflib ratio on normalized names, tune it on the real catalog


def same_vendor(a, b):
    """'WAGO' = 'WAGO GmbH'; an empty vendor conflicts with nothing."""
    a, b = key(a), key(b)
    return not a or not b or a.startswith(b) or b.startswith(a)


def candidates(c, devices):
    """-> (status, device or None, [(device, reason)]) for component c against the catalog."""
    code = key(c.model)
    if code:
        hits = [d for d in devices if code in (key(d.model), key(d.uid))]
        if len(hits) == 1:
            return "auto", hits[0], [(hits[0], "stesso codice")]
        if hits:
            return "review", None, [(d, "stesso codice") for d in hits]
    pool = [d for d in devices if not (code and key(d.model) and key(d.model) != code)]
    name = key(c.name)
    hits = [d for d in pool if key(d.name) == name]
    if len(hits) == 1 and same_vendor(c.vendor, hits[0].vendor):
        return "auto", hits[0], [(hits[0], "stesso nome")]
    if hits:
        return "review", None, [(d, "stesso nome" if same_vendor(c.vendor, d.vendor) else "stesso nome, altro produttore")
                                for d in hits]
    # ponytail: O(components × catalog) ratios; index by name prefix if the catalog reaches thousands of devices
    near = sorted(((SequenceMatcher(None, name, key(d.name)).ratio(), d) for d in pool), key=lambda x: -x[0])
    near = [(d, f"nome simile ({r:.0%})") for r, d in near if r >= SIMILAR][:5]
    if near:
        return "review", None, near
    return "new", None, []


def catalog(s):
    return s.scalars(select(Device)).all()


def reconcile(s, comps, devices=None):
    """Run the engine on the pending `device` components among comps. Returns {status: count}."""
    devices = catalog(s) if devices is None else devices
    counts = {}
    for c in comps:
        if c.type != "device" or c.device_status not in PENDING:
            continue
        c.device_status, d, _ = candidates(c, devices)
        c.device_id = d.id if d else None
        counts[c.device_status] = counts.get(c.device_status, 0) + 1
    return counts


def pending(s):
    return s.scalars(select(Component).where(Component.type == "device", Component.device_status.in_(PENDING))
                     .order_by(Component.id)).all()


def unique_uid(s, wanted, exclude=None):
    """wanted, or wanted-2, -3… if another device has it (case ignored)."""
    base = wanted.strip()[:95]
    uid, n = base, 1
    while s.scalar(select(Device.id).where(func.upper(Device.uid) == uid.upper(), Device.id != exclude)):
        n += 1
        uid = f"{base}-{n}"
    return uid


def default_uid(name, vendor, model):
    """Order number, else VENDOR-NAME in capitals (e.g. TECNIP-PANNELLO-HMI-01)."""
    return model.strip() or re.sub(r"[^A-Za-z0-9]+", "-", f"{vendor} {name}").strip("-").upper()[:95] or "DEV"


def create_from(s, c):
    """New catalog device from component c, linked to it. The CPE without version: the component's carries its firmware."""
    d = Device(uid=unique_uid(s, default_uid(c.name, c.vendor, c.model)), name=c.name, vendor=c.vendor, model=c.model,
               cpe=cpe.base(c.cpe) if c.cpe else "",
               description=f"Creato dal componente {c.name} {c.version}".strip()
                           + f" di {c.release.product.name} (rev. {c.release.version})")
    s.add(d)
    s.flush()
    c.device_id, c.device_status = d.id, "manual"
    return d


def create_new(s):
    """Create the devices of every component marked new. Each one is matched again first: two components of the
    same new device (in two objects, or twice in one) give one device, not two."""
    created = 0
    devices = list(catalog(s))
    for c in s.scalars(select(Component).where(Component.type == "device", Component.device_status == "new")
                       .order_by(Component.id)):
        status, d, _ = candidates(c, devices)
        if status == "new":
            devices.append(create_from(s, c))
            created += 1
        else:
            c.device_status, c.device_id = status, d.id if d else None
    return created


if __name__ == "__main__":  # self-check of the rules, no database
    from types import SimpleNamespace as N
    cat = [N(id=1, uid="6GK5208-0BA00-2AB2", name="SCALANCE XB208", vendor="Siemens", model="6GK5208-0BA00-2AB2"),
           N(id=2, uid="6GK5208-0BA00-2AB3", name="SCALANCE XB208", vendor="Siemens", model="6GK5208-0BA00-2AB3"),
           N(id=3, uid="TECNIP-PANNELLO-HMI-01", name="Pannello HMI-01", vendor="Tecnip", model=""),
           N(id=4, uid="750-8212", name="PFC200", vendor="WAGO", model="750-8212")]
    comp = lambda name, vendor="", model="": N(name=name, vendor=vendor, model=model)
    assert candidates(comp("x", model="6GK5208-0BA00-2AB3"), cat)[1].id == 2                    # order number
    assert candidates(comp("HMI linea B", model="tecnip-pannello-hmi-01"), cat)[1].id == 3       # identifier
    assert candidates(comp("SCALANCE XB208", "Siemens"), cat)[0] == "review"                    # duplicates
    assert candidates(comp("Pannello HMI 01", "Tecnip"), cat)[1].id == 3                        # same normalized name
    st, _, near = candidates(comp("Pannello HMI-02", "Tecnip"), cat)
    assert st == "review" and near[0][0].id == 3                                                # similar name
    assert candidates(comp("PFC200", "WAGO GmbH"), cat)[1].id == 4                              # vendor prefix
    assert candidates(comp("PFC200", "WAGO", "750-8213"), cat)[0] == "new"                      # other variant
    assert candidates(comp("PFC200", "Beckhoff"), cat)[0] == "review"                           # vendor conflict
    assert candidates(comp("Moxa NPort 5150", "Moxa"), cat)[0] == "new"
    assert default_uid("Pannello HMI-01", "Tecnip", "") == "TECNIP-PANNELLO-HMI-01"
    print("ok")
