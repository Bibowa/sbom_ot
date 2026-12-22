"""A device and its firmware are two rows of the SBOM for one physical unit (PRONETA writes the firmware version on
both): a change of version on one is carried to the other, or the lists and the matching disagree. Their CPEs are
independent (hardware h: / firmware o:, or different products finding different CVEs): only the version inside follows."""
from ..matching import cpe


def find(c):
    """The other half of the pair, None if there is none. PRONETA pairs by bom-ref (pn-<MAC>, pn-<MAC>-fw); in other
    SBOMs the only firmware of a device, if both state the same version (a device's may be its hardware revision)."""
    by_id = {x.id: x for x in c.release.components}
    dev = by_id.get(c.parent_id) if c.type == "firmware" else c if c.type == "device" else None
    if not dev or dev.type != "device":
        return None
    fws = [x for x in by_id.values() if x.parent_id == dev.id and x.type == "firmware"]
    fw = next((x for x in fws if dev.ref and x.ref == f"{dev.ref}-fw"), None)
    if not fw and len(fws) == 1 and dev.version and dev.version == fws[0].version:
        fw = fws[0]
    return None if not fw or c not in (dev, fw) else fw if c is dev else dev


def set_version(c, new):
    """New version; the one inside the CPE follows if it was the component's."""
    if c.cpe and cpe.version(c.cpe) == c.version.replace("\\", ""):
        c.cpe = cpe.with_version(c.cpe, new)
    c.version = new
