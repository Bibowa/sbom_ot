"""Automatic CPE assignment for components without one. Candidates, most authoritative first:
1. vendor advisories (CSAF, HMS) listing the component's order number;
2. the CPEs of NVD's vulnerable configurations in the local mirror (only products that have CVEs: exactly the ones
   that can produce findings), matched on product name and vendor;
3. optionally the online NVD CPE dictionary.
A CPE is assigned only when the best candidate is unambiguous; otherwise the candidates go back to the operator."""
import difflib
import re
import time

from sqlalchemy import func, select

from ..db import AdvisoryCpe, Source
from ..feeds import nvd
from ..matching import cpe
from .scan import scan, vendor_index

SURE = 0.92  # name similarity needed to assign without asking
_cache = {"at": 0.0, "bases": []}  # [(base, normalized base, vulnerable configurations in the mirror)]
CACHE_SECONDS = 900  # ponytail: plain TTL; the mirror changes at sync pace, a stale quarter of an hour is harmless


def norm(s):
    return re.sub(r"[^a-z0-9]+", "_", (s or "").lower()).strip("_")


def mirror_bases(s):
    if time.monotonic() - _cache["at"] > CACHE_SECONDS or not _cache["bases"]:
        _cache["bases"] = [(b, norm(b), n) for b, n in
                           s.execute(select(AdvisoryCpe.base, func.count()).group_by(AdvisoryCpe.base))]
        _cache["at"] = time.monotonic()
    return _cache["bases"]


def vendor_ok(vendor, base):
    """True / False when the component vendor agrees / disagrees with the CPE vendor, None when unknown."""
    v = norm(vendor).split("_")[0]
    if not v:
        return None
    cv = norm(cpe.vendor(base))
    return v in cv or cv.split("_")[0] in norm(vendor)


def score(c, base):
    """Name similarity of the CPE product to the component (0..1), lowered when the vendor disagrees."""
    r = difflib.SequenceMatcher(None, re.sub(r"_firmware$", "", norm(c.name)), product(base)).ratio()
    return max(0.0, r - (0.3 if vendor_ok(c.vendor, base) is False else 0))


def product(base):
    """Normalized product of a CPE, '_firmware' dropped: a device and its firmware are the same product."""
    return re.sub(r"_firmware$", "", norm((base.split(":")[4:5] or [""])[0]))


def mirror_candidates(s, c, limit=5):
    name = norm(c.name)
    if len(name) < 3:
        return []
    key = max(name.split("_"), key=len)  # the most distinctive word prefilters 120k bases
    # ponytail: linear scan of the cached bases (~0.05 s per component); index by word if SBOMs grow to thousands
    found = [(score(c, b), n, b) for b, nb, n in mirror_bases(s) if key in nb]
    # equal names: firmware (o) before hardware (h), NVD puts the vulnerabilities on the firmware;
    # then the CPE with more CVE configurations (the main vendor alias)
    found.sort(key=lambda x: (-round(x[0], 2), x[2].split(":")[2] != "o", -x[1]))
    return [{"cpe": b, "source": "nvd", "score": round(sc, 2), "info": f"mirror NVD · {n} configurazioni vulnerabili"}
            for sc, n, b in found[:limit] if sc >= 0.5]


def candidates(s, c, use_nvd=False):
    out = [x | {"score": 1.0} for x in (vendor_index(s).cpe_candidates(c.model) if c.model else [])]
    out += mirror_candidates(s, c)
    if use_nvd and not any(x["score"] >= SURE for x in out):
        key = s.scalar(select(Source.api_key).where(Source.type == "nvd", Source.api_key != "").limit(1)) or ""
        try:
            out += [x | {"score": round(score(c, x["cpe"]), 2)} for x in nvd.cpe_candidates(c.vendor, c.name, key=key)]
        except Exception as e:
            out.append({"cpe": "", "source": "error", "score": 0, "info": f"NVD non raggiungibile: {e}"})
    seen, unique = set(), []
    for x in out:  # the same base from two sources: keep the first (more authoritative)
        if x["cpe"] not in seen:
            seen.add(x["cpe"])
            unique.append(x)
    return unique


def auto_assign(s, c, use_nvd=False):
    """Pick and store a CPE for component c when one candidate is clearly right; rescan it. Returns the outcome."""
    cands = candidates(s, c, use_nvd)
    good = [x for x in cands if x["cpe"] and x["score"] >= SURE]
    csaf = [x for x in good if x["source"] == "csaf"]
    pick = csaf[0] if len(csaf) == 1 else None
    if not csaf and good:
        # a different product scoring about the same makes it ambiguous; the same product under another vendor
        # alias (thekelleys / the_kelleys) does not: candidates are already ordered by CVE configurations
        # an exact name beats near ones (1214c vs 1214fc)
        top = good[0]
        near = 0 if top["score"] == 1.0 else 0.03
        rivals = [x for x in good[1:] if x["score"] >= top["score"] - near and product(x["cpe"]) != product(top["cpe"])]
        pick = None if rivals else top
    for x in cands:
        if x["cpe"]:
            x["cpe_full"] = cpe.with_version(x["cpe"], c.version)
    if not pick:
        return {"status": "ambiguous" if any(x["cpe"] for x in cands) else "none", "candidates": cands}
    c.cpe, c.cpe_source = cpe.with_version(pick["cpe"], c.version), f"auto:{pick['source']}"
    s.commit()
    res = scan(s, c.release, [c])
    return {"status": "assigned", "cpe": c.cpe, "cpe_source": c.cpe_source, "score": pick["score"],
            "new_findings": res["new"], "candidates": cands}
