"""NVD API 2.0: CVEs (full download and incremental windows) and the CPE dictionary."""
import difflib
import threading
import time
from datetime import datetime, timedelta, timezone

import httpx

from ..config.settings import NVD_API_KEY
from ..config.sources import NVD_CPE_URL
from ..matching import cpe as cpes
from . import http

_lock = threading.Lock()
_last = 0.0


class InvalidApiKey(Exception):
    pass


def api_get(url, params, key=""):
    """NVD limits: 5 req/30 s without key, 50 with key -> serialize and space calls.
    key: the NVD source's key from the UI, else the NVD_API_KEY env variable."""
    global _last
    key = key or NVD_API_KEY
    with _lock:
        wait = (0.7 if key else 6.5) - (time.monotonic() - _last)
        if wait > 0:
            http.cancel.wait(wait)
        try:
            return http.get(url, retry=(403, 429, 503), params=params, headers={"apiKey": key} if key else {}).json()
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 404 and "apikey" in e.response.headers.get("message", "").lower():
                raise InvalidApiKey("API key NVD non valida: correggila o rimuovila nella pagina Fonti") from None
            raise
        finally:
            _last = time.monotonic()


def check_key(url, key):
    """One cheap call to validate a key before saving it. False only on NVD's 'Invalid apiKey'."""
    try:
        api_get(url, {"resultsPerPage": 1}, key)
        return True
    except InvalidApiKey:
        return False


def parse(c):
    """NVD 2.0 'cve' object -> advisory dict (or a rejection marker)."""
    if c.get("vulnStatus") == "Rejected":
        return {"id": c["id"], "rejected": True}
    m = c.get("metrics", {})
    metric = next((m[k][0] for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2") if m.get(k)), None)
    score = metric["cvssData"]["baseScore"] if metric else None
    desc = next((x["value"] for x in c.get("descriptions", []) if x["lang"] == "en"), "")
    matches = []
    for cfg in c.get("configurations", []):
        for n in cfg.get("nodes", []):
            for x in n.get("cpeMatch", []):
                # only vulnerable entries: "mutt AND openssl" lists openssl as platform, not as affected
                # ponytail: AND-configurations flattened, the platform condition is not checked
                if x.get("vulnerable"):
                    p = x["criteria"].split(":")
                    matches.append({"base": ":".join(p[:5]), "version": p[5] if len(p) > 5 else "*",
                                    "si": x.get("versionStartIncluding", ""), "se": x.get("versionStartExcluding", ""),
                                    "ei": x.get("versionEndIncluding", ""), "ee": x.get("versionEndExcluding", "")})
    return {"id": c["id"], "title": desc[:200], "description": desc, "cvss": score,
            "severity": (metric["cvssData"].get("baseSeverity") or metric.get("baseSeverity", "")) if metric else "",
            "vector": metric["cvssData"].get("vectorString", "") if metric else "",
            "cwes": sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])
                            if d["value"].startswith("CWE-")}),
            "cves": [c["id"]], "published": c.get("published", ""), "modified": c.get("lastModified", ""),
            "url": f"https://nvd.nist.gov/vuln/detail/{c['id']}",
            "references": [r["url"] for r in c.get("references", [])][:50], "cpes": matches}


def pages(url, watermark, offset=0, key=""):
    """Yield (advisories, done, total). No watermark: full download from index `offset` (NVD lists by
    publication, so an index survives a restart); else changes since watermark in windows of at most
    120 days (NVD limit)."""
    fmt = "%Y-%m-%dT%H:%M:%S.000+00:00"
    if not watermark:
        windows = [{}]
    else:
        offset = 0
        start, end, windows = datetime.fromisoformat(watermark), datetime.now(timezone.utc), []
        while start < end:
            stop = min(start + timedelta(days=120), end)
            windows.append({"lastModStartDate": start.strftime(fmt), "lastModEndDate": stop.strftime(fmt)})
            start = stop
    for w in windows:
        index, total = offset, None
        while total is None or index < total:
            d = api_get(url, {**w, "startIndex": index, "resultsPerPage": 2000}, key)
            total = d.get("totalResults", 0)
            page = [parse(v["cve"]) for v in d.get("vulnerabilities", [])]
            index += len(page) or total  # empty page: stop
            yield page, min(index, total), total


def cpe_candidates(vendor, name, limit=8, key=""):
    """Search the NVD CPE dictionary and rank by similarity to 'vendor name' (same idea as proneta-tools/cpe_lookup.py)."""
    vkey = (vendor.split() or [""])[0].lower()
    found = {}
    first = (name.split() or [""])[0]  # "PFC200 750-8212" -> "PFC200": NVD keywordSearch needs every word to match
    for q in dict.fromkeys(filter(None, (f"{vkey} {name}".strip(), name, f"{vkey} {first}".strip()))):
        res = api_get(NVD_CPE_URL, {"keywordSearch": q, "resultsPerPage": 50}, key)
        for p in res.get("products", []):
            c = p["cpe"]
            if not c.get("deprecated"):
                found.setdefault(cpes.base(c["cpeName"]), c["titles"][0]["title"] if c.get("titles") else "")
    target = f"{vkey} {name}".lower().replace(" ", "_")
    ranked = sorted(found, key=lambda b: -difflib.SequenceMatcher(None, target, ":".join(b.split(":")[3:])).ratio())
    return [{"cpe": b, "source": "nvd", "info": found[b]} for b in ranked[:limit]]
