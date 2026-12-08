"""OSV: ecosystem list and per-ecosystem zip exports from the public bucket."""
import json
import os
import tempfile
import zipfile

from ..config.sources import OSV_BUCKET
from ..matching.purl import pkg_key
from . import http


def parse(d):
    """OSV record -> advisory dict (or a withdrawal marker)."""
    if d.get("withdrawn"):
        return {"id": d["id"], "rejected": True}
    pkgs = []
    for a in d.get("affected", []):
        pkg = a.get("package", {})
        if not pkg.get("name"):
            continue
        ranges = []
        for r in a.get("ranges", []):
            if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue  # GIT ranges are commit hashes
            cur = None
            for e in r.get("events", []):
                if "introduced" in e:
                    cur = [e["introduced"], "", ""]
                    ranges.append(cur)
                elif cur is not None:
                    if "fixed" in e or "limit" in e:
                        cur[1] = e.get("fixed") or e.get("limit")
                    elif "last_affected" in e:
                        cur[2] = e["last_affected"]
        pkgs.append({"key": pkg_key(pkg.get("ecosystem", ""), pkg["name"]), "versions": a.get("versions", []), "ranges": ranges})
    ds = d.get("database_specific", {})
    sev = (ds.get("severity") or "").upper()
    sev = {"MODERATE": "MEDIUM"}.get(sev, sev)
    return {"id": d["id"], "title": (d.get("summary") or d.get("details", ""))[:200],
            "description": d.get("details", ""), "cvss": None, "severity": sev,
            "vector": next((s["score"] for s in d.get("severity", []) if s.get("type", "").startswith("CVSS")), ""),
            "cwes": ds.get("cwe_ids", []), "cves": [a for a in d.get("aliases", []) if a.startswith("CVE-")],
            "published": d.get("published", ""), "modified": d.get("modified", ""),
            "url": f"https://osv.dev/vulnerability/{d['id']}",
            "references": [r["url"] for r in d.get("references", [])][:50], "pkgs": pkgs}


def ecosystems(bucket):
    """Ecosystem names published by OSV (bucket/ecosystems.txt), the members of the OSV group."""
    return [e.strip() for e in http.get(bucket.rstrip("/") + "/ecosystems.txt").text.splitlines()
            if e.strip() and not e.startswith("[")]  # "[EMPTY]" is not an ecosystem


def download(ecosystem, etag=""):
    """Download the ecosystem export to a temp file. Returns (path, etag) or (None, etag) if unchanged."""
    url = f"{OSV_BUCKET}/{ecosystem}/all.zip"
    with http.client.stream("GET", url, headers={"If-None-Match": etag} if etag else {}) as r:
        if r.status_code == 304:
            return None, etag
        r.raise_for_status()
        f = tempfile.NamedTemporaryFile(suffix=".zip", delete=False)
        with f:
            for chunk in r.iter_bytes(1 << 20):
                if http.cancel.is_set():
                    f.close()
                    os.unlink(f.name)
                    http.check_cancel()
                f.write(chunk)
        return f.name, r.headers.get("etag", "")


def batches(path, size=500):
    """Yield (advisories, done, total) from a downloaded export."""
    with zipfile.ZipFile(path) as z:
        names = [n for n in z.namelist() if n.endswith(".json")]
        for i in range(0, len(names), size):
            yield [parse(json.loads(z.read(n))) for n in names[i:i + size]], min(i + size, len(names)), len(names)
