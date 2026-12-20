"""SBOM import (CycloneDX JSON, SPDX 2.x JSON) and CycloneDX 1.6 export with VEX analysis."""
import re
import uuid
from datetime import datetime, timezone

MODEL_PROPS = ("ordernumber", "model", "mlfb", "partnumber")  # property name suffixes holding an order number
TAG_PROPS = (":tag", ":devicename", ":ipaddress")  # where the device sits in the plant (PRONETA station name and IP)


def parse(doc):
    """Return (format, [component dict]) from a parsed JSON SBOM."""
    if doc.get("bomFormat") == "CycloneDX":
        return f"CycloneDX {doc.get('specVersion', '')}", _cdx(doc.get("components", []))
    if str(doc.get("spdxVersion", "")).startswith("SPDX-2"):
        return doc["spdxVersion"], [_spdx(p) for p in doc.get("packages", [])]
    raise ValueError("Formato non riconosciuto: servono CycloneDX JSON o SPDX 2.x JSON")


def _cdx(components, out=None, parent=None):
    """Flat list of the components; "parent": index in that list of the component it is nested in."""
    out = [] if out is None else out
    for c in components:
        props = {p.get("name", "").lower(): p.get("value", "") for p in c.get("properties", [])}
        lic = []
        for x in c.get("licenses", []):
            lic.append(x.get("expression") or x.get("license", {}).get("id") or x.get("license", {}).get("name", ""))
        out.append({
            "parent": parent,
            "type": c.get("type", "library"),
            "vendor": (c.get("supplier") or c.get("manufacturer") or {}).get("name") or c.get("publisher") or c.get("group", ""),
            "name": c.get("name", ""),
            "version": c.get("version", ""),
            "model": next((v for k, v in props.items() if k.split(":")[-1].endswith(MODEL_PROPS)), ""),
            "purl": c.get("purl", ""),
            "cpe": c.get("cpe", ""),
            "cpe_source": "sbom" if c.get("cpe") else "",
            "licenses": ", ".join(filter(None, lic)),
            "ref": str(c.get("bom-ref", ""))[:200],
            "tag": " ".join(filter(None, (next((v for k, v in props.items() if k.endswith(sfx)), "") for sfx in TAG_PROPS)))[:200],
        })
        _cdx(c.get("components", []), out, len(out) - 1)  # nested: device -> firmware, modules
    return out


def _spdx(p):
    refs = {r.get("referenceType"): r.get("referenceLocator", "") for r in p.get("externalRefs", [])}
    cpe = refs.get("cpe23Type") or refs.get("cpe22Type", "")
    supplier = re.sub(r"^(Organization|Person):\s*", "", p.get("supplier", "") or "")
    lic = p.get("licenseConcluded") or p.get("licenseDeclared") or ""
    return {
        "type": "library", "vendor": "" if supplier == "NOASSERTION" else supplier,
        "name": p.get("name", ""), "version": p.get("versionInfo", ""), "model": "",
        "purl": refs.get("purl", ""), "cpe": cpe, "cpe_source": "sbom" if cpe else "",
        "licenses": "" if lic == "NOASSERTION" else lic, "ref": p.get("SPDXID", "")[:200], "tag": "",
    }


# finding status -> CycloneDX analysis.state
STATE = {"in_triage": "in_triage", "affected": "exploitable", "not_affected": "not_affected",
         "fixed": "resolved", "false_positive": "false_positive"}


def export_cdx(release):
    comps, vulns = [], []
    for c in release.components:
        ref = c.ref or f"comp-{c.id}"
        comp = {"type": c.type if c.type in ("application", "firmware", "device", "library", "operating-system") else "library",
                "bom-ref": ref, "name": c.name, "version": c.version}
        if c.vendor:
            comp["supplier"] = {"name": c.vendor}
        if c.purl:
            comp["purl"] = c.purl
        if c.cpe:
            comp["cpe"] = c.cpe
        if c.licenses:
            comp["licenses"] = [{"expression": c.licenses}]
        props = [{"name": n, "value": v} for n, v in (("sbom_ot:orderNumber", c.model), ("sbom_ot:tag", c.tag)) if v]
        if props:
            comp["properties"] = props
        comps.append(comp)
        for f in c.findings:
            a = f.advisory
            v = {"id": a.id, "source": {"name": a.source.name, "url": a.url}, "affects": [{"ref": ref}],
                 "analysis": {"state": STATE[f.status], "detail": f.justification}}
            if a.cvss is not None or a.severity:
                method = next((m for p, m in (("CVSS:4", "CVSSv4"), ("CVSS:3.1", "CVSSv31"), ("CVSS:3", "CVSSv3"))
                               if a.vector.startswith(p)), "CVSSv2" if a.vector else "other")
                rating = {"method": method, "severity": (a.severity or "unknown").lower()}
                if a.cvss is not None:
                    rating["score"] = a.cvss
                if a.vector:
                    rating["vector"] = a.vector
                v["ratings"] = [rating]
            if a.cves and a.cves != [a.id]:
                v["references"] = [{"id": cve, "source": {"name": "NVD"}} for cve in a.cves]
            vulns.append(v)
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                     "tools": {"components": [{"type": "application", "name": "sbom_ot"}]},
                     "component": {"type": "application", "name": release.product.name, "version": release.version,
                                   **({"supplier": {"name": release.product.vendor}} if release.product.vendor else {})}},
        "components": comps,
        "vulnerabilities": vulns,
    }
