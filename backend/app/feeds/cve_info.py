"""Per-CVE prioritisation feeds (no advisories, they enrich cve_info): CISA KEV, ENISA EUVD KEV dump, FIRST EPSS."""
import csv
import gzip


def parse_kev(d):
    """CISA KEV catalog json -> [cve_info rows]."""
    return [{"cve": v["cveID"], "kev_added": v.get("dateAdded", ""), "kev_due": v.get("dueDate", ""),
             "kev_ransomware": v.get("knownRansomwareCampaignUse", "").lower() == "known",
             "kev_action": v.get("requiredAction", "")} for v in d.get("vulnerabilities", []) if v.get("cveID")]


def parse_euvd_kev(d):
    """ENISA EUVD KEV dump (list of {cveId, euvdId, dateAdded, sources}) -> [cve_info rows]."""
    return [{"cve": v["cveId"], "euvd_id": v.get("euvdId") or "", "euvd_added": v.get("dateAdded") or "",
             "euvd_sources": ",".join(sorted(v.get("sources") or []))[:100]} for v in d if v.get("cveId")]


def parse_epss(raw):
    """EPSS csv.gz bytes -> (score date, [cve_info rows]). First line: #model_version:…,score_date:…"""
    lines = gzip.decompress(raw).decode().splitlines()
    meta = dict(x.split(":", 1) for x in lines[0].lstrip("#").split(",") if ":" in x) if lines[0].startswith("#") else {}
    rows = csv.DictReader(lines[1:] if meta else lines)
    return meta.get("score_date", ""), [{"cve": r["cve"], "epss": float(r["epss"]), "epss_pct": float(r["percentile"])}
                                        for r in rows]
