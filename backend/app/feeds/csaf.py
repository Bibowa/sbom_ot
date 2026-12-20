"""CSAF 2.0: provider feeds (ROLIE or directory changes.csv), documents, aggregator member lists."""
import csv
import io
import threading
from concurrent.futures import ThreadPoolExecutor

from ..matching import cpe as cpes
from ..matching.normalize import key
from . import http


def entries(meta_url):
    """[(document url, updated iso)] of the TLP:WHITE/CLEAR distribution of a CSAF provider."""
    meta = http.get(meta_url).json()
    for dist in meta.get("distributions", []):
        feeds = [f for f in dist.get("rolie", {}).get("feeds", []) if f.get("tlp_label", "WHITE") in ("WHITE", "CLEAR")]
        if feeds:
            out = []
            for f in feeds:
                for e in http.get(f["url"]).json()["feed"].get("entry", []):
                    out.append((e["content"]["src"], e.get("updated") or e.get("published", "")))
            return out
    for dist in meta.get("distributions", []):
        if d := dist.get("directory_url"):
            d = d.rstrip("/") + "/"
            rows = csv.reader(io.StringIO(http.get(d + "changes.csv").text))
            return [(d + r[0], r[1]) for r in rows if len(r) >= 2 and r[0].endswith(".json")]
    return []


def parse(doc):
    """CSAF 2.0 document -> advisory dict. Product/firmware pairing via relationships, as in certvde_cpe_lookup.py."""
    tree = doc.get("product_tree", {})
    prods = {}

    def walk(branches):
        for b in branches:
            if "product" in b:
                prods[b["product"]["product_id"]] = b["product"]
            walk(b.get("branches", []))

    walk(tree.get("branches", []))
    for p in tree.get("full_product_names", []):
        prods[p["product_id"]] = p

    def helper(pid):
        return prods.get(pid, {}).get("product_identification_helper", {})

    # (product id, product carrying order numbers, product carrying the cpe); a relationship has an id of its own
    pairs = [(pid, pid, pid) for pid in prods]
    pairs += [(r.get("full_product_name", {}).get("product_id"), r.get("relates_to_product_reference"),
               r.get("product_reference")) for r in tree.get("relationships", [])]
    products, keys_of = set(), {}  # keys_of: product id -> its (model, cpe, name) keys, for the remediations
    for pid, dev, sw in pairs:
        cpe = cpes.base(helper(sw).get("cpe", "")) if helper(sw).get("cpe") else ""
        models = [key(m) for m in helper(dev).get("model_numbers", []) + helper(dev).get("skus", [])]
        for m in [m for m in models if m and m != "*"] or [""]:
            k = (m, cpe, key(prods.get(dev, {}).get("name", "")))
            products.add(k)
            keys_of.setdefault(pid, set()).add(k)
    for r in tree.get("relationships", []):  # "firmware X installed on device Y": either alone is that product too
        rid = r.get("full_product_name", {}).get("product_id")
        for part in (r.get("relates_to_product_reference"), r.get("product_reference")):
            keys_of.setdefault(rid, set()).update(keys_of.get(part, ()))
    groups = {g.get("group_id"): g.get("product_ids", []) for g in tree.get("product_groups", [])}

    d = doc["document"]
    vulns = doc.get("vulnerabilities", [])
    cvss = [s[k] for v in vulns for s in v.get("scores", []) for k in ("cvss_v4", "cvss_v3") if k in s]
    best = max(cvss, key=lambda c: c.get("baseScore", 0), default={})
    notes = {n.get("category"): n.get("text", "") for n in d.get("notes", [])}
    fixes = dict.fromkeys(r.get("details", "") for v in vulns for r in v.get("remediations", []))
    # structured remediations: one per (category, text, url), with the CVEs and products it covers
    rems = {}
    for v in vulns:
        for r in v.get("remediations", []):
            e = rems.setdefault((r.get("category", ""), r.get("details", "")[:4000], r.get("url", "")),
                                (set(), set(), [False]))
            if v.get("cve"):
                e[0].add(v["cve"])
            pids = r.get("product_ids", []) + [p for g in r.get("group_ids", []) for p in groups.get(g, [])]
            e[1].update(k for pid in pids for k in keys_of.get(pid, ()))
            e[2][0] |= not pids  # no product listed: the remediation is for the whole advisory
    return {"id": d["tracking"]["id"], "title": d.get("title", ""),
            "description": notes.get("summary") or notes.get("description") or notes.get("general", ""),
            "cvss": best.get("baseScore"), "vector": best.get("vectorString", ""),
            "severity": (d.get("aggregate_severity", {}).get("text") or best.get("baseSeverity") or "").upper(),
            "cwes": sorted({v["cwe"]["id"] for v in vulns if v.get("cwe")}),
            "cves": [v["cve"] for v in vulns if v.get("cve")],
            "published": d["tracking"].get("initial_release_date", ""),
            "modified": d["tracking"].get("current_release_date", ""),
            "url": next((r["url"] for r in d.get("references", []) if r.get("category") == "self"), ""),
            "references": [r["url"] for r in d.get("references", []) if r.get("category") != "self"][:50],
            "remediation": "\n\n".join(filter(None, fixes))[:20000],
            "remediations": [{"cat": cat, "text": t, "url": u, "cves": sorted(cv), "all": every[0],
                              "p": [{"m": m, "c": c, "n": n} for m, c, n in sorted(ps)][:200]}
                             for (cat, t, u), (cv, ps, every) in rems.items()][:100],
            "products": [{"m": m, "c": c, "n": n} for m, c, n in products]}


def fetch(meta_url, since="", progress=None):
    """Advisories updated after `since`; returns (advisories, new watermark, failed downloads).
    The watermark stops before the oldest failed download, so failures are retried next sync.
    progress(done, total, failed) is called every 10 documents and at the end."""
    todo = sorted(dict(e for e in entries(meta_url) if e[1] > since).items(), key=lambda e: e[1])
    count, lock = {"done": 0, "failed": 0}, threading.Lock()

    def one(u):
        try:
            a = parse(http.get(u).json())
        except http.Cancelled:
            a = None  # counted as failed: the watermark stops before it, the next sync resumes there
        except Exception as e:  # one broken document must not stop the sync
            print("CSAF skip", u, e)
            a = None
        with lock:
            count["done"] += 1
            count["failed"] += a is None
            done, failed = count["done"], count["failed"]
        if progress and (done % 10 == 0 or done == len(todo)):
            try:
                progress(done, len(todo), failed)
            except http.Cancelled:
                pass  # the next get() stops this worker
        return a

    # ponytail: 2 parallel downloads, paced per host by http.get(); first Siemens sync takes minutes
    with ThreadPoolExecutor(2) as ex:
        results = list(ex.map(one, [u for u, _ in todo]))
    failed = [t for (_, t), a in zip(todo, results) if a is None]
    newest = max([t for _, t in todo if not failed or t < min(failed)], default=since)
    return list({a["id"]: a for a in results if a}.values()), newest, len(failed)


def aggregator_members(url):
    """[(publisher name, provider-metadata url)] of a CSAF aggregator/lister: providers and publishers
    (both expose their own provider-metadata.json; publishers are e.g. Weidmüller, ifm at CERT@VDE)."""
    agg = http.get(url).json()
    return [(p["metadata"]["publisher"]["name"], p["metadata"]["url"])
            for p in agg.get("csaf_providers", []) + agg.get("csaf_publishers", [])]
