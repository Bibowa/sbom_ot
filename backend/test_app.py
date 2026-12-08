"""Offline self-check (no network, scheduler off) on a THROWAWAY PostgreSQL database:
    TEST_DATABASE_URL=postgresql+psycopg://… python test_app.py
The database is wiped (schema public dropped) before the run. scripts/ci.ps1 starts one in Docker."""
import json
import os

import sqlalchemy

url = os.environ.get("TEST_DATABASE_URL", "")
assert url.startswith("postgresql"), "imposta TEST_DATABASE_URL su un database PostgreSQL usa e getta"
with sqlalchemy.create_engine(url).begin() as conn:  # fresh schema: migrations run from scratch
    conn.exec_driver_sql("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
os.environ["DATABASE_URL"] = url
os.environ["SCHEDULER"] = "off"

from fastapi.testclient import TestClient  # noqa: E402

from app.feeds import csaf as csaf_feed, cve_info, hms as hms_feed, http, nvd as nvd_feed, osv as osv_feed  # noqa: E402
from app.matching import cpe, purl, versions  # noqa: E402
from app.matching.normalize import key, order_matches  # noqa: E402
from app.services import sbom  # noqa: E402
from app.sync import runner, scheduler, store, tasks  # noqa: E402
import httpx  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app.config.sources import KEV_URL  # noqa: E402
from app.db import Advisory, AdvisoryCpe, CveInfo, Session, Source, SyncLog  # noqa: E402
from app.main import app  # noqa: E402

CDX = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
    {"type": "device", "name": "PFC200", "supplier": {"name": "WAGO GmbH"},
     "properties": [{"name": "proneta:orderNumber", "value": "750-8212"}],
     "components": [{"type": "firmware", "name": "PFC firmware", "version": "04.02.13"}]},
    {"type": "library", "name": "openssl", "version": "3.0.1", "purl": "pkg:generic/openssl@3.0.1",
     "cpe": "cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*", "licenses": [{"license": {"id": "Apache-2.0"}}]},
    {"type": "library", "name": "Jinja2", "version": "2.4.1", "purl": "pkg:pypi/Jinja2@2.4.1"},
]}
SPDX = {"spdxVersion": "SPDX-2.3", "packages": [
    {"name": "zlib", "versionInfo": "1.2.11", "supplier": "Organization: zlib", "licenseConcluded": "Zlib",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:generic/zlib@1.2.11"}]}]}
CSAF = {"document": {"title": "WAGO: PFC vuln", "tracking": {"id": "VDE-2026-001", "initial_release_date": "2026-01-01",
                                                            "current_release_date": "2026-01-02"},
                     "notes": [{"category": "summary", "text": "Remote code execution"}],
                     "references": [{"category": "self", "url": "https://x/vde-2026-001.json"}]},
        "product_tree": {"branches": [{"branches": [
            {"product": {"product_id": "D1", "name": "PFC200 750-821x",
                         "product_identification_helper": {"model_numbers": ["0750-821?"]}}},
            {"product": {"product_id": "F1", "name": "PFC firmware",
                         "product_identification_helper": {"cpe": "cpe:2.3:o:wago:pfc_firmware:*:*:*:*:*:*:*:*"}}}]}],
            "relationships": [{"product_reference": "F1", "relates_to_product_reference": "D1"}]},
        "vulnerabilities": [{"cve": "CVE-2026-1", "cwe": {"id": "CWE-78"},
                             "remediations": [{"details": "Update to FW 05"}],
                             "scores": [{"cvss_v3": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N"}}]}]}
NVD_CVE = {"id": "CVE-2022-0778", "vulnStatus": "Analyzed", "published": "2022-03-15", "lastModified": "2024-01-01",
           "descriptions": [{"lang": "en", "value": "Infinite loop in BN_mod_sqrt()"}],
           "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/X"}}]},
           "weaknesses": [{"description": [{"value": "CWE-835"}]}],
           "configurations": [{"nodes": [{"cpeMatch": [
               {"vulnerable": True, "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "3.0.0", "versionEndExcluding": "3.0.2"},
               {"vulnerable": False, "criteria": "cpe:2.3:o:debian:debian_linux:10.0:*:*:*:*:*:*:*"}]}]}],
           "references": [{"url": "https://openssl.org/news"}]}
OSV = {"id": "GHSA-462w-v97r-4m45", "summary": "Jinja2 sandbox escape", "aliases": ["CVE-2019-10906"],
       "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-693"]}, "modified": "2024-02-01",
       "affected": [{"package": {"ecosystem": "PyPI", "name": "jinja2"},
                     "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.10.1"}]}]}]}

# ---- parsers & helpers
fmt, comps = sbom.parse(CDX)
assert fmt == "CycloneDX 1.5" and [c["name"] for c in comps] == ["PFC200", "PFC firmware", "openssl", "Jinja2"]
assert comps[0]["model"] == "750-8212" and comps[0]["vendor"] == "WAGO GmbH"
assert sbom.parse(SPDX)[1][0]["purl"] == "pkg:generic/zlib@1.2.11"
assert cpe.with_version("cpe:2.3:o:wago:pfc_firmware", "04.02.13") == "cpe:2.3:o:wago:pfc_firmware:04.02.13:*:*:*:*:*:*:*"
assert order_matches(key("750-8212"), "0750821?") and not order_matches(key("750-8100"), "0750821?")
assert versions.vtuple("1.0rc1") < versions.vtuple("1.0") < versions.vtuple("1.0.1") < versions.vtuple("V1.10")
assert versions.in_range("3.0.1", si="3.0.0", ee="3.0.2") and not versions.in_range("3.0.8", si="3.0.0", ee="3.0.2")
assert purl.purl_key("pkg:pypi/Jinja2@2.4.1") == ("pypi|jinja2", "2.4.1")
assert purl.purl_key("pkg:npm/%40babel/core@7.0.0") == ("npm|@babel/core", "7.0.0")
assert purl.purl_key("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1") == ("maven|org.apache.logging.log4j:log4j-core", "2.14.1")
assert purl.purl_key("pkg:generic/openssl@3.0.1") == (None, "3.0.1")

nvd = nvd_feed.parse(NVD_CVE)
assert nvd["severity"] == "HIGH" and nvd["cwes"] == ["CWE-835"]
assert nvd["cpes"] == [{"base": "cpe:2.3:a:openssl:openssl", "version": "*", "si": "3.0.0", "se": "", "ei": "", "ee": "3.0.2"}]
assert nvd_feed.parse({"id": "CVE-1999-1", "vulnStatus": "Rejected"}) == {"id": "CVE-1999-1", "rejected": True}
osv = osv_feed.parse(OSV)
assert osv["pkgs"] == [{"key": "pypi|jinja2", "versions": [], "ranges": [["0", "2.10.1", ""]]}] and osv["cves"] == ["CVE-2019-10906"]
assert versions.pkg_version_matches("2.4.1", [], [["0", "2.10.1", ""]]) and not versions.pkg_version_matches("2.11", [], [["0", "2.10.1", ""]])
csaf = csaf_feed.parse(CSAF)
assert csaf["cvss"] == 9.8 and csaf["remediation"] == "Update to FW 05" and csaf["description"] == "Remote code execution"
assert {"m": "0750821?", "c": "cpe:2.3:o:wago:pfc_firmware", "n": "pfc200750821x"} in csaf["products"]

# HMS Networks: page table + PDF text (a minimal hand-made PDF, one text line per row)
HMS_PAGE = """<table><tr id="a1" class="documents hidden"><td><span>Gateways DoS.  26 Jun 2024</span></td><td>HMS</td>
<td><span>HMS Security Advisory 2024-06-26-001 - Anybus - Anybus X-Gateway denial-of-service</span></td>
<td>CVE-2024-23765</td><td></td><td>1 KB</td><td><a href="https://hms.example/sa/x-gw.pdf?sfvrsn=1">Download</a></td></tr>
<tr id="a2" class="documents"><td>12 Nov 2026</td><td>Intesis</td><td>HMS Security Advisory 2024-06-26-001 - Intesis PHP</td>
<td></td><td>Intesis gateways</td><td>1 KB</td><td><a href="https://hms.example/sa/intesis.pdf">Download</a></td></tr></table>"""


def text_pdf(lines):
    ops = "BT /F1 10 Tf 12 TL 50 750 Td " + " ".join(f"({x}) Tj T*" for x in lines) + " ET"
    objs = ["<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
            "/Resources << /Font << /F1 5 0 R >> >> >>",
            f"<< /Length {len(ops)} >>\nstream\n{ops}\nendstream", "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out, offs = "%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += f"{i} 0 obj\n{o}\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n" + "".join(f"{o:010d} 00000 n \n" for o in offs)
    return (out + f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF").encode()


class Page:
    content = HMS_PAGE.replace("Intesis PHP", "Intesis – PHP").encode()  # utf-8, no charset declared


real_get = http.get
http.get = lambda u, **kw: Page()
hms = hms_feed.entries("https://hms.example/cybersecurity")
http.get = real_get
assert [(e["id"], e["published"], e["brand"]) for e in hms] == [
    ("HMSSAR-2024-06-26-001-2", "2024-06-26", "HMS"), ("HMSSAR-2024-06-26-001", "2026-11-12", "Intesis")]  # reused number
assert hms[0]["summary"] == "Gateways DoS." and hms[0]["cves"] == ["CVE-2024-23765"] and "Intesis – PHP" in hms[1]["title"]
PDF = text_pdf(["Overview", "CVE-2024-23766 The gateway reboots.", "Affected products and versions",
                "HMS Anybus X-Gateway AB7832-F - All firmware versions", "Anybus Communicator not affected",
                "Severity / CVSS Score", "Scored with CVSS v3.1", "The CVSS1 severity base score is 7.5, vector CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H.",
                "Recommendations", "Replace with ABC4014-A."])
ha = hms_feed.parse(PDF, hms[0])
assert ha["cves"] == ["CVE-2024-23765", "CVE-2024-23766"] and ha["cvss"] == 7.5 and ha["severity"] == "HIGH", ha
table = hms_feed.parse(text_pdf(["CVE ID CVSS1 3.1 Rating CVSS 3.1 Vector", "CVE-2020-11898 9,1 CVSS:3.1/AV:N",
                                    "CVE-2020-11908 3,1 CVSS:3.1/AV:A"]), hms[0])
assert table["cvss"] == 9.1 and table["severity"] == "CRITICAL", table["cvss"]  # score table, decimal comma
assert ha["vector"].startswith("CVSS:3.1/AV:N") and ha["remediation"] == "Replace with ABC4014-A."
assert ha["title"] == "HMS: Anybus - Anybus X-Gateway denial-of-service" and ha["description"] == "Gateways DoS."
assert {"m": "ab7832f", "c": "", "n": ""} in ha["products"] and not any("communicator" in p["n"] for p in ha["products"])

# CSAF watermark stops before the oldest failed download, so it is retried next sync
real_entries, real_get = csaf_feed.entries, http.get


class R:
    def json(self):
        return CSAF


def fake_get(u, **kw):
    if u == "bad":
        raise RuntimeError("429")
    return R()


csaf_feed.entries = lambda url: [("u1", "2026-01-01"), ("bad", "2026-02-01"), ("u3", "2026-03-01")]
http.get = fake_get
seen = []
advs, wm, nfail = csaf_feed.fetch("x", "", lambda d, t, f: seen.append((d, t, f)))
assert wm == "2026-01-01" and len(advs) == 1 and nfail == 1 and seen == [(3, 3, 1)]
csaf_feed.entries, http.get = real_entries, real_get

# throttling: a 429 is announced, slows the host down and shows up in the summary
real_http_get, answers, notes = http.client.get, [429, 200], []
http.client.get = lambda url, **kw: httpx.Response(answers.pop(0), headers={"Retry-After": "1"},
                                                     request=httpx.Request("GET", url))
http.notify = notes.append
assert http.get("https://cert-portal.example/doc.json").status_code == 200
http.client.get, http.notify = real_http_get, None
pace = http.hosts["cert-portal.example"]
assert pace.throttled == 1 and pace.requests == 2 and 0.9 < pace.gap <= 1.0, (pace.throttled, pace.gap)
assert "risponde 429" in notes[0] and "tentativo 2/6" in notes[0]
assert "cert-portal.example: 2 richieste, 1 rallentamenti" in http.pace_summary()
assert http.retry_after(httpx.Response(429), 1) == 12  # no header: exponential backoff
pace.reset()

AGG = {"aggregator": {"issuing_authority": "CERTVDE"}, "csaf_providers": [
    {"metadata": {"url": "https://wago.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json", "publisher": {"name": "WAGO"}}},
    {"metadata": {"url": "https://ifm.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json", "publisher": {"name": "ifm"}}}],
    "csaf_publishers": [
    {"metadata": {"url": "https://weidmueller.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json",
                  "publisher": {"name": "Weidmueller"}}}]}

class Fake:  # response of the group member lists: aggregator json / OSV ecosystems.txt
    text = "PyPI\nnpm\n[EMPTY]\n"

    def json(self):
        return AGG


with TestClient(app) as cli:
    top = {s["name"]: s for s in cli.get("/api/sources").json()}
    assert len(top) == 9 and top["ENISA EUVD KEV"]["type"] == "euvd_kev" and top["CERT@VDE"]["group"] and top["HMS Networks (Anybus, Ewon, Ixxat)"]["type"] == "hms"
    assert top["CERT@VDE"]["group"] and top["OSV"]["group"] and not top["NVD"]["group"]
    vde, osv_g = top["CERT@VDE"]["id"], top["OSV"]["id"]
    # fixed set: no create/delete; group members come from the group's list
    assert cli.post("/api/sources", json={"name": "x", "type": "csaf", "location": "https://x/p.json"}).status_code == 405
    assert cli.delete(f"/api/sources/{vde}").status_code == 405
    http.get = lambda u, **kw: Fake()
    assert cli.post(f"/api/sources/{vde}/refresh-members").json() == {"added": 3}  # providers + publishers
    assert cli.post(f"/api/sources/{vde}/refresh-members").json() == {"added": 0}  # idempotent
    assert cli.post(f"/api/sources/{osv_g}/refresh-members").json() == {"added": 2}  # [EMPTY] skipped
    assert cli.post(f"/api/sources/{top['NVD']['id']}/refresh-members").status_code == 400
    http.get = real_get
    det = cli.get(f"/api/sources/{vde}").json()
    assert det["members_total"] == 3 and det["members_enabled"] == 3  # CERT@VDE: auto_enable
    assert {m["category"] for m in det["members"]} == {"CERT@VDE"}
    odet = cli.get(f"/api/sources/{osv_g}").json()
    assert odet["members_enabled"] == 0 and len(cli.get("/api/sources").json()) == 9  # OSV: new members off; list top only
    assert cli.put(f"/api/sources/{osv_g}", json={"auto_enable": True}).json()["options"] == {"auto_enable": True}
    assert cli.put(f"/api/sources/{top['NVD']['id']}", json={"auto_enable": True}).status_code == 400
    assert cli.put(f"/api/sources/{vde}", json={"name": "NVD"}).status_code == 409
    ids = {n: s["id"] for n, s in top.items()} | {m["name"]: m["id"] for m in det["members"] + odet["members"]}
    assert cli.get(f"/api/sources/{ids['WAGO']}").json()["parent"]["name"] == "CERT@VDE"

    # mirror: duplicates in a batch, re-sync, rejected removal, child rows replaced
    assert store.save_advisories(ids["NVD"], [nvd, dict(nvd, title="dup")]) == (1, 0)
    assert store.save_advisories(ids["NVD"], [nvd, {"id": "CVE-1999-1", "rejected": True}]) == (1, 1)
    store.save_advisories(ids["WAGO"], [csaf])
    store.save_advisories(ids["OSV PyPI"], [osv])
    with Session() as s:
        assert s.query(AdvisoryCpe).count() == 1 and s.query(Advisory).count() == 3

    # sources management
    assert cli.post(f"/api/sources/{ids['OSV PyPI']}/sync").status_code == 400  # disabled
    upd = cli.put(f"/api/sources/{ids['OSV PyPI']}", json={"enabled": True, "interval_hours": 12}).json()
    assert upd["interval_hours"] == 12 and upd["enabled"]
    assert cli.put(f"/api/sources/{vde}", json={"location": "http://bad"}).status_code == 400

    # inventory + local scan
    pid = cli.post("/api/products", json={"name": "Macchina A", "vendor": "Tecnip"}).json()["id"]
    rid = cli.post(f"/api/products/{pid}/releases", data={"version": "1.0"}, files={"file": ("b.json", json.dumps(CDX))}).json()["id"]
    assert cli.post(f"/api/products/{pid}/releases", data={"version": "x"}, files={"file": ("b.json", "{}")}).status_code == 400
    pfc = next(c for c in cli.get(f"/api/releases/{rid}").json()["components"] if c["name"] == "PFC200")
    nvd_feed.cpe_candidates = lambda *a, **kw: []
    sug = cli.get(f"/api/components/{pfc['id']}/cpe-suggestions").json()
    assert sug[0]["cpe"] == "cpe:2.3:o:wago:pfc_firmware" and sug[0]["source"] == "csaf"

    res = cli.post(f"/api/releases/{rid}/scan").json()
    assert res["new"] == 4, res
    fs = {(f["component"], f["advisory"]["id"]): f for f in cli.get(f"/api/releases/{rid}/findings").json()}
    assert {k: f["matched_by"] for k, f in fs.items()} == {
        ("PFC200", "VDE-2026-001"): "model",                 # order number vs CSAF model pattern
        ("PFC firmware 04.02.13", "VDE-2026-001"): "name",   # no cpe/model -> name fallback
        ("openssl 3.0.1", "CVE-2022-0778"): "cpe",           # 3.0.1 in [3.0.0, 3.0.2)
        ("Jinja2 2.4.1", "GHSA-462w-v97r-4m45"): "purl"}     # 2.4.1 < 2.10.1
    assert cli.post(f"/api/releases/{rid}/scan").json()["new"] == 0  # idempotent

    # version outside range -> no match; disabled source -> no match
    CDX["components"][1].update(version="3.0.8", cpe="cpe:2.3:a:openssl:openssl:3.0.8:*:*:*:*:*:*:*")
    rid2 = cli.post(f"/api/products/{pid}/releases", data={"version": "1.1"}, files={"file": ("b.json", json.dumps(CDX))}).json()["id"]
    cli.put(f"/api/sources/{ids['OSV PyPI']}", json={"enabled": False})
    res2 = cli.post(f"/api/releases/{rid2}/scan").json()
    assert res2["matches"] == 2, res2  # only the two CSAF hits
    cli.put(f"/api/sources/{vde}", json={"enabled": False})  # group off -> its members' data unused
    assert cli.post(f"/api/releases/{rid2}/scan").json()["matches"] == 0
    cli.put(f"/api/sources/{vde}", json={"enabled": True})
    assert cli.post(f"/api/sources/{ids['WAGO']}/sync").status_code == 200  # a member can be synced alone
    diff = cli.get(f"/api/releases/{rid}/diff/{rid2}").json()
    assert diff["changed"] == [{"vendor": "", "name": "openssl", "from": "3.0.1", "to": "3.0.8"}]

    # triage + VEX export
    fid = fs[("openssl 3.0.1", "CVE-2022-0778")]["id"]
    assert cli.put(f"/api/findings/{fid}", json={"status": "not_affected"}).status_code == 400
    assert cli.put(f"/api/findings/{fid}", json={"status": "not_affected", "justification": "code not reachable"}).status_code == 200
    v = next(v for v in cli.get(f"/api/releases/{rid}/export").json()["vulnerabilities"] if v["id"] == "CVE-2022-0778")
    assert v["analysis"] == {"state": "not_affected", "detail": "code not reachable"}
    assert v["ratings"][0] == {"method": "CVSSv31", "severity": "high", "score": 7.5, "vector": "CVSS:3.1/X"}

    # advisories page
    lst = cli.get("/api/advisories", params={"category": "CERT@VDE"}).json()
    assert lst["total"] == 1 and lst["items"][0]["id"] == "VDE-2026-001" and lst["items"][0]["findings"] == 4
    assert cli.get("/api/advisories", params={"q": "bn_mod"}).json()["total"] == 1
    assert cli.get("/api/advisories", params={"severity": "HIGH", "sort": "cvss"}).json()["total"] == 2
    count = lambda **p: cli.get("/api/advisories", params=p).json()["total"]  # noqa: E731
    assert count(severity="HIGH,N.D.") == 3 and count(cvss_min=9) == 1 and count(cvss_max=8, cvss_min=7) == 1
    assert count(cwe="78") == 1 and count(cwe="CWE-835") == 1 and count(vector="av:n") == 1
    assert count(q="remote") == 0 and count(q="remote", scope="all") == 1  # description only with scope=all
    assert count(q="CVE-2019-10906", scope="all") == 1 and count(q="jinja2 sandbox") == 1  # CVE list; all words
    assert count(with_findings=True) == 3 and count(published_from="2026-01-01", published_to="2026-01-01") == 1
    assert count(type="csaf") == 1
    srt = cli.get("/api/advisories", params={"sort": "cvss", "dir": "asc"}).json()["items"]
    assert [a["cvss"] for a in srt][:2] == [7.5, 9.8]
    assert [a["severity"] for a in cli.get("/api/advisories", params={"sort": "severity"}).json()["items"]][-1] == ""
    summ = cli.get("/api/advisories/summary").json()
    assert summ["categories"] == {"Database nazionale": 1, "CERT@VDE": 1, "Open source": 1}, summ
    pk = lst["items"][0]["pk"]
    det = cli.get(f"/api/advisories/{pk}").json()
    assert det["remediation"] == "Update to FW 05" and len(det["findings"]) == 4 and det["related"] == []
    nvd_pk = cli.get("/api/advisories", params={"q": "CVE-2022-0778"}).json()["items"][0]["pk"]
    assert cli.get(f"/api/advisories/{nvd_pk}").json()["cpe_matches"][0]["ee"] == "3.0.2"

    # KEV + EPSS: sync through the scheduler functions, then visible on advisories and findings
    import gzip
    KEV = {"catalogVersion": "x", "vulnerabilities": [
        {"cveID": "CVE-2022-0778", "dateAdded": "2026-01-05", "dueDate": "2026-01-26",
         "knownRansomwareCampaignUse": "Known", "requiredAction": "Patch"},
        {"cveID": "CVE-2026-1", "dateAdded": "2026-02-01", "dueDate": "2026-02-22", "knownRansomwareCampaignUse": "Unknown"}]}
    EPSS = gzip.compress(b"#model_version:v2026.06.15,score_date:2026-12-08T12:00:19Z\ncve,epss,percentile\n"
                         b"CVE-2022-0778,0.5,0.97\nCVE-2019-10906,0.01,0.40\n")
    assert cve_info.parse_epss(EPSS) == ("2026-12-08T12:00:19Z", [{"cve": "CVE-2022-0778", "epss": 0.5, "epss_pct": 0.97},
                                                                {"cve": "CVE-2019-10906", "epss": 0.01, "epss_pct": 0.4}])

    class Resp:
        def __init__(self, status, body):
            self.status_code, self.body, self.headers = status, body, {"etag": "e1"}
            self.content = body

        def json(self):
            return self.body

    feed = {"kev": Resp(200, KEV), "epss": Resp(200, EPSS)}
    http.get = lambda u, headers=None, **kw: Resp(304, b"") if headers else feed["kev" if u.endswith(".json") else "epss"]
    with Session() as s:
        kev_src, epss_src = (s.scalar(select(Source).where(Source.type == t)) for t in ("kev", "epss"))
    assert tasks.sync_epss(epss_src) == ("e1", "2 punteggi EPSS del 2026-12-08")
    assert tasks.sync_kev(kev_src) == ("e1", "2 CVE sfruttate attivamente, 0 rimosse")
    assert tasks.sync_kev(type("S", (), {"id": kev_src.id, "location": KEV_URL, "watermark": "e1"})())[1] == "catalogo invariato"
    with Session() as s:
        i = s.get(CveInfo, "CVE-2022-0778")
        assert (i.kev_added, i.kev_ransomware, i.epss, i.epss_pct) == ("2026-01-05", True, 0.5, 0.97)  # both kept
        assert s.get(CveInfo, "CVE-2026-1").epss is None
    assert count(kev=True) == 2  # CVE-2026-1 is in the CVE list of the CSAF advisory
    assert count(epss_min=0.1) == 1 and count(epss_min=0.005) == 2  # 0.01 via the OSV alias
    KEV["vulnerabilities"].pop()  # withdrawn from the catalog -> unflagged
    assert tasks.sync_kev(kev_src)[1] == "1 CVE sfruttate attivamente, 1 rimosse"
    http.get = real_get
    adv = cli.get("/api/advisories", params={"kev": True}).json()
    assert adv["total"] == 1 and adv["items"][0]["kev"] and adv["items"][0]["epss"] == 0.5
    assert cli.get("/api/advisories", params={"sort": "epss"}).json()["items"][0]["id"] == "CVE-2022-0778"
    det = cli.get(f"/api/advisories/{nvd_pk}").json()
    assert det["kev_due"] == "2026-01-26" and det["cve_info"][0]["kev_action"] == "Patch"
    f = next(f for f in cli.get(f"/api/releases/{rid}/findings").json() if f["advisory"]["id"] == "GHSA-462w-v97r-4m45")
    assert f["advisory"]["epss"] == 0.01 and not f["advisory"]["kev"]  # via OSV alias CVE-2019-10906
    srcs = {s["name"]: s for s in cli.get("/api/sources").json()}
    assert srcs["CISA KEV"]["advisories"] == 1 and srcs["FIRST EPSS"]["advisories"] == 2

    # ENISA EUVD KEV dump: CISA entries + ENISA's own EU KEV; no ETag -> unchanged file recognised by hash
    EUVD = [{"cveId": "CVE-2019-10906", "euvdId": "EUVD-2019-0042", "dateAdded": "2025-03-01", "sources": ["eukev_kev"]},
            {"cveId": "CVE-2022-0778", "euvdId": "EUVD-2022-0778", "dateAdded": "2026-01-05", "sources": ["cisa_kev"]}]
    assert cve_info.parse_euvd_kev(EUVD)[0] == {"cve": "CVE-2019-10906", "euvd_id": "EUVD-2019-0042",
                                               "euvd_added": "2025-03-01", "euvd_sources": "eukev_kev"}
    http.get = lambda u, **kw: Resp(200, json.dumps(EUVD).encode())
    with Session() as s:
        eu_src = s.scalar(select(Source).where(Source.type == "euvd_kev"))
    wm, msg = tasks.sync_euvd_kev(eu_src)
    assert msg == "2 CVE sfruttate (1 nell'EU KEV di ENISA), 0 rimosse", msg
    assert tasks.sync_euvd_kev(type("S", (), {"id": eu_src.id, "location": "x", "watermark": wm})())[1] == "dump invariato"
    assert count(eukev=True) == 1 and count(kev=True) == 2  # GHSA via alias: exploited for ENISA only
    f = next(f for f in cli.get(f"/api/releases/{rid}/findings").json() if f["advisory"]["id"] == "GHSA-462w-v97r-4m45")
    assert f["advisory"]["eukev"] and f["advisory"]["eukev_added"] == "2025-03-01" and f["advisory"]["euvd_ids"] == ["EUVD-2019-0042"]
    assert cli.get("/api/sources").json() and {s["name"]: s for s in cli.get("/api/sources").json()}["ENISA EUVD KEV"]["advisories"] == 2
    EUVD.pop(0)  # left the dump -> unflagged, the EUVD id stays
    assert tasks.sync_euvd_kev(eu_src)[1] == "1 CVE sfruttate (0 nell'EU KEV di ENISA), 1 rimosse"
    with Session() as s:
        i = s.get(CveInfo, "CVE-2019-10906")
        assert (i.euvd_added, i.euvd_sources, i.euvd_id) == ("", "", "EUVD-2019-0042")
    http.get = real_get
    assert srcs["CERT@VDE"]["advisories"] == 1 and srcs["CERT@VDE"]["members_enabled"] == 3  # summed over members

    # source page: group detail with members' advisories, findings; advisories filter by group
    g = cli.get(f"/api/sources/{vde}").json()
    assert g["recent"][0]["id"] == "VDE-2026-001" and g["recent"][0]["group"] == "CERT@VDE" and g["findings"] == 4
    assert g["severities"] and cli.get("/api/advisories", params={"source_id": vde}).json()["total"] == 1
    assert cli.post(f"/api/sources/{vde}/members", json={"enabled": False, "ids": [ids["ifm"]]}).json() == {"changed": 1}
    assert cli.get(f"/api/sources/{vde}").json()["members_enabled"] == 2
    assert cli.post(f"/api/sources/{vde}/members", json={"enabled": True}).json() == {"changed": 3}
    assert cli.get("/api/sources/999999").status_code == 404

# scheduler: a due group refreshes its list and syncs its enabled members; members have no schedule of their own
calls = []
real_csaf = runner.SYNC["csaf"]
runner.SYNC["csaf"] = lambda src: calls.append(src.name) or ("wm", "1 advisory aggiornati")
http.get = lambda u, **kw: Fake()
with Session() as s:
    for x in s.query(Source):
        x.enabled = x.name in ("CERT@VDE", "WAGO", "ifm")
        x.status, x.next_run_at = "ok", None
    s.commit()
sid = scheduler.due_source()
assert sid == vde
runner.run(sid)
with Session() as s:
    src, wago = s.get(Source, sid), s.get(Source, ids["WAGO"])
    assert sorted(calls) == ["WAGO", "ifm"] and src.status == "ok" and src.next_run_at, (calls, src.message)
    assert src.message.startswith("2 membri attivi: 2 ok"), src.message
    assert wago.status == "ok" and wago.watermark == "wm" and wago.next_run_at is None
    assert s.get(Source, ids["Weidmueller"]).status == "ok"  # disabled member untouched
assert scheduler.due_source() is None
scheduler.request(ids["WAGO"])  # "Sincronizza ora" on a member: runs alone, logged under its group
assert scheduler.due_source() == ids["WAGO"]
runner.run(ids["WAGO"])
with Session() as s:
    assert s.scalars(select(SyncLog).order_by(SyncLog.id.desc())).first().source_name == "CERT@VDE › WAGO"
    assert s.get(Source, ids["WAGO"]).next_run_at is None
runner.SYNC["csaf"], http.get = real_csaf, real_get

# NVD full download: a crash after page 1 resumes from page 2, final watermark = original start time
real_pages, pages_seen = nvd_feed.pages, []


def fake_pages(url, watermark, offset=0, key=""):
    for done in (2000, 4000, 5000):
        if done > offset:
            pages_seen.append(done)
            if done == 4000 and offset == 0:
                raise RuntimeError("connessione persa")
            yield [], done, 5000


nvd_feed.pages = fake_pages
with Session() as s:
    nid = s.scalar(select(Source.id).where(Source.type == "nvd"))
    s.get(Source, nid).watermark = ""
    s.commit()
runner.run(nid)
with Session() as s:
    src = s.get(Source, nid)
    assert src.status == "errore" and src.watermark.startswith("full|") and src.watermark.endswith("|2000"), src.watermark
    started = src.watermark.split("|")[1]
runner.run(nid)
with Session() as s:
    src = s.get(Source, nid)
    assert src.status == "ok" and src.watermark == started and pages_seen == [2000, 4000, 4000, 5000], pages_seen
nvd_feed.pages = real_pages

# stop: a running sync stops at its next progress step; partial work and a log entry remain
import threading  # noqa: E402
import time  # noqa: E402

step = threading.Event()


def slow_pages(url, watermark, offset=0, key=""):
    for done in range(offset + 2000, 20001, 2000):
        step.set()
        time.sleep(0.05)
        yield [], done, 20000


nvd_feed.pages = slow_pages
with Session() as s:
    s.get(Source, nid).watermark = ""
    s.commit()
runner.running["id"] = nid
t = threading.Thread(target=runner.run, args=(nid,))
t.start()
step.wait()
assert runner.stop_source(nid) == "stopping"
t.join(5)
runner.running["id"] = None
nvd_feed.pages = real_pages
with Session() as s:
    src = s.get(Source, nid)
    assert src.status == "interrotto" and src.watermark.startswith("full|") and not src.watermark.endswith("|20000"), src.watermark

with TestClient(app) as cli:
    log = cli.get("/api/sync-log").json()
    assert log[0]["status"] == "interrotto" and log[0]["source_name"] == "NVD" and log[0]["ended_at"]
    assert {x["status"] for x in cli.get("/api/sync-log", params={"source_id": nid}).json()} == {"ok", "errore", "interrotto"}
    # queued -> stop removes it from the queue; nothing to stop -> 409
    cli.put(f"/api/sources/{nid}", json={"enabled": True})
    cli.post(f"/api/sources/{nid}/sync")
    assert cli.post(f"/api/sources/{nid}/stop").json() == {"result": "dequeued"}
    assert cli.post(f"/api/sources/{nid}/stop").status_code == 409
    assert nid in cli.post("/api/sources/sync-all").json()["queued"]
    trig = runner.SYNC["nvd"]
    runner.SYNC["nvd"] = lambda src: ("wm2", "ok")
    runner.run(nid)
    runner.SYNC["nvd"] = trig
    assert cli.get("/api/sync-log").json()[0]["trigger"] == "manuale"

    # NVD API key: validated against NVD, stored, never returned
    real_check = nvd_feed.check_key
    nvd_feed.check_key = lambda url, key: key != "00000000-0000-0000-0000-000000000000"
    assert cli.put(f"/api/sources/{nid}", json={"api_key": "00000000-0000-0000-0000-000000000000"}).status_code == 400
    assert cli.put(f"/api/sources/{nid}", json={"api_key": "bad key!"}).status_code == 400
    r = cli.put(f"/api/sources/{nid}", json={"api_key": " 11111111-2222-3333-4444-555555555555 "}).json()
    assert r["api_key"] is True and r["api_key_origin"] == "fonte" and "5555" not in json.dumps(r)
    assert "5555" not in cli.get("/api/sources").text
    with Session() as s:
        assert s.get(Source, nid).api_key == "11111111-2222-3333-4444-555555555555"
    kev_id = next(x["id"] for x in cli.get("/api/sources").json() if x["type"] == "kev")
    assert cli.put(f"/api/sources/{kev_id}", json={"api_key": "11111111-2222-3333-4444-555555555555"}).status_code == 400
    assert cli.put(f"/api/sources/{nid}", json={"api_key": ""}).json()["api_key"] is False
    nvd_feed.check_key = real_check

# an invalid key gives a readable error, not a bare 404
http.get = lambda *a, **kw: (_ for _ in ()).throw(httpx.HTTPStatusError(
    "404", request=None, response=httpx.Response(404, headers={"message": "Invalid apiKey."})))
try:
    nvd_feed.api_get("u", {}, "k")
    raise AssertionError
except nvd_feed.InvalidApiKey:
    pass
http.get = real_get
print("ok")
