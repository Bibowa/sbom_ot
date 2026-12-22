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
os.environ["ADMIN_PASSWORD"] = "admin-pass"

from fastapi.testclient import TestClient  # noqa: E402

from app.feeds import csaf as csaf_feed, cve_info, hms as hms_feed, http, nvd as nvd_feed, osv as osv_feed  # noqa: E402
from app.api.auth import check_password, hash_password  # noqa: E402
from app.matching import cpe, purl, versions  # noqa: E402
from app.matching.normalize import key, order_matches  # noqa: E402
from app.services import sbom  # noqa: E402
from app.sync import runner, scheduler, store, tasks  # noqa: E402
import httpx  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app.config.sources import KEV_URL  # noqa: E402
from app.db import Advisory, AdvisoryCpe, Component, Customer, CveInfo, Finding, Session, Source, SyncLog  # noqa: E402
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
                         "product_identification_helper": {"cpe": "cpe:2.3:o:wago:pfc_firmware:*:*:*:*:*:*:*:*"}}},
            {"product": {"product_id": "D2", "name": "CC100", "product_identification_helper": {"model_numbers": ["0751-9301"]}}}]}],
            "relationships": [{"product_reference": "F1", "relates_to_product_reference": "D1",
                               "full_product_name": {"product_id": "R1", "name": "PFC firmware on PFC200"}}],
            "product_groups": [{"group_id": "G1", "product_ids": ["R1", "D2"]}]},
        "vulnerabilities": [{"cve": "CVE-2026-1", "cwe": {"id": "CWE-78"},
                             "remediations": [{"category": "vendor_fix", "details": "Update to FW 05", "product_ids": ["R1"]},
                                              {"category": "vendor_fix", "details": "Update CC100 to FW 06", "product_ids": ["D2"]},
                                              {"category": "mitigation", "details": "Block port 80", "group_ids": ["G1"]}],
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
assert check_password("pw", hash_password("pw")) and not check_password("pw2", hash_password("pw"))
import runpy  # noqa: E402
runpy.run_module("app.services.devices", run_name="__main__")  # device matching rules
runpy.run_module("app.services.proneta", run_name="__main__")  # PRONETA scans merge
runpy.run_module("app.services.remedy", run_name="__main__")  # remediation product rules
fmt, comps = sbom.parse(CDX)
assert fmt == "CycloneDX 1.5" and [c["name"] for c in comps] == ["PFC200", "PFC firmware", "openssl", "Jinja2"]
assert comps[0]["model"] == "750-8212" and comps[0]["vendor"] == "WAGO GmbH"
assert sbom.parse(SPDX)[1][0]["purl"] == "pkg:generic/zlib@1.2.11"
assert cpe.with_version("cpe:2.3:o:wago:pfc_firmware", "04.02.13") == "cpe:2.3:o:wago:pfc_firmware:04.02.13:*:*:*:*:*:*:*"
assert cpe.bases("cpe:2.3:h:siemens:scalance_xb208:4.3:*:*:*:*:*:*:*") == [
    "cpe:2.3:h:siemens:scalance_xb208", "cpe:2.3:o:siemens:scalance_xb208_firmware"]  # hardware CPE also finds its firmware
assert cpe.bases("cpe:2.3:o:wago:pfc_firmware:04.02.13") == ["cpe:2.3:o:wago:pfc_firmware"]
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
assert csaf["cvss"] == 9.8 and csaf["remediation"] == "Update to FW 05\n\nUpdate CC100 to FW 06\n\nBlock port 80" and csaf["description"] == "Remote code execution"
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
    # ---- login: everything but login/logout needs a session; admins alone change sources, doc types, users
    assert cli.get("/api/products").status_code == 401 and cli.get("/api/auth/me").status_code == 401
    assert cli.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    assert cli.post("/api/auth/login", json={"username": "admin", "password": "admin-pass"}).json()["is_admin"]
    assert cli.get("/api/auth/me").json()["username"] == "admin"
    assert cli.post("/api/users", json={"username": "op", "password": "short"}).status_code == 400
    op = cli.post("/api/users", json={"username": "op", "password": "op-pass-1"}).json()
    assert cli.post("/api/users", json={"username": "op", "password": "op-pass-1"}).status_code == 409
    admin_id = cli.get("/api/auth/me").json()["id"]
    assert cli.put(f"/api/users/{admin_id}", json={"permissions": ["portfolio"]}).status_code == 400  # last admin
    assert op["permissions"] == ["portfolio"] and not op["is_admin"]
    assert cli.put(f"/api/users/{op['id']}", json={"permissions": ["nope"]}).status_code == 400
    assert cli.put(f"/api/users/{op['id']}", json={"username": "admin"}).status_code == 409
    assert {p["key"] for p in cli.get("/api/auth/permissions").json()} == {"portfolio", "customers", "pso", "sources", "documents", "users"}
    ro = cli.post("/api/users", json={"username": "ro", "password": "ro-pass-1", "permissions": []}).json()
    assert cli.put(f"/api/users/{ro['id']}", json={"username": "lettore"}).json()["username"] == "lettore"
    with TestClient(app) as reader:  # no permissions: reads everything, writes nothing
        reader.post("/api/auth/login", json={"username": "lettore", "password": "ro-pass-1"})
        assert reader.get("/api/products").status_code == 200
        assert reader.post("/api/products", json={"name": "x"}).status_code == 403
        assert reader.put("/api/auth/password", json={"old": "ro-pass-1", "new": "ro-pass-2"}).status_code == 200
    cli.delete(f"/api/users/{ro['id']}")
    assert cli.delete(f"/api/users/{admin_id}").status_code == 400  # self
    with TestClient(app) as other:
        other.post("/api/auth/login", json={"username": "op", "password": "op-pass-1"})
        assert other.get("/api/sources").status_code == 200 and other.get("/api/doc-types").status_code == 200
        assert other.post("/api/doc-types", json={"name": "x"}).status_code == 403
        assert other.post("/api/customers", json={"name": "x"}).status_code == 403
        assert other.post("/api/notifications/1/send").status_code == 403
        assert other.post("/api/sources/sync-all").status_code == 403 and other.get("/api/users").status_code == 403
        assert other.put("/api/auth/password", json={"old": "bad", "new": "op-pass-2"}).status_code == 400
        assert other.put("/api/auth/password", json={"old": "op-pass-1", "new": "op-pass-2"}).status_code == 200
        cli.put(f"/api/users/{op['id']}", json={"password": "op-pass-3"})  # reset: logged out everywhere
        assert other.get("/api/auth/me").status_code == 401
        other.post("/api/auth/login", json={"username": "op", "password": "op-pass-3"})
        other.post("/api/auth/logout")
        assert other.get("/api/auth/me").status_code == 401
    assert cli.delete(f"/api/users/{op['id']}").json() == {"ok": True}

    # ---- version: dev build, no GitHub call; release tags compare numerically
    v = cli.get("/api/version").json()
    assert v["current"] == "dev" and v["latest"] is None and not v["update_available"]
    from app.api import version as ver
    assert ver.newer("v1.10.0", "v1.9.2") and not ver.newer("v1.2.0", "v1.2.0") and not ver.newer("v9.0.0", "dev")
    assert cli.post("/api/version/update").status_code == 400  # nothing newer
    # a release build that sees v1.1.0: the request goes to the updater's folder, once
    import tempfile
    import time
    from pathlib import Path
    ver.UPDATES_DIR, ver.APP_VERSION = tempfile.mkdtemp(), "v1.0.0"
    ver._cache.update(at=time.time(), release={"tag": "v1.1.0", "url": "u", "published_at": None})
    assert cli.post("/api/version/update").json()["updater"]["state"] == "running"
    assert (Path(ver.UPDATES_DIR) / "request").read_text() == "v1.1.0"
    assert cli.post("/api/version/update").status_code == 409
    ver.UPDATES_DIR, ver.APP_VERSION = "/nonexistent", "dev"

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
    pfw = next(c for c in cli.get(f"/api/releases/{rid}").json()["components"] if c["name"] == "PFC firmware")
    assert pfw["parent_id"] == pfc["id"] and pfc["parent_id"] is None  # SBOM nesting kept: firmware under its device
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
    pf = cli.get("/api/portfolio/findings").json()  # latest revision of every object
    assert {(f["component"], f["advisory"]["id"]) for f in pf} >= set(fs) and all(f["product"] and f["kind"] for f in pf)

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

    # inventory object page: fields, summaries, component detail, resolution timestamps
    assert cli.put(f"/api/products/{pid}", json={"name": "Macchina A", "kind": "astronave"}).status_code == 400
    upd = cli.put(f"/api/products/{pid}", json={"name": "Macchina A", "kind": "impianto", "order_ref": "C-2026-01",
                                                "notes": "linea 1"}).json()
    assert (upd["kind"], upd["order_ref"], upd["notes"]) == ("impianto", "C-2026-01", "linea 1")

    # documents: types + template, required per object, upload/download of the filled-in file
    man = cli.post("/api/doc-types", json={"name": "Manuale d'uso"}).json()["id"]
    dc = cli.post("/api/doc-types", json={"name": "Dichiarazione CE"}).json()["id"]
    assert cli.post("/api/doc-types", json={"name": "Manuale d'uso"}).status_code == 409
    cli.post(f"/api/doc-types/{dc}/template", files={"file": ("dich ce.docx", b"TPL", "application/msword")})
    t = cli.get(f"/api/doc-types/{dc}/template")
    assert t.content == b"TPL" and "dich%20ce.docx" in t.headers["content-disposition"]
    assert cli.put(f"/api/products/{pid}", json={"name": "Macchina A", "kind": "impianto", "documents": [999]}).status_code == 400
    cli.put(f"/api/products/{pid}", json={"name": "Macchina A", "kind": "impianto", "order_ref": "C-2026-01",
                                          "notes": "linea 1", "documents": [man, dc]})
    assert cli.get(f"/api/products/{pid}/documents/{dc}").status_code == 404  # required, not uploaded yet
    cli.post(f"/api/products/{pid}/documents/{dc}", files={"file": ("ce firmata.pdf", b"PDF", "application/pdf")})
    assert cli.get(f"/api/products/{pid}/documents/{dc}").content == b"PDF"
    docs = {d["name"]: d for d in cli.get(f"/api/products/{pid}").json()["documents"]}
    assert docs["Dichiarazione CE"]["file_name"] == "ce firmata.pdf" and not docs["Manuale d'uso"]["file_name"]
    assert docs["Dichiarazione CE"]["template_name"] == "dich ce.docx"
    assert cli.delete(f"/api/doc-types/{dc}").status_code == 409  # an object holds its file
    cli.put(f"/api/products/{pid}", json={"name": "Macchina A", "kind": "impianto", "order_ref": "C-2026-01",
                                          "notes": "linea 1"})  # no documents key: they stay
    assert len(cli.get(f"/api/products/{pid}").json()["documents"]) == 2
    assert {t["id"]: t["uses"] for t in cli.get("/api/doc-types").json()} == {man: 1, dc: 1}
    assert next(p for p in cli.get("/api/products").json() if p["id"] == pid)["documents"] == {"required": 2, "uploaded": 1}
    cli.delete(f"/api/products/{pid}/documents/{dc}/file")
    assert cli.delete(f"/api/doc-types/{dc}").status_code == 200
    assert [d["name"] for d in cli.get(f"/api/products/{pid}").json()["documents"]] == ["Manuale d'uso"]
    tmp = cli.post("/api/products", json={"name": "Temp", "documents": [man]}).json()["id"]
    cli.post(f"/api/products/{tmp}/documents/{man}", files={"file": ("m.pdf", b"M")})
    assert cli.delete(f"/api/products/{tmp}").status_code == 200  # its documents go with it

    # PRONETA tool: two scans -> one SBOM; a second scan merged into the same revision adds only new devices
    head = "sep=;\n\"Online Topology\"\n#;Name;Device Type;IP Address;Subnet Mask;MAC Address;Role;IO Controller;Vendor;Order Number;Firmware\n"
    scan1 = head + "1;plc;CPU 1516;10.0.0.1;255.0.0.0;28:63:36:AA:00:01;Controller;;Siemens AG;6ES7516-3AN02-0AB0;V3.0.1\n"
    scan2 = scan1 + "2;plc;CPU 1516;10.0.0.1;255.0.0.0;28:63:36:AA:00:02;Controller;;Siemens AG;6ES7516-3AN02-0AB0;V3.0.1\n"
    res = cli.post("/api/tools/proneta", files=[("files", ("s1.csv", scan1.encode())), ("files", ("s2.csv", scan2.encode()))]).json()
    assert len(res["devices"]) == 2 and res["devices"][0]["scans"] == ["s1.csv", "s2.csv"], res["devices"]
    assert cli.post("/api/tools/proneta", files=[("files", ("x.csv", b"a;b"))]).status_code == 400
    pn = cli.post("/api/products", json={"name": "Linea PN"}).json()["id"]
    one = cli.post("/api/tools/proneta", files=[("files", ("s1.csv", scan1.encode()))]).json()["bom"]
    up = lambda bom, **kw: cli.post(f"/api/products/{pn}/releases", data={"version": "r1", **kw}, files={"file": ("b.json", json.dumps(bom))})
    assert up(one).json()["added"] == 2                                      # device + firmware
    assert up(res["bom"]).status_code == 409                                 # same revision without merge
    m = up(res["bom"], merge="true").json()
    assert (m["added"], m["skipped"], m["components"]) == (2, 2, 4), m       # only the second CPU (+ firmware)
    cs = cli.get(f"/api/releases/{m['id']}").json()["components"]
    assert {c["ref"] for c in cs} >= {"pn-286336AA0001", "pn-286336AA0002"} and all(c["tag"] == "plc 10.0.0.1" for c in cs)
    assert cli.delete(f"/api/products/{pn}").status_code == 200

    # device catalog + matching engine (rules: services/devices.py, self-check there)
    pfcs = lambda: [c for r in (rid, rid2) for c in cli.get(f"/api/releases/{r}").json()["components"] if c["name"] == "PFC200"]
    assert {(c["device_status"], c["device_id"]) for c in pfcs()} == {("new", None)}  # imported with an empty catalog
    rv = cli.get("/api/device-review").json()
    assert {x["component"] for x in rv} == {"PFC200"} and rv[0]["candidates"] == []
    dev = cli.post("/api/devices", json={"name": "PFC200", "vendor": "WAGO", "model": "750-8212",
                                         "cpe": "cpe:2.3:h:wago:pfc200:-:*:*:*:*:*:*:*"}).json()
    assert dev["uid"] == "750-8212"
    assert {(c["device_status"], c["device_id"]) for c in pfcs()} == {("auto", dev["id"])}  # pending ones resolved
    assert cli.get("/api/device-review").json() == []
    assert cli.post("/api/devices", json={"name": "Altro", "uid": "750-8212"}).status_code == 409
    assert cli.post("/api/devices", json={"name": " "}).status_code == 400
    hmi = cli.post("/api/devices", json={"name": "Pannello HMI-01", "vendor": "Tecnip"}).json()
    assert hmi["uid"] == "TECNIP-PANNELLO-HMI-01"  # no order number: generated identifier
    did = dev["id"]
    assert cli.post(f"/api/devices/{did}/photo", files={"file": ("x.svg", b"<svg/>", "image/svg+xml")}).status_code == 400
    assert cli.get(f"/api/devices/{did}/photo").status_code == 404
    assert cli.post(f"/api/devices/{did}/photo", files={"file": ("p.png", b"PNG", "image/png")}).json()["photo_at"]
    ph = cli.get(f"/api/devices/{did}/photo")
    assert ph.content == b"PNG" and ph.headers["content-type"] == "image/png" and ph.headers["x-content-type-options"] == "nosniff"
    det = cli.get(f"/api/devices/{did}").json()
    assert det["cpe"].startswith("cpe:2.3:h:wago") and "photo" not in det
    assert {u["product_id"] for u in det["used_in"]} == {pid} and len(det["used_in"]) == 2
    assert cli.get(f"/api/components/{pfcs()[0]['id']}").json()["device"]["photo_type"] == "image/png"  # shown on its page
    # a link, not a lookup: it stays when the device's order number changes
    cli.put(f"/api/devices/{did}", json={"name": "PFC200", "vendor": "WAGO", "model": "", "uid": "750-8212"})
    assert len(cli.get(f"/api/devices/{did}").json()["used_in"]) == 2
    # device components added by hand: identifier as code, similar name, new (twice)
    add = lambda name, model="": cli.post(f"/api/releases/{rid}/components", json={
        "type": "device", "name": name, "vendor": "Tecnip", "model": model}).json()["id"]
    a1, a2, a3, a4 = add("HMI linea B", "tecnip-pannello-hmi-01"), add("Pannello HMI-02"), add("Moxa NPort 5150"), add("Moxa NPort 5150")
    comp = lambda cid: cli.get(f"/api/components/{cid}").json()
    assert (comp(a1)["device_id"], comp(a2)["device_status"], comp(a3)["device_status"]) == (hmi["id"], "review", "new")
    rv = {x["component_id"]: x for x in cli.get("/api/device-review").json()}
    assert set(rv) == {a2, a3, a4} and rv[a2]["candidates"][0]["id"] == hmi["id"] and "simile" in rv[a2]["candidates"][0]["reason"]
    assert cli.post("/api/device-review/create-new").json() == {"created": 1}  # the second Moxa joins the first
    assert comp(a3)["device_id"] == comp(a4)["device_id"] and (comp(a3)["device_status"], comp(a4)["device_status"]) == ("manual", "auto")
    cli.put(f"/api/components/{a2}/device", json={"action": "link", "device_id": hmi["id"]})
    assert (comp(a2)["device_id"], comp(a2)["device_status"]) == (hmi["id"], "manual")
    cli.put(f"/api/components/{a2}/device", json={"action": "ignore"})
    assert (comp(a2)["device_id"], comp(a2)["device_status"]) == (None, "ignored")
    assert cli.put(f"/api/components/{a2}/device", json={"action": "x"}).status_code == 400
    assert cli.get("/api/device-review").json() == []
    # deleting a device gives its components back to the engine
    cli.delete(f"/api/devices/{comp(a3)['device_id']}")
    assert comp(a3)["device_status"] == comp(a4)["device_status"] == "new"
    # create from a component: linked to it, CPE without version
    nd = cli.post(f"/api/components/{a3}/device").json()
    assert nd["created"] and comp(a3)["device_id"] == nd["id"] and "Macchina A" in nd["description"]
    again = cli.post(f"/api/components/{a3}/device").json()
    assert not again["created"] and again["id"] == nd["id"]
    oss = next(c for c in cli.get(f"/api/releases/{rid}").json()["components"] if c["name"] == "openssl")
    assert cli.post(f"/api/components/{oss['id']}/device").status_code == 400  # only device components make devices
    sw = cli.post(f"/api/releases/{rid}/components", json={"type": "device", "name": "Switch X", "vendor": "Acme",
                                                            "cpe": "cpe:2.3:h:acme:switch_x:1.0:*:*:*:*:*:*:*"}).json()["id"]
    assert cli.post(f"/api/components/{sw}/device").json()["cpe"] == "cpe:2.3:h:acme:switch_x"  # version dropped
    for cid in (a1, a2, a3, a4, sw):
        cli.delete(f"/api/components/{cid}")
    for d in cli.get("/api/devices").json():
        cli.delete(f"/api/devices/{d['id']}")
    assert cli.get("/api/devices").json() == [] and {c["device_status"] for c in pfcs()} == {"new"}
    det = cli.get(f"/api/products/{pid}").json()
    r1 = next(r for r in det["releases"] if r["id"] == rid)
    assert r1["components"] == len(CDX["components"]) + 1 and r1["resolved"] == 1 and sum(r1["open"].values()) == 3, r1
    comp = cli.get(f"/api/components/{fs[('openssl 3.0.1', 'CVE-2022-0778')]['component_id']}").json()
    assert comp["product"]["id"] == pid and [f["advisory"]["id"] for f in comp["findings"]] == ["CVE-2022-0778"]
    f0 = comp["findings"][0]
    assert f0["created_at"] and f0["resolved_at"]
    cli.put(f"/api/findings/{fid}", json={"status": "affected"})
    assert cli.get(f"/api/components/{f0['component_id']}").json()["findings"][0]["resolved_at"] is None
    cli.put(f"/api/findings/{fid}", json={"status": "not_affected", "justification": "code not reachable"})
    oc = next(c for c in cli.get(f"/api/releases/{rid}").json()["components"] if c["name"] == "openssl")
    assert oc["findings"] == 1 and oc["open_findings"] == 0
    # identifiers edited -> that component alone is rescanned: a firmware without CPE gets the NVD hit once it has one
    fw = next(c for c in cli.get(f"/api/releases/{rid2}").json()["components"] if c["name"] == "openssl")
    status_before = cli.get(f"/api/releases/{rid2}").json()["scan_status"]
    res = cli.put(f"/api/components/{fw['id']}", json={"cpe": "cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*"}).json()
    assert res["new_findings"] == 1, res  # 3.0.1 is in CVE-2022-0778's range
    # every field is editable; the CPE version follows the component's, untriaged findings that no longer match go
    cli.put(f"/api/components/{fw['id']}", json={"version": "3.0.1"})  # CPE (3.0.1) already says so: unchanged
    res = cli.put(f"/api/components/{fw['id']}", json={"version": "3.0.2", "vendor": "OpenSSL", "tag": "srv-01"}).json()
    assert res["cpe"].split(":")[5] == "3.0.2" and res["removed_findings"] == 1 and (res["vendor"], res["tag"]) == ("OpenSSL", "srv-01"), res
    assert cli.put(f"/api/components/{fw['id']}", json={"version": fw["version"], "vendor": fw["vendor"], "tag": "",
                                                          "cpe": "cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*"}).json()["new_findings"] == 1
    assert cli.put(f"/api/components/{fw['id']}", json={"name": " "}).status_code == 400
    assert cli.get(f"/api/releases/{rid2}").json()["scan_status"] == status_before  # revision status untouched
    # device and its firmware are one unit: the version moves on both, each keeps its own CPE
    tp = cli.post("/api/products", json={"name": "Coppie"}).json()["id"]
    fwc = {"type": "firmware", "bom-ref": "pn-1-fw", "name": "SW firmware", "version": "V4.5"}
    old = {"type": "device", "bom-ref": "d2", "name": "Drive", "version": "HW2",
           "components": [{"type": "firmware", "bom-ref": "f2", "name": "Drive fw", "version": "1.0"}]}
    tr = cli.post(f"/api/products/{tp}/releases", data={"version": "1"}, files={"file": ("t.json", json.dumps(
        {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
            {"type": "device", "bom-ref": "pn-1", "name": "SW", "version": "V4.5", "components": [fwc]}, old]}))}).json()["id"]
    pair = lambda: {c["name"]: (c["id"], c["version"], c["cpe"]) for c in cli.get(f"/api/releases/{tr}").json()["components"]}  # noqa: E731
    did, fid2 = pair()["SW"][0], pair()["SW firmware"][0]
    put = lambda i, **kw: cli.put(f"/api/components/{i}", json=kw)  # noqa: E731
    full_cpe = lambda p, v: f"cpe:2.3:o:acme:{p}:{v}:*:*:*:*:*:*:*"  # noqa: E731
    put(did, cpe="cpe:2.3:h:acme:sw")
    assert pair()["SW"][2].startswith("cpe:2.3:h:acme:sw:V4.5:") and pair()["SW firmware"][2] == ""  # not copied
    put(fid2, cpe=full_cpe("sw_firmware", "V4.5"))
    put(did, version="V4.6")
    assert pair()["SW firmware"][1:] == ("V4.6", full_cpe("sw_firmware", "V4.6")) and pair()["SW"][2].startswith("cpe:2.3:h:acme:sw:V4.6:")
    put(fid2, version="V4.7")  # from the firmware too
    assert pair()["SW"][1] == "V4.7" and pair()["SW"][2].startswith("cpe:2.3:h:acme:sw:V4.7:")
    put(did, cpe=full_cpe("sw_firmware", "V4.7"))  # same CPE by choice, then one changes: the other stays
    put(did, cpe="cpe:2.3:h:acme:sw")
    assert pair()["SW firmware"][2] == full_cpe("sw_firmware", "V4.7")
    assert cli.get(f"/api/components/{did}").json()["twin"]["id"] == fid2
    put(pair()["Drive"][0], version="HW3")  # hardware revision, not the firmware's version: left alone
    assert pair()["Drive fw"][1] == "1.0" and cli.get(f"/api/components/{pair()['Drive'][0]}").json()["twin"] is None
    cli.delete(f"/api/products/{tp}")
    # component added by hand: validated, matched at once, exported, removable
    assert cli.post(f"/api/releases/{rid2}/components", json={"name": " "}).status_code == 400
    assert cli.post(f"/api/releases/{rid2}/components", json={"name": "x", "cpe": "openssl"}).status_code == 400
    sug = cli.get("/api/cpe-suggestions", params={"name": "PFC200", "model": "750-8212"}).json()
    assert sug[0]["cpe"] == "cpe:2.3:o:wago:pfc_firmware", sug
    man = cli.post(f"/api/releases/{rid2}/components", json={"type": "library", "name": "openssl", "version": "3.0.1",
                                                             "cpe": "cpe:2.3:a:openssl:openssl"}).json()
    assert man["cpe"] == "cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*" and man["cpe_source"] == "manual"
    assert man["new_findings"] == 1, man
    assert any(c.get("cpe") == man["cpe"] for c in cli.get(f"/api/releases/{rid2}/export").json()["components"])
    cli.delete(f"/api/components/{man['id']}")
    assert cli.get(f"/api/components/{man['id']}").status_code == 404
    # automatic CPE: NVD configurations in the mirror (name + vendor), vendor advisories (order number), nothing
    add = lambda **kw: cli.post(f"/api/releases/{rid2}/components", json={"type": "library"} | kw).json()["id"]
    a1 = add(name="OpenSSL", vendor="OpenSSL Project", version="3.0.1")
    out = cli.post(f"/api/components/{a1}/cpe-auto").json()
    assert out["status"] == "assigned" and out["cpe_source"] == "auto:nvd" and out["new_findings"] == 1, out
    assert out["cpe"] == "cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*"
    assert cli.post(f"/api/components/{a1}/cpe-auto").json()["status"] == "skipped"
    a2 = add(type="device", name="PFC200", model="750-8212", version="04.02.13")
    out = cli.post(f"/api/components/{a2}/cpe-auto").json()
    assert out["status"] == "assigned" and out["cpe_source"] == "auto:csaf", out
    assert out["cpe"].startswith("cpe:2.3:o:wago:pfc_firmware:04.02.13:")
    assert cli.post(f"/api/components/{add(name='Qwertyuiop')}/cpe-auto").json()["status"] == "none"
    for x in (a1, a2):
        cli.delete(f"/api/components/{x}")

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
    assert det["remediation"].startswith("Update to FW 05") and len(det["findings"]) == 4 and det["related"] == []
    # opened from a component: its own remedies apart from the other products' (CC100)
    pfc_f = fs[("PFC200", "VDE-2026-001")]
    fc = cli.get(f"/api/advisories/{pk}", params={"component": pfc_f["component_id"]}).json()["for_component"]
    assert [r["text"] for r in fc["remedies"]] == ["Update to FW 05", "Block port 80"], fc
    assert [r["text"] for r in fc["others"]] == ["Update CC100 to FW 06"]
    # remediation plan: only findings in status affected
    plan = lambda cid: cli.get(f"/api/components/{cid}/remediation").json()  # noqa: E731
    assert plan(pfc_f["component_id"])["steps"][-1]["kind"] == "pending" and plan(pfc_f["component_id"])["affected"] == 0
    cli.put(f"/api/findings/{pfc_f['id']}", json={"status": "affected"})
    p1 = plan(pfc_f["component_id"])
    assert [x["kind"] for x in p1["steps"]] == ["update", "mitigate"] and p1["target"]["version"] == "05", p1
    assert p1["steps"][1]["text"] == "Block port 80"  # "Update to FW 05" is the update step, CC100's fix left out
    with Session() as db:  # advisory without per-product remedies (not downloaded again, HMS): its text is no step
        va = db.get(Advisory, pk)
        saved, va.remediations = va.remediations, []
        db.commit()
        assert [x["kind"] for x in plan(pfc_f["component_id"])["steps"]] == ["manual"]
        va.remediations = saved
        db.commit()
    ossl = fs[("openssl 3.0.1", "CVE-2022-0778")]
    cli.put(f"/api/findings/{ossl['id']}", json={"status": "affected"})
    p2 = plan(ossl["component_id"])
    assert p2["target"] == {"version": "3.0.2", "inclusive": True} and p2["steps"][0]["kind"] == "update", p2
    assert cli.post(f"/api/components/{ossl['component_id']}/remediation/ai").status_code == 503  # no model configured
    cli.put(f"/api/findings/{pfc_f['id']}", json={"status": "in_triage"})
    # firmware updated by hand to the fixed version: the open finding is offered as patched, then resolved
    pc = pfc_f["component_id"]
    assert cli.get(f"/api/components/{pc}/patched").json() == []
    cli.put(f"/api/components/{pc}", json={"version": "05"})
    assert [x["advisory"] for x in cli.get(f"/api/components/{pc}/patched").json()] == ["VDE-2026-001"]
    assert cli.post(f"/api/components/{pc}/patched/resolve").json() == {"resolved": 1}
    fr = next(f for f in cli.get(f"/api/components/{pc}").json()["findings"] if f["id"] == pfc_f["id"])
    assert fr["status"] == "fixed" and "05" in fr["justification"] and fr["resolved_at"], fr
    assert cli.get(f"/api/components/{pc}/patched").json() == []
    cli.put(f"/api/components/{pc}", json={"version": ""})
    cli.put(f"/api/findings/{pfc_f['id']}", json={"status": "in_triage"})
    cli.put(f"/api/findings/{ossl['id']}", json={"status": "not_affected", "justification": "code not reachable"})
    nvd_pk = cli.get("/api/advisories", params={"q": "CVE-2022-0778"}).json()["items"][0]["pk"]
    assert cli.get(f"/api/advisories/{nvd_pk}").json()["cpe_matches"][0]["ee"] == "3.0.2"

    # remedies in Italian: exact on versions and links, the unsure stays as it was, codes and product names untouched
    from app.services import translate
    en = ["Update to V36.0.208 or later version", "Block access to port 102/tcp with an external firewall.\nSee https://www.se.com/ww/en/x/",
          "Do not open untrusted project files.", "CODESYS Control for Linux SL", "- Disable the\n  web server", ""]
    ita = cli.post("/api/translate", json={"texts": en}).json()["texts"]
    assert ita[0] == "Aggiornare alla versione V36.0.208 o successiva" and ita[3] == en[3] and ita[5] == "", ita
    assert ita[1].startswith("Blocc") and "102/tcp" in ita[1] and ita[1].endswith("https://www.se.com/ww/en/x/"), ita
    assert ita[2].startswith("Non aprire") and ita[4].startswith("- Disa") and "\n" not in ita[4], ita
    assert not translate.faithful("Update to V36.0.208", "Aggiornare a V36.20.208") and not translate.faithful("Do not open it", "Aprire il file")
    assert cli.post("/api/translate", json={"texts": ["x"] * 21}).status_code == 422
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


    # ---- customers: contract states, validation, notifications only for findings a sync adds
    from datetime import date, timedelta
    from app.services import notify, scan as scan_service
    day = date.today()
    st = lambda **k: notify.contract_state(Customer(**{"contract": True, "contract_start": None, "contract_end": None} | k), day)  # noqa: E731
    assert st(contract=False) == "assente" and st() == "attivo" and st(contract_start=day + timedelta(1)) == "futuro"
    assert st(contract_end=day) == "in scadenza" and st(contract_end=day - timedelta(1)) == "scaduto" and st(contract_end=day + timedelta(61)) == "attivo"
    assert notify.passes("HIGH", "HIGH") and not notify.passes("MEDIUM", "HIGH") and notify.passes("", "CRITICAL")  # unknown: shown
    base = {"name": "ACME", "contact_first": " Maria", "contact_last": "De  Rossi ", "emails": [" it@acme.example ", "it@acme.example"], "min_severity": "LOW"}
    assert cli.post("/api/customers", json=base | {"name": " "}).status_code == 400
    assert cli.post("/api/customers", json=base | {"emails": ["a@b.it\nBcc: x@y.it"]}).status_code == 400
    assert cli.post("/api/customers", json=base | {"contract_start": "2026-02-01", "contract_end": "2026-01-01"}).status_code == 400
    cust = cli.post("/api/customers", json=base).json()
    cid_ = cust["id"]
    assert cust["emails"] == ["it@acme.example"] and cust["contact"] == "Maria De Rossi" and cust["contract_state"] == "assente"
    assert cli.post("/api/customers", json=base | {"name": "acme"}).status_code == 409
    prod = cli.get(f"/api/products/{pid}").json()
    body = {k: prod[k] for k in ("name", "vendor", "description", "kind", "order_ref", "notes")}
    assert cli.put(f"/api/products/{pid}", json=body | {"customer_id": 999999}).status_code == 404
    cli.put(f"/api/products/{pid}", json=body | {"customer_id": cid_})
    assert cli.get(f"/api/products/{pid}").json()["customer"] == "ACME"

    def as_new():  # forget the findings, as if their advisories had not been published yet
        with Session() as s:
            for f in s.scalars(select(Finding)):
                s.delete(f)
            s.commit()

    def sync_scan():
        with Session() as s:
            return scan_service.scan_latest(s)[1]

    drafts = lambda: [n for n in cli.get("/api/notifications").json()["items"] if n["status"] == "draft"]  # noqa: E731
    with Session() as s:
        triaged = {(f.component_id, f.advisory_pk): (f.status, f.justification, f.resolved_at) for f in s.scalars(select(Finding))}
    as_new()
    assert sync_scan() and not drafts()  # no contract: nothing prepared
    cli.put(f"/api/customers/{cid_}", json=base | {"contract": True, "contract_ref": "MC-1"})
    as_new()
    last = cli.get(f"/api/products/{pid}").json()["releases"][0]["id"]
    assert cli.post(f"/api/releases/{last}/scan").json()["new"] and not drafts()  # manual scan / import: not news
    as_new()
    n_new = sync_scan()
    d = drafts()[0]
    assert n_new and d["to"] == ["it@acme.example"] and d["count"] and not d["hidden"] and "MC-1" in d["body"] and d["body"].startswith("Gentile Maria De Rossi,"), d
    assert not sync_scan() and len(drafts()) == 1  # nothing new: same draft
    # firmware findings sit under their device
    assert {x["name"] for x in d["devices"]} <= {x["name"] for x in cli.get(f"/api/customers/{cid_}").json()["devices"]}
    # triage and muted devices shrink the draft
    with Session() as s:
        fid = s.scalar(select(Finding.id).where(Finding.notification_id == d["id"]))
    cli.put(f"/api/findings/{fid}", json={"status": "false_positive", "justification": "altro prodotto"})
    assert drafts()[0]["hidden"] == 1
    cli.put(f"/api/findings/{fid}", json={"status": "affected"})
    assert "Impatto confermato" in drafts()[0]["body"]
    keys = [x["key"] for x in cli.get(f"/api/customers/{cid_}").json()["devices"]]
    full = base | {"contract": True, "contract_ref": "MC-1"}
    cli.put(f"/api/customers/{cid_}", json=full | {"muted": keys})
    assert len(cli.put(f"/api/customers/{cid_}", json=full).json()["muted"]) == len(keys)  # left out: unchanged
    assert not drafts()[0]["count"]
    cli.put(f"/api/customers/{cid_}", json=full | {"muted": []})
    # objects saved with the rest, all or nothing
    objs = lambda: [o["id"] for o in cli.get(f"/api/customers/{cid_}").json()["objects"]]  # noqa: E731
    two = cli.post("/api/customers", json={"name": "Altro", "objects": [pid]})
    assert two.status_code == 409 and "Altro" not in cli.get("/api/customers").text  # already ACME's: nothing created
    assert cli.put(f"/api/customers/{cid_}", json=full | {"name": "Nuovo nome", "objects": [pid, 999999]}).status_code == 404
    assert cli.get(f"/api/customers/{cid_}").json()["name"] == "ACME" and objs() == [pid]
    cli.put(f"/api/customers/{cid_}", json=full | {"objects": []})
    assert objs() == [] and not drafts()[0]["count"]  # no longer their object: nothing to tell
    cu = cli.post("/api/users", json={"username": "comm", "password": "comm-pass-1", "permissions": ["customers"]}).json()
    with TestClient(app) as other:
        other.post("/api/auth/login", json={"username": "comm", "password": "comm-pass-1"})
        assert other.put(f"/api/customers/{cid_}", json=full | {"objects": [pid]}).status_code == 403
        assert other.put(f"/api/customers/{cid_}", json=full | {"objects": []}).status_code == 200
    cli.delete(f"/api/users/{cu['id']}")
    cli.put(f"/api/customers/{cid_}", json=full | {"objects": [pid]})
    assert objs() == [pid]
    # only the PSO sends: not even the administrator without that role, nor who manages the customers
    me = cli.get("/api/auth/me").json()
    assert me["is_admin"] and "pso" not in me["permissions"]
    nurl, rurl = f"/api/notifications/{d['id']}", f"/api/customers/{cid_}/report"
    for verb, u in (("post", nurl + "/send"), ("post", nurl + "/send?manual=true"), ("post", nurl + "/discard"), ("get", nurl + "/eml"),
                    ("delete", "/api/mail-templates/avviso"), ("post", rurl + "?device=x"), ("get", rurl + "/eml?device=x")):
        assert getattr(cli, verb)(u).status_code == 403, (verb, u)
    assert cli.put(nurl, json={"template": "avviso"}).status_code == 403 and cli.get(rurl, params={"device": "x"}).status_code == 200
    assert cli.get("/api/notifications").status_code == 200 and len(drafts()) == 1  # reading is free, nothing was closed
    cli.put(f"/api/users/{me['id']}", json={"permissions": me["permissions"] + ["pso"]})
    # fixed texts: every template renders; the draft remembers its own
    keys = [t["key"] for t in cli.get("/api/notifications").json()["templates"]]
    bodies = [cli.put(f"/api/notifications/{d['id']}", json={"template": k}).json()["body"] for k in keys]
    assert len(keys) == 5 and len(set(bodies)) == 5 and drafts()[0]["template"] == keys[-1]
    assert cli.put(f"/api/notifications/{d['id']}", json={"template": "x"}).status_code == 400
    assert "Correzione: openssl, versione 3.0.2 o successiva." in bodies[keys.index("correzione")], bodies[keys.index("correzione")]
    assert "Indicazione del produttore: " in bodies[keys.index("mitigazione")] and "Correzione:" not in bodies[0]
    cli.put(f"/api/notifications/{d['id']}", json={"template": "avviso"})
    # editable texts: subject, opening, closing; the generated list always stays; restorable
    turl = "/api/mail-templates"
    tpl = {t["key"]: t for t in cli.get(turl).json()["items"]}
    assert set(tpl) == set(keys) and not any(t["modified"] for t in tpl.values()) and "{" not in "".join(t["preview"]["body"] for t in tpl.values())
    mine = {"subject": "Avviso per {cliente}:\n{dispositivi}", "opening": "Buongiorno {referente},\r\n{contratto}ecco l'elenco. {}", "closing": "Firma PSO"}
    assert cli.put(f"{turl}/avviso", json=mine).status_code == 400  # {} is not a placeholder
    mine["opening"] = mine["opening"][:-3]
    assert cli.put(f"{turl}/avviso", json=mine | {"closing": "{password}"}).status_code == 400 and cli.put(f"{turl}/avviso", json=mine | {"opening": " "}).status_code == 400
    assert cli.put(f"{turl}/nope", json=mine).status_code == 404
    was = drafts()[0]
    assert cli.post(f"{turl}/avviso/preview", json=mine).json()["parts"]["closing"] == "Firma PSO" and drafts()[0]["body"] == was["body"]  # not saved
    cli.put(f"{turl}/avviso", json=mine)
    ed = drafts()[0]
    assert ed["body"].startswith("Buongiorno Maria De Rossi,\nnell'ambito del contratto") and ed["body"].endswith("Firma PSO"), ed["body"]
    assert ed["parts"]["generated"] == was["parts"]["generated"] and ed["parts"]["generated"] in ed["body"] and ed["subject"].startswith("Avviso per ACME: ")
    assert next(t for t in cli.get(turl).json()["items"] if t["key"] == "avviso")["updated_by"] == "admin"
    cli.delete(f"{turl}/avviso")
    assert drafts()[0]["body"] == was["body"]
    # report on one device: chosen vulnerabilities only; once recorded they leave the automatic draft
    dev = next(x["key"] for x in cli.get(f"/api/customers/{cid_}").json()["devices"] if x["open"])
    url = f"/api/customers/{cid_}/report"
    pv = cli.get(url, params={"device": dev, "template": "urgente"}).json()
    assert pv["count"] == len(pv["chosen"]) == len(pv["choices"]) and pv["subject"].startswith("ACME: URGENTE")
    one = {"device": dev, "template": "urgente", "pks": str(pv["chosen"][0])}
    assert cli.get(url, params=one).json()["count"] == 1 and cli.get(url, params=one | {"pks": ""}).json()["count"] == 0
    cli.put(f"/api/customers/{cid_}", json=full | {"muted": [x["key"] for x in cli.get(f"/api/customers/{cid_}").json()["devices"]]})
    assert cli.post(f"/api/notifications/{d['id']}/send").status_code == 400  # empty draft
    cli.put(f"/api/customers/{cid_}", json=full | {"muted": []})
    assert cli.post(url, params=one | {"pks": ""}).status_code == 400 and cli.post(url, params=one).status_code == 400  # nothing / no server
    assert cli.get(url, params=one | {"template": "x"}).status_code == 400 and not cli.get(url, params=one | {"device": "x"}).json()["count"]
    assert b"X-Unsent" in cli.get(url + "/eml", params=one).content
    before = drafts()[0]["count"]
    rep = cli.post(url, params=one | {"manual": True}).json()
    assert rep["status"] == "sent" and rep["template"] == "urgente" and drafts()[0]["count"] == before - 1
    # sending: server not configured, failing server (still a draft), delivered once
    assert cli.post(f"/api/notifications/{d['id']}/send").status_code == 400
    eml = cli.get(f"/api/notifications/{d['id']}/eml")
    assert b"X-Unsent: 1" in eml.content and b"To: it@acme.example" in eml.content
    mails = []

    class FakeSMTP:
        fail = True

        def __init__(self, host, port, timeout): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def starttls(self): pass
        def login(self, u, p): pass

        def send_message(self, m):
            if self.fail:
                raise OSError("rifiutato")
            mails.append(m)

    real_smtp, notify.smtplib.SMTP = notify.smtplib.SMTP, FakeSMTP
    notify.settings.SMTP_HOST, notify.settings.SMTP_FROM = "mail.example", "Tecnip <cyber@tecnip.example>"
    assert cli.post(f"/api/notifications/{d['id']}/send").status_code == 502 and len(drafts()) == 1
    FakeSMTP.fail = False
    sent = cli.post(f"/api/notifications/{d['id']}/send").json()
    assert sent["status"] == "sent" and sent["closed_by"] == "admin" and mails[0]["To"] == "it@acme.example" and mails[0]["Subject"] == sent["subject"]
    assert cli.post(f"/api/notifications/{d['id']}/send").status_code == 409 and len(mails) == 1
    assert not sync_scan() and not drafts()  # already told
    notify.smtplib.SMTP, notify.settings.SMTP_HOST, notify.settings.SMTP_FROM = real_smtp, "", ""
    # discarded: closed, not proposed again; the history outlives the findings
    as_new()
    sync_scan()
    assert cli.post(f"/api/notifications/{drafts()[0]['id']}/discard").json()["status"] == "discarded" and not drafts()
    as_new()
    assert cli.get(f"/api/customers/{cid_}").json()["notifications"][-1]["count"] == sent["count"]
    sync_scan()
    assert cli.delete(f"/api/customers/{cid_}").status_code == 200 and not cli.get("/api/notifications").json()["items"]
    assert cli.get(f"/api/products/{pid}").json()["customer_id"] is None
    for r in cli.get(f"/api/products/{pid}").json()["releases"]:  # findings back as they were
        cli.post(f"/api/releases/{r['id']}/scan")
    with Session() as s:
        for f in s.scalars(select(Finding)):
            f.status, f.justification, f.resolved_at = triaged.get((f.component_id, f.advisory_pk), (f.status, f.justification, f.resolved_at))
        s.commit()

    # ---- backup: no source mirror but the triage's advisories, sources reset; a bad file changes nothing
    import io
    import zipfile
    triage = sorted((f["advisory"]["id"], f["status"]) for f in cli.get(f"/api/releases/{rid}/findings").json())
    with Session() as s:  # one advisory no finding points to: mirror only, left out
        s.add(Advisory(source_id=s.scalar(select(Source.id)), id="CVE-2000-0001"))
        s.commit()
        n_adv = s.scalar(select(sqlalchemy.func.count(Advisory.pk)))
    dump = cli.get("/api/backup")
    assert dump.status_code == 200 and zipfile.ZipFile(io.BytesIO(dump.content)).read("sbom_ot.sql").startswith(b"-- sbom_ot backup")
    tmp_pid = cli.post("/api/products", json={"name": "dopo-il-backup"}).json()["id"]
    assert cli.post("/api/backup/restore", files={"file": ("x.zip", b"not a backup")}).status_code == 400
    assert cli.post("/api/backup/restore", files={"file": ("t.zip", dump.content[:-200])}).status_code == 400
    assert cli.get(f"/api/products/{tmp_pid}").status_code == 200  # refused restores changed nothing
    r = cli.post("/api/backup/restore", files={"file": ("b.zip", dump.content)})
    assert r.json() == {"ok": True}, r.text
    assert cli.get(f"/api/products/{tmp_pid}").status_code == 404  # same session: the backup holds it
    assert sorted((f["advisory"]["id"], f["status"]) for f in cli.get(f"/api/releases/{rid}/findings").json()) == triage
    with Session() as s:
        kept = s.scalar(select(sqlalchemy.func.count(Advisory.pk)))
        referenced = s.scalar(select(sqlalchemy.func.count(sqlalchemy.distinct(Finding.advisory_pk))))
        assert kept == referenced and kept < n_adv, (kept, referenced, n_adv)
        assert not s.scalar(select(sqlalchemy.func.count()).select_from(CveInfo))
        assert not any(x.watermark or x.next_run_at for x in s.scalars(select(Source)))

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
    assert "riscansione inventario: 1 oggetti" in src.message, src.message  # new advisories -> inventory rescanned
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
    cli.post("/api/auth/login", json={"username": "admin", "password": "admin-pass"})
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
    # Verifica: same checks, nothing saved
    assert cli.post(f"/api/sources/{nid}/check-key", json={"api_key": "00000000-0000-0000-0000-000000000000"}).status_code == 400
    assert cli.post(f"/api/sources/{nid}/check-key", json={"api_key": "11111111-2222-3333-4444-555555555555"}).json() == {"ok": True}
    assert cli.get(f"/api/sources/{nid}").json()["api_key_origin"] != "fonte"
    r = cli.put(f"/api/sources/{nid}", json={"api_key": " 11111111-2222-3333-4444-555555555555 "}).json()
    assert r["api_key"] is True and r["api_key_origin"] == "fonte" and "4444-5555" not in json.dumps(r)
    assert "4444-5555" not in cli.get("/api/sources").text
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
