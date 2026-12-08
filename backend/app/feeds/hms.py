"""HMS Networks (Anybus, Ewon, Ixxat, Intesis…). HMS publishes no CSAF: its cybersecurity page lists the
advisories as PDFs (date, brand, title, CVE, product). The PDF text gives id, CVEs, CVSS, affected products
and recommendations."""
import html
import io
import re
from collections import Counter
from datetime import datetime
from urllib.parse import unquote, urlsplit

from ..matching.normalize import key, severity
from . import http

VENDORS = re.compile(r"hms|anybus|ewon|ixxat|intesis|peak|ntron|red_?lion")  # NVD cpe vendors of HMS brands
# section headings of the HMS PDFs (two layouts: one heading per line, or the whole page flattened in one line)
_HEADINGS = ("Overview", "Affected products and versions", "Affected Versions and Remediation", "Affected products",
             "Impact and Exposure", "Impact", "Severity / CVSS Score", "Vulnerability Details", "Recommendations",
             "Recommended Customer Actions", "Workarounds and Mitigations", "Security Measures Implemented",
             "Acknowledgments", "Acknowledgements", "Disclaimer")
_HEADING = re.compile(r"(?<!\w)(" + "|".join(map(re.escape, _HEADINGS)) + r")(?![\w:])")
_PAGE_HEADER = re.compile(r"HMS Networks\s*\|?\s*https://www\.hms-networks\.com/cybersecurity(\s*Page \d+)?")


def _cells(row):
    return [html.unescape(re.sub(r"<[^>]+>|\s+", " ", c)).strip() for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)]


def entries(page_url):
    """Advisory rows of the HMS cybersecurity page: {url, published, brand, title, cves, product, id}.
    The id is the HMSSAR number of the title (else the PDF name); a number HMS reused is made unique."""
    out = []
    page = http.get(page_url).content.decode("utf-8", "replace")  # the server declares no charset
    for row in re.findall(r'<tr id="[^"]*" class="documents[^"]*">(.*?)</tr>', page, re.S):
        link, c = re.search(r'href="([^"]+\.pdf[^"]*)"', row), _cells(row)
        if not link or len(c) < 5:
            continue
        date = re.search(r"(\d{1,2} [A-Za-z]{3} \d{4})\s*$", c[0])  # the first cell may start with a summary
        try:
            published = datetime.strptime(date.group(1), "%d %b %Y").date().isoformat() if date else ""
        except ValueError:
            published = ""
        url = html.unescape(link.group(1))
        num = re.search(r"(\d{4}-\d{2}-\d{2}-\d{3})", c[2]) or re.search(r"(\d{4}-\d{2}-\d{2}-\d{3})", url)
        stem = unquote(urlsplit(url).path.rsplit("/", 1)[-1]).removesuffix(".pdf")
        out.append({"url": url, "published": published, "brand": c[1], "title": c[2], "product": c[4],
                    "summary": c[0][:date.start()].strip() if date else "",
                    "cves": re.findall(r"CVE-\d{4}-\d{4,7}", c[3]),
                    "id": f"HMSSAR-{num.group(1)}" if num else "HMS-" + stem[:90]})
    seen = Counter()
    for e in sorted(out, key=lambda e: e["url"]):
        seen[e["id"]] += 1
        if seen[e["id"]] > 1:
            e["id"] += f"-{seen[e['id']]}"
    return out


def _section(text, *names):
    """Text under the first of the headings `names` that occurs, up to the next known heading."""
    for m in _HEADING.finditer(text):
        if m.group(1) in names:
            end = _HEADING.search(text, m.end())
            return text[m.end():end.start() if end else m.end() + 3000].strip()
    return ""


def _flat(s, n):
    return re.sub(r"\s+", " ", s).strip()[:n]


def product(title):
    """'HMS Security Advisory 2024-06-26-001 - Anybus - Anybus X-Gateway denial-of-service' -> the part after
    the advisory number: what the advisory is about, product name included."""
    t = re.sub(r"HMS Security Advis\w*|HMSSAR|\d{4}-\d{2}-\d{2}(-\d{3})?", " ", title)
    return re.sub(r"^[\s\-–:]+|[\s\-–:]+$", "", re.sub(r"\s+", " ", t))


def parse(raw, e):
    """HMS advisory PDF bytes + its page row -> advisory dict. Products: order numbers (AB…) and product
    lines of the "Affected" section, the product cell of the page, the subject of the title."""
    from pypdf import PdfReader

    text = _PAGE_HEADER.sub(" ", "\n".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(raw)).pages))
    cves = sorted(set(e["cves"]) | {re.sub(r"\s", "", c) for c in re.findall(r"CVE-\d{4}-\s?\d{4,7}", text)})
    plain = re.sub(r"CVSS\s*(?:v|version)?\s*[234](?:\.\d)?\b", "CVSS ", text, flags=re.I)  # "CVSS v3.1 …": not a score
    scores = [float(x) for x in re.findall(r"CVSS(?!:)[^\n\d]{0,30}?(\d{1,2}\.\d)\b", plain)
              + re.findall(r"base score (?:is|of) (\d{1,2}\.\d)", plain, re.I)]
    # score tables: "CVE-2020-11896 10 CVSS:3.1/…", "CVE-2020-11898 9,1 CVSS:3.1/…"
    scores += [float(x.replace(",", ".")) for x in re.findall(r"CVE-\d{4}-\d+\s+(\d{1,2}(?:[.,]\d)?)\s+CVSS:", text)]
    cvss = max([x for x in scores if x <= 10], default=None)
    stated = re.search(r"Severity:\s*(Critical|High|Medium|Low)\b", text, re.I)
    vector = re.search(r"CVSS:[34]\.\d/[A-Z:/]+", text)
    affected = _section(text, "Affected products and versions", "Affected products", "Affected Versions and Remediation")
    lines = [x.strip(" -–\t") for x in re.split(r"[\n•]", affected)
             if not re.search(r"\bnot\s+(affected|vulnerable)", x, re.I)][:12] + [e["product"], product(e["title"])]
    models = set(re.findall(r"\bAB[A-Z]?\d{4}(?:-[A-Z0-9]+)?\b", "\n".join(lines)))
    names = [k for k in dict.fromkeys(key(x) for x in lines) if 6 <= len(k) <= 80][:10]
    return {"id": e["id"], "title": f"{e['brand']}: {product(e['title'])}" if e["brand"] else e["title"],
            "description": e.get("summary") or _flat(_section(text, "Overview") or _section(text, "Vulnerability Details"), 4000),
            "cvss": cvss, "vector": vector.group(0) if vector else "",
            "severity": severity(cvss) or (stated.group(1).upper() if stated else ""),
            "cves": cves, "published": e["published"], "modified": e["published"], "url": e["url"], "references": [],
            "products": [{"m": key(m), "c": "", "n": ""} for m in sorted(models)] + [{"m": "", "c": "", "n": n} for n in names],
            "remediation": _flat(_section(text, "Recommendations", "Recommended Customer Actions") + "\n"
                                 + _section(text, "Workarounds and Mitigations"), 20000)}
