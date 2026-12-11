"""The source catalog: source types, groups, how a location is validated, the order of the Fonti page
and the fixed set of sources. Sources cannot be added or removed from the UI: they come from here."""

SOURCE_TYPES = ("nvd", "csaf", "osv", "kev", "euvd_kev", "epss", "hms", "csaf_agg", "osv_group")
GROUP_TYPES = {"csaf_agg": "csaf", "osv_group": "osv"}  # group type -> type of its members
ENRICH_TYPES = ("kev", "euvd_kev", "epss")  # enrich CVEs, produce no advisories: no rescan after their sync
VENDOR_TYPES = ("csaf", "hms")  # advisories with a vendor product list (Advisory.products), see matching.vendor_index

# order of the Fonti page (then by name)
LIST_ORDER = {"nvd": 0, "csaf": 1, "hms": 1, "csaf_agg": 2, "osv_group": 3, "kev": 4, "euvd_kev": 4, "epss": 5}


def _https(loc):
    return loc.startswith("https://")


# location accepted per type: (check, message when it fails)
LOCATION_RULES = {
    "nvd": (_https, "Serve l'URL https dell'API NVD cves/2.0"),
    "csaf": (lambda loc: _https(loc) and loc.endswith(".json"), "Serve l'URL https di provider-metadata.json"),
    "osv": (lambda loc: bool(loc) and "/" not in loc, "Serve il nome dell'ecosistema OSV (es. PyPI, npm, Debian)"),
    "kev": (lambda loc: _https(loc) and loc.endswith(".json"), "Serve l'URL https del catalogo KEV in JSON"),
    "epss": (lambda loc: _https(loc) and loc.endswith(".csv.gz"), "Serve l'URL https del file EPSS .csv.gz"),
    "csaf_agg": (lambda loc: _https(loc) and loc.endswith(".json"), "Serve l'URL https di aggregator.json"),
    "osv_group": (_https, "Serve l'URL https del bucket OSV"),
    "hms": (_https, "Serve l'URL https della pagina cybersecurity HMS"),
    "euvd_kev": (_https, "Serve l'URL https del dump KEV di ENISA"),
}

# ---------------------------------------------------------------- the fixed set (verified 2026-12-08)
# Group members are filled in by the first group sync (aggregator / OSV ecosystem list).

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
CERTVDE_AGG = "https://aggregator.certvde.com/.well-known/csaf-aggregator/aggregator.json"
OSV_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
HMS_URL = "https://www.hms-networks.com/cybersecurity"
EUVD_KEV_URL = "https://euvdservices.enisa.europa.eu/api/kev/dump"

DEFAULT_SOURCES = [
    dict(name="CISA KEV", type="kev", category="Priorità", location=KEV_URL),
    # ENISA EUVD: only the exploited-vulnerabilities dump (CISA KEV + ENISA's EU KEV), not the whole database
    dict(name="ENISA EUVD KEV", type="euvd_kev", category="Priorità", location=EUVD_KEV_URL),
    dict(name="FIRST EPSS", type="epss", category="Priorità", location=EPSS_URL),
    dict(name="NVD", type="nvd", category="Database nazionale", location=NVD_URL, interval_hours=4),
    dict(name="Siemens ProductCERT", type="csaf", category="Produttore",
         location="https://cert-portal.siemens.com/productcert/csaf/provider-metadata.json"),
    dict(name="Schneider Electric", type="csaf", category="Produttore",
         location="https://www.se.com/.well-known/csaf/provider-metadata.json"),
    # HMS publishes PDF advisories only (no CSAF), listed on its cybersecurity page
    dict(name="HMS Networks (Anybus, Ewon, Ixxat)", type="hms", category="Produttore", location=HMS_URL),
    dict(name="CERT@VDE", type="csaf_agg", category="CERT@VDE", location=CERTVDE_AGG, options={"auto_enable": True}),
    # OSV ecosystems are large: new ones stay disabled, enable those used by your software
    dict(name="OSV", type="osv_group", category="Open source", location=OSV_BUCKET, options={"auto_enable": False}),
]
