"""Package URLs -> OSV package keys ("<ecosystem>|<name>")."""
import re
from urllib.parse import unquote

PURL_ECOSYSTEM = {"pypi": "pypi", "npm": "npm", "maven": "maven", "golang": "go", "cargo": "crates.io",
                  "nuget": "nuget", "gem": "rubygems", "composer": "packagist", "deb": "debian", "apk": "alpine",
                  "hex": "hex", "pub": "pub", "hackage": "hackage", "cran": "cran"}


def pkg_key(ecosystem, name):
    eco = ecosystem.split(":")[0].lower()  # "Debian:12" -> "debian"
    name = name.lower()
    if eco == "pypi":
        name = re.sub(r"[-_.]+", "-", name)
    return f"{eco}|{name}"


def purl_key(purl):
    """'pkg:pypi/Jinja2@2.4.1' -> ('pypi|jinja2', '2.4.1'); (None, '') for types OSV does not cover."""
    if not purl.startswith("pkg:"):
        return None, ""
    p = re.split(r"[?#]", purl[4:])[0]
    version = ""
    if "@" in p.rsplit("/", 1)[-1]:
        p, version = p.rsplit("@", 1)
    typ, _, rest = p.partition("/")
    parts = [unquote(x) for x in rest.split("/") if x]
    eco = PURL_ECOSYSTEM.get(typ.lower())
    if not eco or not parts:
        return None, unquote(version)
    ns, name = parts[:-1], parts[-1]
    if eco == "maven" and ns:
        name = f"{'.'.join(ns)}:{name}"
    elif eco in ("npm", "go", "packagist") and ns:
        name = "/".join(ns + [name])
    return pkg_key(eco, name), unquote(version)
