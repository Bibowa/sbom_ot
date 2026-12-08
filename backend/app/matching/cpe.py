"""CPE 2.3 helpers: the base (part:vendor:product) is what advisories and components are matched on."""


def base(cpe):
    """cpe:2.3:part:vendor:product"""
    return ":".join(cpe.split(":")[:5])


def version(cpe):
    v = (cpe.split(":")[5:6] or [""])[0]
    return "" if v in ("*", "-") else v.replace("\\", "")


def with_version(cpe, ver):
    """Full 13-field CPE from a base (or a full CPE) and a version."""
    v = (ver or "*").strip().replace(" ", "_").replace(":", "\\:") or "*"
    return ":".join(base(cpe).split(":") + [v] + ["*"] * 7)


def vendor(cpe):
    """'cpe:2.3:o:hms:anybus…' -> 'hms' ('' if missing)."""
    parts = cpe.split(":")
    return parts[3] if len(parts) > 3 else ""
