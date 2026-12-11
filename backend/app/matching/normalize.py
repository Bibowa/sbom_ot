"""Normalisation of names, order numbers and severities, shared by the parsers and the scan."""
import fnmatch
import re


def key(s):
    """Normalize names/order numbers: lowercase, umlauts expanded, only [a-z0-9*?] (CSAF patterns keep * ?)."""
    s = (s or "").lower().replace("ü", "ue").replace("ö", "oe").replace("ä", "ae").replace("ß", "ss")
    return re.sub(r"[^a-z0-9*?]", "", s)


def order_matches(k, p):
    """Order number k vs CSAF pattern p (* ?). Accepts an omitted leading zero
    (WAGO 750-8212 vs 0750-821?-???-???) and a code without variant suffix if >= 6 chars."""
    for c in (k, "0" + k):
        if fnmatch.fnmatchcase(c, p):
            return True
        # ponytail: pattern prefix, may match sibling variants of a model; triage catches it
        if len(c) >= 6 and "*" not in p[:len(c)] and fnmatch.fnmatchcase(c, p[:len(c)]):
            return True
    return False


def severity(score):
    """CVSS base score -> CRITICAL | HIGH | MEDIUM | LOW | NONE ("" without a score)."""
    if score is None:
        return ""
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW" if score > 0 else "NONE"
