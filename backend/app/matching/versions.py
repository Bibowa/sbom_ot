"""Version comparison: one generic order for every ecosystem, ranges of NVD cpeMatch and OSV packages."""
import re


def vtuple(v):
    """Generic version order: numbers numerically, letters before the end (1.0rc1 < 1.0 < 1.0.1).
    ponytail: one heuristic for every ecosystem; swap in per-ecosystem rules (semver, dpkg) if triage shows misses.
    TODO: replace with `univers` (per-ecosystem versions + vers ranges for CSAF), see misc/consigli.md #2b."""
    v = (v or "").strip().lower()
    v = v[1:] if v[:1] == "v" and v[1:2].isdigit() else v
    toks = [(1, int(t)) if t.isdigit() else (0, t) for t in re.findall(r"\d+|[a-z]+", v)]
    return toks + [(0.5, "")]


def in_range(v, si="", se="", ei="", ee=""):
    t = vtuple(v)
    return ((not si or t >= vtuple(si)) and (not se or t > vtuple(se))
            and (not ei or t <= vtuple(ei)) and (not ee or t < vtuple(ee)))


def cpe_version_matches(cv, row):
    """cv = component version ('' = unknown -> match, triage decides). row = AdvisoryCpe."""
    if not cv:
        return True
    if row.version not in ("*", "-", ""):
        return vtuple(cv) == vtuple(row.version.replace("\\", ""))
    return in_range(cv, row.si, row.se, row.ei, row.ee)


def pkg_version_matches(cv, versions, ranges):
    """OSV: cv listed among the affected versions or inside one [introduced, fixed, last_affected] range."""
    if not cv:
        return True
    if cv in versions:
        return True
    for intro, fixed, last in ranges:
        if ((intro in ("", "0") or vtuple(cv) >= vtuple(intro))
                and (not fixed or vtuple(cv) < vtuple(fixed)) and (not last or vtuple(cv) <= vtuple(last))):
            return True
    return not versions and not ranges
