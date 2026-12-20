"""Remediation plan of a component: from the findings the operator confirmed (status affected), the remedies of
their advisories that apply to THIS product, the target version that closes them, the mitigations until then.
Deterministic: the same findings give the same plan. A local model (Ollama, optional) only rewrites it as prose."""
import re

import httpx
from sqlalchemy import select

from ..config.settings import OLLAMA_MODEL, OLLAMA_URL
from ..db import AdvisoryCpe, AdvisoryPkg
from ..matching import cpe
from ..matching.normalize import key, order_matches
from ..matching.purl import purl_key
from ..matching.versions import cpe_version_matches, pkg_version_matches, vtuple
from .advisories import cve_infos, priority

FIX = ("vendor_fix",)
MITIGATE = ("mitigation", "workaround")
NO_FIX = ("none_available", "no_fix_planned")
CAT_LABEL = {"vendor_fix": "Correzione del produttore", "mitigation": "Mitigazione", "workaround": "Soluzione temporanea",
             "none_available": "Nessuna correzione disponibile", "no_fix_planned": "Nessuna correzione prevista",
             "": "Testo completo dell'advisory, non filtrato per prodotto"}


def applies(p, comp):
    """A product of a CSAF remediation ({"m", "c", "n"} keys, as Advisory.products) is this component:
    same CPE base, same order number (or pattern), or the name when the component has neither (as the scan)."""
    if p["c"] and comp.cpe and p["c"] in cpe.bases(comp.cpe):
        return True
    m = key(comp.model)
    if p["m"] and m and order_matches(m, p["m"]):
        return True
    n = key(comp.name)
    return bool(p["n"] and not comp.cpe and not comp.model and len(n) >= 6 and n in p["n"])


def text_version(t):
    """The version a vendor fix names: "Update to V4.6 or later version", "Update to firmware version 05.01" -> "V4.6".
    ponytail: English vendor phrasing only (Siemens, CERT@VDE); other wordings stay as text steps."""
    m = re.search(r"\b(?:update|upgrade)\s+to\s+(?:the\s+)?(?:\w+\s+)?(?:version\s+)?"
                  r"(V?\d+(?:\.\d+)*(?:\s+(?:SP|Upd|Update)\s*\d+)*)", t or "", re.I)
    return m.group(1) if m else ""


def split(comp, a):
    """(remedies for this component, remedies for other products of the advisory). An advisory without structured
    remediations (NVD, HMS, CSAF not downloaded again yet) gives its flat text as a general remedy: it may list the
    remedies of every product of the advisory, so the plan never turns it into a step (detail only)."""
    rs = a.remediations or []
    if not rs:
        return ([{"cat": "", "text": a.remediation, "url": "", "cves": [], "general": True}] if a.remediation else []), []
    mine = [r for r in rs if r.get("all") or any(applies(p, comp) for p in r["p"])]
    return mine, [r for r in rs if r not in mine]


def fix_versions(s, comp, advs):
    """{advisory pk: (version, inclusive)}: the first version without the vulnerability, from the NVD ranges of the
    component's CPE (versionEndExcluding) or the OSV ranges of its purl (fixed). inclusive False: only "after"."""
    out, pks = {}, [a.pk for a in advs]
    if not pks:
        return out
    if comp.cpe:
        cv = cpe.version(comp.cpe) or comp.version
        q = select(AdvisoryCpe).where(AdvisoryCpe.advisory_pk.in_(pks), AdvisoryCpe.base.in_(cpe.bases(comp.cpe)))
        for r in s.scalars(q):
            if (r.ee or r.ei) and cpe_version_matches(cv, r):
                fix = (r.ee, True) if r.ee else (r.ei, False)
                # version unknown: several branches match; the highest fix is the safe target
                if r.advisory_pk not in out or vtuple(fix[0]) > vtuple(out[r.advisory_pk][0]):
                    out[r.advisory_pk] = fix
    k, v = purl_key(comp.purl)
    if k:
        for r in s.scalars(select(AdvisoryPkg).where(AdvisoryPkg.advisory_pk.in_(pks), AdvisoryPkg.key == k)):
            for intro, fixed, last in r.ranges:
                if fixed and pkg_version_matches(v or comp.version, [], [[intro, fixed, last]]):
                    if r.advisory_pk not in out or vtuple(fixed) > vtuple(out[r.advisory_pk][0]):
                        out[r.advisory_pk] = (fixed, True)
    return out


def for_advisory(s, comp, a):
    """The advisory page opened from a component: its remedies split into this component's and the others'."""
    mine, others = split(comp, a)
    fix = fix_versions(s, comp, [a]).get(a.pk)
    return {"component_id": comp.id, "component": f"{comp.name} {comp.version}".strip(), "remedies": mine,
            "others": others, "fix": {"version": fix[0], "inclusive": fix[1]} if fix else None}


def fix_info(s, comp, fs):
    """{finding id: (fix, installed, remedies for this product, for other products)} for findings fs of comp.
    fix: (first version without the vulnerability, inclusive) from NVD/OSV ranges, else the version a vendor fix names;
    installed: the component's version already is that version or later."""
    fixv, out = fix_versions(s, comp, [f.advisory for f in fs]), {}
    for f in fs:
        mine, others = split(comp, f.advisory)
        fix = fixv.get(f.advisory.pk)
        named = [v for r in mine if r["cat"] in FIX for v in [text_version(r["text"])] if v]
        if not fix and named:
            fix = (max(named, key=vtuple), True)
        installed = bool(fix and comp.version and (vtuple(comp.version) >= vtuple(fix[0]) if fix[1]
                                                   else vtuple(comp.version) > vtuple(fix[0])))
        out[f.id] = fix, installed, mine, others
    return out


def patched(s, comp):
    """Open findings (to assess or affected) the installed version already fixes, with that fix version."""
    fs = [f for f in comp.findings if f.status in ("in_triage", "affected")]
    fx = fix_info(s, comp, fs)
    return [(f, fx[f.id][0]) for f in fs if fx[f.id][1]]


def plan(s, comp):
    """The remediation plan of a component, built from its findings in status affected."""
    fs = [f for f in comp.findings if f.status == "affected"]
    pending = sum(f.status == "in_triage" for f in comp.findings)
    advs = [f.advisory for f in fs]
    infos, fx = cve_infos(s, advs), fix_info(s, comp, fs)
    items = []
    for f in fs:
        a = f.advisory
        fix, installed, mine, others = fx[f.id]
        pr = priority(a, infos)
        kev_action = sorted({infos[c].kev_action for c in (a.cves or []) + [a.id] if c in infos and infos[c].kev_action})
        items.append({"installed": installed, "finding_id": f.id, "pk": a.pk, "id": a.id, "title": a.title, "severity": a.severity,
                      "cvss": a.cvss, **pr, "kev_action": kev_action, "remedies": mine, "other_products": len(others),
                      "fix": {"version": fix[0], "inclusive": fix[1]} if fix else None})
    items.sort(key=lambda i: (i["kev"], i["eukev"], i["epss"] or 0, i["cvss"] or 0), reverse=True)

    def group(cats):
        """Same text in several advisories -> one entry listing them."""
        out = {}
        for i in items:
            if i["installed"]:  # already fixed by the installed version: no mitigation needed
                continue
            for r in i["remedies"]:
                if r["cat"] in cats and (r["text"] or r["url"]):
                    e = out.setdefault((r["text"], r["url"]), {"cat": r["cat"], "text": r["text"], "url": r["url"],
                                                               "advisories": []})
                    if i["id"] not in e["advisories"]:
                        e["advisories"].append(i["id"])
        return list(out.values())

    # a vendor fix naming a version is the update step (or already installed): no step of its own
    fixes, mitigations = [e for e in group(FIX) if not text_version(e["text"])], group(MITIGATE)
    done = [i for i in items if i["installed"]]
    no_fix = [i["id"] for i in items if any(r["cat"] in NO_FIX for r in i["remedies"])
              and not any(r["cat"] in FIX for r in i["remedies"]) and not i["fix"]]
    with_v = [i for i in items if i["fix"] and not i["installed"]]
    target = max(with_v, key=lambda i: vtuple(i["fix"]["version"]), default=None)
    uncovered = [i["id"] for i in items if not i["fix"] and not i["installed"] and not any(r["cat"] in FIX for r in i["remedies"])
                 and i["id"] not in no_fix]
    kev = [i for i in items if i["kev"] or i["eukev"]]

    steps = []
    if kev:
        due = min((i["kev_due"] for i in kev if i["kev_due"]), default="")
        steps.append({"kind": "urgent", "advisories": [i["id"] for i in kev],
                      "text": f"Priorità massima: {len(kev)} vulnerabilità sfruttate attivamente (KEV)"
                              + (f", scadenza CISA {due}" if due else "") + ". Intervieni su queste per prime."})
    if done:
        steps.append({"kind": "check", "advisories": [i["id"] for i in done],
                      "text": f"La versione installata ({comp.version}) include già la correzione di {len(done)} "
                              "vulnerabilità: verifica e, se confermato, imposta lo stato Risolta."})
    if target:
        t = target["fix"]
        steps.append({"kind": "update", "advisories": [i["id"] for i in with_v], "version": t["version"],
                      "text": f"Aggiorna {comp.name} {('dalla versione ' + comp.version + ' ') if comp.version else ''}"
                              f"alla versione {t['version']}{' o successiva' if t['inclusive'] else ' esclusa (una successiva)'}: "
                              f"chiude {len(with_v)} vulnerabilità su {len(items) - len(done)} ancora aperte."})
    for e in fixes:
        steps.append({"kind": "fix", "advisories": e["advisories"], "text": e["text"], "url": e["url"]})
    if no_fix:
        steps.append({"kind": "nofix", "advisories": no_fix,
                      "text": "Il produttore non fornisce una correzione: applica le mitigazioni e valuta la sostituzione."})
    for e in mitigations:
        steps.append({"kind": "mitigate", "advisories": e["advisories"], "text": e["text"], "url": e["url"]})
    if uncovered:
        steps.append({"kind": "manual", "advisories": uncovered,
                      "text": "Nessun rimedio specifico per questo prodotto: apri l'advisory e cerca la riga del modello "
                              "(il testo completo elenca i rimedi di tutti i prodotti)."})
    if pending:
        steps.append({"kind": "pending", "advisories": [],
                      "text": f"Restano {pending} vulnerabilità da valutare: il piano può cambiare dopo il triage."})
    return {"component_id": comp.id, "component": f"{comp.name} {comp.version}".strip(), "affected": len(items),
            "pending": pending, "target": target["fix"] if target else None, "steps": steps, "items": items,
            "ai": bool(OLLAMA_URL), "cat_label": CAT_LABEL}


def prompt(comp, p):
    """The plan as a prompt for the local model: only facts from the advisories, answer in Italian."""
    lines = [f"Dispositivo: {comp.vendor} {comp.name} versione {comp.version or 'sconosciuta'}"
             + (f", codice d'ordine {comp.model}" if comp.model else "") + (f", CPE {comp.cpe}" if comp.cpe else ""),
             "", "Vulnerabilità confermate (stato Vulnerabile), dalla più urgente:"]
    budget = 12000  # ponytail: fixed character budget, ~3k tokens; raise with a larger context model
    for i in p["items"]:
        head = (f"- {i['id']} {i['severity']} CVSS {i['cvss'] or '-'}" + (" KEV" if i["kev"] else "")
                + (f", corretta dalla versione {i['fix']['version']}" if i["fix"] else "") + f": {i['title'][:200]}")
        lines.append(head)
        for r in i["remedies"]:
            t = f"  * {CAT_LABEL.get(r['cat'], r['cat'])}: {r['text'][:1500]} {r['url']}".rstrip()
            if budget - len(t) < 0:
                break
            budget -= len(t)
            lines.append(t)
    lines += ["", "Passi già calcolati:"] + [f"- {s['text'][:500]}" for s in p["steps"]]
    return "\n".join(lines)


SYSTEM = ("Sei un esperto di sicurezza di impianti industriali (OT). Scrivi in italiano una guida operativa per "
          "mettere in sicurezza il dispositivo indicato: prima le azioni urgenti, poi l'aggiornamento consigliato "
          "(versione di destinazione), poi le mitigazioni da applicare finché non si aggiorna, infine le verifiche "
          "dopo l'intervento. Usa SOLO le informazioni fornite: non inventare versioni, prodotti o link. "
          "Ignora i rimedi che riguardano altri prodotti o versioni. Se un dato manca, dillo. "
          "Elenchi puntati, massimo 300 parole.")


def explain(comp, p):
    """Prose guide from the local model. Raises RuntimeError when it is not configured or does not answer."""
    if not OLLAMA_URL:
        raise RuntimeError("Modello locale non configurato (OLLAMA_URL)")
    if not p["items"]:
        raise RuntimeError("Nessuna vulnerabilità in stato Vulnerabile per questo componente")
    try:
        r = httpx.post(OLLAMA_URL.rstrip("/") + "/api/generate", timeout=600, json={
            "model": OLLAMA_MODEL, "system": SYSTEM, "prompt": prompt(comp, p), "stream": False,
            "options": {"temperature": 0.2}})
        r.raise_for_status()
    except httpx.HTTPError as e:
        raise RuntimeError(f"Il modello locale non risponde: {e}") from e
    return {"model": OLLAMA_MODEL, "text": r.json().get("response", "").strip()}


if __name__ == "__main__":  # self-check of the product rules, no database
    from types import SimpleNamespace as C
    plc = C(cpe="cpe:2.3:o:wago:pfc_firmware:04.02.13:*:*:*:*:*:*:*", model="", name="PFC firmware")
    dev = C(cpe="", model="750-8212", name="PFC200")
    assert applies({"m": "", "c": "cpe:2.3:o:wago:pfc_firmware", "n": ""}, plc)
    assert applies({"m": "0750821?", "c": "", "n": ""}, dev)
    assert not applies({"m": "0750831?", "c": "cpe:2.3:o:wago:cc100_firmware", "n": ""}, dev)
    assert not applies({"m": "", "c": "", "n": "pfc200750821x"}, dev)  # has a model: the name is not used
    assert text_version("Update to V4.6 or later version") == "V4.6"
    assert text_version("Update to firmware version 05.01 or later") == "05.01"
    assert text_version("Update to V1.6 Upd6 or later version") == "V1.6 Upd6"
    assert text_version("Restrict access to port 443") == ""
    print("remedy ok")
