"""Texts of the mails to the customers. Subject, opening and closing are editable in the app (table mail_template; the
originals are here); between opening and closing always goes the generated part: devices with their vulnerabilities.
detail: what each vulnerability also shows there (fix = version that corrects it, mitigation = the vendor's measures)."""
import re
from types import SimpleNamespace

from ..db import MailTemplate

SEV_LABEL = {"CRITICAL": "critica", "HIGH": "alta", "MEDIUM": "media", "LOW": "bassa", "NONE": "nessuna"}
DEFAULT = "avviso"
PLACEHOLDERS = {
    "{cliente}": "ragione sociale", "{referente}": "nome e cognome del referente, o la ragione sociale se manca",
    "{contratto}": "«nell'ambito del contratto … », vuoto se il contratto non è valido",
    "{vulnerabilita}": "es. «3 vulnerabilità»", "{nuove_vulnerabilita}": "es. «3 nuove vulnerabilità»",
    "{dispositivi}": "nome del dispositivo, o «2 dispositivi» se sono diversi"}
TEMPLATES = {
    "avviso": {
        "label": "Nuove vulnerabilità", "hint": "Avviso standard",
        "subject": "{cliente}: {nuove_vulnerabilita} su {dispositivi}",
        "opening": "Gentile {referente},\n\n{contratto}segnaliamo nuove vulnerabilità pubblicate che riguardano i seguenti dispositivi dei vostri impianti.",
        "closing": "Restiamo a disposizione per valutare insieme gli interventi necessari.\n\nCordiali saluti", "detail": ""},
    "urgente": {
        "label": "Segnalazione urgente", "hint": "Vulnerabilità gravi o già sfruttate, con le misure immediate",
        "subject": "{cliente}: URGENTE - {vulnerabilita} su {dispositivi}",
        "opening": "Gentile {referente},\n\n{contratto}segnaliamo con urgenza vulnerabilità che richiedono attenzione immediata sui seguenti dispositivi dei vostri impianti.",
        "closing": "In attesa dell'intervento consigliamo di:\n"
                   "  - limitare l'accesso di rete ai dispositivi ai soli sistemi indispensabili;\n"
                   "  - sospendere gli accessi remoti non necessari;\n"
                   "  - verificare di avere un backup aggiornato di programmi e configurazioni.\n\n"
                   "Vi chiediamo di contattarci al più presto per concordare l'intervento.\n\nCordiali saluti", "detail": ""},
    "correzione": {
        "label": "Correzione disponibile", "hint": "Versione che corregge e richiesta di una finestra di fermo",
        "subject": "{cliente}: aggiornamento consigliato per {dispositivi}",
        "opening": "Gentile {referente},\n\n{contratto}per i seguenti dispositivi dei vostri impianti consigliamo un aggiornamento che corregge le vulnerabilità indicate.",
        "closing": "L'aggiornamento va pianificato: prima verifichiamo la compatibilità con il vostro impianto ed eseguiamo un backup.\n"
                   "Vi chiediamo di indicarci una finestra di fermo impianto in cui eseguirlo.\n\nCordiali saluti", "detail": "fix"},
    "mitigazione": {
        "label": "Misure di mitigazione", "hint": "Quando non si può ancora correggere",
        "subject": "{cliente}: misure di protezione per {dispositivi}",
        "opening": "Gentile {referente},\n\n{contratto}per i seguenti dispositivi dei vostri impianti consigliamo misure di protezione, in attesa di poter correggere le vulnerabilità indicate.",
        "closing": "Oltre alle indicazioni del produttore consigliamo di:\n"
                   "  - isolare i dispositivi in una rete dedicata, separata da uffici e Internet;\n"
                   "  - consentire l'accesso solo ai sistemi e agli operatori necessari;\n"
                   "  - usare una VPN per ogni accesso remoto.\n\n"
                   "Vi aggiorneremo quando sarà possibile intervenire in modo definitivo.\n\nCordiali saluti", "detail": "mitigation"},
    "riepilogo": {
        "label": "Riepilogo situazione", "hint": "Stato delle vulnerabilità aperte",
        "subject": "{cliente}: situazione vulnerabilità di {dispositivi}",
        "opening": "Gentile {referente},\n\n{contratto}riportiamo la situazione aggiornata delle vulnerabilità aperte sui seguenti dispositivi dei vostri impianti.",
        "closing": "Restiamo a disposizione per definire insieme priorità e tempi degli interventi.\n\nCordiali saluti", "detail": "fix"},
}


def _name(d):
    return " ".join(x for x in (d["vendor"], d["name"]) if x)


def _vuln(v, detail):
    sev = SEV_LABEL.get(v["severity"], "non indicata") + (f", CVSS {v['cvss']}" if v["cvss"] is not None else "")
    lines = [f"  - {v['id']}: {v['title']}",
             f"    Severità {sev}. " + ("Impatto confermato." if v["confirmed"] else "Impatto in corso di valutazione.")
             + (" Risulta già sfruttata attivamente." if v["kev"] else "")]
    if others := [x for x in v["cves"] if x != v["id"]]:
        lines += [f"    CVE: {', '.join(others[:10])}{'…' if len(others) > 10 else ''}"]
    if detail == "fix":
        lines += [f"    Correzione: {v['fix'] or 'non indicata nei dati disponibili'}."]
    if detail == "mitigation":
        lines += [f"    Indicazione del produttore: {m}" for m in v["mitigations"]]
    if v["url"].startswith(("http://", "https://")):
        lines += [f"    {v['url']}"]
    return lines


def get(s, key):
    """The template with the text edited in the app, if any."""
    t, own = TEMPLATES.get(key, TEMPLATES[DEFAULT]), s.get(MailTemplate, key)
    return t | ({"subject": own.subject, "opening": own.opening, "closing": own.closing} if own else {})


def unknown_placeholders(*texts):
    return sorted({p for t in texts for p in re.findall(r"\{[^{}\n]*\}", t)} - set(PLACEHOLDERS))


def text(t, customer, contract, devices):
    """Subject, body (also as its three parts) and number of different vulnerabilities. contract: it is valid, mention it."""
    n = len({v["pk"] for d in devices for v in d["vulns"]})
    ref = f" {customer.contract_ref}" if customer.contract_ref else ""
    values = {
        "{cliente}": customer.name, "{referente}": customer.contact or customer.name,
        "{contratto}": f"nell'ambito del contratto di manutenzione cybersecurity{ref}, " if contract else "",
        "{vulnerabilita}": f"{n} vulnerabilità", "{nuove_vulnerabilita}": "1 nuova vulnerabilità" if n == 1 else f"{n} nuove vulnerabilità",
        "{dispositivi}": _name(devices[0]) if len({_name(d) for d in devices}) == 1 else f"{len(devices)} dispositivi"}

    def fill(x):  # one pass: a value that looks like a placeholder is not expanded again
        return re.sub(r"\{[^{}\n]*\}", lambda m: values.get(m[0], m[0]), x)

    lines = []
    for d in devices:
        details = [x for x in (d["model"] and f"codice {d['model']}", d["version"] and f"versione {d['version']}", d["tag"]) if x]
        lines += ["", f"{d['object']} - {_name(d)}" + (f" ({', '.join(details)})" if details else "")]
        for v in d["vulns"]:
            lines += _vuln(v, t["detail"])
    parts = {"opening": fill(t["opening"]), "generated": "\n".join(lines[1:]), "closing": fill(t["closing"])}
    return {"subject": re.sub(r"\s+", " ", fill(t["subject"])).strip(), "body": "\n\n".join(x for x in parts.values() if x),
            "parts": parts, "count": n}


def sample(t):
    """The template with example data, for the editor."""
    customer = SimpleNamespace(name="Cliente Esempio S.p.A.", contact="Maria Rossi", contract_ref="MC-2026-01")
    v = {"pk": 1, "id": "CVE-2026-0001", "title": "Titolo della vulnerabilità", "severity": "CRITICAL", "cvss": 9.8, "cves": ["CVE-2026-0001"],
         "url": "https://esempio.it/advisory", "kev": False, "confirmed": True, "fix": "firmware, versione 4.6 o successiva",
         "mitigations": ["indicazione riportata dall'advisory"]}
    d = {"object": "Linea 1", "vendor": "Produttore", "name": "PLC", "model": "ABC-123", "version": "4.5", "tag": "quadro A", "vulns": [v]}
    return text(t, customer, True, [d])
