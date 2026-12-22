"""Customer notifications. After a sync, the findings it added on the objects of a customer with a valid contract
are attached to that customer's draft (scan.scan -> collect). The draft is computed live from its findings: triage
(not affected, false positive, fixed), minimum severity and muted devices filter it until the PSO (permission "pso", api/auth.py) sends it;
what was sent is then stored as text. Nothing leaves without that click.
The PSO can also report one device of the line at any time (device_findings). Texts: mail_templates.py."""
import smtplib
from datetime import timedelta
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from sqlalchemy import select

from ..config import settings
from ..db import OPEN_STATUSES, Customer, Finding, Notification, Product, now
from . import mail_templates, remedy
from .advisories import advisory_cves, cve_infos, priority

RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}
EXPIRING_DAYS = 60


def contract_state(c, today=None):
    """assente | futuro | attivo | in scadenza | scaduto. The end date is the last valid day."""
    today = today or now().date()
    if not c.contract:
        return "assente"
    if c.contract_end and c.contract_end < today:
        return "scaduto"
    if c.contract_start and c.contract_start > today:
        return "futuro"
    if c.contract_end and c.contract_end - today <= timedelta(days=EXPIRING_DAYS):
        return "in scadenza"
    return "attivo"


def device_of(comp, by_id):
    """The device a component belongs to: the top of its SBOM nesting (firmware and modules -> their device)."""
    while comp.parent_id in by_id:
        comp = by_id[comp.parent_id]
    return comp


def device_key(d):
    """Same model of device in every object and SBOM revision of a customer."""
    return f"{d.vendor}|{d.name}|{d.model}"


def passes(severity, minimum):
    """Unknown severities always pass: better one line to check than a silent miss."""
    return severity not in RANK or RANK[severity] >= RANK.get(minimum, 0)


def collect(s, product, findings):
    """Attach findings just added by a sync to the customer's draft (created if missing); the caller commits."""
    c = s.get(Customer, product.customer_id) if product.customer_id else None
    if not (findings and c and c.notify and valid_contract(c)):
        return
    # locked: a draft being sent right now is no longer a draft when the lock is released
    n = s.scalar(select(Notification).where(Notification.customer_id == c.id, Notification.status == "draft").with_for_update())
    if not n:
        n = Notification(customer_id=c.id)
        s.add(n)
        s.flush()
    for f in findings:
        f.notification_id = n.id


def valid_contract(c):
    return contract_state(c) in ("attivo", "in scadenza")


def describe(s, fs):
    """Findings -> devices they are on, each with its vulnerabilities, worst first."""
    infos, fixes, nesting, devices = cve_infos(s, [f.advisory for f in fs]), {}, {}, {}
    by_comp = {}
    for f in fs:
        by_comp.setdefault(f.component, []).append(f)
    for comp, group in by_comp.items():
        fixes |= remedy.fix_info(s, comp, group)
    for f in fs:
        r, a = f.component.release, f.advisory
        d = device_of(f.component, nesting.setdefault(r.id, {x.id: x for x in r.components}))
        dev = devices.setdefault(d.id, {"object": r.product.name, "name": d.name, "vendor": d.vendor, "model": d.model,
                                        "version": d.version, "tag": d.tag, "component_id": d.id, "vulns": {}})
        fix, _, mine, _ = fixes[f.id]
        fix = fix and (f"{f.component.name}, versione {fix[0]} o successiva" if fix[1] else f"{f.component.name}, versione successiva a {fix[0]}")
        p, old = priority(a, infos), dev["vulns"].get(a.pk)  # same advisory on the device and on its firmware: one line
        dev["vulns"][a.pk] = {"pk": a.pk, "id": a.id, "title": a.title, "severity": a.severity, "cvss": a.cvss,
                              "cves": sorted(advisory_cves(a)), "url": a.url, "kev": p["kev"] or p["eukev"],
                              "confirmed": f.status == "affected" or bool(old and old["confirmed"]),
                              "fix": fix or (old["fix"] if old else ""),
                              "mitigations": [" ".join(m["text"].split())[:400] for m in mine if m["cat"] in remedy.MITIGATE and m["text"]][:3]
                              or (old["mitigations"] if old else [])}
    out = sorted(devices.values(), key=lambda d: (d["object"], d["name"], d["tag"]))
    for d in out:
        d["vulns"] = sorted(d["vulns"].values(), key=lambda v: (-RANK.get(v["severity"], 0), -(v["cvss"] or 0), v["id"]))
    return out


def mail(s, c, fs, template):
    devs = describe(s, fs)
    return {"to": c.emails, "devices": devs, **mail_templates.text(mail_templates.get(s, template), c, valid_contract(c), devs)}


def draft(s, n, c):
    """The draft as it would go out now."""
    fs, keep = s.scalars(select(Finding).where(Finding.notification_id == n.id)).all(), []
    for f in fs:
        r = f.component.release
        d = device_of(f.component, {x.id: x for x in r.components})
        # an object moved to another customer meanwhile is not theirs to know about
        if (r.product.customer_id == c.id and f.status in OPEN_STATUSES and passes(f.advisory.severity, c.min_severity)
                and device_key(d) not in c.muted):
            keep.append(f)
    return mail(s, c, keep, n.template) | {"hidden": len(fs) - len(keep)}


def device_findings(s, c, key):
    """Open findings on a device model (all its units) in the newest revision of the customer's objects."""
    out = []
    for p in s.scalars(select(Product).where(Product.customer_id == c.id)):
        if p.releases:
            by_id = {x.id: x for x in max(p.releases, key=lambda r: r.created_at).components}
            mine = [i for i, x in by_id.items() if device_key(device_of(x, by_id)) == key]
            out += s.scalars(select(Finding).where(Finding.component_id.in_(mine), Finding.status.in_(OPEN_STATUSES)))
    return out


def message(mail, unsent=False):
    """EmailMessage of a draft; unsent: an .eml that Outlook opens ready to be edited and sent."""
    m = EmailMessage()
    m["Subject"], m["To"] = mail["subject"], ", ".join(mail["to"])
    if unsent:
        m["X-Unsent"] = "1"
    else:
        m["From"], m["Date"], m["Message-ID"] = settings.SMTP_FROM, formatdate(), make_msgid(domain=settings.SMTP_FROM.split("@")[-1].strip("> "))
    m.set_content(mail["body"])
    return m


def smtp_ready():
    return bool(settings.SMTP_HOST and settings.SMTP_FROM)


def send(mail):
    """Deliver through the configured server; raises OSError or smtplib.SMTPException."""
    ssl = settings.SMTP_SECURITY == "ssl"
    with (smtplib.SMTP_SSL if ssl else smtplib.SMTP)(settings.SMTP_HOST, settings.SMTP_PORT, timeout=20) as srv:
        if settings.SMTP_SECURITY == "starttls":
            srv.starttls()
        if settings.SMTP_USER:
            srv.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
        srv.send_message(message(mail))


def devices(s, c):
    """Devices in the newest revision of the customer's objects, one row per model, with open findings and mute flag."""
    out = {}
    for p in s.scalars(select(Product).where(Product.customer_id == c.id).order_by(Product.name)):
        if not p.releases:
            continue
        r = max(p.releases, key=lambda r: r.created_at)
        by_id = {x.id: x for x in r.components}
        for d in (x for x in r.components if x.parent_id not in by_id):
            k = device_key(d)
            row = out.setdefault(k, {"key": k, "name": d.name, "vendor": d.vendor, "model": d.model, "type": d.type,
                                     "objects": [], "units": 0, "open": {}, "muted": k in c.muted})
            row["units"] += 1
            if p.name not in row["objects"]:
                row["objects"].append(p.name)
        opened = s.scalars(select(Finding).where(Finding.component_id.in_(by_id), Finding.status.in_(OPEN_STATUSES)))
        for f in opened:
            o = out[device_key(device_of(f.component, by_id))]["open"]
            o[f.advisory.severity or "N.D."] = o.get(f.advisory.severity or "N.D.", 0) + 1
    return sorted(out.values(), key=lambda d: (d["type"] != "device", d["vendor"], d["name"]))
