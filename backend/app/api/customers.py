"""Customers (contacts, cyber maintenance contract, notification filters) and the notifications to them (services/notify.py)."""
import re
import smtplib
from datetime import date

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from ..db import Customer, Notification, Product, Session, now
from ..services import notify
from ..services.mail_templates import DEFAULT, TEMPLATES
from ..services.util import row
from .deps import download, get_or_404

router = APIRouter(prefix="/api")
EMAIL = re.compile(r"[^@\s,;<>\"]+@[^@\s,;<>\"]+\.[^@\s,;<>\"]+")


class CustomerIn(BaseModel):
    name: str
    contact_first: str = Field("", max_length=100)
    contact_last: str = Field("", max_length=200)
    phone: str = ""
    address: str = ""
    emails: list[str] = []
    notes: str = ""
    contract: bool = False
    contract_ref: str = ""
    contract_start: date | None = None
    contract_end: date | None = None
    notify: bool = True
    min_severity: str = "HIGH"
    muted: list[str] | None = None  # devices (services.notify.device_key) not to notify about; None: unchanged
    objects: list[int] | None = None  # ids of the linked objects; None: unchanged


def values(s, body, cid=None):
    """Validated column values of a customer."""
    v = body.model_dump(exclude={"objects"} if body.muted is not None else {"objects", "muted"})
    for k in ("name", "contact_first", "contact_last"):
        v[k] = " ".join(v[k].split())
    if not v["name"]:
        raise HTTPException(400, "Il nome è obbligatorio")
    if s.scalar(select(Customer.id).where(func.lower(Customer.name) == v["name"].lower(), Customer.id != (cid or 0))):
        raise HTTPException(409, "Esiste già un cliente con questo nome")
    v["emails"] = list(dict.fromkeys(e.strip() for e in body.emails if e.strip()))
    if bad := [e for e in v["emails"] if not EMAIL.fullmatch(e)]:
        raise HTTPException(400, f"Email non valida: {', '.join(bad)}")
    if body.min_severity not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        raise HTTPException(400, "Severità minima ammessa: LOW, MEDIUM, HIGH, CRITICAL")
    if body.contract_start and body.contract_end and body.contract_end < body.contract_start:
        raise HTTPException(400, "La scadenza del contratto precede l'inizio")
    return v


def set_objects(s, c, ids, user):
    """Link exactly these objects to the customer; changing objects needs the portfolio permission too."""
    if ids is None:
        return
    have = {p.id: p for p in s.scalars(select(Product).where(Product.customer_id == c.id))}
    if set(ids) == set(have):
        return
    if "portfolio" not in user.permissions:
        raise HTTPException(403, "Per collegare o scollegare oggetti serve l'autorizzazione «Modificare il portafoglio»")
    for pid in set(have) - set(ids):
        have[pid].customer_id = None
    for pid in set(ids) - set(have):
        p = get_or_404(s, Product, pid)
        if p.customer_id is not None:
            raise HTTPException(409, f"«{p.name}» è già collegato a un altro cliente")
        p.customer_id = c.id


def out(c):
    return row(c) | {"contact": c.contact, "contract_state": notify.contract_state(c),
                     "days_left": (c.contract_end - now().date()).days if c.contract and c.contract_end else None}


def notification_out(s, n, c):
    mail = notify.draft(s, n, c) if n.status == "draft" else n.sent
    return {k: getattr(n, k) for k in ("id", "customer_id", "status", "template", "created_at", "closed_at", "closed_by")} | {
        "customer": c.name, "contract_state": notify.contract_state(c), **mail}


@router.get("/customers")
def list_customers():
    with Session() as s:
        objects = {}
        for cid, name in s.execute(select(Product.customer_id, Product.name).where(Product.customer_id.is_not(None)).order_by(Product.name)):
            objects.setdefault(cid, []).append(name)
        return [out(c) | {"objects": objects.get(c.id, [])} for c in s.scalars(select(Customer).order_by(Customer.name))]


@router.post("/customers")
def create_customer(body: CustomerIn, request: Request):
    with Session() as s:
        c = Customer(**values(s, body))
        s.add(c)
        s.flush()
        set_objects(s, c, body.objects, request.state.user)
        s.commit()
        return out(c)


@router.get("/customers/{cid}")
def customer_detail(cid: int):
    with Session() as s:
        c = get_or_404(s, Customer, cid)
        return out(c) | {
            "objects": [{"id": i, "name": n, "kind": k} for i, n, k in s.execute(
                select(Product.id, Product.name, Product.kind).where(Product.customer_id == cid).order_by(Product.name))],
            "devices": notify.devices(s, c),
            "notifications": [notification_out(s, n, c) for n in s.scalars(
                select(Notification).where(Notification.customer_id == cid).order_by(Notification.id.desc()).limit(50))]}


@router.put("/customers/{cid}")
def update_customer(cid: int, body: CustomerIn, request: Request):
    """Details, linked objects and muted devices together: all saved or nothing."""
    with Session() as s:
        c = get_or_404(s, Customer, cid)
        for k, v in values(s, body, cid).items():
            setattr(c, k, v)
        set_objects(s, c, body.objects, request.state.user)
        s.commit()
        return out(c)


@router.delete("/customers/{cid}")
def delete_customer(cid: int):
    """Its notifications go too; its objects stay, without a customer."""
    with Session() as s:
        s.delete(get_or_404(s, Customer, cid))
        s.commit()


# ---------------------------------------------------------------- notifications


@router.get("/notifications")
def list_notifications():
    """Every draft, then the latest closed ones."""
    with Session() as s:
        q = (select(Notification, Customer).join(Customer)
             .order_by(Notification.status != "draft", Notification.id.desc()).limit(200))
        return {"smtp": notify.smtp_ready(),
                "templates": [{"key": k, "label": t["label"], "hint": t["hint"]} for k, t in TEMPLATES.items()],
                "items": [notification_out(s, n, c) for n, c in s.execute(q)]}


def open_draft(s, nid):
    """The draft, locked: a second click or a sync adding findings waits, then finds it closed."""
    n = s.scalar(select(Notification).where(Notification.id == nid, Notification.status == "draft").with_for_update())
    if not n:
        raise HTTPException(409, "La notifica non è più una bozza")
    return n, s.get(Customer, n.customer_id)


def sendable(mail, c):
    if not mail["count"]:
        raise HTTPException(400, "Nessuna vulnerabilità da comunicare: sono tutte filtrate o già gestite")
    if not mail["to"]:
        raise HTTPException(400, f"{c.name} non ha indirizzi email")
    return mail


def deliver(mail, manual):
    if manual:
        return
    if not notify.smtp_ready():
        raise HTTPException(400, "Server di posta non configurato (SMTP_HOST e SMTP_FROM in .env)")
    try:
        notify.send(mail)
    except (OSError, smtplib.SMTPException) as e:  # nothing is recorded as sent
        raise HTTPException(502, f"Invio non riuscito, nulla è stato segnato come inviato: {e}")


def check_template(key):
    if key not in TEMPLATES:
        raise HTTPException(400, f"Modello ammesso: {', '.join(TEMPLATES)}")
    return key


class TemplateIn(BaseModel):
    template: str


@router.put("/notifications/{nid}")
def set_template(nid: int, body: TemplateIn):
    with Session() as s:
        n, c = open_draft(s, nid)
        n.template = check_template(body.template)
        s.commit()
        return notification_out(s, n, c)


def close(n, status, mail, request):
    n.status, n.sent, n.closed_at, n.closed_by = status, mail, now(), request.state.user.username


@router.get("/notifications/{nid}/eml")
def eml(nid: int):
    """The draft as a file that the mail program opens ready to send."""
    with Session() as s:
        n = get_or_404(s, Notification, nid)
        if n.status != "draft":
            raise HTTPException(409, "La notifica non è più una bozza")
        c = s.get(Customer, n.customer_id)
        mail = sendable(notify.draft(s, n, c), c)
        return download(f"notifica-{nid}.eml", "message/rfc822", notify.message(mail, unsent=True).as_bytes())


@router.post("/notifications/{nid}/send")
def send(nid: int, request: Request, manual: bool = False):
    """Send the draft to the customer; manual: it was sent from the mail program, only record it."""
    with Session() as s:
        n, c = open_draft(s, nid)
        mail = sendable(notify.draft(s, n, c), c)
        deliver(mail, manual)
        close(n, "sent", mail, request)
        s.commit()
        return notification_out(s, n, c)


@router.post("/notifications/{nid}/discard")
def discard(nid: int, request: Request):
    """Close without telling the customer; these findings are not proposed again."""
    with Session() as s:
        n, c = open_draft(s, nid)
        close(n, "discarded", notify.draft(s, n, c), request)
        s.commit()
        return notification_out(s, n, c)


# ---------------------------------------------------------------- report on one device of the line


def report(s, cid, device, template, pks):
    """(customer, findings, mail) about a device; pks: comma separated advisories, None = from the customer's minimum severity."""
    check_template(template)
    c = get_or_404(s, Customer, cid)
    fs = notify.device_findings(s, c, device)
    chosen = {int(x) for x in pks.split(",") if x.isdigit()} if pks is not None else {
        f.advisory_pk for f in fs if notify.passes(f.advisory.severity, c.min_severity)}
    chosen = [f for f in fs if f.advisory_pk in chosen]
    return c, fs, chosen, notify.mail(s, c, chosen, template)


@router.get("/customers/{cid}/report")
def preview_report(cid: int, device: str, template: str = DEFAULT, pks: str | None = None):
    """The mail as it would go out, and the open vulnerabilities to choose from."""
    with Session() as s:
        _, fs, chosen, mail = report(s, cid, device, template, pks)
        choices = {v["pk"]: v for d in notify.describe(s, fs) for v in d["vulns"]}
        return mail | {"choices": list(choices.values()), "chosen": sorted({f.advisory_pk for f in chosen})}


@router.get("/customers/{cid}/report/eml")
def report_eml(cid: int, device: str, template: str = DEFAULT, pks: str | None = None):
    with Session() as s:
        c, _, _, mail = report(s, cid, device, template, pks)
        return download(f"segnalazione-{cid}.eml", "message/rfc822", notify.message(sendable(mail, c), unsent=True).as_bytes())


@router.post("/customers/{cid}/report")
def send_report(cid: int, device: str, request: Request, template: str = DEFAULT, pks: str | None = None, manual: bool = False):
    """Send it (manual: only record it). These findings leave the automatic draft: the customer has been told."""
    with Session() as s:
        c, _, chosen, mail = report(s, cid, device, template, pks)
        deliver(sendable(mail, c), manual)
        n = Notification(customer_id=cid, template=template)
        close(n, "sent", mail, request)
        s.add(n)
        s.flush()
        for f in chosen:
            f.notification_id = n.id
        s.commit()
        return notification_out(s, n, c)
