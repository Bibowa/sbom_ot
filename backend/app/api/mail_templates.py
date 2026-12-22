"""Texts of the customer mails: subject, opening and closing are editable, the device list between them is not."""
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from ..db import MailTemplate, Session, now
from ..services import mail_templates as mt

router = APIRouter(prefix="/api/mail-templates")


class TextIn(BaseModel):
    subject: str = Field(max_length=200)
    opening: str = Field(max_length=5000)
    closing: str = Field(max_length=5000)


def known(key):
    if key not in mt.TEMPLATES:
        raise HTTPException(404, f"Modello {key} non trovato")


def checked(body):
    v = {"subject": " ".join(body.subject.split()), "opening": body.opening.replace("\r\n", "\n").strip(),
         "closing": body.closing.replace("\r\n", "\n").strip()}
    if not v["subject"] or not v["opening"]:
        raise HTTPException(400, "Oggetto e apertura sono obbligatori")
    if bad := mt.unknown_placeholders(*v.values()):
        raise HTTPException(400, f"Segnaposto sconosciuti: {', '.join(bad)}")
    return v


@router.get("")
def list_templates():
    with Session() as s:
        saved = {t.key: t for t in s.query(MailTemplate)}
        items = []
        for k in mt.TEMPLATES:
            t, own = mt.get(s, k), saved.get(k)
            items.append({x: t[x] for x in ("label", "hint", "subject", "opening", "closing")} | {
                "key": k, "modified": bool(own), "updated_at": own and own.updated_at, "updated_by": own.updated_by if own else "",
                "preview": mt.sample(t)})
    return {"items": items, "placeholders": [{"key": k, "description": d} for k, d in mt.PLACEHOLDERS.items()]}


@router.post("/{key}/preview")
def preview(key: str, body: TextIn):
    """The mail with example data; nothing is saved."""
    known(key)
    return mt.sample(mt.TEMPLATES[key] | checked(body))


@router.put("/{key}")
def save(key: str, body: TextIn, request: Request):
    known(key)
    with Session() as s:
        s.merge(MailTemplate(key=key, **checked(body), updated_at=now(), updated_by=request.state.user.username))
        s.commit()
    return {"ok": True}


@router.delete("/{key}")
def restore(key: str):
    """Back to the original text."""
    known(key)
    with Session() as s:
        if t := s.get(MailTemplate, key):
            s.delete(t)
            s.commit()
    return {"ok": True}
