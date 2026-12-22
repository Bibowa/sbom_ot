"""Login and users. Local accounts (scrypt), server-side sessions in an HttpOnly cookie, so <img> and download
links work unchanged. Every /api route but login/logout needs a session; writes need the matching permission
(require() below is the single place where the rules live)."""
import hashlib
import hmac
import logging
import os
import re
import secrets
from datetime import timedelta

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy import delete, func, select

from ..db import Session, User, UserSession, now
from .deps import get_or_404

log = logging.getLogger("uvicorn.error")
COOKIE = "sbom_ot_session"
SESSION_DAYS = 7  # ponytail: fixed expiry, no sliding renewal; add it if a weekly re-login annoys
# key -> (label, description); everyone logged in reads everything, writes need the key
PERMISSIONS = {
    "portfolio": ("Modificare il portafoglio", "Oggetti, revisioni SBOM, componenti, dispositivi, triage e documenti degli oggetti"),
    "customers": ("Gestire i clienti", "Anagrafica, contratti di manutenzione, linee collegate e dispositivi da notificare"),
    "pso": ("PSO: notifiche ai clienti", "Unico ruolo che può inviare, scaricare o scartare le notifiche di vulnerabilità ai clienti e modificarne i modelli"),
    "sources": ("Gestire le fonti", "Configurare e sincronizzare le fonti di vulnerabilità"),
    "documents": ("Gestire i tipi di documento", "Tipi di documento richiesti e relativi template"),
    "users": ("Amministrare", "Utenti, autorizzazioni, backup e ripristino del database"),
}
FREE_WRITES = ("/api/auth/", "/api/proneta", "/api/translate")  # own password, logout, file conversion, translation: no data changes


def needed(method, path):
    """The permission a request needs, None if any logged-in user may do it."""
    if path.startswith(("/api/users", "/api/backup", "/api/version/update")):
        return "users"
    if re.match(r"/api/(notifications|mail-templates|customers/\d+/report)\b", path) and (method != "GET" or path.endswith("/eml")):
        return "pso"  # whatever reaches a customer, the .eml included
    if method == "GET" or path.startswith(FREE_WRITES):
        return None
    for prefix, key in (("/api/sources", "sources"), ("/api/doc-types", "documents"),
                        ("/api/customers", "customers")):
        if path.startswith(prefix):
            return key
    return "portfolio"
MIN_PASSWORD = 8

public = APIRouter(prefix="/api/auth")  # no session needed
router = APIRouter(prefix="/api")       # mounted behind require()


def hash_password(pw, salt=None):
    salt = salt or os.urandom(16)
    return f"scrypt${salt.hex()}${hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1).hex()}"


def check_password(pw, stored):
    return hmac.compare_digest(hash_password(pw, bytes.fromhex(stored.split("$")[1])), stored)


def _sha(token):
    return hashlib.sha256(token.encode()).hexdigest()


def require(request: Request):
    """Dependency of every protected router: 401 without a valid session, 403 without the permission."""
    token = request.cookies.get(COOKIE)
    with Session() as s:
        user = token and s.scalar(select(User).join(UserSession).where(
            UserSession.token_hash == _sha(token), UserSession.expires_at > now()))
    if not user:
        raise HTTPException(401, "Accesso richiesto")
    key = needed(request.method, request.url.path)
    if key and key not in user.permissions:
        raise HTTPException(403, f"Serve l'autorizzazione «{PERMISSIONS[key][0]}»")
    request.state.user = user


def bootstrap():
    """No users yet: create "admin" (every permission but pso: that role is assigned on purpose) with ADMIN_PASSWORD, or a random password written to the log."""
    with Session() as s:
        if s.scalar(select(func.count(User.id))):
            return
        pw = os.getenv("ADMIN_PASSWORD") or secrets.token_urlsafe(12)
        s.add(User(username="admin", password_hash=hash_password(pw), permissions=[k for k in PERMISSIONS if k != "pso"]))
        s.commit()
    if not os.getenv("ADMIN_PASSWORD"):
        log.warning("Creato l'utente 'admin' con password %s : cambiala dopo il primo accesso", pw)


def _out(u):
    return {"id": u.id, "username": u.username, "permissions": u.permissions, "is_admin": u.is_admin, "created_at": u.created_at}


def _check_new(pw):
    if len(pw) < MIN_PASSWORD:
        raise HTTPException(400, f"La password deve avere almeno {MIN_PASSWORD} caratteri")


# ---------------------------------------------------------------- login


class LoginIn(BaseModel):
    username: str
    password: str


@public.post("/login")
def login(body: LoginIn, response: Response):
    with Session() as s:
        u = s.scalar(select(User).where(User.username == body.username.strip()))
        if not (u and check_password(body.password, u.password_hash)):
            raise HTTPException(401, "Utente o password errati")
        token = secrets.token_urlsafe(32)
        s.execute(delete(UserSession).where(UserSession.expires_at <= now()))  # housekeeping
        s.add(UserSession(token_hash=_sha(token), user_id=u.id, expires_at=now() + timedelta(days=SESSION_DAYS)))
        s.commit()
    # ponytail: not Secure, the app is plain http on localhost; add secure=True behind an https proxy
    response.set_cookie(COOKIE, token, max_age=SESSION_DAYS * 86400, httponly=True, samesite="strict")
    return _out(u)


@public.post("/logout")
def logout(request: Request, response: Response):
    if token := request.cookies.get(COOKIE):
        with Session() as s:
            s.execute(delete(UserSession).where(UserSession.token_hash == _sha(token)))
            s.commit()
    response.delete_cookie(COOKIE)
    return {"ok": True}


@router.get("/auth/me")
def me(request: Request):
    return _out(request.state.user)


class PasswordIn(BaseModel):
    old: str
    new: str


@router.get("/auth/permissions")
def permissions():
    return [{"key": k, "label": l, "description": d} for k, (l, d) in PERMISSIONS.items()]


@router.put("/auth/password")
def change_password(body: PasswordIn, request: Request):
    _check_new(body.new)
    with Session() as s:
        u = s.get(User, request.state.user.id)
        if not check_password(body.old, u.password_hash):
            raise HTTPException(400, "Password attuale errata")
        u.password_hash = hash_password(body.new)
        s.commit()
    return {"ok": True}


# ---------------------------------------------------------------- users ("users" permission)


class UserIn(BaseModel):
    username: str = ""
    password: str = ""
    permissions: list[str] | None = None


def _last_admin(s, u):
    # ponytail: counts in Python, fine for a handful of accounts
    return u.is_admin and sum(x.is_admin for x in s.scalars(select(User))) == 1


def _perms(keys):
    if unknown := set(keys) - set(PERMISSIONS):
        raise HTTPException(400, f"Autorizzazioni sconosciute: {', '.join(sorted(unknown))}")
    return [k for k in PERMISSIONS if k in keys]  # catalog order, no duplicates


def _free_name(s, name, uid=None):
    if not name:
        raise HTTPException(400, "Nome utente obbligatorio")
    other = s.scalar(select(User).where(User.username == name))
    if other and other.id != uid:
        raise HTTPException(409, f"L'utente {name} esiste già")


@router.get("/users")
def list_users():
    with Session() as s:
        return [_out(u) for u in s.scalars(select(User).order_by(User.username))]


@router.post("/users")
def create_user(body: UserIn):
    name = body.username.strip()
    _check_new(body.password)
    with Session() as s:
        _free_name(s, name)
        perms = _perms(body.permissions if body.permissions is not None else ["portfolio"])
        u = User(username=name, password_hash=hash_password(body.password), permissions=perms)
        s.add(u)
        s.commit()
        return _out(u)


@router.put("/users/{uid}")
def update_user(uid: int, body: UserIn):
    """Rename, reset the password and/or change permissions; a password reset logs the user out everywhere."""
    with Session() as s:
        u = get_or_404(s, User, uid)
        if name := body.username.strip():
            _free_name(s, name, uid)
            u.username = name
        if body.password:
            _check_new(body.password)
            u.password_hash = hash_password(body.password)
            s.execute(delete(UserSession).where(UserSession.user_id == uid))
        if body.permissions is not None:
            perms = _perms(body.permissions)
            if "users" not in perms and _last_admin(s, u):
                raise HTTPException(400, "Almeno un utente deve poter gestire utenti e autorizzazioni")
            u.permissions = perms
        s.commit()
        return _out(u)


@router.delete("/users/{uid}")
def delete_user(uid: int, request: Request):
    with Session() as s:
        u = get_or_404(s, User, uid)
        if u.id == request.state.user.id:
            raise HTTPException(400, "Non puoi eliminare il tuo utente")
        if _last_admin(s, u):
            raise HTTPException(400, "Almeno un utente deve poter gestire utenti e autorizzazioni")
        s.delete(u)
        s.commit()
    return {"ok": True}
