import logging
import os

import httpx
from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from security import (COOKIE, CSRF_COOKIE, CSRF_TTL, SESSION_TTL, TOKEN, allow, clear_cookie, client_key,
                      digest, email_address, hash_password, hasher, now, password_ok, set_cookie, token, verify_password)
from storage import Account, LoginSession, ORIGIN, ResetToken
from ui import page, selected_language

router = APIRouter()
FORMS = {"login", "register", "forgot", "reset"}
RESET_TTL = 1800
log = logging.getLogger(__name__)


def respond(request, form, message=None, status=200, values=None):
    return page(request, form, status=status, message=message, values=values or {})


def redirect(path):
    return RedirectResponse(path, status_code=303)


def start_session(db, request, account):
    raw = token()
    old = request.cookies.get(COOKIE, "")
    if TOKEN.fullmatch(old):
        db.execute(delete(LoginSession).where(LoginSession.digest == digest(old)))
    db.add(LoginSession(digest=digest(raw), account_id=account.id, expires=now() + SESSION_TTL))
    response = redirect("/")
    set_cookie(response, COOKIE, raw, SESSION_TTL)
    set_cookie(response, CSRF_COOKIE, token(), CSRF_TTL)
    return response


def deliver_reset(email, raw, language):
    key = os.getenv("RESEND_API_KEY")
    sender = os.getenv("RESET_FROM_EMAIL")
    if not key or not sender:
        return
    url = f"{ORIGIN}/auth/reset?lang={language}#{raw}"
    subject = "إعادة تعيين كلمة مرور StingLab" if language == "ar" else "Reset your StingLab password"
    body = f"الرابط صالح لمدة 30 دقيقة.\n{url}" if language == "ar" else f"This link expires in 30 minutes.\n{url}"
    try:
        response = httpx.post("https://api.resend.com/emails", timeout=8, headers={"Authorization": f"Bearer {key}"},
                              json={"from": sender, "to": [email], "subject": subject, "text": body})
        if not response.is_success:
            log.warning("Password reset email provider returned HTTP %d.", response.status_code)
    except (httpx.HTTPError, ValueError):
        log.warning("Password reset email request failed.")
        return


@router.get("/auth/{form}", response_class=HTMLResponse)
def display(request: Request, form: str):
    if form not in FORMS:
        raise HTTPException(404)
    return respond(request, form, request.query_params.get("status"))


@router.post("/auth/{form}")
def submit(request: Request, form: str, background: BackgroundTasks):
    if form not in FORMS:
        raise HTTPException(404)
    fields = request.state.form
    engine = request.app.state.engine
    if not allow(engine, f"{form}:ip", client_key(request), 25):
        return respond(request, form, "limited", 429)

    email = email_address(fields.get("email", "")[:320])
    password = fields.get("password", "")
    confirmation = fields.get("confirmation", "")
    language = selected_language(request)
    if form == "login":
        if email and not allow(engine, "login:email", email, 8):
            return respond(request, form, "limited", 429)
        with Session(engine) as db, db.begin():
            account = db.scalar(select(Account).where(Account.email == email).with_for_update()) if email else None
            if len(password) > 128 or not verify_password(password, account.password_hash if account else None):
                return respond(request, form, "credentials", 400, {"email": fields.get("email", "")[:254]})
            if hasher.check_needs_rehash(account.password_hash):
                account.password_hash = hash_password(password)
            account.language = language
            return start_session(db, request, account)
    if form == "register":
        name = fields.get("name", "").strip()
        values = {"name": name[:120], "email": fields.get("email", "")[:254]}
        if (not email or not 2 <= len(name) <= 120 or not name.isprintable()
                or not password_ok(password, confirmation)):
            return respond(request, form, "invalid", 400, values)
        try:
            with Session(engine) as db, db.begin():
                account = Account(email=email, name=name, password_hash=hash_password(password),
                                  role="student", language=language)
                db.add(account)
                db.flush()
                return start_session(db, request, account)
        except IntegrityError:
            return respond(request, form, "register_failed", 400, values)
    if form == "forgot":
        if email and allow(engine, "forgot:email", email, 3):
            background.add_task(issue_reset, engine, email, language)
        return redirect(f"/auth/forgot?lang={language}&status=sent")

    raw = fields.get("token", "")
    if not TOKEN.fullmatch(raw) or not password_ok(password, confirmation):
        return respond(request, form, "reset_invalid", 400, {"token": raw if TOKEN.fullmatch(raw) else ""})
    with Session(engine) as db, db.begin():
        key = digest(raw)
        account_id = db.scalar(select(ResetToken.account_id).where(ResetToken.digest == key, ResetToken.expires > now()))
        if account_id is None:
            return respond(request, form, "reset_invalid", 400)
        account = db.scalar(select(Account).where(Account.id == account_id).with_for_update())
        consumed = db.execute(delete(ResetToken).where(
            ResetToken.account_id == account_id, ResetToken.digest == key, ResetToken.expires > now(),
        ).returning(ResetToken.account_id)).scalar_one_or_none()
        if not account or consumed is None:
            return respond(request, form, "reset_invalid", 400)
        account.password_hash = hash_password(password)
        db.execute(delete(LoginSession).where(LoginSession.account_id == account_id))
    response = redirect(f"/auth/login?lang={language}&status=changed")
    clear_cookie(response, COOKIE)
    return response


def issue_reset(engine, email, language):
    try:
        create_and_send_reset(engine, email, language)
    except SQLAlchemyError:
        log.warning("Password reset could not be issued due to a database error.")


def create_and_send_reset(engine, email, language):
    raw = token()
    with Session(engine) as db, db.begin():
        account = db.scalar(select(Account).where(Account.email == email).with_for_update())
        if account is None:
            return
        db.execute(delete(ResetToken).where(ResetToken.account_id == account.id))
        db.add(ResetToken(account_id=account.id, digest=digest(raw), expires=now() + RESET_TTL))
    deliver_reset(email, raw, language)


@router.post("/logout")
def logout(request: Request):
    with Session(request.app.state.engine) as db, db.begin():
        db.execute(delete(LoginSession).where(LoginSession.digest == digest(request.cookies[COOKIE])))
    response = redirect(f"/auth/login?lang={selected_language(request)}")
    clear_cookie(response, COOKIE)
    return response


@router.get("/profile")
def profile(request: Request):
    return page(request, "profile")


@router.get("/admin")
def admin(request: Request):
    if request.state.user.role != "admin":
        raise HTTPException(403)
    with Session(request.app.state.engine) as db:
        counts = dict(db.execute(select(Account.role, func.count()).group_by(Account.role)).all())
    return page(request, "admin", counts=counts)
