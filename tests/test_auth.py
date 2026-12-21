import os
import re
import secrets

os.environ["APP_ENV"] = "development"
os.environ["APP_ORIGIN"] = "https://testserver"
os.environ["AUTH_SECRET"] = secrets.token_urlsafe(48)

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from sqlalchemy.orm import Session

import auth
from main import app
from security import COOKIE, digest, now
from storage import Account, LoginSession, ResetToken

ORIGIN = os.environ["APP_ORIGIN"]
PASSWORD = "Development only passphrase"
NEW_PASSWORD = "Another development passphrase"


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{(tmp_path / 'testing.db').as_posix()}")
    command.upgrade(Config("alembic.ini"), "head")
    with TestClient(app, base_url=ORIGIN, follow_redirects=False) as session:
        yield session


def submit(client, form, fields=None, lang="en"):
    response = client.get(f"/auth/{form}?lang={lang}")
    csrf = re.search(r'name="csrf" value="([^"]+)"', response.text)[1]
    return client.post(f"/auth/{form}", data={"csrf": csrf, "lang": lang, **(fields or {})},
                       headers={"Origin": ORIGIN})


def register(client, email="student@example.com", **fields):
    return submit(client, "register", {"name": "Test Student", "email": email, "password": PASSWORD,
                                       "confirmation": PASSWORD, **fields})


def api(client, method, path, payload=None):
    csrf_response = client.get("/api/context")
    if csrf_response.status_code != 200:
        return client.request(method, path, json=payload)
    return client.request(method, path, json=payload, headers={
        "Origin": ORIGIN, "X-CSRF-Token": csrf_response.json()["csrf"],
    })


def sign_out(client):
    csrf = client.get("/api/context").json()["csrf"]
    return client.post("/logout", data={"csrf": csrf}, headers={"Origin": ORIGIN})


def test_public_allowlist(client):
    assert client.get("/").status_code == 303
    assert client.get("/profile").status_code == 303
    assert client.get("/admin").status_code == 303
    for path in ("/static/index.html", "/static/app.js", "/static/training-account.js", "/api/context",
                 "/api/records", "/api/docs", "/openapi.json"):
        assert client.get(path).status_code == 401
    for path in ("/api/analyze", "/api/lab/run", "/api/records", "/logout"):
        assert client.post(path, json={}).status_code == 401
    assert client.get("/api/health").json() == {"status": "ok"}
    assert client.get("/static/style.css").status_code == 200
    assert 'lang="ar" dir="rtl"' in client.get("/auth/login?lang=ar").text
    assert 'lang="en" dir="ltr"' in client.get("/auth/register?lang=en").text


def test_registration_normalization_hash_role_and_language(client):
    assert register(client, confirmation="mismatch").status_code == 400
    result = register(client, " STUDENT@Example.COM ", role="admin", lang="en")
    assert result.status_code == 303
    cookie = next(header for header in result.headers.get_list("set-cookie") if header.startswith(COOKIE + "="))
    assert all(flag in cookie.lower() for flag in ("httponly", "secure", "samesite=lax", "path=/"))
    assert client.get("/api/context").json()["language"] == "en"
    assert "student@example.com" in client.get("/profile").text
    assert client.get("/admin").status_code == 403
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/index.html").status_code == 404
    assert register(client, "student@example.com").status_code == 400
    with Session(app.state.engine) as db:
        account = db.scalar(select(Account))
        session = db.scalar(select(LoginSession))
        assert account.role == "student"
        assert account.email == "student@example.com"
        assert account.password_hash.startswith("$argon2id$")
        assert session.digest == digest(client.cookies[COOKIE])


def test_login_logout_csrf_and_session_expiry(client):
    register(client)
    original = client.cookies[COOKIE]
    assert client.post("/logout", data={"csrf": "incorrect"}, headers={"Origin": ORIGIN}).status_code == 403
    assert client.post("/api/analyze", json={"url": "https://example.test"}).status_code == 403
    assert sign_out(client).status_code == 303
    client.cookies.set(COOKIE, original, domain="testserver.local", path="/")
    assert client.get("/api/context").status_code == 401
    client.cookies.clear()
    assert submit(client, "login", {"email": "student@example.com", "password": "incorrect"}).status_code == 400
    assert submit(client, "login", {"email": "STUDENT@example.com", "password": PASSWORD}, "ar").status_code == 303
    assert client.get("/api/context").json()["language"] == "ar"
    assert client.cookies[COOKIE] != original
    assert api(client, "POST", "/api/analyze", {"url": "https://example.test"}).status_code == 200
    assert api(client, "POST", "/api/lab/run", {}).json()["total"] > 0
    with Session(app.state.engine) as db, db.begin():
        db.execute(update(LoginSession).values(expires=now() - 1))
    assert client.get("/api/context").status_code == 401


def test_admin_and_record_ownership(client):
    register(client)
    for kind in ("attempts", "sting", "chat"):
        assert api(client, "POST", "/api/records", {"kind": kind, "score": 1, "total": 2}).status_code == 201
    assert api(client, "POST", "/api/records",
               {"kind": "chat", "score": 1, "total": 2, "account_id": 2}).status_code == 422
    with TestClient(app, base_url=ORIGIN, follow_redirects=False) as second:
        assert register(second, "second@example.com").status_code == 303
        assert second.get("/api/records").json()["attempts"] == []
        assert second.get("/api/records").json()["sting"] == []
        assert second.get("/api/records").json()["chat"] == []
        assert api(second, "DELETE", "/api/records", {}).status_code == 200
        assert second.get("/admin").status_code == 403
        with Session(app.state.engine) as db, db.begin():
            db.execute(update(Account).where(Account.email == "second@example.com").values(role="admin"))
        assert second.get("/admin").status_code == 200
        assert second.get("/api/records").json()["attempts"] == []
        assert len(client.get("/api/records").json()["attempts"]) == 1
    assert api(client, "POST", "/api/records", {"kind": "chat", "score": 1, "total": 2, "flags": [1]}).status_code == 201
    assert client.get("/api/records").json()["chat"][-1]["flags"] == [1]


def test_reset_single_use_revokes_sessions_and_hides_unknown_accounts(client, monkeypatch):
    delivered = []
    monkeypatch.setattr(auth, "deliver_reset", lambda *args: delivered.append(args))
    register(client)
    original = client.cookies[COOKIE]
    unknown = submit(client, "forgot", {"email": "other@example.com"})
    result = submit(client, "forgot", {"email": "student@example.com"})
    assert result.status_code == unknown.status_code == 303
    assert result.headers["location"] == unknown.headers["location"]
    assert len(delivered) == 1
    raw = delivered[0][1]
    with Session(app.state.engine) as db:
        assert db.scalar(select(ResetToken)).digest == digest(raw)
    fields = {"token": raw, "password": NEW_PASSWORD, "confirmation": NEW_PASSWORD}
    assert submit(client, "reset", fields).status_code == 303
    assert submit(client, "reset", fields).status_code == 400
    client.cookies.set(COOKIE, original, domain="testserver.local", path="/")
    assert client.get("/api/context").status_code == 401
    client.cookies.clear()
    assert submit(client, "login", {"email": "student@example.com", "password": PASSWORD}).status_code == 400
    assert submit(client, "login", {"email": "student@example.com", "password": NEW_PASSWORD}).status_code == 303


def test_expired_reset_token(client, monkeypatch):
    delivered = []
    monkeypatch.setattr(auth, "deliver_reset", lambda *args: delivered.append(args))
    register(client)
    submit(client, "forgot", {"email": "student@example.com"})
    with Session(app.state.engine) as db, db.begin():
        db.execute(update(ResetToken).values(expires=now() - 1))
    assert submit(client, "reset", {"token": delivered[0][1], "password": NEW_PASSWORD,
                                    "confirmation": NEW_PASSWORD}).status_code == 400


def test_throttles_login_and_rejects_cross_origin(client):
    csrf = re.search(r'name="csrf" value="([^"]+)"', client.get("/auth/login").text)[1]
    data = {"email": "student@example.com", "password": "wrong", "csrf": csrf}
    assert client.post("/auth/login", data=data, headers={"Origin": "https://untrusted.example"}).status_code == 403
    for _ in range(8):
        assert client.post("/auth/login", data=data, headers={"Origin": ORIGIN}).status_code == 400
    assert client.post("/auth/login", data=data, headers={"Origin": ORIGIN}).status_code == 429
