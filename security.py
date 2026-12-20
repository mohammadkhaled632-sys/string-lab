from contextlib import contextmanager
import hmac
import ipaddress
import os
import re
import secrets
from hashlib import sha256
from time import time
from threading import BoundedSemaphore

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from email_validator import EmailNotValidError, validate_email
from fastapi import HTTPException
from sqlalchemy import case, delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from storage import Account, LoginSession, PRODUCTION, RateBucket, ResetToken, SECURE

TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
COOKIE = "__Host-stinglab" if SECURE else "stinglab_dev"
CSRF_COOKIE = "__Host-stinglab-csrf" if SECURE else "stinglab_csrf_dev"
SESSION_TTL = 8 * 3600
CSRF_TTL = SESSION_TTL
secret = os.getenv("AUTH_SECRET", "").encode()
if len(secret) < 32:
    raise RuntimeError("Set AUTH_SECRET to at least 32 random characters.")
hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
dummy_hash = hasher.hash(secrets.token_urlsafe(32))
password_slots = BoundedSemaphore(2)


def now():
    return int(time())


def token():
    return secrets.token_urlsafe(32)


def digest(value):
    return sha256(value.encode()).hexdigest()


def signed(value):
    return hmac.new(secret, value.encode(), sha256).hexdigest()


def set_cookie(response, name, value, age):
    response.set_cookie(name, value, max_age=age, secure=SECURE, httponly=True, samesite="lax", path="/")


def clear_cookie(response, name):
    response.delete_cookie(name, secure=SECURE, httponly=True, samesite="lax", path="/")


def csrf_value(request, response=None):
    seed = request.cookies.get(CSRF_COOKIE, "")
    if not TOKEN.fullmatch(seed):
        if response is None:
            return None
        seed = token()
        set_cookie(response, CSRF_COOKIE, seed, CSRF_TTL)
    session = request.cookies.get(COOKIE, "")
    return signed(f"csrf:{seed}:{session}")


def email_address(raw):
    try:
        return validate_email(raw.strip().casefold(), check_deliverability=False).normalized.casefold()
    except EmailNotValidError:
        return None


def password_ok(password, confirmation):
    return password == confirmation and 12 <= len(password) <= 128


@contextmanager
def password_slot():
    if not password_slots.acquire(blocking=False):
        raise HTTPException(503, "Authentication temporarily busy.")
    try:
        yield
    finally:
        password_slots.release()


def hash_password(password):
    with password_slot():
        return hasher.hash(password)


def verify_password(password, password_hash):
    try:
        with password_slot():
            return hasher.verify(password_hash or dummy_hash, password) and password_hash is not None
    except VerificationError:
        return False


def identity(db, raw):
    if not TOKEN.fullmatch(raw):
        return None
    return db.scalar(select(Account).join(LoginSession, Account.id == LoginSession.account_id)
                     .where(LoginSession.digest == digest(raw), LoginSession.expires > now()))


def client_key(request):
    # Render is the ingress. Uvicorn is configured to leave forwarding headers untouched.
    if PRODUCTION and os.getenv("RENDER") == "true":
        # Only the appended hop is eligible for the rate key.
        forwarded = ",".join(request.headers.getlist("x-forwarded-for")).rsplit(",", 1)[-1].strip()
        try:
            address = ipaddress.ip_address(forwarded)
            if isinstance(address, ipaddress.IPv6Address):
                if address.ipv4_mapped:
                    return str(address.ipv4_mapped)
                return str(ipaddress.ip_network(f"{address}/64", strict=False))
            return str(address)
        except ValueError:
            pass
    return request.client.host if request.client else "unknown"


def allow(engine, scope, key, limit, seconds=900):
    window = now() // seconds * seconds
    bucket_key = signed(f"rate:{scope}:{key}")
    insert = pg_insert if engine.dialect.name == "postgresql" else sqlite_insert
    with Session(engine) as db, db.begin():
        statement = insert(RateBucket).values(key=bucket_key, window=window, count=1)
        fresh = RateBucket.window < window
        statement = statement.on_conflict_do_update(
            index_elements=[RateBucket.key],
            set_={
                "window": case((fresh, window), else_=RateBucket.window),
                "count": case((fresh, 1), else_=RateBucket.count + 1),
            },
            where=fresh | (RateBucket.count < limit),
        ).returning(RateBucket.count)
        return db.scalar(statement) is not None


def cleanup(engine):
    with Session(engine) as db, db.begin():
        db.execute(delete(LoginSession).where(LoginSession.expires <= now()))
        db.execute(delete(ResetToken).where(ResetToken.expires <= now()))
        db.execute(delete(RateBucket).where(RateBucket.window < now() - 86400))
