import os
from urllib.parse import urlsplit

from sqlalchemy import CheckConstraint, ForeignKey, Index, String, create_engine, event
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

PRODUCTION = os.getenv("APP_ENV", "production") != "development"
ORIGIN = os.getenv("APP_ORIGIN", "http://127.0.0.1:8000").rstrip("/")
origin = urlsplit(ORIGIN)
if (not origin.hostname or origin.username or origin.path or origin.query or origin.fragment
        or origin.scheme not in {"https", "http"}
        or (PRODUCTION and origin.scheme != "https")
        or (origin.scheme == "http" and origin.hostname not in {"localhost", "127.0.0.1", "::1"})):
    raise RuntimeError("Configure APP_ORIGIN as the public HTTPS origin or a local development origin.")
SECURE = origin.scheme == "https"


def database_url():
    raw = os.getenv("DATABASE_URL")
    if not raw:
        raise RuntimeError("DATABASE_URL is required.")
    try:
        url = make_url(raw)
    except Exception:
        raise RuntimeError("Invalid DATABASE_URL.") from None
    if url.get_backend_name() in {"postgresql", "postgres"}:
        url = url.set(drivername="postgresql+psycopg")
        if PRODUCTION and url.query.get("sslmode") not in {"verify-full", "verify-ca", "require"}:
        url = url.update_query_dict({"sslmode": "require"})
        return url
    if not PRODUCTION and url.get_backend_name() == "sqlite":
        return url
    raise RuntimeError("PostgreSQL is required in production.")


def database_engine():
    url = database_url()
    kwargs = {"connect_args": {"connect_timeout": 8}} if url.get_backend_name() == "postgresql" else {}
    engine = create_engine(url, pool_pre_ping=True, hide_parameters=True, **kwargs)
    if url.get_backend_name() == "sqlite":
        event.listen(engine, "connect", activate_sqlite_foreign_keys)
    return engine


def activate_sqlite_foreign_keys(connection, _record):
    connection.execute("PRAGMA foreign_keys=ON")


class Base(DeclarativeBase):
    pass


class Account(Base):
    __tablename__ = "accounts"
    __table_args__ = (CheckConstraint("role IN ('student','admin')", name="account_role"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(10))
    language: Mapped[str] = mapped_column(String(2))


class LoginSession(Base):
    __tablename__ = "login_sessions"
    digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id", ondelete="CASCADE"), index=True)
    expires: Mapped[int] = mapped_column(index=True)


class ResetToken(Base):
    __tablename__ = "reset_tokens"
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id", ondelete="CASCADE"), primary_key=True)
    digest: Mapped[str] = mapped_column(String(64), unique=True)
    expires: Mapped[int] = mapped_column(index=True)


class RateBucket(Base):
    __tablename__ = "rate_buckets"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    window: Mapped[int] = mapped_column(index=True)
    count: Mapped[int]


class Record(Base):
    __tablename__ = "training_records"
    __table_args__ = (Index("ix_records_owner_kind_id", "account_id", "kind", "id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(12))
    payload: Mapped[str]
    created_at: Mapped[int]
