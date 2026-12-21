from contextlib import asynccontextmanager
import hmac
import os
from urllib.parse import parse_qsl

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from auth import FORMS, router as auth_router
from detector import analyze_url, run_lab
from records import router as records_router
from security import COOKIE, csrf_value, identity
from storage import ORIGIN, PRODUCTION, SECURE, database_engine
from ui import BASE, selected_language

PUBLIC_ASSETS = {"style.css", "account.css", "reset.js"}
PROTECTED_ASSETS = {"app.js", "training-account.js"}


@asynccontextmanager
async def lifespan(app):
    if PRODUCTION and not all(os.getenv(key) for key in ("RESEND_API_KEY", "RESET_FROM_EMAIL")):
        raise RuntimeError("Set RESEND_API_KEY and RESET_FROM_EMAIL for production password recovery.")
    app.state.engine = database_engine()
    try:
        yield
    finally:
        app.state.engine.dispose()


app = FastAPI(title="StingLab – A Fraud Simulation and Detection Laboratory",
              docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


def load_identity(engine, raw):
    with Session(engine) as db:
        return identity(db, raw)


def error(status, detail):
    return JSONResponse({"detail": detail}, status_code=status)


async def authorize(request, call_next):
    path, method = request.url.path, request.method
    public_auth = path in {f"/auth/{form}" for form in FORMS} and method in {"GET", "POST"}
    public_get = method in {"GET", "HEAD"} and (
        path == "/api/health" or path in {f"/static/{name}" for name in PUBLIC_ASSETS}
    )
    request.state.user = None
    request.state.form = {}
    if not public_get:
        raw = request.cookies.get(COOKIE, "")
        if raw:
            request.state.user = await run_in_threadpool(load_identity, request.app.state.engine, raw)
        if not public_auth and request.state.user is None:
            if path in {"/", "/profile", "/admin"} and method in {"GET", "HEAD"}:
                return RedirectResponse(f"/auth/login?lang={selected_language(request)}", status_code=303)
            return error(401, "Authentication required.")
    if method not in {"GET", "HEAD", "OPTIONS"}:
        if request.headers.get("transfer-encoding"):
            return error(411, "Content-Length is required.")
        length = request.headers.get("content-length", "")
        if not length.isascii() or not length.isdecimal() or len(length) > 5 or int(length) > 16384:
            return error(413, "Request body exceeds the allowed size or has no length.")
        if request.headers.get("origin") != ORIGIN:
            return error(403, "Invalid request origin.")
        submitted = request.headers.get("x-csrf-token", "")
        if path.startswith("/auth/") or path == "/logout":
            if request.headers.get("content-type", "").partition(";")[0] != "application/x-www-form-urlencoded":
                return error(415, "Expected a form submission.")
            try:
                request.state.form = dict(parse_qsl((await request.body()).decode("ascii"),
                                                   max_num_fields=12, keep_blank_values=True, errors="strict"))
            except (UnicodeError, ValueError):
                return error(400, "Invalid form submission.")
            submitted = request.state.form.get("csrf", "")
        expected = csrf_value(request)
        if not expected or not submitted.isascii() or not hmac.compare_digest(expected, submitted):
            return error(403, "Invalid CSRF token.")
    return await call_next(request)


@app.middleware("http")
async def protect(request, call_next):
    try:
        response = await authorize(request, call_next)
    except SQLAlchemyError as exc:
    import traceback
    print("PROTECT_503_DEBUG:", repr(exc), flush=True)
    traceback.print_exc()
    response = error(503, "Database service unavailable.")
        response = error(503, "Database service unavailable.")
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
    )
    if SECURE:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    return error(422, "Invalid request payload.")


app.include_router(auth_router)
app.include_router(records_router)


class URLRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(BASE / "static" / "index.html")


@app.get("/static/{name}")
def asset(name: str):
    if name not in PUBLIC_ASSETS | PROTECTED_ASSETS:
        raise HTTPException(404)
    return FileResponse(BASE / "static" / name)


@app.get("/api/context")
def context(request: Request):
    response = JSONResponse({})
    user = request.state.user
    csrf = csrf_value(request, response)
    result = JSONResponse({"csrf": csrf, "language": selected_language(request),
                           "admin": user.role == "admin"})
    result.raw_headers.extend((k, v) for k, v in response.raw_headers if k == b"set-cookie")
    return result


@app.post("/api/analyze")
def analyze(request: URLRequest):
    try:
        return analyze_url(request.url)
    except ValueError:
        raise HTTPException(400, detail="Invalid URL.") from None


@app.post("/api/lab/run")
def lab():
    # Deterministic heuristic checks over fixed documentation domains and IPs.
    return run_lab()


@app.get("/api/health")
def health():
    return {"status": "ok"}
