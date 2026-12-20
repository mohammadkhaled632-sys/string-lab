# StingLab – A Fraud Simulation and Detection Laboratory

## Run locally on Windows

Open PowerShell in this directory and run the following with Python 3.12 installed.

```powershell
py -3.12 -m venv .venv
$StingPython = ".\.venv\Scripts\python.exe"
& $StingPython -m pip install -r requirements-dev.txt
$env:APP_ENV = "development"
$env:APP_ORIGIN = "http://127.0.0.1:8000"
$env:DATABASE_URL = "sqlite:///stinglab.db"
$env:AUTH_SECRET = (& $StingPython -c "import secrets; print(secrets.token_urlsafe(48))")
& $StingPython -m alembic upgrade head
& $StingPython -m uvicorn main:app --host 127.0.0.1 --port 8000 --no-access-log
```

Open [StingLab locally](http://127.0.0.1:8000). Use the exact origin configured above. Set `DATABASE_URL` to a Neon branch connection string if you want to test PostgreSQL locally. Local HTTP development uses separate cookies without the Secure attribute. Keep the development server on loopback.

Run `& $StingPython -m pytest -q` from the project root to exercise auth flows against a temporary, migrated SQLite database and a mocked email sender. Run the same registration, report-ownership, reset-email, and admin checks against a separate Neon branch and staging deployment before production.

## Neon and Render

1. Create a Neon database and keep its connection string private. For the app, set `DATABASE_URL` to the Neon PostgreSQL URL with `sslmode=verify-full&sslrootcert=system` in its query. Preserve other compatible options such as `channel_binding=require`. Use a direct Neon URL for migrations. A pooled Neon URL can serve application traffic. [Neon secure connections](https://neon.com/docs/connect/connect-securely)
2. Verify a sender domain in Resend and create a sending API key. Disable click tracking for password-reset links. Set `RESEND_API_KEY` and `RESET_FROM_EMAIL` in Render. A real email reset needs these variables even when using SQLite locally. [Resend email API](https://resend.com/docs/api-reference/emails/send-email)
3. Push this directory to a private Git repository and connect it to a Render **Python Web Service**. Set its root directory to this project, its build command to `pip install -r requirements.txt`, and its health check path to `/api/health`. [Render FastAPI guide](https://render.com/docs/deploy-fastapi)
4. Set `APP_ENV=production`, `APP_ORIGIN` to the exact public HTTPS origin, and `AUTH_SECRET` to a stable, randomly generated secret of at least 32 characters. Generate it locally with `python -c "import secrets; print(secrets.token_urlsafe(48))"` and enter it directly in Render's secret settings. For Python 3.12, set `PYTHON_VERSION` to a supported full 3.12 version.
5. Before the service starts, run `python -m alembic upgrade head` against Neon using the direct URL and the production environment. For a paid service, use Render's pre-deploy command if its migration connection is direct. For a free service, execute the migration once from a trusted terminal with production settings. Apply later migrations before releasing code that depends on them. [Render deploy settings](https://render.com/docs/deploys)
6. Set the start command to `uvicorn main:app --host 0.0.0.0 --port $PORT --no-proxy-headers --no-access-log`. Render terminates HTTPS. On Render the limiter uses the last forwarded client address appended by the ingress. Confirm that address is stable when a caller supplies its own forwarding header before enabling public registration. Keep the service behind Render ingress.
7. Create an admin from a trusted operator terminal connected to the same database. Use an email address the operator controls. The command prompts for the password without echoing it.

   ```powershell
   & $StingPython manage.py create-admin --email admin@your-domain.example --name "StingLab Admin"
   ```

8. Schedule `python manage.py cleanup` daily against the production database to remove expired session, password-reset, and rate-limit rows.

## Account and training behavior

- Public registration always creates a student. Admin accounts are provisioned by the operator command. The dashboard displays aggregate account counts.
- Sessions expire after eight hours. Logout revokes the session in the database. Password reset links expire after 30 minutes, work once, and revoke existing sessions. The reset token is passed in a URL fragment and submitted in the form body.
- New records are stored per account, up to 100 entries per training category. Previous browser-only records have no verified owner and are left in browser storage. The existing educational assistant runs locally in the browser. Its history stores timestamps and the rules the assistant matched so students can review their feedback. Pasted messages stay in the browser. Password-lab inputs stay in the browser.
- Quiz scores are self-reported practice results. The training content and scoring remain client-side. The server assigns ownership independently of the browser-provided score.
- The existing detector test bench runs deterministic string heuristics on fictional data. It performs no network requests. No vulnerable lab or attack-execution endpoint is included.

## Files changed

| File | Change |
| --- | --- |
| `main.py` | Central authentication allowlist, CSRF and request checks, security headers, and authenticated training endpoints |
| `storage.py` | Database configuration and SQLAlchemy models |
| `security.py` | Argon2id, token and cookie helpers, throttling, and expiration cleanup |
| `auth.py` | Registration, login, logout, reset delivery, profile and admin routes |
| `ui.py`, `templates/account.html`, `static/account.css`, `static/reset.js` | Responsive Arabic RTL and English LTR account screens and reset handling |
| `records.py` | Account-owned records API with per-category limits |
| `static/index.html`, `static/app.js`, `static/training-account.js` | Integrate accounts, persistent results, and assistant history with the existing training UI |
| `alembic.ini`, `migrations/env.py`, `migrations/script.py.mako`, `migrations/versions/0001_accounts.py` | Alembic configuration and the initial schema |
| `manage.py` | Restricted operator commands for admin provisioning and cleanup |
| `requirements.txt`, `requirements-dev.txt`, `.gitignore` | Runtime and test dependencies and local file exclusions |
| `tests/test_auth.py` | Auth, role checks, record isolation, CSRF, throttling, and reset tests |
| `README.md` | Local setup, deployment instructions and file overview |

