# Sentinel web application — Phase 3

FastAPI browser application alongside the original Python CLI. Phase 3 adds individual accounts, persistent private inventory and reports, role-based access and production-oriented deployment.

## Phase 3 capabilities

- Email/password registration and sign-in; passwords hashed with Argon2id via pwdlib.
- HTTP-only, Secure (production), SameSite=Lax session cookies with 12-hour expiry.
- Double-submit CSRF token for state-changing requests; logout and password change revoke prior sessions.
- Roles: `admin`, `member`, `viewer`. Public registration always creates a member. Admins are bootstrapped only from server-side `ADMIN_EMAIL` and `ADMIN_PASSWORD`.
- Owner-scoped device inventory (Apple, Android, Windows, Linux, Other).
- Owner-scoped saved JSON reports; report payloads are limited to 200 KB.
- Fernet authenticated encryption at rest for device serial numbers, notes and saved report payloads.
- Admin user role and active-status management. Administrators do not automatically gain access to users' private device/report contents.
- Authentication endpoint rate limits (5/minute per IP); general API limit (120/minute). Set `REDIS_URL` to share rate-limit state across multiple workers/instances.
- PostgreSQL via SQLAlchemy, Alembic migrations and Docker/Render blueprint.
- Existing IP intelligence, authorized domain audit, device checklist, image metadata and optional HIBP modules remain.

## Local development

Python 3.10+:

    python -m venv .venv
    source .venv/bin/activate
    pip install -r web/requirements.txt
    export JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
    export FIELD_ENCRYPTION_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
    export COOKIE_SECURE=false
    export ADMIN_EMAIL="admin@example.com"
    export ADMIN_PASSWORD="use-a-long-unique-password"
    export DATABASE_URL="sqlite:///./sentinel.db"
    alembic upgrade head
    uvicorn app.main:app --app-dir web --reload

Open http://127.0.0.1:8000. Create a member account or sign in with the bootstrap administrator. Use a password manager and a unique password of at least 12 characters.

## Docker

Create independent secrets:

    export JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
    export FIELD_ENCRYPTION_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
    export ADMIN_EMAIL="admin@example.com"
    export ADMIN_PASSWORD="use-a-long-unique-password"
    export DB_PASSWORD="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
    docker compose up --build

The container runs database migrations before starting the API, uses PostgreSQL plus Redis, and runs as a non-root user. Keep the encryption key and database backups in separate secure locations. Use a trusted TLS reverse proxy before exposing the Compose deployment outside a private network.

## Render deployment

1. Push this repository to GitHub.
2. In Render, create a new Blueprint instance from the repository and select `render.yaml`.
3. Set the prompted `ADMIN_EMAIL` and `ADMIN_PASSWORD` values. Set `FIELD_ENCRYPTION_KEY` to the output of:

       python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'

4. Render provisions the PostgreSQL database, creates a strong `JWT_SECRET`, builds the Docker image, runs `alembic upgrade head`, and starts the web service.
5. Open the generated `https://sentinel-privacy-platform.onrender.com` hostname and sign in with the bootstrap admin credentials.
6. Store a protected copy of `FIELD_ENCRYPTION_KEY`. If it is lost, encrypted serial numbers, notes and report bodies cannot be recovered. Rotate it only through a planned data re-encryption migration.
7. Optionally configure `REDIS_URL` for shared rate limiting across multiple instances and `HIBP_API_KEY` for breach checks.

The Render blueprint may incur hosting and managed PostgreSQL charges according to the selected plan. Review the current plan and billing details before provisioning. This repository contains deployment configuration; it does not provision cloud resources by itself.

## API

Authentication:
- POST `/api/auth/register`
- POST `/api/auth/login`
- POST `/api/auth/logout`
- GET `/api/auth/me`
- POST `/api/auth/password`

Private inventory and reports (session required):
- GET/POST `/api/devices`
- PATCH/DELETE `/api/devices/{device_id}`
- GET/POST `/api/reports`
- GET/DELETE `/api/reports/{report_id}`

Admin-only:
- GET `/api/admin/users`
- PATCH `/api/admin/users/{user_id}/role`
- PATCH `/api/admin/users/{user_id}/status?active=true|false`

Existing tools:
- GET `/api/health`
- POST `/api/ip-lookup`
- POST `/api/domain-audit`
- GET `/api/device-guides`
- POST `/api/metadata-inspect`
- POST `/api/breach-check`

Interactive OpenAPI docs remain disabled. Authenticated browser requests use same-origin cookies and a CSRF header.

## Security and operational boundaries

- Never commit `.env`, JWT secrets, Fernet keys, HIBP keys or database credentials.
- Use HTTPS, trusted host configuration, backups, dependency scanning, database monitoring and a secure secret manager.
- Keep `FIELD_ENCRYPTION_KEY` backed up independently from the database. Encryption-key rotation requires decrypt/re-encrypt migration.
- The current email/password flow does not include email verification, MFA, or self-service email password recovery. Add an email delivery provider and recovery workflow before broad public launch.
- The optional in-memory rate limiter is per process. Use Redis for shared enforcement in multi-worker/multi-instance deployments.
- For larger public deployments, add centralized audit logs, account verification, MFA, alerting, incident response and privacy retention controls.
- Device records are user-maintained inventory only; the service does not remotely locate or monitor devices.
- Domain audits require explicit authorization and remain low-impact (DNS resolution and a single HTTPS homepage request).
- IP geolocation is approximate network context, not a person's or device's physical location.
