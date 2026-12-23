# Device Location Tracking OSINT Toolkit

Privacy-first toolkit combining a Python CLI and the Sentinel web platform for personal device security, metadata hygiene and authorized open-source intelligence.

## Components

- **CLI toolkit:** image metadata inspection/stripping, approximate IP lookup, device recovery checklist, authorized reconnaissance, personal breach checking, WHOIS, broker opt-out guidance and Linux Wi-Fi privacy checks.
- **Sentinel web platform:** responsive dashboard, public IP intelligence, authorized low-impact domain audit, device security guidance, image metadata inspection, optional breach lookup, user accounts, private device inventories, saved reports and role-based administration.

The project does not covertly track another person's phone or computer. Device recovery guidance uses the device owner's authenticated Apple, Google or Microsoft services. IP geolocation is approximate network intelligence, not device tracking.

## Install the CLI

Python 3.10+:

    git clone https://github.com/ShashankD210/DeviceLocationTrackingOSINTToolkit.git
    cd DeviceLocationTrackingOSINTToolkit
    python -m venv .venv
    source .venv/bin/activate
    python -m pip install --upgrade pip
    python -m pip install .
    osint-toolkit --help

See the examples in the existing CLI documentation. Optional integrations include theHarvester, Shodan CLI and Have I Been Pwned API access. Keep all keys in environment variables.

## Run the web platform locally

See [web/README.md](web/README.md) for full setup, deployment and security details.

    python -m pip install -r web/requirements.txt
    export JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
    export FIELD_ENCRYPTION_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
    export COOKIE_SECURE=false
    export ADMIN_EMAIL="admin@example.com"
    export ADMIN_PASSWORD="use-a-long-unique-password"
    alembic upgrade head
    uvicorn app.main:app --app-dir web --host 127.0.0.1 --port 8000

Open http://127.0.0.1:8000 and register an account or sign in as the bootstrap administrator.

## Phase 3 security

- Individual Argon2id password accounts and HTTP-only signed sessions.
- CSRF protection, session revocation on logout/password change and rate limits.
- `admin`, `member` and `viewer` roles.
- Owner-scoped device and report APIs.
- Fernet encryption for stored device identifiers, notes and report payloads.
- PostgreSQL persistence and Alembic migrations.
- Docker and Render Blueprint deployment configuration.

## Production deployment

A Render Blueprint is included in [render.yaml](render.yaml). It provisions a web service and PostgreSQL database, runs schema migrations during container startup and creates a JWT secret. The operator must provide a bootstrap administrator email/password and a generated Fernet encryption key. Hosting and database services may incur charges. See [web/README.md](web/README.md#render-deployment).

Before a broad public launch, add email verification, MFA, password recovery, shared Redis rate limits, centralized audit logging, monitoring and a tested incident-response process. Never expose secrets in source control. Back up the Fernet key separately from the database.

## Tests

CLI:

    python -m pip install -e .
    python -m pip install pytest
    python -m pytest

Web API:

    python -m pip install -r web/requirements.txt
    cd web
    python -m pytest -q

GitHub Actions validates the existing CLI and web account/API tests.

## Safety boundaries

- Domain audit requires an authorization confirmation and performs DNS resolution plus one HTTPS homepage request; no port scanning, crawling, exploitation or subdomain enumeration.
- Private/reserved IPs are rejected by IP lookup.
- Image uploads are limited to 10 MB and processed in memory.
- Device checklists and inventories do not remotely access or locate devices.
- IP lookup may identify an ISP gateway, VPN or carrier rather than a device's physical location.

## License

See [LICENSE](LICENSE).
