# Sentinel web application

FastAPI backend and responsive browser dashboard. The original Python CLI remains separately installable and supported.

## Features
- Public IP intelligence with global-IP validation and approximate-location disclaimer.
- Authorized domain security review: DNS resolution, private-address/SSRF guard, one HTTPS homepage request and response-header review.
- Apple, Android, Windows and general device recovery-readiness checklists.
- In-memory image metadata inspection (10 MB maximum; no file persistence).
- Optional Have I Been Pwned email exposure lookup.
- Browser-side JSON report export.
- Bearer-token API access and baseline security headers.

The domain audit is deliberately low impact. It does not scan ports, crawl, enumerate subdomains, exploit services or attempt authentication.

## Local run
Python 3.10+:
    python -m venv .venv
    source .venv/bin/activate
    pip install -r web/requirements.txt
    export OSINT_APP_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
    # Optional: export HIBP_API_KEY="your-provider-key"
    uvicorn app.main:app --app-dir web --reload

Open http://127.0.0.1:8000 and enter the token in Workspace access. The token is held in JavaScript memory for the current tab. Use HTTPS behind a trusted reverse proxy for remote use.

## Docker
    export OSINT_APP_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
    docker compose up --build

The compose service runs read-only, disables privilege escalation and uses a small temporary filesystem. Put TLS termination, rate limiting and access controls in front of the service. Do not expose an unauthenticated instance.

## API
- GET /api/health — public liveness endpoint.
- POST /api/ip-lookup — public IP intelligence.
- POST /api/domain-audit — authorized one-request HTTPS header review.
- GET /api/device-guides — device protection checklist.
- POST /api/metadata-inspect — in-memory image metadata inspection.
- POST /api/breach-check — optional HIBP lookup.

All endpoints except health require Authorization: Bearer OSINT_APP_TOKEN. Interactive API docs are disabled.

## Production hardening still required
Before a public multi-user launch, add identity-provider login, per-user authorization, rate limiting, abuse monitoring, secret rotation, reverse-proxy TLS, dependency scanning and deployment-specific privacy/legal review. A shared application token is for a private single-operator deployment, not multi-tenant authentication.
