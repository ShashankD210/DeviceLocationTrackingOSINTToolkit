# Device Location Tracking OSINT Toolkit

A privacy-first toolkit combining a Python CLI and a modern web dashboard for personal device security, metadata hygiene and authorized open-source intelligence.

The project does not covertly track another person's phone or computer. Device recovery guidance uses the device owner's authenticated Apple, Google or Microsoft services. IP geolocation is approximate network intelligence, not device tracking.

## Components

- **CLI toolkit:** metadata inspection/stripping, approximate IP lookup, device recovery checklist, authorized reconnaissance, personal breach check, WHOIS, broker opt-out guidance and Linux Wi-Fi privacy checks.
- **Sentinel web app:** responsive dashboard, IP intelligence, authorized low-impact domain header audit, device checklists, in-memory image metadata inspection, optional HIBP lookup and browser-side JSON reports.

## Install the CLI

Python 3.10+:

    git clone https://github.com/ShashankD210/DeviceLocationTrackingOSINTToolkit.git
    cd DeviceLocationTrackingOSINTToolkit
    python -m venv .venv
    source .venv/bin/activate
    python -m pip install --upgrade pip
    python -m pip install .
    osint-toolkit --help

On Windows, activate with .venv\\Scripts\\activate. See the CLI examples below.

    osint-toolkit findmy-checklist
    osint-toolkit strip-metadata --show-only ./photo.jpg
    osint-toolkit ip-geolocate 8.8.8.8
    osint-toolkit whois-lookup example.com
    osint-toolkit broker-opt-out
    osint-toolkit wifi-privacy-check

For authorized domain reconnaissance only:

    osint-toolkit recon-wrapper example.com

Optional integrations include theHarvester, Shodan CLI and a Have I Been Pwned API key. Keep API keys in environment variables, never in Git.

## Run the web application

See [web/README.md](web/README.md) for local setup, API routes and deployment guidance.

Quick start:

    python -m pip install -r web/requirements.txt
    export OSINT_APP_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
    uvicorn app.main:app --app-dir web --host 127.0.0.1 --port 8000

Open http://127.0.0.1:8000 and enter the token in Workspace access. For container deployment, configure OSINT_APP_TOKEN and run docker compose up --build. Configure HIBP_API_KEY only if breach checks are required.

The web app's shared bearer token is intended for a private single-operator instance. Before a public multi-user launch, add identity-provider authentication, per-user authorization, rate limiting, abuse monitoring, secret rotation and HTTPS through a trusted reverse proxy. Do not expose the service directly to the public internet without those controls.

## Web safety boundaries

- Domain audit requires an explicit authorization confirmation and performs DNS resolution plus one HTTPS homepage request; it does not scan ports, crawl, exploit or enumerate subdomains.
- Private, loopback, link-local and reserved IPs are rejected by the IP lookup.
- Image uploads are limited to 10 MB and processed in memory without disk persistence.
- Device checklists do not remotely access or locate devices.
- IP lookup results may identify an ISP gateway, VPN or mobile carrier rather than a device's physical location.

## Tests

CLI:

    python -m pip install -e .
    python -m pip install pytest
    python -m pytest

Web API:

    python -m pip install -r web/requirements.txt
    cd web
    OSINT_APP_TOKEN=test-token python -m pytest -q

GitHub Actions runs the CLI compatibility matrix and the web API tests.

## Deployment

- **Private web instance:** Docker / Docker Compose on a trusted host, behind HTTPS and access controls.
- **CLI distribution:** GitHub Releases or PyPI after release metadata and packaging are finalized.
- **GitHub Pages:** not suitable for the full application because the backend requires Python and server-side secrets.

## License

The repository includes the Apache License 2.0. See [LICENSE](LICENSE).
