# Device Location Tracking OSINT Toolkit

A Python command-line toolkit for **privacy self-defense**, device-recovery
readiness, metadata hygiene, and **authorized** open-source reconnaissance.

This project does not locate or covertly track another person's phone or
computer. IP geolocation is approximate network intelligence; it is not
device tracking. Use recovery features only through the device owner's
authenticated Apple, Google, or Microsoft account.

## Features

| Command | Purpose |
|---|---|
| `strip-metadata` | Inspect and remove image metadata, including EXIF/GPS |
| `ip-geolocate` | Estimate the network location of an IP address |
| `findmy-checklist` | Review recovery settings for your own devices |
| `recon-wrapper` | Run public-source domain reconnaissance within an authorized scope |
| `breach-check` | Check an email address you control with the HIBP API |
| `whois-lookup` | Query public WHOIS records for a domain or IP |
| `broker-opt-out` | Print a personal data-broker opt-out checklist |
| `wifi-privacy-check` | Inspect Linux Wi-Fi MAC randomization settings |

## Requirements

- Python 3.10 or newer
- pip
- Pillow (installed automatically)

Optional integrations:
- `theHarvester` for public-source domain reconnaissance
- Shodan CLI and an API key for the optional Shodan lookup
- A Have I Been Pwned API key for `breach-check`

## Install

```bash
git clone https://github.com/ShashankD210/DeviceLocationTrackingOSINTToolkit.git
cd DeviceLocationTrackingOSINTToolkit
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\\Scripts\\activate
python -m pip install --upgrade pip
python -m pip install .
```

The install registers the `osint-toolkit` command. You can also run the
repository launcher with `./bin/osint-toolkit` on Linux/macOS.

## Quick start

```bash
osint-toolkit --help
osint-toolkit findmy-checklist
osint-toolkit strip-metadata --show-only ./photo.jpg
osint-toolkit strip-metadata ./photo.jpg
osint-toolkit ip-geolocate 8.8.8.8
osint-toolkit whois-lookup example.com
osint-toolkit broker-opt-out
osint-toolkit wifi-privacy-check
```

For your own public IP, omit the IP argument:

```bash
osint-toolkit ip-geolocate
```

IP lookup uses the HTTPS `ipwho.is` service. Results are approximate and may
reflect an ISP gateway, VPN, mobile carrier, or other network endpoint rather
than a device's physical location.

### Authorized reconnaissance

Only use this command for domains you own or are explicitly authorized to
assess. Confirm the written scope and the third-party services' terms before
running it.

```bash
osint-toolkit recon-wrapper example.com
osint-toolkit recon-wrapper example.com --shodan
```

### Personal breach check

Set the API key in your shell; do not commit it to Git:

```bash
export HIBP_API_KEY="your-api-key"
osint-toolkit breach-check you@example.com
```

On Windows PowerShell:

```powershell
$env:HIBP_API_KEY = "your-api-key"
osint-toolkit breach-check you@example.com
```

## Development and tests

```bash
python -m pip install -e .
python -m pip install pytest
python -m pytest
```

GitHub Actions runs the test suite against Python 3.10–3.13 on pushes and pull
requests. Keep secrets in GitHub Actions Secrets or environment variables;
never place API keys in source code, screenshots, logs, or committed files.

## Deployment / hosting

This is a **CLI application**, not a website or continuously running web
service. GitHub Pages cannot execute the Python commands. Recommended options:

- **GitHub Releases**: best for distributing tagged source releases and
  installation instructions.
- **PyPI**: best for installing the package with pip once release automation
  and package metadata are finalized.
- **Docker**: useful for reproducible CLI execution; add a container image
  only when a stable runtime image is needed.
- **A small Linux VM**: only if you later add a legitimate, consent-based
  scheduled workflow. Do not run persistent location collection.

The CI workflow verifies installation and tests; it does not publish a
release or deploy a hosted tracking service.

## Privacy, safety, and legal use

- Use device recovery only for devices and accounts you own or are authorized
  to administer.
- Run reconnaissance only within explicit written authorization and scope.
- Do not use this project for stalking, covert monitoring, doxxing, or
  unauthorized access.
- Treat IP addresses, email addresses, image metadata, and reconnaissance
  output as potentially sensitive personal or security data.
- Review output before sharing it. Keep API keys out of the repository.
- External data providers have their own rate limits, privacy policies, and
  terms of service.

## Project structure

```text
.
├── .github/workflows/ci.yml
├── bin/osint-toolkit
├── src/osint_toolkit/
│   ├── __init__.py
│   └── __main__.py
├── tests/
│   └── test_validation.py
├── .gitignore
├── pyproject.toml
├── README.md
└── SECURITY.md
```

## License

No standard open-source license is currently included. Review the project
ownership and choose an appropriate license before publishing a public release.
Until then, do not assume that the code is licensed for unrestricted reuse.
