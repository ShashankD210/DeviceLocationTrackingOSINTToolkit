# Device Location Tracking OSINT Toolkit

A single-file privacy self-defense and authorized reconnaissance toolkit focused on device location awareness, metadata protection, and infrastructure research.

**Directory:** `/home/maverick/TOOLs/devicelocationtracking`  
**Launcher:** `bin/osint-toolkit`  
**Source:** `src/osint_toolkit/__main__.py`  
**Language:** Python 3.13.5  
**License:** Educational / Self-Defense Use Only

---

## Environment Details

| Component | Version / Status |
|-----------|------------------|
| Python | 3.13.5 |
| pip | 26.1.2 |
| Pillow | 11.1.0 (installed) |
| shodan | Not installed (optional) |
| Platform | Linux |
| Working Directory | `/home/maverick/TOOLs/devicelocationtracking` |
| Toolkit Source Size | 23,694 bytes (`src/osint_toolkit/__main__.py`) |

---

## Scope

This toolkit is strictly for:
- **Self-defense** — protecting your own photos, accounts, devices, and exposure to data brokers
- **Authorized reconnaissance** — researching infrastructure you have explicit permission to test

**Nothing in this toolkit locates another person's phone or laptop, and that capability will not be added regardless of how a request for it is framed.**

---

## Installation

No complex setup required. The toolkit is structured as a Python package with a launcher script.

1. Install required Python packages:
   ```bash
   pip install --break-system-packages Pillow
   ```

2. (Optional) For the `recon-wrapper` Shodan integration:
   ```bash
   pip install --break-system-packages shodan
   shodan init <YOUR_API_KEY>
   ```

3. (Optional) For the `recon-wrapper` subdomain enumeration:
   ```bash
   pip install --break-system-packages theHarvester
   ```

---

## Usage

Run the interactive menu:
```bash
./bin/osint-toolkit
```

Or use a specific subcommand directly:
```bash
./bin/osint-toolkit <subcommand> [arguments]
```

Run `./bin/osint-toolkit <subcommand> --help` for per-tool options.

---

## Subcommands

### 1. `strip-metadata` — Remove EXIF/GPS Data from Images

Remove metadata (including GPS coordinates) from photos before sharing them online.

**Examples:**
```bash
# Show metadata without modifying
./bin/osint-toolkit strip-metadata --show-only photo.jpg

# Remove metadata and save as a new file
./bin/osint-toolkit strip-metadata photo.jpg

# Overwrite the original file
./bin/osint-toolkit strip-metadata --in-place photo.jpg

# Specify output path
./bin/osint-toolkit strip-metadata -o clean_photo.jpg photo.jpg

# Process multiple files
./bin/osint-toolkit strip-metadata img1.jpg img2.jpg img3.jpg
```

**Options:**
- `files` — Image file(s) to process
- `-o, --output` — Output path (single file only)
- `--in-place` — Overwrite the original file(s)
- `--show-only` — Only show metadata, don't modify

---

### 2. `ip-geolocate` — Approximate IP Geolocation

Look up the approximate (city-level) location of an IP address.

**Examples:**
```bash
# Look up your own public IP
./bin/osint-toolkit ip-geolocate

# Look up a specific IP
./bin/osint-toolkit ip-geolocate 8.8.8.8

# Output raw JSON
./bin/osint-toolkit ip-geolocate 8.8.8.8 --json
```

**Options:**
- `ip` — IP to look up (default: your own)
- `--json` — Print raw JSON

**Note:** Accuracy reflects the ISP's registered location for the IP range, not the device's physical address. Mobile/cellular IPs and VPNs are often off by miles.

---

### 3. `findmy-checklist` — Verify Find My Setup on Your Devices

Print a checklist to verify that Find My / device tracking is properly set up on your own devices.

**Example:**
```bash
./bin/osint-toolkit findmy-checklist
```

This prints steps for:
- iPhone / iPad / Mac (Apple)
- Android phone / tablet
- Windows laptop
- General hygiene (all devices)

---

### 4. `recon-wrapper` — Authorized Domain Reconnaissance

Query public sources for information about a domain using `theHarvester` and optionally Shodan.

**Example:**
```bash
# Basic recon
./bin/osint-toolkit recon-wrapper example.com

# Include Shodan lookup
./bin/osint-toolkit recon-wrapper example.com --shodan
```

**Options:**
- `domain` — Domain to research (must be authorized)
- `--shodan` — Also run a Shodan domain lookup

**Prerequisites:**
- `theHarvester` installed (`pip install theHarvester`)
- Shodan CLI installed and initialized (`shodan init <API_KEY>`) if using `--shodan`

---

### 5. `breach-check` — Check Your Email Against Known Breaches

Check if your email appears in known data breaches using the Have I Been Pwned (HIBP) API.

**Example:**
```bash
export HIBP_API_KEY=your_key_here
./bin/osint-toolkit breach-check your-email@example.com
```

**Options:**
- `email` — Email address to check (should be one you own)

**Prerequisites:**
- `HIBP_API_KEY` environment variable must be set
- Get a key at: https://haveibeenpwned.com/API/Key

---

### 6. `whois-lookup` — Public WHOIS Lookup

Perform a WHOIS lookup for a domain or IP address.

**Example:**
```bash
./bin/osint-toolkit whois-lookup example.com
./bin/osint-toolkit whois-lookup 8.8.8.8
```

**Options:**
- `target` — Domain name or IP address

---

### 7. `broker-opt-out` — Data Broker Opt-Out Checklist

Print a checklist of major data broker sites to opt out of, reducing how easily your information can be found online.

**Example:**
```bash
./bin/osint-toolkit broker-opt-out
```

This covers sites including:
- Whitepages
- Spokeo
- BeenVerified
- MyLife
- Intelius
- PeopleFinders
- Radaris
- TruePeopleSearch
- FastPeopleSearch
- US Search

---

### 8. `wifi-privacy-check` — Check Wi-Fi MAC Randomization (Linux)

Check the current MAC randomization configuration on your Linux machine.

**Example:**
```bash
./bin/osint-toolkit wifi-privacy-check
```

This tool:
- Checks NetworkManager configuration for MAC randomization settings
- Lists current network interface MAC addresses
- Provides instructions to enable randomization

---

## Menu Reference

```
 1) strip-metadata       - Remove EXIF/GPS data from photos before sharing
 2) ip-geolocate         - Look up approximate (city-level) IP location
 3) findmy-checklist     - Verify Find My is set up on your own devices
 4) recon-wrapper        - Authorized domain recon (theHarvester/Shodan)
 5) breach-check         - Check your own email against known breaches
 6) whois-lookup         - Public WHOIS lookup for a domain or IP
 7) broker-opt-out       - Checklist to remove yourself from data-broker sites
 8) wifi-privacy-check   - Check MAC randomization on this machine's Wi-Fi
```

---

## Security & Ethics

- **Only run tools against systems you own or have explicit written authorization to test.**
- Unauthorized scanning is illegal in most jurisdictions.
- This toolkit does not and will not include capabilities to locate another person's device.
- All network reconnaissance must comply with applicable laws and terms of service.

---

## File Structure

```
/home/maverick/TOOLs/devicelocationtracking/
├── bin/
│   └── osint-toolkit          # Launcher script
├── docs/                      # Documentation
├── src/
│   └── osint_toolkit/
│       ├── __init__.py
│       └── __main__.py        # Toolkit source
├── tests/                     # Test directory
├── README.md
└── __pycache__/               # Python bytecode cache
```

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `Missing dependency. Install with: pip install --break-system-packages Pillow` | Install Pillow: `pip install --break-system-packages Pillow` |
| `No HIBP_API_KEY environment variable set` | Export your API key: `export HIBP_API_KEY=your_key_here` |
| `theHarvester not installed` | Install: `pip install --break-system-packages theHarvester` |
| `Shodan CLI not installed` | Install: `pip install --break-system-packages shodan` then `shodan init <API_KEY>` |
| `Network error contacting ip-api.com` | Check network connectivity / firewall rules |
| `[skip] file.jpg: not a readable image` | Ensure the file is a valid image format supported by Pillow |

---

## Dependencies Summary

| Dependency | Version | Required For |
|------------|---------|--------------|
| Python | >= 3.8 | Core runtime |
| Pillow | 11.1.0 | `strip-metadata` subcommand |
| shodan | Not installed | `recon-wrapper --shodan` (optional) |
| theHarvester | latest | `recon-wrapper` subdomain enumeration (optional) |
| Standard library | built-in | All other subcommands |

---

*Generated: 2026-08-29*
