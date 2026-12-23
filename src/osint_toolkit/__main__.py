#!/usr/bin/env python3
"""
osint-toolkit — a single-file privacy self-defense / authorized-recon toolkit.

SCOPE
Every tool here is either (a) self-defense — protecting your own photos,
accounts, devices, and exposure to data brokers — or (b) authorized
reconnaissance of infrastructure you have explicit permission to test.
Nothing in this file locates another person's phone or laptop, and that
capability will not be added regardless of how a request for it is framed.

USAGE
    ./osint-toolkit                      interactive menu
    ./osint-toolkit strip-metadata ...    remove EXIF/GPS from images
    ./osint-toolkit ip-geolocate ...      approximate (city-level) IP lookup
    ./osint-toolkit findmy-checklist      verify Find My setup on your devices
    ./osint-toolkit recon-wrapper ...     authorized domain recon
    ./osint-toolkit breach-check ...      check your own email against HIBP
    ./osint-toolkit whois-lookup ...      public WHOIS lookup
    ./osint-toolkit broker-opt-out        data-broker opt-out checklist
    ./osint-toolkit wifi-privacy-check    check Wi-Fi MAC randomization (Linux)

Run `./osint-toolkit <subcommand> --help` for per-tool options.
"""

import argparse
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BOLD = "\033[1m"
GREEN = "\033[0;32m"
YELLOW = "\033[0;33m"
RED = "\033[0;31m"
RESET = "\033[0m"


def validate_domain(value):
    """Return a normalized DNS hostname or raise ValueError."""
    domain = value.strip().rstrip(".").lower()
    if not domain or len(domain) > 253 or "://" in domain or "/" in domain:
        raise ValueError("Enter a hostname only (for example, example.com).")
    try:
        domain.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError("Use an ASCII/Punycode hostname.") from None
    labels = domain.split(".")
    if len(labels) < 2 or any(
        not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("Invalid DNS hostname.")
    return domain


def _is_ip_address(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate_email(value):
    email = value.strip()
    if len(email) > 254 or not re.fullmatch(r"[^\\s@]+@[^\\s@]+\\.[^\\s@]+", email):
        raise ValueError("Enter a valid email address.")
    return email


# ---------------------------------------------------------------------------
# 1. strip-metadata
# ---------------------------------------------------------------------------
def cmd_strip_metadata(args):
    try:
        from PIL import Image, ExifTags
        from PIL.ExifTags import TAGS, GPSTAGS
    except ImportError:
        sys.exit("Missing dependency. Install with: pip install --break-system-packages Pillow")

    def get_exif_summary(img):
        exif_data = img.getexif()
        summary = {}
        if not exif_data:
            return summary
        for tag_id, value in exif_data.items():
            tag_name = TAGS.get(tag_id, tag_id)
            # GPSInfo in the top-level EXIF dict is just an IFD pointer (an int)
            # in modern Pillow, not the GPS tags themselves — those live in a
            # separate sub-IFD that has to be fetched explicitly.
            if tag_name == "GPSInfo":
                try:
                    gps_ifd = exif_data.get_ifd(ExifTags.IFD.GPSInfo)
                except Exception:
                    gps_ifd = {}
                gps_data = {}
                for gps_tag_id, gps_value in gps_ifd.items():
                    gps_tag_name = GPSTAGS.get(gps_tag_id, gps_tag_id)
                    gps_data[gps_tag_name] = gps_value
                if gps_data:
                    summary["GPS"] = gps_data
            else:
                summary[tag_name] = value
        return summary

    def strip_image(src, dst):
        with Image.open(src) as img:
            found = get_exif_summary(img)
            img.load()  # force full decode before the file handle closes
            # Rebuild from raw pixel bytes only, dropping EXIF/ICC/XMP/IPTC
            # metadata rather than trying to selectively remove tags.
            clean_img = Image.frombytes(img.mode, img.size, img.tobytes())
            clean_img.save(dst)
        return found

    if args.output and len(args.files) > 1:
        sys.exit("Error: --output can only be used with a single input file.")

    for file_str in args.files:
        src = Path(file_str)
        if not src.exists():
            print(f"[skip] {src}: file not found")
            continue
        try:
            with Image.open(src) as img:
                found = get_exif_summary(img)
        except Exception as e:
            print(f"[skip] {src}: not a readable image ({e})")
            continue

        if not found:
            print(f"[clean] {src}: no EXIF metadata found")
            if not args.show_only and not args.in_place and not args.output:
                continue

        if found:
            print(f"[found] {src}: metadata present")
            for key, val in found.items():
                print(f"    {key}: {val}")
            if "GPS" in found:
                print("    ⚠ GPS location data present in this file")

        if args.show_only:
            continue

        if args.in_place:
            dst = src
        elif args.output:
            dst = Path(args.output)
        else:
            dst = src.with_stem(src.stem + "_clean")

        strip_image(src, dst)
        print(f"    → cleaned copy written to {dst}")


# ---------------------------------------------------------------------------
# 2. ip-geolocate
# ---------------------------------------------------------------------------
def cmd_ip_geolocate(args):
    try:
        target = str(ipaddress.ip_address(args.ip)) if args.ip else ""
    except ValueError:
        sys.exit("Invalid IP address. Supply a valid IPv4 or IPv6 address.")

    endpoint = "https://ipwho.is/" + urllib.parse.quote(target, safe="") if target else "https://ipwho.is/"
    req = urllib.request.Request(endpoint, headers={"User-Agent": "osint-toolkit/1.1"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
        sys.exit(f"IP geolocation request failed: {e}")

    if not data.get("success", False):
        sys.exit(f"Lookup failed: {data.get('message', 'unknown error')}")

    if args.json:
        print(json.dumps(data, indent=2))
        return

    connection = data.get("connection") or {}
    print(f"IP:         {data.get('ip')}")
    print(f"City:       {data.get('city')}")
    print(f"Region:     {data.get('region')}")
    print(f"Country:    {data.get('country')}")
    print(f"ISP/Org:    {connection.get('isp')} ({connection.get('org')})")
    print(f"Lat/Long:   {data.get('latitude')}, {data.get('longitude')}  (approximate)")
    print()
    print("Accuracy note: IP geolocation estimates an ISP/network location; it")
    print("does not identify a device's physical location or a person's address.")


# ---------------------------------------------------------------------------
# 3. findmy-checklist
# ---------------------------------------------------------------------------
def cmd_findmy_checklist(args):
    def section(title):
        print(f"\n{BOLD}== {title} =={RESET}")

    def check(text):
        print(f"  {GREEN}[ ]{RESET} {text}")

    def note(text):
        print(f"  {YELLOW}note:{RESET} {text}")

    print(f"{BOLD}Find My Device — setup verification checklist{RESET}")
    print("Run through each section for devices you own. This only prints steps")
    print("and reference links — it does not check anything remotely.")

    section("iPhone / iPad / Mac (Apple)")
    check("Signed into iCloud with the same Apple ID on all your devices")
    check("Settings > [your name] > Find My > Find My iPhone/iPad/Mac is ON")
    check("'Send Last Location' is enabled (sends location before battery dies)")
    check("'Enable Offline Finding' is enabled (locate even without Wi-Fi/cell)")
    note("Verify status at: https://icloud.com/find (must be logged in)")

    section("Android phone / tablet")
    check("Signed into the same Google account you'll use to search")
    check("Settings > Security > Find My Device is ON")
    check("Location is turned ON in Settings > Location")
    note("Verify status at: https://android.com/find (must be logged in)")

    section("Windows laptop")
    check("Signed into Windows with a Microsoft account (not just local account)")
    check("Settings > Update & Security > Find My Device > ON")
    check("Location services enabled: Settings > Privacy > Location")
    note("Verify status at: https://account.microsoft.com/devices (must be logged in)")

    section("General hygiene (all devices)")
    check("A screen lock / passcode is set (makes a lost device harder to misuse)")
    check("You know your device's serial number / IMEI (needed to report it stolen)")
    note("Carriers can blacklist a stolen phone's IMEI — call them immediately if lost.")

    print(f"\n{BOLD}Done.{RESET} None of these links or settings work retroactively —")
    print("if a device is already lost and this wasn't set up beforehand, contact")
    print("your carrier and file a police report with the serial/IMEI number.")


# ---------------------------------------------------------------------------
# 4. recon-wrapper
# ---------------------------------------------------------------------------
def cmd_recon_wrapper(args):
    try:
        domain = validate_domain(args.domain)
    except ValueError as e:
        sys.exit(str(e))
    print("=" * 58)
    print(f" recon-wrapper — target: {domain}")
    print("=" * 58)
    print()
    print("This queries public sources for information about the domain above.")
    print("Only run this against domains/infrastructure you own or have explicit")
    print("written authorization to test (e.g. a signed pentest scope, bug bounty")
    print("program rules). Unauthorized scanning of systems you don't own is")
    print("illegal in most jurisdictions.")
    print()

    confirm = input(f"Do you have authorization to run recon against '{domain}'? [y/N] ").strip().lower()
    if confirm != "y":
        sys.exit("Aborting — authorization not confirmed.")

    print("\n--- theHarvester: subdomains, emails, hosts from public sources ---")
    if shutil.which("theHarvester"):
        subprocess.run(
            ["theHarvester", "-d", domain, "-b", "crtsh,bing,duckduckgo", "-f", f"recon_{domain}_harvester"],
            check=False, timeout=300,
        )
    else:
        print("theHarvester not installed. Install with:")
        print("  pip install --break-system-packages theHarvester")

    if args.shodan:
        print("\n--- Shodan: exposed hosts/services for this domain ---")
        if shutil.which("shodan"):
            result = subprocess.run(["shodan", "domain", domain], check=False, timeout=60)
            if result.returncode != 0:
                print("Shodan lookup failed — check 'shodan init <API_KEY>' has been run.")
        else:
            print("Shodan CLI not installed. Install with:")
            print("  pip install --break-system-packages shodan")
            print("  shodan init <YOUR_API_KEY>")

    print(f"\nDone. Results saved to recon_{domain}_harvester.* (if theHarvester ran).")


# ---------------------------------------------------------------------------
# 5. breach-check
# ---------------------------------------------------------------------------
def cmd_breach_check(args):
    api_key = os.environ.get("HIBP_API_KEY", "")
    if not api_key:
        print("No HIBP_API_KEY environment variable set.")
        print("Get a free/paid key at: https://haveibeenpwned.com/API/Key")
        print("Then run: export HIBP_API_KEY=your_key_here")
        sys.exit(1)

    try:
        email = validate_email(args.email)
    except ValueError as e:
        sys.exit(str(e))

    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(email, safe='')}"
    req = urllib.request.Request(
        url,
        headers={"hibp-api-key": api_key, "User-Agent": "osint-toolkit/1.0"},
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            print(f"Good news: no breaches found for {email}.")
            return
        elif e.code == 401:
            sys.exit("Unauthorized — check that your HIBP_API_KEY is valid.")
        else:
            sys.exit(f"HTTP error {e.code}: {e.reason}")
    except urllib.error.URLError as e:
        sys.exit(f"Network error: {e}")

    print(f"⚠ {email} was found in {len(data)} breach(es):\n")
    for breach in data:
        print(f"  - {breach.get('Name')} ({breach.get('BreachDate')})")
        print(f"    {breach.get('Domain', 'n/a')} — {breach.get('PwnCount', '?')} accounts affected")
    print("\nRecommendation: change passwords for these services and enable 2FA where possible.")


# ---------------------------------------------------------------------------
# 6. whois-lookup
# ---------------------------------------------------------------------------
def cmd_whois_lookup(args):
    target = args.target.strip()
    if not (re.fullmatch(r"[A-Za-z0-9.-]{1,253}", target) or _is_ip_address(target)):
        sys.exit("Invalid WHOIS target. Supply a domain name or IP address without whitespace.")

    def whois_query(target, server="whois.iana.org"):
        with socket.create_connection((server, 43), timeout=10) as sock:
            sock.sendall((target + "\r\n").encode())
            response = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
        return response.decode(errors="replace")

    def find_referral_server(iana_response):
        for line in iana_response.splitlines():
            if line.lower().startswith("whois:"):
                return line.split(":", 1)[1].strip()
        return None

    try:
        iana_resp = whois_query(args.target, "whois.iana.org")
    except OSError as e:
        sys.exit(f"Network error contacting whois.iana.org: {e}")

    referral = find_referral_server(iana_resp)
    if referral:
        try:
            full_resp = whois_query(args.target, referral)
            print(f"--- WHOIS ({referral}) ---\n")
            print(full_resp)
        except OSError as e:
            print(f"Could not reach referral server {referral}: {e}")
            print("\n--- IANA response ---\n")
            print(iana_resp)
    else:
        print("--- IANA response (no referral server found) ---\n")
        print(iana_resp)


# ---------------------------------------------------------------------------
# 7. broker-opt-out
# ---------------------------------------------------------------------------
def cmd_broker_opt_out(args):
    print(f"{BOLD}Data broker opt-out checklist{RESET}")
    print("These sites aggregate public records into searchable profiles (address")
    print("history, phone numbers, relatives, etc.). Opting out of each reduces how")
    print("easily your own info can be found. Expect this to take ~1-2 hours total,")
    print("and note some require a follow-up confirmation email.")
    print()
    print("Work through these in order — they're roughly the highest-traffic sites:\n")

    sites = [
        ("Whitepages", "https://www.whitepages.com/suppression-requests"),
        ("Spokeo", "https://www.spokeo.com/optout"),
        ("BeenVerified", "https://www.beenverified.com/app/optout/search"),
        ("MyLife", "https://www.mylife.com/privacy-policy/opt-out"),
        ("Intelius", "https://www.intelius.com/opt-out/"),
        ("PeopleFinders", "https://www.peoplefinders.com/manage"),
        ("Radaris", "https://radaris.com/page/how-to-remove"),
        ("TruePeopleSearch", "https://www.truepeoplesearch.com/removal"),
        ("FastPeopleSearch", "https://www.fastpeoplesearch.com/removal"),
        ("US Search", "https://www.ussearch.com/opt-out/"),
    ]
    for i, (name, url) in enumerate(sites, 1):
        print(f"  {i}. {BOLD}{name}{RESET}")
        print(f"     {url}")

    print(f"\n{YELLOW}Notes:{RESET}")
    print("  - Some sites re-list you after a few months from re-aggregated public")
    print("    records — it's worth re-checking every 6-12 months.")
    print("  - For a done-for-you version of this (paid), services like DeleteMe")
    print("    or Optery automate re-checking on a schedule.")
    print("  - Also check your state's DMV/voter registration privacy options —")
    print("    many let you opt out of having your record sold to data brokers.")


# ---------------------------------------------------------------------------
# 8. wifi-privacy-check
# ---------------------------------------------------------------------------
def cmd_wifi_privacy_check(args):
    print(f"{BOLD}Wi-Fi MAC randomization check{RESET}\n")

    if shutil.which("nmcli"):
        print("NetworkManager detected.")
        found = False
        conf_dir = Path("/etc/NetworkManager")
        if conf_dir.exists():
            try:
                walk = list(conf_dir.rglob("*"))
            except PermissionError:
                walk = []
            for path in walk:
                try:
                    if not path.is_file():
                        continue
                    text = path.read_text(errors="ignore")
                except (PermissionError, OSError):
                    continue
                if "wifi.scan-rand-mac-address" in text:
                    print(f"  Found setting in {path}:")
                    for line in text.splitlines():
                        if "wifi.scan-rand-mac-address" in line:
                            print(f"    {line.strip()}")
                    found = True
        if not found:
            print(f"  {RED}Not explicitly set{RESET} (NetworkManager defaults to randomized scanning MAC")
            print("  on most distros, but the MAC used once *connected* is often your real")
            print("  hardware MAC unless configured).")

        print("\nTo enable randomization for new connections, add to")
        print("  /etc/NetworkManager/conf.d/wifi-rand.conf :\n")
        print("    [connection]")
        print("    wifi.cloned-mac-address=random\n")
        print("    [device]")
        print("    wifi.scan-rand-mac-address=yes\n")
        print("Then restart NetworkManager: sudo systemctl restart NetworkManager")
    elif shutil.which("iw"):
        print("iw found but no NetworkManager — manual MAC randomization would need")
        print("to be scripted with 'macchanger' or set per-interface with 'ip link'.")
        print("Install macchanger: sudo apt install macchanger")
    else:
        print("No supported Wi-Fi management tool found (nmcli or iw).")

    print(f"\n{BOLD}Current interface MAC addresses:{RESET}")
    net_dir = Path("/sys/class/net")
    if net_dir.exists():
        for iface_path in sorted(net_dir.iterdir()):
            iface = iface_path.name
            if iface == "lo":
                continue
            addr_file = iface_path / "address"
            mac = addr_file.read_text().strip() if addr_file.exists() else "unknown"
            print(f"  {iface}: {mac}")
    else:
        print("  /sys/class/net not found on this system.")

    print("\nNote: this only reads and reports local configuration — it does not")
    print("change any settings automatically.")


# ---------------------------------------------------------------------------
# Interactive menu
# ---------------------------------------------------------------------------
MENU = [
    ("strip-metadata", "remove EXIF/GPS data from photos before sharing"),
    ("ip-geolocate", "look up approximate (city-level) IP location"),
    ("findmy-checklist", "verify Find My is set up on your own devices"),
    ("recon-wrapper", "authorized domain recon (theHarvester/Shodan)"),
    ("breach-check", "check your own email against known breaches"),
    ("whois-lookup", "public WHOIS lookup for a domain or IP"),
    ("broker-opt-out", "checklist to remove yourself from data-broker sites"),
    ("wifi-privacy-check", "check MAC randomization on this machine's Wi-Fi"),
]


def run_menu():
    print("=" * 58)
    print(" OSINT / Privacy Toolkit")
    print("=" * 58)
    for i, (name, desc) in enumerate(MENU, 1):
        print(f" {i}) {name:<20} - {desc}")
    print(" q) quit")
    print("=" * 58)
    choice = input("Choose a tool: ").strip().lower()
    if choice in ("q", "quit", ""):
        return

    try:
        idx = int(choice) - 1
        name = MENU[idx][0]
    except (ValueError, IndexError):
        print("Unknown option.")
        return

    if name == "strip-metadata":
        files = input("Image file(s), space-separated: ").split()
        if not files:
            print("No files entered.")
            return
        args = argparse.Namespace(files=files, output=None, in_place=False, show_only=False)
        cmd_strip_metadata(args)
    elif name == "ip-geolocate":
        ip = input("IP to look up (blank = your own): ").strip()
        cmd_ip_geolocate(argparse.Namespace(ip=ip, json=False))
    elif name == "findmy-checklist":
        cmd_findmy_checklist(argparse.Namespace())
    elif name == "recon-wrapper":
        domain = input("Domain: ").strip()
        if not domain:
            print("No domain entered.")
            return
        shodan = input("Include Shodan lookup? [y/N] ").strip().lower() == "y"
        cmd_recon_wrapper(argparse.Namespace(domain=domain, shodan=shodan))
    elif name == "breach-check":
        email = input("Your email: ").strip()
        if not email:
            print("No email entered.")
            return
        cmd_breach_check(argparse.Namespace(email=email))
    elif name == "whois-lookup":
        target = input("Domain or IP: ").strip()
        if not target:
            print("No domain/IP entered.")
            return
        cmd_whois_lookup(argparse.Namespace(target=target))
    elif name == "broker-opt-out":
        cmd_broker_opt_out(argparse.Namespace())
    elif name == "wifi-privacy-check":
        cmd_wifi_privacy_check(argparse.Namespace())


# ---------------------------------------------------------------------------
# Argument parsing / dispatch
# ---------------------------------------------------------------------------
def build_parser():
    parser = argparse.ArgumentParser(
        prog="osint-toolkit",
        description="Single-file privacy self-defense / authorized-recon toolkit.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("strip-metadata", help="Remove EXIF/GPS metadata from images")
    p.add_argument("files", nargs="+", help="Image file(s) to process")
    p.add_argument("-o", "--output", help="Output path (single file only)")
    p.add_argument("--in-place", action="store_true", help="Overwrite the original file(s)")
    p.add_argument("--show-only", action="store_true", help="Only show metadata, don't modify")
    p.set_defaults(func=cmd_strip_metadata)

    p = sub.add_parser("ip-geolocate", help="Approximate city-level IP geolocation lookup")
    p.add_argument("ip", nargs="?", default="", help="IP to look up (default: your own)")
    p.add_argument("--json", action="store_true", help="Print raw JSON")
    p.set_defaults(func=cmd_ip_geolocate)

    p = sub.add_parser("findmy-checklist", help="Find My setup checklist for your own devices")
    p.set_defaults(func=cmd_findmy_checklist)

    p = sub.add_parser("recon-wrapper", help="Authorized domain recon (theHarvester/Shodan)")
    p.add_argument("domain", help="Domain to research (must be authorized)")
    p.add_argument("--shodan", action="store_true", help="Also run a Shodan domain lookup")
    p.set_defaults(func=cmd_recon_wrapper)

    p = sub.add_parser("breach-check", help="Check your own email against HIBP breaches")
    p.add_argument("email", help="Email address to check (should be one you own)")
    p.set_defaults(func=cmd_breach_check)

    p = sub.add_parser("whois-lookup", help="Public WHOIS lookup for a domain or IP")
    p.add_argument("target", help="Domain name or IP address")
    p.set_defaults(func=cmd_whois_lookup)

    p = sub.add_parser("broker-opt-out", help="Data broker opt-out checklist")
    p.set_defaults(func=cmd_broker_opt_out)

    p = sub.add_parser("wifi-privacy-check", help="Check Wi-Fi MAC randomization (Linux)")
    p.set_defaults(func=cmd_wifi_privacy_check)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        run_menu()
        return

    args.func(args)


if __name__ == "__main__":
    main()
