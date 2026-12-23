import argparse

import pytest

from osint_toolkit.__main__ import (
    build_parser,
    validate_domain,
    validate_email,
    cmd_ip_geolocate,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [("Example.COM", "example.com"), ("sub.example.com.", "sub.example.com")],
)
def test_validate_domain_normalizes_valid_hosts(value, expected):
    assert validate_domain(value) == expected


@pytest.mark.parametrize(
    "value",
    ["", "example", "https://example.com", "example.com/path", "-bad.example", "bad..example"],
)
def test_validate_domain_rejects_invalid_hosts(value):
    with pytest.raises(ValueError):
        validate_domain(value)


@pytest.mark.parametrize("value", ["person@example.com", "first.last+tag@example.co.uk"])
def test_validate_email_accepts_basic_valid_addresses(value):
    assert validate_email(value) == value


@pytest.mark.parametrize("value", ["", "not-an-email", "person@", "@example.com", "a b@example.com"])
def test_validate_email_rejects_invalid_addresses(value):
    with pytest.raises(ValueError):
        validate_email(value)


def test_parser_exposes_findmy_command():
    args = build_parser().parse_args(["findmy-checklist"])
    assert args.command == "findmy-checklist"


def test_ip_geolocate_rejects_invalid_ip_before_network():
    with pytest.raises(SystemExit):
        cmd_ip_geolocate(argparse.Namespace(ip="not-an-ip", json=False))
