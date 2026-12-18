"""Tests for offline ASN lookups (IPv4 and IPv6 separation)."""

from __future__ import annotations

from iotaudit.enrich import asn_org


def test_ipv4_known_cloud_asn():
    asn, org = asn_org("1.1.1.1")
    assert asn == 13335
    assert org == "Cloudflare"


def test_ipv6_never_matches_ipv4_range():
    # ::1.1.1.1 has the same 32-bit integer value as IPv4 1.1.1.1,
    # so mixing address families in one sorted table wrongly matched Cloudflare.
    assert asn_org("::1.1.1.1") == (None, None)
    assert asn_org("::0101:0101") == (None, None)
    assert asn_org("2001:db8::1") == (None, None)


def test_invalid_or_unlisted_ip():
    assert asn_org("not-an-ip") == (None, None)
    assert asn_org("192.0.2.10") == (None, None)
