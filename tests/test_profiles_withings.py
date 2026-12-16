"""Withings scale and health device profile."""

from iotaudit.models import Destination, Device
from iotaudit.profiles import is_expected, load_profiles, match_profile


def _device(vendor=None, domains=()):
    dev = Device(ip="192.0.2.74", vendor=vendor)
    for i, name in enumerate(domains):
        dest_ip = f"203.0.113.{110 + i}"
        d = Destination(ip=dest_ip, ports={443}, encrypted=True, bytes_out=2000)
        d.domains.add(name)
        dev.destinations[dest_ip] = d
        dev.dns_queries.add(name)
    return dev


def _profile(**kw):
    return match_profile(_device(**kw), load_profiles())


def _match(**kw):
    prof = _profile(**kw)
    return prof and prof["id"]


def test_withings_profile_loads():
    assert "withings" in {p["id"] for p in load_profiles()}


def test_withings_matches_device_hosts_and_vendor():
    for host in ("scalews.withings.net", "ws.withings.net", "wbs05-ws.withings.net", "wbsapi.withings.net"):
        assert _match(domains=[host]) == "withings"
    assert _match(vendor="Withings") == "withings"
    prof = _profile(domains=["scalews.withings.net"])
    assert {443, 80, 123} == set(prof["expected_ports"])
    assert is_expected(["wbs05-ws.withings.net"], prof) is True
    assert is_expected(["pool.ntp.org"], prof) is True
    assert is_expected(["tracker.example.net"], prof) is False


def test_withings_website_or_lookalike_does_not_attach():
    assert _match(domains=["www.withings.com"]) != "withings"
    assert _match(domains=["scalews.notwithings.net"]) != "withings"
