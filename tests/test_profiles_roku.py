"""Roku player and Roku TV profile."""

from iotaudit.devicetype import identify_device_type
from iotaudit.models import Destination, Device
from iotaudit.profiles import is_expected, load_profiles, match_profile


def _device(vendor=None, domains=()):
    dev = Device(ip="192.0.2.82", vendor=vendor)
    for i, name in enumerate(domains):
        dest_ip = f"203.0.113.{140 + i}"
        d = Destination(ip=dest_ip, ports={443}, encrypted=True, bytes_out=2500)
        d.domains.add(name)
        dev.destinations[dest_ip] = d
        dev.dns_queries.add(name)
    return dev


def _profile(**kw):
    return match_profile(_device(**kw), load_profiles())


def test_roku_profile_loads():
    assert "roku" in {p["id"] for p in load_profiles()}


def test_roku_matches_cloud_hosts_or_vendor():
    for host in ("api.roku.com", "scribe.logs.roku.com", "time.rokutime.com"):
        assert _profile(domains=[host])["id"] == "roku", host
    assert _profile(vendor="Roku")["id"] == "roku"


def test_roku_expected_ports_include_local_control():
    prof = _profile(domains=["api.roku.com"])
    assert set(prof["expected_ports"]) == {443, 123, 8060}
    assert is_expected(["image.roku.com"], prof) is True
    assert is_expected(["pool.ntp.org"], prof) is True
    assert is_expected(["cdn.channel.example.net"], prof) is False


def test_roku_lookalike_does_not_attach():
    assert _profile(domains=["api.notroku.com"]) is None
    assert _profile(domains=["roku.com.example.net"]) is None


def test_roku_device_is_still_typed_as_tv():
    guess = identify_device_type(open_ports=[8060], domains=["api.roku.com"], vendor="Roku")
    assert guess["type"] == "tv"
