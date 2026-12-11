"""Nanoleaf and Rachio device profiles."""

from iotaudit.devicetype import identify_device_type
from iotaudit.models import Destination, Device
from iotaudit.profiles import is_expected, load_profiles, match_profile

NEW = {"nanoleaf", "rachio"}


def _device(vendor=None, domains=()):
    dev = Device(ip="192.0.2.73", vendor=vendor)
    for i, name in enumerate(domains):
        dest_ip = f"203.0.113.{90 + i}"
        d = Destination(ip=dest_ip, ports={443}, encrypted=True, bytes_out=3000)
        d.domains.add(name)
        dev.destinations[dest_ip] = d
        dev.dns_queries.add(name)
    return dev


def _profile(**kw):
    return match_profile(_device(**kw), load_profiles())


def _match(**kw):
    prof = _profile(**kw)
    return prof and prof["id"]


def test_new_profiles_load():
    assert NEW <= {p["id"] for p in load_profiles()}


def test_nanoleaf_matches_device_hosts_only():
    for host in ("daemon.nanoleaf.me", "health.nanoleaf.me", "firmware.nanoleaf.me"):
        assert _match(domains=[host]) == "nanoleaf"
    prof = _profile(domains=["collector.nanoleaf.me"])
    assert 16021 in prof["expected_ports"]
    assert is_expected(["apollo.nanoleaf.me"], prof) is True
    assert is_expected(["pool.ntp.org"], prof) is True
    assert is_expected(["tracker.example.net"], prof) is False
    assert _match(domains=["www.nanoleaf.me"]) != "nanoleaf"
    assert _match(domains=["daemon.notnanoleaf.me"]) != "nanoleaf"


def test_rachio_matches_rach_io_not_the_website():
    assert _match(domains=["mqtt.rach.io"]) == "rachio"
    prof = _profile(domains=["mqtt.rach.io"])
    assert {8883, 443, 80, 123} == set(prof["expected_ports"])
    assert is_expected(["api.rach.io"], prof) is True
    assert _match(domains=["www.rachio.com"]) != "rachio"
    assert _match(domains=["search.io"]) != "rachio"


def test_nanoleaf_device_type_from_domain_and_mdns():
    assert identify_device_type(domains=["daemon.nanoleaf.me"])["type"] == "plug/bulb"
    r = identify_device_type(mdns=["_nanoleafapi._tcp.local."], domains=["health.nanoleaf.me"])
    assert r["type"] == "plug/bulb" and r["confidence"] == "high"


def test_new_profiles_do_not_attach_on_generic_traffic():
    for domains in (["pool.ntp.org"], ["s3.amazonaws.com"], ["example.org"],
                    ["www.google.com"], ["www.nanoleaf.me"], ["rachio.com"]):
        assert _match(domains=domains) not in NEW
