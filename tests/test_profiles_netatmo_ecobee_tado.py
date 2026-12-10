"""Netatmo, ecobee and tado device profiles."""

from iotaudit.models import Destination, Device
from iotaudit.profiles import is_expected, load_profiles, match_profile

NEW = {"netatmo", "ecobee", "tado"}


def _device(vendor=None, domains=()):
    dev = Device(ip="192.0.2.72", vendor=vendor)
    for i, name in enumerate(domains):
        dest_ip = f"203.0.113.{80 + i}"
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


def test_netatmo_needs_a_netatmo_net_host():
    assert _match(domains=["netcom.netatmo.net"]) == "netatmo"
    prof = _profile(domains=["netcom.netatmo.net"])
    assert {443, 500, 4500, 25050} <= set(prof["expected_ports"])
    assert is_expected(["api.netatmo.com"], prof) is True
    assert is_expected(["pool.ntp.org"], prof) is True
    assert is_expected(["tracker.example.net"], prof) is False
    assert _match(domains=["www.netatmo.com"]) != "netatmo"


def test_ecobee_matches_ecobee_hosts_and_documented_ports():
    assert _match(domains=["idt.ecobee.com"]) == "ecobee"
    prof = _profile(domains=["idt.ecobee.com", "home-fw.ecobee.com"])
    assert prof["id"] == "ecobee"
    assert {8089, 8190, 443} <= set(prof["expected_ports"])
    assert is_expected(["events.ecobee.com"], prof) is True
    assert _match(domains=["notecobee.com"]) != "ecobee"


def test_tado_matches_tado_com():
    assert _match(domains=["my.tado.com"]) == "tado"
    prof = _profile(domains=["app.tado.com"])
    assert set(prof["expected_ports"]) == {443, 123}
    assert is_expected(["auth.tado.com"], prof) is True
    assert _match(domains=["avocado.com"]) != "tado"


def test_new_profiles_do_not_attach_on_generic_traffic():
    for domains in (["pool.ntp.org"], ["s3.amazonaws.com"], ["example.org"],
                    ["www.google.com"], ["www.netatmo.com"]):
        assert _match(domains=domains) not in NEW
