"""Home Assistant hub and Aqara hub / camera device profiles."""

from iotaudit.devicetype import identify_device_type
from iotaudit.models import Destination, Device
from iotaudit.profiles import is_expected, load_profiles, match_profile

NEW = {"home-assistant-hub", "aqara-hub"}


def _device(vendor=None, hostname=None, domains=()):
    dev = Device(ip="192.0.2.71", vendor=vendor, hostname=hostname)
    for i, name in enumerate(domains):
        dest_ip = f"203.0.113.{60 + i}"
        d = Destination(ip=dest_ip, ports={443}, encrypted=True, bytes_out=4000)
        d.domains.add(name)
        dev.destinations[dest_ip] = d
        dev.dns_queries.add(name)
    return dev


def _match(**kw):
    prof = match_profile(_device(**kw), load_profiles())
    return prof and prof["id"]


def test_new_profiles_load():
    assert NEW <= {p["id"] for p in load_profiles()}


def test_home_assistant_matches_home_assistant_io_only():
    assert _match(domains=["version.home-assistant.io"]) == "home-assistant-hub"
    prof = match_profile(_device(domains=["version.home-assistant.io"]), load_profiles())
    assert {443, 123} <= set(prof["expected_ports"])
    assert is_expected(["services.home-assistant.io"], prof) is True
    assert is_expected(["remote-ui.nabucasa.com"], prof) is True
    assert is_expected(["ghcr.io"], prof) is True
    assert _match(domains=["github.com"]) is None
    assert _match(domains=["remote-ui.nabucasa.com"]) is None
    assert identify_device_type(domains=["version.home-assistant.io"])["type"] == "hub/bridge"


def test_aqara_matches_aqara_and_lumi_clouds():
    assert _match(domains=["aiot-rpc.aqara.com"]) == "aqara-hub"
    assert _match(domains=["datasink.aqara.cn"]) == "aqara-hub"
    assert _match(domains=["rpc-ger.lumiunited.com"]) == "aqara-hub"
    assert _match(domains=["api.io.mi.com"]) == "xiaomi-miio"
    assert identify_device_type(domains=["aiot-rpc.aqara.com"])["type"] == "hub/bridge"
