"""iRobot, Amcrest, SwitchBot and LIFX device profiles."""

from iotaudit.devicetype import identify_device_type
from iotaudit.models import Destination, Device
from iotaudit.profiles import is_expected, load_profiles, match_profile

NEW = {"irobot-roomba", "amcrest-camera", "switchbot", "lifx"}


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


def test_irobot_matches_irobotapi_only():
    assert _match(domains=["disc-prod.iot.irobotapi.com"]) == "irobot-roomba"
    prof = match_profile(_device(domains=["disc-prod.iot.irobotapi.com"]), load_profiles())
    assert {443, 8080, 8883, 123, 5678} <= set(prof["expected_ports"])
    assert is_expected(["mqtt-prod.iot.irobotapi.com"], prof) is True
    assert is_expected(["pool.ntp.org"], prof) is True
    assert is_expected(["tracker.example.net"], prof) is False
    assert _match(domains=["www.irobot.com"]) != "irobot-roomba"
    assert identify_device_type(domains=["disc-prod.iot.irobotapi.com"])["type"] == "robot-vacuum"


def test_amcrest_matches_cloud_hosts_not_vendor_alone():
    assert _match(domains=["config.amcrestcloud.com"]) == "amcrest-camera"
    assert _match(domains=["p2p.amcrestview.com"]) == "amcrest-camera"
    assert _match(vendor="Amcrest Technologies",
                  domains=["dms.amcrestcloud.com"]) == "amcrest-camera"
    prof = match_profile(_device(domains=["config.amcrestcloud.com"]), load_profiles())
    assert {80, 443, 554, 37777} <= set(prof["expected_ports"])
    assert is_expected(["www.amcrest.com"], prof) is True
    assert _match(vendor="Amcrest Technologies") == "generic-ip-camera"
    assert _match(vendor="Zhejiang Dahua Technology") == "generic-ip-camera"
    assert identify_device_type(domains=["config.amcrestcloud.com"])["type"] == "camera"


def test_switchbot_matches_switch_bot_domain():
    assert _match(domains=["api.switch-bot.com"]) == "switchbot"
    prof = match_profile(_device(domains=["mqtt.switch-bot.com"]), load_profiles())
    assert {443, 8883, 123} <= set(prof["expected_ports"])
    assert is_expected(["api.switch-bot.com"], prof) is True
    assert is_expected(["account.switchbot.com"], prof) is True
    assert identify_device_type(domains=["api.switch-bot.com"])["type"] == "hub/bridge"


def test_lifx_matches_lifx_co_not_lifx_com():
    assert _match(domains=["v2.broker.lifx.co"]) == "lifx"
    prof = match_profile(_device(domains=["v2.broker.lifx.co"]), load_profiles())
    assert {443, 8883, 56700} <= set(prof["expected_ports"])
    assert is_expected(["status.lifx.com"], prof) is True
    assert _match(domains=["www.lifx.com"]) != "lifx"
    assert identify_device_type(domains=["v2.broker.lifx.co"])["type"] == "plug/bulb"


def test_new_profiles_do_not_attach_on_generic_traffic():
    for domains in (["pool.ntp.org"], ["s3.amazonaws.com"], ["example.org"],
                    ["www.irobot.com"], ["www.lifx.com"], ["www.amcrest.com"]):
        assert _match(domains=domains) not in NEW
