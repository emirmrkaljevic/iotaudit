"""EZVIZ and Imou / Dahua camera profiles."""

from iotaudit.devicetype import identify_device_type
from iotaudit.models import Destination, Device
from iotaudit.profiles import is_expected, load_profiles, match_profile

NEW = {"ezviz-camera", "dahua-imou-camera"}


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


def test_ezviz_and_dahua_profiles_load():
    assert NEW <= {p["id"] for p in load_profiles()}


def test_ezviz_matches_ezvizlife_even_with_a_hikvision_vendor():
    assert _match(domains=["litedev.eu.ezvizlife.com"]) == "ezviz-camera"
    assert _match(vendor="Hangzhou Hikvision Digital Technology",
                  domains=["apiieu.ezvizlife.com"]) == "ezviz-camera"
    assert _match(vendor="Hangzhou Ezviz Software") == "ezviz-camera"
    prof = match_profile(_device(domains=["apiieu.ezvizlife.com"]), load_profiles())
    assert {8666, 8820, 6500} <= set(prof["expected_ports"])
    assert is_expected(["litedev.eu.ezvizlife.com"], prof) is True
    assert is_expected(["pool.ntp.org"], prof) is True
    assert is_expected(["tracker.example.net"], prof) is False


def test_hikvision_vendor_alone_keeps_generic_camera():
    assert _match(vendor="Hangzhou Hikvision Digital Technology") == "generic-ip-camera"
    assert _match(domains=["hik-connect.com"]) == "generic-ip-camera"


def test_dahua_imou_matches_easy4ipcloud_and_imoulife():
    assert _match(domains=["devaccess.easy4ipcloud.com"]) == "dahua-imou-camera"
    assert _match(domains=["openapi-fk.imoulife.com"]) == "dahua-imou-camera"
    assert _match(vendor="Zhejiang Dahua Technology",
                  domains=["dms.easy4ipcloud.com"]) == "dahua-imou-camera"
    prof = match_profile(_device(domains=["dms.easy4ipcloud.com"]), load_profiles())
    assert {8800, 8803, 8900, 12366, 8180} <= set(prof["expected_ports"])
    assert is_expected(["www.easy4ip.com"], prof) is True
    assert is_expected(["dus.easy4ipcloud.com"], prof) is True


def test_dahua_vendor_or_easy4ip_alone_keeps_generic_camera():
    assert _match(vendor="Zhejiang Dahua Technology") == "generic-ip-camera"
    assert _match(domains=["www.easy4ip.com"]) == "generic-ip-camera"
    assert _match(vendor="Zhejiang Dahua Technology",
                  domains=["www.easy4ip.com"]) == "generic-ip-camera"


def test_new_profiles_do_not_attach_on_generic_traffic():
    for domains in (["pool.ntp.org"], ["s3.amazonaws.com"], ["example.org"], ["p2p.example.com"]):
        assert _match(domains=domains) not in NEW


def test_device_type_guess_for_imou_hosts():
    assert identify_device_type(domains=["devaccess.easy4ipcloud.com"])["type"] == "camera"
    assert identify_device_type(domains=["openapi-sg.imoulife.com"])["type"] == "camera"
    assert identify_device_type(domains=["litedev.eu.ezvizlife.com"])["type"] == "camera"
