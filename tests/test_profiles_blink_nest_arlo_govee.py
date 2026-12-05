"""Blink, Google Nest, Arlo and Govee profiles."""

from iotaudit.devicetype import identify_device_type
from iotaudit.models import Destination, Device
from iotaudit.profiles import is_expected, load_profiles, match_profile

NEW = {"blink-camera", "google-nest", "arlo-camera", "govee"}


def _device(vendor=None, hostname=None, domains=()):
    dev = Device(ip="192.0.2.70", vendor=vendor, hostname=hostname)
    for i, name in enumerate(domains):
        dest_ip = f"203.0.113.{40 + i}"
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


def test_blink_matches_immedia_semi_and_expects_amazon():
    assert _match(domains=["rest-prod.immedia-semi.com", "unagi-na.amazon.com"]) == "blink-camera"
    assert _match(domains=["telemetry.blinkforhome.com"]) == "blink-camera"
    prof = match_profile(_device(domains=["rest-e001.immedia-semi.com"]), load_profiles())
    assert is_expected(["s3.amazonaws.com"], prof) is True
    assert is_expected(["unagi-na.amazon.com"], prof) is True
    assert is_expected(["tracker.example.com"], prof) is False


def test_nest_matches_nest_or_dropcam_not_plain_google():
    assert _match(domains=["frontdoor.nest.com"]) == "google-nest"
    assert _match(domains=["nexus.dropcam.com"]) == "google-nest"
    prof = match_profile(_device(domains=["frontdoor.nest.com"]), load_profiles())
    assert is_expected(["www.googleapis.com"], prof) is True
    # a Chromecast talking to Google only must not become a Nest
    assert _match(vendor="Google, Inc.", domains=["clients3.google.com", "www.gstatic.com"]) != "google-nest"
    # label boundary: honest.com is not nest.com
    assert _match(domains=["api.honest.com"]) != "google-nest"


def test_arlo_matches_new_and_old_domains():
    assert _match(domains=["myapi.arlo.com"]) == "arlo-camera"
    assert _match(domains=["arlo.netgear.com"]) == "arlo-camera"
    prof = match_profile(_device(domains=["myapi.arlo.com"]), load_profiles())
    assert is_expected(["time-a.netgear.com"], prof) is True
    assert 80 in prof["expected_ports"]


def test_govee_matches_govee_com_not_aws_iot_alone():
    assert _match(domains=["app2.govee.com"]) == "govee"
    aws = _match(domains=["example-ats.iot.us-east-1.amazonaws.com"])
    assert aws not in NEW
    prof = match_profile(_device(domains=["app2.govee.com"]), load_profiles())
    assert 8883 in prof["expected_ports"]


def test_new_profiles_do_not_attach_on_generic_traffic():
    for domains in (["s3.amazonaws.com"], ["pool.ntp.org"], ["www.netgear.com"], ["example.org"]):
        assert _match(vendor="Amazon Technologies Inc.", domains=domains) not in NEW
    # Ring keeps its own profile next to Blink's
    assert _match(domains=["api.ring.com"]) == "ring-doorbell"


def test_device_type_guess_for_new_brands():
    assert identify_device_type(domains=["rest-prod.immedia-semi.com"])["type"] == "camera"
    assert identify_device_type(domains=["nexus.dropcam.com"])["type"] == "camera"
    assert identify_device_type(domains=["myapi.arlo.com"])["type"] == "camera"
    assert identify_device_type(domains=["app2.govee.com"])["type"] == "plug/bulb"
    # "arlo.com" needs a label boundary, so carlo.com is not a camera
    assert identify_device_type(domains=["www.carlo.com"])["type"] is None
